#include <ghidra/StackLocals.h>

#include <ghidra/AddressSetView.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/Instruction.h>
#include <ghidra/Listing.h>
#include <ghidra/Program.h>
#include <ghidra/Reference.h>
#include <ghidra/ReferenceManager.h>

#include <architecture.hh>
#include <funcdata.hh>
#include <varmap.hh>

#include <algorithm>
#include <iostream>
#include <set>
#include <sstream>
#include <tuple>
#include <vector>

namespace ghidra {

namespace dec = ghidra_decompiler;

namespace {

constexpr int64_t maxParameterOffset = 2048, maxLocalOffset = -(64 * 1024); // as in Ghidra

struct Known {
    bool onStack = false; // then value is relative to the stack pointer at the entry
    uint64_t value = 0;
};

uint64_t maskOf(uint32_t size) { return size >= 8 ? ~uint64_t(0) : (uint64_t(1) << (8 * size)) - 1; }

// What registers and stack slots hold on one path
struct State {
    using Key = std::tuple<int, uint64_t, uint32_t>; // space, offset, size
    std::map<Key, Known> registers;
    std::map<std::pair<int64_t, uint32_t>, Known> slots; // offset, size

    template <class Map, class Offset> static void forget(Map& map, Offset overlaps) {
        for (auto it = map.begin(); it != map.end();) it = overlaps(it->first) ? map.erase(it) : std::next(it);
    }
    bool read(const dec::VarnodeData& v, Known& out) const {
        if (v.space->getType() == dec::IPTR_CONSTANT) {
            out = {false, v.offset & maskOf(v.size)};
            return true;
        }
        const auto it = registers.find(Key(v.space->getIndex(), v.offset, v.size));
        if (it != registers.end()) {
            out = it->second;
            return true;
        }
        for (uint32_t size = v.size * 2; size <= 8; size *= 2) { // the low part of a constant
            const auto whole = registers.find(Key(v.space->getIndex(), v.offset, size));
            if (whole == registers.end()) continue;
            if (whole->second.onStack || v.space->isBigEndian()) return false;
            out = {false, whole->second.value & maskOf(v.size)};
            return true;
        }
        return false;
    }
    void write(const dec::VarnodeData& v, const Known* value) {
        forget(registers, [&](const Key& k) {
            return std::get<0>(k) == v.space->getIndex() && std::get<1>(k) < v.offset + v.size &&
                   v.offset < std::get<1>(k) + std::get<2>(k);
        });
        if (value) registers[Key(v.space->getIndex(), v.offset, v.size)] = *value;
    }
    void store(int64_t offset, uint32_t size, const Known* value) {
        forget(slots, [&](const std::pair<int64_t, uint32_t>& k) { return k.first < offset + size && offset < k.first + k.second; });
        if (value) slots[{offset, size}] = *value;
    }
};

struct Operation {
    dec::OpCode code;
    bool hasOutput;
    dec::VarnodeData output;
    std::vector<dec::VarnodeData> inputs;
};

struct Collect : dec::PcodeEmit {
    std::vector<Operation> operations;
    void dump(const dec::Address&, dec::OpCode code, dec::VarnodeData* out, dec::VarnodeData* in, dec::int4 count) override {
        operations.push_back({code, out != nullptr, out ? *out : dec::VarnodeData(), std::vector<dec::VarnodeData>(in, in + count)});
    }
};

// The value of an operation whose inputs are known; false if it is not one we follow
bool evaluate(const Operation& op, const std::vector<Known>& in, uint32_t size, Known& out) {
    const uint64_t a = in[0].value, b = in.size() > 1 ? in[1].value : 0;
    const bool one = in[0].onStack, two = in.size() > 1 && in[1].onStack;
    switch (op.code) {
    case dec::CPUI_COPY: case dec::CPUI_CAST: out = in[0]; return true;
    case dec::CPUI_INT_ADD: out = {one || two, a + b}; break;
    case dec::CPUI_INT_SUB: out = {one && !two, a - b}; if (two && !one) return false; break;
    case dec::CPUI_INT_AND: out = {one || two, a & b}; break; // AND RSP,-16 aligns the offset
    default:
        if (one || two) return false;
        switch (op.code) {
        case dec::CPUI_INT_OR: out = {false, a | b}; break;
        case dec::CPUI_INT_XOR: out = {false, a ^ b}; break;
        case dec::CPUI_INT_MULT: out = {false, a * b}; break;
        case dec::CPUI_INT_LEFT: out = {false, b < 64 ? a << b : 0}; break;
        case dec::CPUI_INT_ZEXT: out = {false, a}; break;
        case dec::CPUI_INT_SEXT: {
            const uint32_t bits = 8 * op.inputs[0].size;
            out = {false, bits < 64 && (a >> (bits - 1) & 1) ? a | ~maskOf(op.inputs[0].size) : a};
            break;
        }
        case dec::CPUI_SUBPIECE: out = {false, b < 8 ? a >> (8 * b) : 0}; break;
        default: return false;
        }
    }
    if (one && two) return false;
    out.value &= maskOf(size);
    return true;
}

// Variables that touch become one, as in NewFunctionStackAnalysisCmd.accumulateVariable()
void accumulate(std::map<int64_t, int>& variables, int64_t offset, int size) {
    int64_t first = offset, last = offset + std::max(size, 1) - 1;
    bool merged = false;
    for (auto it = variables.begin(); it != variables.end();) {
        const int64_t begin = it->first, end = begin + std::max(it->second, 1) - 1;
        if (begin > offset + std::max(size, 1) - 1 || end < offset) {
            ++it;
            continue;
        }
        if (!merged && std::max(it->second, 1) == std::max(size, 1)) return; // Ghidra looks at the first one only
        merged = true;
        first = std::min(first, begin);
        last = std::max(last, end);
        it = variables.erase(it);
    }
    variables[first] = merged ? static_cast<int>(last - first + 1) : size;
}

} // namespace

std::map<int64_t, int> stackLocals(const dec::Funcdata& fd, Program& program, const Function& function) {
    std::map<int64_t, int> variables;
    dec::Architecture* arch = fd.getArch();
    dec::AddrSpace* stack = arch->getStackSpace();
    Listing* listing = program.getListing();
    ReferenceManager* references = program.getReferenceManager();
    if (!stack || stack->numSpacebase() == 0 || !listing || !references || !arch->defaultfp) return variables;
    const dec::VarnodeData pointer = stack->getSpacebase(0);
    const Address entry = function.getEntryPoint();
    auto* ram = const_cast<AddressSpace*>(entry.getAddressSpace());
    const AddressSetView& body = function.getBody();
    const int64_t parameters = arch->defaultfp->getExtraPop() > 0 && arch->defaultfp->getExtraPop() < 0x1000
        ? arch->defaultfp->getExtraPop() : 0; // behind the return address

    State start;
    start.registers[State::Key(pointer.space->getIndex(), pointer.offset, pointer.size)] = {true, 0};
    std::vector<std::pair<Address, State>> paths{{entry, start}};
    std::set<Address> seen;
    while (!paths.empty()) {
        Address at = paths.back().first;
        State state = std::move(paths.back().second);
        paths.pop_back();
        while (body.contains(at) && seen.insert(at).second) {
            const Instruction* instruction = listing->getInstructionAt(at);
            if (!instruction || !instruction->getFlowType()) break;
            const FlowType& flow = *instruction->getFlowType();
            Collect pcode;
            arch->translate->oneInstruction(pcode, dec::Address(arch->getDefaultCodeSpace(), static_cast<uint64_t>(at.getOffset())));

            std::string name = instruction->getMnemonicString();
            for (char& c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            // These move the stack pointer; the slot they use by it is no operand.
            const bool pushes = name == "push" || flow.isCall() || name == "enter", pops = name == "pop" || name == "leave";
            int accessed = 0;
            for (const Operation& op : pcode.operations)
                if (op.code == dec::CPUI_LOAD) accessed = static_cast<int>(op.output.size);
                else if (op.code == dec::CPUI_STORE) accessed = static_cast<int>(op.inputs[2].size);
            const auto used = [&](int64_t offset, int size) {
                if (offset <= maxParameterOffset && offset >= maxLocalOffset && offset < std::max<int64_t>(parameters, 0) + (parameters ? 0 : 1))
                    accumulate(variables, offset, size);
            };

            Known before;
            const bool pointerKnown = state.read(pointer, before);
            bool conditional = false;
            for (const Operation& op : pcode.operations) {
                conditional |= op.code == dec::CPUI_CBRANCH && op.inputs[0].space->getType() == dec::IPTR_CONSTANT;
                std::vector<Known> in(op.inputs.size());
                bool known = true;
                for (size_t i = 0; i < in.size(); ++i) known &= state.read(op.inputs[i], in[i]);
                Known address, now, result;
                if (op.code == dec::CPUI_LOAD || op.code == dec::CPUI_STORE) {
                    const bool onStack = state.read(op.inputs[1], address) && address.onStack;
                    const int64_t offset = static_cast<int64_t>(address.value);
                    const bool implicit = state.read(pointer, now) && now.onStack &&
                        ((op.code == dec::CPUI_STORE && pushes && now.value == address.value) ||
                         (op.code == dec::CPUI_LOAD && pops && before.value == address.value));
                    if (onStack && !implicit && !flow.isTerminal() && name != "leave") used(offset, accessed);
                    if (op.code == dec::CPUI_STORE) {
                        Known value;
                        const bool stored = !conditional && state.read(op.inputs[2], value);
                        if (onStack) state.store(offset, op.inputs[2].size, stored ? &value : nullptr);
                    } else {
                        const auto slot = onStack ? state.slots.find({offset, op.output.size}) : state.slots.end();
                        state.write(op.output, slot != state.slots.end() && !conditional ? &slot->second : nullptr);
                    }
                    continue;
                }
                if (!op.hasOutput) continue;
                const bool found = known && !conditional && !in.empty() && evaluate(op, in, op.output.size, result);
                state.write(op.output, found ? &result : nullptr);
                if (found && name == "lea" && result.onStack && op.output.space->getType() == dec::IPTR_PROCESSOR)
                    used(static_cast<int64_t>(result.value), accessed);
            }

            if (flow.isCall()) { // it returns with the stack as it was, and keeps only the saved registers
                State::forget(state.registers, [&](const State::Key& k) {
                    dec::AddrSpace* space = arch->getSpace(std::get<0>(k));
                    return space->getType() != dec::IPTR_PROCESSOR ||
                           arch->defaultfp->hasEffect(dec::Address(space, std::get<1>(k)), static_cast<dec::int4>(std::get<2>(k))) !=
                               dec::EffectRecord::unaffected;
                });
                state.write(pointer, pointerKnown ? &before : nullptr);
            }
            State::forget(state.registers, [&](const State::Key& k) { return arch->getSpace(std::get<0>(k))->getType() == dec::IPTR_INTERNAL; });
            for (Reference* reference : references->getReferencesFrom(at))
                if (reference && reference->getReferenceType() && reference->getReferenceType()->isJump())
                    paths.emplace_back(reference->getToAddress(), state);
            if (!flow.hasFallthrough()) break;
            at = Address(ram, at.getOffset() + instruction->getLength());
        }
    }
    return variables;
}

void declareStackLocals(dec::Funcdata& fd, Program& program, bool keepSymbols) {
    FunctionManager* functions = program.getFunctionManager();
    const auto* spaces = program.getAddressFactory();
    auto* ram = spaces ? const_cast<AddressSpace*>(spaces->getDefaultAddressSpace()) : nullptr;
    dec::Architecture* arch = fd.getArch();
    const Function* function = functions && ram
        ? functions->getFunctionAt(Address(ram, static_cast<int64_t>(fd.getAddress().getOffset()))) : nullptr;
    if (!function || !arch->getStackSpace()) return;
    try {
        std::ostringstream xml;
        dec::XmlEncode encoder(xml, false);
        encoder.openElement(dec::ELEM_SCOPE);
        encoder.openElement(dec::ELEM_SYMBOLLIST);
        for (const auto& [offset, size] : stackLocals(fd, program, *function)) {
            std::ostringstream name;
            if (offset < 0) name << "local_" << std::hex << -offset;
            else name << "local_res" << std::hex << offset;
            dec::TypeFactory* types = arch->types;
            dec::Datatype* byte = types->getBase(1, dec::TYPE_UNKNOWN, "undefined1");
            dec::Datatype* type = size > 8 ? types->getTypeArray(size, byte)
                                : size > 1 ? types->getBase(size, dec::TYPE_UNKNOWN)
                                : size ? byte : types->getBase(1, dec::TYPE_UNKNOWN, "undefined");
            encoder.openElement(dec::ELEM_MAPSYM);
            encoder.openElement(dec::ELEM_SYMBOL);
            encoder.writeString(dec::ATTRIB_NAME, name.str());
            encoder.writeBool(dec::ATTRIB_TYPELOCK, false);
            encoder.writeBool(dec::ATTRIB_NAMELOCK, true);
            encoder.writeSignedInteger(dec::ATTRIB_CAT, -1);
            type->encodeRef(encoder);
            encoder.closeElement(dec::ELEM_SYMBOL);
            dec::Address(arch->getStackSpace(), arch->getStackSpace()->wrapOffset(static_cast<uint64_t>(offset))).encode(encoder);
            encoder.openElement(dec::ELEM_RANGELIST);
            encoder.closeElement(dec::ELEM_RANGELIST);
            encoder.closeElement(dec::ELEM_MAPSYM);
        }
        encoder.closeElement(dec::ELEM_SYMBOLLIST);
        encoder.closeElement(dec::ELEM_SCOPE);
        std::istringstream in(xml.str());
        dec::XmlDecode decoder(arch);
        decoder.ingestStream(in);
        decoder.openElement();
        if (keepSymbols) fd.getScopeLocal()->ScopeInternal::decode(decoder);
        else fd.getScopeLocal()->decode(decoder); // turns names without a locked type into proposals
    } catch (const dec::LowlevelError& e) {
        std::cerr << "declareStackLocals: the decompiler refused the local variables of " << fd.getName() << ": " << e.explain << "\n";
    }
}

} // namespace ghidra
