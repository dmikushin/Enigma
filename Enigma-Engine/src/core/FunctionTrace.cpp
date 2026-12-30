#include <ghidra/FunctionTrace.h>

#include <ghidra/AddressSetView.h>
#include <ghidra/AnalysisBridge.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/Instruction.h>
#include <ghidra/Listing.h>
#include <ghidra/Memory.h>
#include <ghidra/MemoryBlock.h>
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
    enum : int64_t { Constant = -1, Stack = -2, Unknown = -3 }; // else the offset of a register nothing is known of
    int64_t base = Constant;                      // what value is relative to; Stack: the stack pointer at the entry
    uint64_t value = 0;
    bool constant() const { return base == Constant; }
    bool onStack() const { return base == Stack; }
};

uint64_t maskOf(uint32_t size) { return size >= 8 ? ~uint64_t(0) : (uint64_t(1) << (8 * size)) - 1; }

// What registers and stack slots hold on one path
struct State {
    using Key = std::tuple<int, uint64_t, uint32_t>; // space, offset, size
    std::map<Key, Known> registers;
    std::map<std::pair<int64_t, uint32_t>, Known> slots, globals; // offset or address, size

    template <class Map, class Offset> static void forget(Map& map, Offset overlaps) {
        for (auto it = map.begin(); it != map.end();) it = overlaps(it->first) ? map.erase(it) : std::next(it);
    }
    bool read(const dec::VarnodeData& v, Known& out) const {
        if (v.space->getType() == dec::IPTR_CONSTANT) {
            out = {Known::Constant, v.offset & maskOf(v.size)};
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
            if (!whole->second.constant() || v.space->isBigEndian()) return false;
            out = {Known::Constant, whole->second.value & maskOf(v.size)};
            return true;
        }
        if (v.space->getType() != dec::IPTR_PROCESSOR || v.size != 8 || v.space->getDelay() != 0) return false;
        out = {static_cast<int64_t>(v.offset), 0};
        return true;
    }
    void write(const dec::VarnodeData& v, const Known* value) {
        forget(registers, [&](const Key& k) {
            return std::get<0>(k) == v.space->getIndex() && std::get<1>(k) < v.offset + v.size &&
                   v.offset < std::get<1>(k) + std::get<2>(k);
        });
        if (value) registers[Key(v.space->getIndex(), v.offset, v.size)] = *value;
    }
    static void store(std::map<std::pair<int64_t, uint32_t>, Known>& where, int64_t offset, uint32_t size, const Known* value) {
        forget(where, [&](const std::pair<int64_t, uint32_t>& k) { return k.first < offset + size && offset < k.first + k.second; });
        if (value) where[{offset, size}] = *value;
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
    const bool one = !in[0].constant(), two = in.size() > 1 && !in[1].constant();
    const int64_t base = one ? in[0].base : two ? in[1].base : static_cast<int64_t>(Known::Constant);
    if (one && two) return false;
    switch (op.code) {
    case dec::CPUI_COPY: case dec::CPUI_CAST: out = in[0]; return true;
    case dec::CPUI_INT_ADD: out = {base, a + b}; break;
    case dec::CPUI_INT_SUB: if (two) return false; out = {base, a - b}; break;
    case dec::CPUI_INT_AND: // AND RSP,-16 aligns the offset
        if ((one || two) && base != Known::Stack) return false;
        out = {base, a & b};
        break;
    default:
        if (one || two) return false;
        out.base = Known::Constant;
        switch (op.code) {
        case dec::CPUI_INT_OR: out.value = a | b; break;
        case dec::CPUI_INT_XOR: out.value = a ^ b; break;
        case dec::CPUI_INT_MULT: out.value = a * b; break;
        case dec::CPUI_INT_LEFT: out.value = b < 64 ? a << b : 0; break;
        case dec::CPUI_INT_ZEXT: out.value = a; break;
        case dec::CPUI_INT_SEXT: {
            const uint32_t bits = 8 * op.inputs[0].size;
            out.value = bits < 64 && (a >> (bits - 1) & 1) ? a | ~maskOf(op.inputs[0].size) : a;
            break;
        }
        case dec::CPUI_SUBPIECE: out.value = b < 8 ? a >> (8 * b) : 0; break;
        default: return false;
        }
    }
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

// The registers for arguments that may hold an address, and for the returned one
static std::vector<dec::VarnodeData> pointerRegisters(dec::Architecture* arch, int arguments, dec::VarnodeData& returned) {
    dec::PrototypePieces pieces;
    pieces.model = arch->defaultfp;
    pieces.outtype = arch->types->getTypePointer(arch->types->getSizeOfPointer(), arch->types->getTypeVoid(), 1);
    pieces.intypes.assign(arguments, pieces.outtype);
    std::vector<dec::ParameterPieces> storage;
    pieces.model->assignParameterStorage(pieces, storage, true);
    std::vector<dec::VarnodeData> registers;
    for (size_t i = 0; i < storage.size(); ++i) {
        const dec::Address& at = storage[i].addr;
        if (at.isInvalid() || at.getSpace()->getType() != dec::IPTR_PROCESSOR) continue;
        const dec::VarnodeData reg = {at.getSpace(), at.getOffset(), static_cast<uint32_t>(arch->types->getSizeOfPointer())};
        if (i) registers.push_back(reg);
        else returned = reg;
    }
    return registers;
}

FunctionTrace traceFunction(const dec::Funcdata& fd, Program& program) {
    constexpr uint64_t leastGuess = 1024, leastKnown = 4; // Ghidra's bounds for a number that may be an address
    FunctionTrace trace;
    std::map<int64_t, int>& variables = trace.locals;
    dec::Architecture* arch = fd.getArch();
    dec::AddrSpace* stack = arch->getStackSpace();
    dec::AddrSpace* data = arch->getDefaultDataSpace();
    Listing* listing = program.getListing();
    ReferenceManager* references = program.getReferenceManager();
    FunctionManager* functions = program.getFunctionManager();
    const auto* spaces = program.getAddressFactory();
    auto* ram = spaces ? const_cast<AddressSpace*>(spaces->getDefaultAddressSpace()) : nullptr;
    const Function* function = functions && ram
        ? functions->getFunctionAt(Address(ram, static_cast<int64_t>(fd.getAddress().getOffset()))) : nullptr;
    if (!function || !stack || stack->numSpacebase() == 0 || !listing || !references || !arch->defaultfp) return trace;
    const dec::VarnodeData pointer = stack->getSpacebase(0);
    const Address entry = function->getEntryPoint();
    const AddressSetView& body = function->getBody();
    const int64_t parameters = arch->defaultfp->getExtraPop() > 0 && arch->defaultfp->getExtraPop() < 0x1000
        ? arch->defaultfp->getExtraPop() : 0; // behind the return address
    dec::VarnodeData returned = {nullptr, 0, 0};
    const std::vector<dec::VarnodeData> arguments = pointerRegisters(arch, 8, returned);
    const bool big = arch->translate->isBigEndian();
    const uint32_t pointerSize = static_cast<uint32_t>(arch->types->getSizeOfPointer());

    const auto blockAt = [&](uint64_t address) { return program.getMemory()->getBlock(Address(ram, static_cast<int64_t>(address))); };
    const auto guess = [&](const Known& value, uint64_t next) { // a number that may be an address, if there is something
        if (value.value < leastGuess || value.value == next || !blockAt(value.value)) return;
        trace.data.push_back({value.value, 0});
    };
    const auto load = [&](const State& state, uint64_t address, uint32_t size, Known& out) {
        const auto written = state.globals.find({static_cast<int64_t>(address), size});
        if (written != state.globals.end()) {
            out = written->second;
            return true;
        }
        const MemoryBlock* block = blockAt(address);
        if (!block || !block->isInitialized() || (size != 1 && size != 2 && size != 4 && size != 8)) return false;
        uint64_t value = 0;
        for (uint32_t i = 0; i < size; ++i) {
            const Address at(ram, static_cast<int64_t>(address + i));
            if (!program.getMemory()->getBlock(at) || !program.getMemory()->getBlock(at)->isInitialized()) return false;
            value |= static_cast<uint64_t>(static_cast<uint8_t>(program.getMemory()->getByte(at))) << 8 * (big ? size - 1 - i : i);
        }
        out = {Known::Constant, value};
        return value != 0; // may be anything at run time
    };

    State start;
    start.registers[State::Key(pointer.space->getIndex(), pointer.offset, pointer.size)] = {Known::Stack, 0};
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
                size_t unknown = 0;
                for (size_t i = 0; i < in.size(); ++i) {
                    bool have = false;
                    const dec::VarnodeData& input = op.inputs[i];
                    if (input.space == data && op.code != dec::CPUI_CALL && op.code != dec::CPUI_BRANCH && op.code != dec::CPUI_CBRANCH) {
                        // The instruction states the address. Ghidra creates data for these reads only.
                        const bool creates = op.code == dec::CPUI_COPY || op.code == dec::CPUI_INT_ZEXT || op.code == dec::CPUI_INT_SEXT;
                        trace.data.push_back({input.offset, creates ? static_cast<int>(input.size) : 0});
                        have = load(state, input.offset, input.size, in[i]);
                    } else {
                        have = state.read(input, in[i]);
                    }
                    if (!have) in[i] = {Known::Unknown, 0};
                    unknown += !have;
                    known &= have;
                }
                if (op.hasOutput && op.output.space == data) trace.data.push_back({op.output.offset, 0});
                Known address, now, result;
                if (op.code == dec::CPUI_LOAD || op.code == dec::CPUI_STORE) {
                    const bool found = state.read(op.inputs[1], address);
                    const bool onStack = found && address.onStack(), global = found && address.constant();
                    const int64_t offset = static_cast<int64_t>(address.value);
                    if (global && address.value >= leastKnown)
                        trace.data.push_back({address.value, static_cast<int>(op.code == dec::CPUI_LOAD ? op.output.size : op.inputs[2].size)});
                    else if (found && !onStack)
                        guess(address, 0);
                    const bool implicit = state.read(pointer, now) && now.onStack() &&
                        ((op.code == dec::CPUI_STORE && pushes && now.value == address.value) ||
                         (op.code == dec::CPUI_LOAD && pops && before.value == address.value));
                    if (onStack && !implicit && !flow.isTerminal() && name != "leave") used(offset, accessed);
                    if (op.code == dec::CPUI_STORE) {
                        Known value;
                        const bool stored = !conditional && state.read(op.inputs[2], value);
                        if (stored && value.constant() && op.inputs[2].size == pointerSize)
                            guess(value, static_cast<uint64_t>(at.getOffset()) + instruction->getLength());
                        if (onStack) State::store(state.slots, offset, op.inputs[2].size, stored ? &value : nullptr);
                        if (global) State::store(state.globals, offset, op.inputs[2].size, stored ? &value : nullptr);
                    } else {
                        const auto slot = onStack ? state.slots.find({offset, op.output.size}) : state.slots.end();
                        Known value;
                        const bool read = slot != state.slots.end() || (global && load(state, address.value, op.output.size, value));
                        if (slot != state.slots.end()) value = slot->second;
                        state.write(op.output, read && !conditional ? &value : nullptr);
                    }
                    continue;
                }
                if (!op.hasOutput) continue;
                // A table is a constant and an index nobody knows.
                known |= op.code == dec::CPUI_INT_ADD && unknown == 1 && (in[0].constant() || in[1].constant());
                const bool found = known && !conditional && !in.empty() && evaluate(op, in, op.output.size, result);
                if (op.output.space == data) {
                    if (found && result.constant() && op.output.size == pointerSize)
                        guess(result, static_cast<uint64_t>(at.getOffset()) + instruction->getLength());
                    State::store(state.globals, static_cast<int64_t>(op.output.offset), op.output.size, found ? &result : nullptr);
                    continue;
                }
                state.write(op.output, found ? &result : nullptr);
                if (found && name == "lea" && op.output.space->getType() == dec::IPTR_PROCESSOR) {
                    if (result.onStack()) used(static_cast<int64_t>(result.value), accessed);
                    else if (result.constant() && result.value > 4096) guess(result, 0);
                }
            }

            const auto pass = [&](const dec::VarnodeData& reg) {
                Known value;
                if (state.read(reg, value) && value.constant()) guess(value, static_cast<uint64_t>(at.getOffset()) + instruction->getLength());
            };
            if (flow.isCall()) {
                size_t count = arguments.size();
                for (const Operation& op : pcode.operations) {
                    if (op.code != dec::CPUI_CALL) continue;
                    const dec::Funcdata* callee = arch->symboltab->getGlobalScope()->queryFunction(dec::Address(op.inputs[0].space, op.inputs[0].offset));
                    if (callee && callee->getFuncProto().isInputLocked() && !callee->getFuncProto().isDotdotdot())
                        count = std::min(count, static_cast<size_t>(callee->getFuncProto().numParams()));
                }
                for (size_t i = 0; i < count; ++i) pass(arguments[i]);
            } else if (flow.isTerminal() && returned.space) {
                pass(returned);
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
    return trace;
}

void declareStackLocals(dec::Funcdata& fd, const FunctionTrace& trace, bool keepSymbols) {
    dec::Architecture* arch = fd.getArch();
    if (!arch->getStackSpace()) return;
    try {
        std::ostringstream xml;
        dec::XmlEncode encoder(xml, false);
        encoder.openElement(dec::ELEM_SCOPE);
        encoder.openElement(dec::ELEM_SYMBOLLIST);
        for (const auto& [offset, size] : trace.locals) {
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

void declareTracedData(dec::Funcdata& fd, Program& program, const FunctionTrace& trace) {
    dec::Architecture* arch = fd.getArch();
    const auto* spaces = program.getAddressFactory();
    auto* ram = spaces ? const_cast<AddressSpace*>(spaces->getDefaultAddressSpace()) : nullptr;
    if (!ram) return;
    dec::Scope* global = arch->symboltab->getGlobalScope();
    std::map<uint64_t, int> sizes; // a later access of another size makes other data
    for (const FunctionTrace::Use& use : trace.data) {
        int& size = sizes.emplace(use.address, 0).first->second;
        if (use.size >= 1 && use.size <= 8) size = use.size;
    }
    for (const auto& [offset, size] : sizes) {
        const Address address(ram, static_cast<int64_t>(offset));
        const MemoryBlock* block = program.getMemory()->getBlock(address);
        if (block && block->isExecute()) continue;
        const dec::Address at(arch->getDefaultDataSpace(), offset);
        dec::SymbolEntry* entry = global->queryContainer(at, 1, dec::Address());
        dec::Datatype* type = block ? AnalysisBridge::usedDataType(*arch, program, address, size) : nullptr;
        if (entry) { // but not of a string or pointer
            dec::Symbol* symbol = entry->getSymbol();
            if (type && entry->getAddr() == at && symbol->getType()->getMetatype() == dec::TYPE_UNKNOWN &&
                symbol->isTypeLocked() && symbol->getType() != type)
                symbol->getScope()->retypeSymbol(symbol, type);
            continue;
        }
        // Nothing can be laid out in memory the file does not have: there Ghidra only has a label.
        const std::string name = AnalysisBridge::defaultDataName(*arch, program, address, type);
        dec::Symbol* added = type ? global->addSymbol(name, type, at, dec::Address())->getSymbol() : global->addCodeLabel(at, name);
        global->setAttribute(added, dec::Varnode::namelock | dec::Varnode::typelock);
    }
}

} // namespace ghidra
