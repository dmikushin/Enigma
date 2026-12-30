#include <ghidra/SymbolicPropogator.h>

#include <ghidra/AbstractIntegerDataType.h>
#include <ghidra/AddressFactory.h>
#include <ghidra/CompilerSpec.h>
#include <ghidra/DefaultDataType.h>
#include <ghidra/FlowOverride.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/FunctionSignature.h>
#include <ghidra/Language.h>
#include <ghidra/Listing.h>
#include <ghidra/Memory.h>
#include <ghidra/MemoryBlock.h>
#include <ghidra/PcodeOp.h>
#include <ghidra/Pointer.h>
#include <ghidra/Reference.h>
#include <ghidra/ReferenceManager.h>
#include <ghidra/SignatureSource.h>
#include <ghidra/SymbolTable.h>
#include <ghidra/TaskMonitor.h>
#include <ghidra/TypeDef.h>
#include <ghidra/Undefined.h>
#include <ghidra/VariableStorage.h>

#include <algorithm>
#include <limits>
#include <optional>
#include <unordered_set>

namespace ghidra {

namespace {

constexpr int maxExtraInstructions = 16; // followed again after a flow joins one that was followed before
constexpr int maxEqualInstructions = 102; // zeros and padding are no code

using Constant = std::optional<int64_t>;

int64_t maskOf(int size) { return size >= 8 ? -1 : (int64_t(1) << (8 * std::max(size, 1))) - 1; }

// The operations on constants, as Ghidra's SymbolicPropogator computes them. Empty: no result.
// Three of them are not what the p-code means. They are kept, because the references are to be
// Ghidra's: INT_RIGHT extends the sign, INT_SRIGHT does not, and constants outside of -128..127
// never compare as equal, which Ghidra does with Java's == on two Long objects.
Constant evaluate(int opcode, int64_t a, int64_t b, int size) {
    const auto ua = static_cast<uint64_t>(a), ub = static_cast<uint64_t>(b);
    const int64_t mask = maskOf(size);
    const bool divides = b != 0 && !(b == -1 && a == std::numeric_limits<int64_t>::min());
    const bool equal = a == b && a >= -128 && a <= 127;
    const auto signOf = [&](uint64_t v) { return (v >> (8 * std::min(size, 8) - 1) & 1) != 0; };
    switch (opcode) {
    case PcodeOp::INT_CARRY: return (ua & static_cast<uint64_t>(mask)) > ((ua + ub) & static_cast<uint64_t>(mask));
    case PcodeOp::INT_SCARRY: return signOf(ua) == signOf(ub) && signOf(ua + ub) != signOf(ua);
    case PcodeOp::INT_SBORROW: return signOf(ua) != signOf(ub) && signOf(ua - ub) != signOf(ua);
    case PcodeOp::INT_2COMP: return static_cast<int64_t>((0 - ua) & static_cast<uint64_t>(mask));
    case PcodeOp::INT_NEGATE: return ~a;
    case PcodeOp::INT_XOR: case PcodeOp::BOOL_XOR: return a ^ b;
    case PcodeOp::BOOL_AND: return a & b;
    case PcodeOp::BOOL_OR: return a | b;
    case PcodeOp::BOOL_NEGATE: return a == 0;
    case PcodeOp::INT_RIGHT: return a >> (b & 63);
    case PcodeOp::INT_SRIGHT: return static_cast<int64_t>(ua >> (b & 63));
    case PcodeOp::INT_MULT: return static_cast<int64_t>(ua * ub);
    case PcodeOp::INT_DIV: case PcodeOp::INT_SDIV: return divides ? Constant(a / b) : std::nullopt;
    case PcodeOp::INT_REM: case PcodeOp::INT_SREM: return divides ? Constant(a % b) : std::nullopt;
    case PcodeOp::INT_LESS: return ua < ub;
    case PcodeOp::INT_LESSEQUAL: return ua <= ub;
    case PcodeOp::INT_SLESS: return a < b;
    case PcodeOp::INT_SLESSEQUAL: return a <= b;
    case PcodeOp::INT_EQUAL: return equal;
    case PcodeOp::INT_NOTEQUAL: return !equal;
    default: return std::nullopt;
    }
}

bool readsSigned(int opcode, int input) {
    switch (opcode) {
    case PcodeOp::INT_SRIGHT: return input == 0;
    case PcodeOp::INT_MULT: case PcodeOp::INT_SDIV: case PcodeOp::INT_SREM: case PcodeOp::INT_SLESS: case PcodeOp::INT_SLESSEQUAL:
        return true;
    default: return false;
    }
}

bool isPointer(DataType* type) {
    if (auto* definition = dynamic_cast<TypeDef*>(type)) type = definition->getBaseDataType();
    return dynamic_cast<Pointer*>(type) != nullptr;
}

Address addressIn(const AddressSpace* space, int64_t offset) { return Address(const_cast<AddressSpace*>(space), offset); }

} // namespace

// What remains to be followed. The state of the context belongs to it: both are taken back in reverse order.
struct SymbolicPropogator::SavedFlow {
    const FlowType* type;
    Address source, destination;
    int pcodeIndex;
    int continueAfterHittingFlow;
};

SymbolicPropogator::SymbolicPropogator(Program* p, bool record)
    : program(p), context(std::make_unique<VarnodeContext>(p, record)), recordStartEndState(record),
      pointerMask(maskOf(p->getDefaultPointerSize())) {}

SymbolicPropogator::~SymbolicPropogator() = default;

bool SymbolicPropogator::isSupported(const Program* program) {
    return program && program->getLanguage() && program->getLanguage()->supportsPcode() && program->getCompilerSpec();
}

AddressSet SymbolicPropogator::flowConstants(const Address& startAddr, const AddressSetView* restrictSet, ContextEvaluator* eval,
                                             bool saveContext, TaskMonitor* monitor) {
    evaluator = eval;
    if (!saveContext) context = std::make_unique<VarnodeContext>(program, recordStartEndState);
    context->flowToAddress(Address::NO_ADDRESS, startAddr);
    for (const auto& [reg, value] : program->getLanguage()->getTrackedRegisters(startAddr))
        context->putValue(context->getRegisterVarnode(reg), context->createConstantVarnode(static_cast<int64_t>(value), reg->getMinimumByteSize()), false);
    context->propogateResults(false);
    AddressSet body = flowConstants(Address::NO_ADDRESS, startAddr, restrictSet, monitor);
    readExecutableAddress = context->readExecutableCode();
    return body;
}

void SymbolicPropogator::save(std::vector<SavedFlow>& flows, const FlowType* type, const Address& from, const Address& to,
                              int pcodeIndex, int continueAfterHittingFlow) {
    flows.push_back({type, from, to, pcodeIndex, continueAfterHittingFlow});
    context->pushMemState(pcodeIndex != 0);
}

AddressSet SymbolicPropogator::flowConstants(const Address& fromAddr, const Address& startAddr, const AddressSetView* restrictSet,
                                             TaskMonitor* monitor) {
    visitedBody = AddressSet();
    canceled = false;
    std::vector<SavedFlow> flows;
    save(flows, nullptr, fromAddr, startAddr, 0, NOT_CONTINUING);
    std::unordered_map<Address, std::unordered_set<Address>> visited; // target -> sources

    while (!flows.empty()) {
        if (canceled || (monitor && monitor->isCancelled())) break;
        const SavedFlow flow = flows.back();
        flows.pop_back();
        context->popMemState();
        Address nextAddr = flow.destination;
        int pcodeStartIndex = flow.pcodeIndex;
        int continueAfterHittingFlow = flow.continueAfterHittingFlow;

        if (flow.type && flow.type->isCall()) { // of an inline function
            Function* func = getFunctionAt(nextAddr);
            if (func && flowCallDepth < MAX_FLOW_CALL_DEPTH) {
                AddressSet body = std::move(visitedBody);
                ++flowCallDepth;
                flowConstants(flow.source, nextAddr, &func->getBody(), monitor);
                --flowCallDepth;
                visitedBody = std::move(body);
            }
            continue;
        }
        if (flow.type && flow.type->isJump() && !flow.type->isConditional()) {
            Function* func = getFunctionAt(nextAddr);
            Instruction* jump = getInstructionAt(flow.source);
            if (func && jump && !func->getBody().contains(startAddr)) { // a tail call
                context->flowStart(nextAddr);
                handleFunctionSideEffects(jump, nextAddr, monitor);
                continue;
            }
        }

        const auto [sources, isNew] = visited.try_emplace(nextAddr);
        if (!isNew && sources->second.count(flow.source)) continue;
        if (continueAfterHittingFlow == NOT_CONTINUING && (!isNew || visitedBody.contains(nextAddr))) continueAfterHittingFlow = 0;
        sources->second.insert(flow.source);

        context->flowToAddress(fromAddr, nextAddr);
        lastBytes.clear();
        sameInstructions = 0;
        bool justPopped = true;
        while (nextAddr.isValid()) {
            if (monitor && monitor->isCancelled()) return visitedBody;
            context->flowStart(nextAddr);
            const bool seen = visitedBody.contains(nextAddr);
            if (!seen) continueAfterHittingFlow = NOT_CONTINUING;
            // The body of a function may not be known yet; then it ends where another one begins.
            if (restrictSet ? !restrictSet->contains(nextAddr) : nextAddr != startAddr && getFunctionAt(nextAddr)) break;
            Instruction* instr = getInstructionAt(nextAddr);
            if (!instr || checkSameInstructionRun(instr)) break;

            context->setCurrentInstruction(instr);
            if (evaluator && evaluator->evaluateContextBefore(context.get(), instr)) return visitedBody;
            const bool continues = applyPcode(flows, instr, pcodeStartIndex, continueAfterHittingFlow, monitor);
            pcodeStartIndex = 0;
            if (evaluator && evaluator->evaluateContext(context.get(), instr)) return visitedBody;

            const FlowType* flowType = instr->getFlowType();
            if (seen && !justPopped) {
                ++continueAfterHittingFlow; // from NOT_CONTINUING to 0
                if (continueAfterHittingFlow >= maxExtraInstructions || (flowType && flowType->isCall())) break;
            }
            visitedBody.addRange(nextAddr, nextAddr.add(instr->getLength() - 1));
            justPopped = false;
            context->flowEnd(nextAddr);
            hitCodeFlow |= flowType && (flowType->isCall() || flowType->isJump() || flowType->isTerminal() || !flowType->hasFallthrough());
            nextAddr = continues ? fallThrough(instr) : Address();
        }
    }
    return visitedBody;
}

Address SymbolicPropogator::fallThrough(Instruction* instruction) {
    const FlowType* flow = instruction->getFlowType();
    if (flow && !flow->hasFallthrough()) return Address();
    if (flow && flow->isCall()) // Ghidra marks a call that does not return in the flow type
        for (const PcodeOp* op : getInstructionPcode(instruction))
            if (op->getOpcode() == PcodeOp::CALL) {
                const Function* callee = getFunctionAt(op->getInput(0)->getAddress());
                if (callee && callee->hasNoReturn()) return Address();
            }
    return instruction->getFallThrough();
}

bool SymbolicPropogator::checkSameInstructionRun(Instruction* instruction) {
    std::vector<uint8_t> bytes(static_cast<size_t>(instruction->getLength()));
    if (program->getMemory()->getBytes(instruction->getAddress(), bytes.data(), static_cast<int>(bytes.size())) <= 0) return false;
    sameInstructions = bytes == lastBytes ? sameInstructions + 1 : 0;
    lastBytes = std::move(bytes);
    return sameInstructions >= maxEqualInstructions;
}

const InstructionPcode& SymbolicPropogator::getInstructionPcode(Instruction* instruction) {
    const auto [it, isNew] = pcodeCache.try_emplace(instruction->getAddress());
    if (isNew) it->second = instruction->getPcode();
    return it->second;
}

Instruction* SymbolicPropogator::getInstructionAt(const Address& addr) {
    const auto [it, isNew] = instructionAtCache.try_emplace(addr, nullptr);
    if (isNew) it->second = program->getListing()->getInstructionAt(addr);
    return it->second;
}

Instruction* SymbolicPropogator::getInstructionContaining(const Address& addr) {
    Instruction* instruction = getInstructionAt(addr);
    return instruction ? instruction : program->getListing()->getInstructionContaining(addr);
}

Function* SymbolicPropogator::getFunctionAt(const Address& addr) {
    const auto [it, isNew] = functionAtCache.try_emplace(addr, nullptr);
    if (isNew && addr.isMemoryAddress()) it->second = program->getFunctionManager()->getFunctionAt(addr);
    return it->second;
}

// Returns whether the flow continues with the next instruction.
bool SymbolicPropogator::applyPcode(std::vector<SavedFlow>& flows, Instruction* instruction, int startIndex,
                                    int continueAfterHittingFlow, TaskMonitor* monitor) {
    const InstructionPcode& ops = getInstructionPcode(instruction);
    if (ops.empty()) return true;
    const int count = static_cast<int>(ops.size());
    const Address at = instruction->getAddress();
    AddressSpace* codeSpace = at.getAddressSpace();
    VarnodeContext* values = context.get();

    for (int index = startIndex; index < count; ++index) {
        const PcodeOp* op = ops[static_cast<size_t>(index)];
        const int opcode = op->getOpcode();
        Varnode* out = op->getOutput();
        const std::vector<Varnode*>& in = op->getInputs();
        switch (opcode) {
        case PcodeOp::COPY:
            if (in[0]->isAddress())
                makeReference(values, instruction, Reference::MNEMONIC, in[0], nullptr, &RefTypes::READ, opcode, true, monitor);
            values->copy(out, in[0], false, evaluator);
            break;

        case PcodeOp::LOAD: {
            Varnode* offset = values->getValue(in[1], evaluator);
            Varnode* location = offset ? values->getVarnode(in[0], offset, out->getSize(), evaluator) : nullptr;
            Varnode* loaded = nullptr;
            if (location) {
                addLoadStoreReference(instruction, opcode, location, in[0], in[1], &RefTypes::READ,
                                      !values->isSuspectConstant(offset), monitor);
                loaded = values->getValue(location, evaluator);
            }
            values->putValue(out, loaded, false);
            break;
        }

        case PcodeOp::STORE: {
            Varnode* offset = values->getValue(in[1], true, evaluator);
            Varnode* location = offset ? values->getVarnode(in[0], offset, in[2]->getSize(), evaluator) : nullptr;
            addLoadStoreReference(instruction, opcode, location, in[0], in[1], &RefTypes::WRITE,
                                  !values->isSuspectConstant(offset), monitor);
            Varnode* stored = values->getValue(in[2], nullptr);
            if (checkForStoredRefs && values->isConstant(stored) && !(location && location->isRegister()))
                makeReference(values, instruction, -1, -1, stored->getOffset(), 0, nullptr, &RefTypes::DATA, opcode, false, false, monitor);
            values->putValue(location, stored, false);
            break;
        }

        case PcodeOp::BRANCHIND: {
            Varnode* target = values->getValue(in[0], evaluator);
            const bool suspect = values->isSuspectConstant(target);
            if (target && !VarnodeContext::isExternalSpace(target->getSpace())) {
                const Constant offset = values->getConstant(target, evaluator);
                target = offset ? values->getVarnode(codeSpace->getSpaceID(), *offset, 0) : nullptr;
            }
            if (target) makeReference(values, instruction, -1, target, nullptr, &RefTypes::COMPUTED_JUMP, opcode, !suspect, monitor);
            values->propogateResults(true);
            for (const Reference* reference : program->getReferenceManager()->getReferencesFrom(at)) {
                const RefType* type = reference->getReferenceType();
                if (type->isComputed() && type->isJump())
                    save(flows, &RefTypes::UNCONDITIONAL_JUMP, at, reference->getToAddress(), 0, continueAfterHittingFlow);
            }
            if (evaluator && evaluator->evaluateDestination(values, instruction)) {
                canceled = true;
                return false;
            }
            break;
        }

        case PcodeOp::CALLIND:
        case PcodeOp::CALL: {
            Address target;
            if (opcode == PcodeOp::CALL) {
                target = in[0]->getAddress();
            } else if (Varnode* value = values->getValue(in[0], evaluator)) {
                if (values->isConstant(value)) target = addressIn(codeSpace, codeSpace->truncateOffset(value->getOffset()));
                else if (value->isAddress()) target = resolveFunctionReference(value->getAddress());
                else if (VarnodeContext::isExternalSpace(value->getSpace())) target = value->getAddress();
                const auto known = target.isValid() ? program->getReferenceManager()->getReferencesFrom(at) : std::vector<Reference*>{};
                if (target.isValid() && (known.empty() || known[0]->getToAddress() != target)) {
                    const Address made = makeReference(values, instruction, Reference::MNEMONIC, target.getAddressSpace()->getSpaceID(),
                                                       target.getAddressableWordOffset(), value->getSize(), nullptr,
                                                       &RefTypes::COMPUTED_CALL, opcode, !values->isSuspectConstant(value), false, monitor);
                    if (made.isValid()) target = made;
                }
            }
            Function* func = nullptr;
            if (target.isValid()) {
                if (target.isMemoryAddress()) values->propogateResults(false);
                func = getFunctionAt(target);
                if (!func && opcode == PcodeOp::CALLIND) { // through a pointer that somebody has resolved
                    const auto references = program->getReferenceManager()->getReferencesFrom(at);
                    if (!references.empty() && !references[0]->isStackReference() &&
                        (references[0]->getReferenceType()->isData() || references[0]->getReferenceType()->isIndirect())) {
                        target = references[0]->getToAddress();
                        func = getFunctionAt(target);
                    }
                }
            }
            if (func && func->isInline()) {
                save(flows, &RefTypes::FALL_THROUGH, at, func->getEntryPoint(), index + 1, continueAfterHittingFlow);
                save(flows, &RefTypes::UNCONDITIONAL_CALL, at, func->getEntryPoint(), 0, continueAfterHittingFlow);
                return false;
            }
            handleFunctionSideEffects(instruction, target, monitor);
            break;
        }

        case PcodeOp::CALLOTHER:
            if (out) values->putValue(out, values->createBadVarnode(), false);
            break;

        case PcodeOp::BRANCH:
            if (in[0]->isConstant()) { // to an operation of this instruction
                const int distance = static_cast<int>(in[0]->getOffset());
                index = distance < 0 ? count : index + distance - 1;
                break;
            }
            values->propogateResults(true);
            save(flows, &RefTypes::UNCONDITIONAL_JUMP, at, addressIn(codeSpace, in[0]->getOffset()), 0, continueAfterHittingFlow);
            return false;

        case PcodeOp::CBRANCH: {
            const bool internal = in[0]->isConstant();
            const int distance = internal ? static_cast<int>(in[0]->getOffset()) : 0;
            if (internal ? index + distance >= count : in[0]->isAddress()) values->propogateResults(false);
            const Constant condition = values->getConstant(values->getValue(in[1], nullptr), nullptr);
            const bool met = condition && *condition != 0;
            const bool both = !evaluator || evaluator->followFalseConditionalBranches();
            if (internal) {
                if (distance > 0) {
                    if (both) save(flows, &RefTypes::FALL_THROUGH, at, at, met ? index + 1 : index + distance, continueAfterHittingFlow);
                    if (met) index += distance - 1;
                } else if (!both) {
                    index = count;
                }
                break;
            }
            const Address target = addressIn(codeSpace, in[0]->getOffset());
            if (met && both) save(flows, &RefTypes::FALL_THROUGH, at, at, index + 1, continueAfterHittingFlow);
            if (met || both) save(flows, &RefTypes::CONDITIONAL_JUMP, at, target, 0, continueAfterHittingFlow);
            if (met) return false;
            break;
        }

        case PcodeOp::RETURN: {
            const Varnode* target = in.empty() ? nullptr : values->getValue(in[0], evaluator);
            if (target && evaluator && evaluator->evaluateReturn(target, values, instruction)) {
                canceled = true;
                return false;
            }
            addReturnReferences(instruction, monitor);
            break;
        }

        case PcodeOp::INT_ZEXT:
        case PcodeOp::INT_SEXT:
            if (in[0]->isAddress())
                makeReference(values, instruction, Reference::MNEMONIC, in[0], nullptr, &RefTypes::READ, opcode, true, monitor);
            values->putValue(out, values->extendValue(out, in, opcode == PcodeOp::INT_SEXT, evaluator), false);
            break;

        case PcodeOp::INT_ADD: {
            Varnode* first = values->getValue(in[0], evaluator);
            Varnode* second = values->getValue(in[1], evaluator);
            if (!first) first = values->createBadVarnode();
            if (!second) second = values->createBadVarnode();
            if (*first == *second)
                if (const Constant both = values->getConstant(first, evaluator))
                    first = second = values->createConstantVarnode(*both, first->getSize());
            values->putValue(out, values->add(first, second, evaluator), false);
            break;
        }
        case PcodeOp::INT_SUB:
            values->putValue(out, values->subtract(values->getValue(in[0], evaluator), values->getValue(in[1], evaluator), evaluator), false);
            break;
        case PcodeOp::INT_AND:
            values->putValue(out, values->and_(values->getValue(in[0], evaluator), values->getValue(in[1], evaluator), evaluator), false);
            break;
        case PcodeOp::INT_OR:
            values->putValue(out, values->or_(values->getValue(in[0], evaluator), values->getValue(in[1], evaluator), evaluator), false);
            break;
        case PcodeOp::INT_LEFT:
            values->putValue(out, values->left(values->getValue(in[0], evaluator), values->getValue(in[1], evaluator), evaluator), false);
            break;

        case PcodeOp::SUBPIECE: {
            Varnode* whole = values->getValue(in[0], true, evaluator);
            const Constant skipped = values->getConstant(values->getValue(in[1], true, evaluator), evaluator);
            Varnode* piece = nullptr;
            if (whole && skipped) {
                if (*skipped == 0 && values->isSymbol(whole) && out->getSize() == at.getPointerSize()) piece = whole;
                else if (out->getSize() <= 8)
                    if (const Constant constant = values->getConstant(whole, evaluator))
                        piece = values->createConstantVarnode((*constant >> ((8 * *skipped) & 63)) & maskOf(out->getSize()), out->getSize());
            }
            values->putValue(out, piece, false);
            break;
        }

        default: {
            if (!out) break;
            Varnode* result = nullptr;
            if (opcode == PcodeOp::INT_XOR && in[0]->isRegister() && *in[0] == *in[1]) {
                result = values->createConstantVarnode(0, out->getSize());
            } else if (!in.empty() && evaluate(opcode, 1, 1, 8)) { // an operation this file computes
                Varnode* first = values->getValue(in[0], readsSigned(opcode, 0), evaluator);
                const Constant a = values->getConstant(first, evaluator);
                const Constant b = in.size() < 2 ? Constant(0)
                    : values->getConstant(values->getValue(in[1], readsSigned(opcode, 1), evaluator), evaluator);
                const Constant value = a && b ? evaluate(opcode, *a, *b, in[0]->getSize()) : std::nullopt;
                if (value) result = values->createConstantVarnode(*value, first->getSize());
            }
            values->putValue(out, result, false);
            break;
        }
        }
    }
    values->propogateResults(true);
    return true;
}

void SymbolicPropogator::handleFunctionSideEffects(Instruction* instruction, const Address& target, TaskMonitor* monitor) {
    VarnodeContext* values = context.get();
    Function* func = target.isValid() ? getFunctionAt(target) : nullptr;
    const Address next = fallThrough(instruction);
    if (!next.isValid() || !target.isValid() || target.getOffset() != next.getOffset()) { // no CALL to get the own address
        if (checkForParamRefs && evaluator &&
            evaluator->evaluateReference(values, instruction, PcodeOp::UNIMPLEMENTED, target.isValid() ? target : Address::NO_ADDRESS, 0,
                                         nullptr, &RefTypes::UNCONDITIONAL_CALL))
            addParamReferences(func, target, instruction, monitor);
        for (Varnode* returned : values->getReturnVarnode(func)) values->putValue(returned, values->createBadVarnode(), false);
        for (Varnode* killed : values->getKilledVarnodes(func)) values->putValue(killed, values->createBadVarnode(), false);
    }
    if (func && func->isInline()) return;
    if (func && func->hasNoReturn()) values->propogateResults(false);

    Varnode* stack = values->getStackVarnode();
    if (!stack) return;
    const int purge = getFunctionPurge(func);
    if (purge == PrototypeModel::UNKNOWN_EXTRAPOP) {
        Varnode* before = nullptr;
        if (next.isValid())
            for (const Address& source : values->getKnownFlowToAddresses(next))
                if ((before = values->getRegisterVarnodeValue(values->getStackRegister(), source, next, false))) break;
        if (before) values->putValue(stack, before, false);
        else if (instruction->getLength() != 1) values->putValue(stack, nullptr, false);
    } else if (purge != 0) {
        Varnode* before = values->getValue(stack, true, evaluator);
        values->putValue(stack, before ? values->add(before, values->createConstantVarnode(purge, stack->getSize()), evaluator) : nullptr, false);
    }
}

// What a call changes the stack pointer by, after its own p-code has pushed the return address
int SymbolicPropogator::getFunctionPurge(Function* function) {
    const PrototypeModel* convention = function ? function->getCallingConvention() : nullptr;
    if (!convention) convention = program->getCompilerSpec()->getDefaultCallingConvention();
    return !convention || convention->getExtraPop() == PrototypeModel::UNKNOWN_EXTRAPOP ? PrototypeModel::UNKNOWN_EXTRAPOP
                                                                                       : convention->getStackshift();
}

Address SymbolicPropogator::resolveFunctionReference(const Address& addr) {
    Address external;
    for (const Reference* reference : program->getReferenceManager()->getReferencesFrom(addr)) {
        if (reference->isExternalReference()) external = reference->getToAddress();
        else if (reference->isMemoryReference() && reference->getReferenceType()->isCall()) return reference->getToAddress();
    }
    return external;
}

void SymbolicPropogator::addParamReferences(Function* func, const Address& callTarget, Instruction* instruction, TaskMonitor* monitor) {
    PrototypeModel* convention = program->getCompilerSpec()->getDefaultCallingConvention();
    if (func && func->getCallingConvention()) convention = func->getCallingConvention();
    if (!convention || (!func && checkForParamPointerRefs)) return;
    const int64_t callOffset = callTarget.isValid() ? callTarget.getOffset() : -1;
    // What a mangled name or a table of library functions says is not a declaration: `this` may be
    // missing, and then every register would be taken for the one before. Ghidra has not read
    // the names yet when it propagates constants.
    const bool declared = func && isDeclaredSignature(func->getSignatureSource());
    const bool variadic = func && func->getSignature() && func->getSignature()->hasVarArgs();
    DataType* word = Undefined::getUndefinedDataType(program->getDefaultPointerSize());
    std::vector<DataType*> types{word}; // the returned value first
    if (declared && !variadic)
        for (const Variable* parameter : func->getParameters()) types.push_back(parameter->getDataType());
    else if (!checkForParamPointerRefs)
        types.resize(9, word);
    const std::vector<VariableStorage> storage = convention->getStorageLocations(program, types, false);
    for (size_t i = 1; i < storage.size() && i < types.size(); ++i) {
        if (!declared || variadic) {
            if (!storage[i].isStackStorage()) createVariableStorageReference(instruction, storage[i], nullptr, callOffset, monitor);
            continue;
        }
        if (!isPointer(types[i])) {
            if (checkForParamPointerRefs) continue;
            DataType* type = types[i];
            if (auto* definition = dynamic_cast<TypeDef*>(type)) type = definition->getBaseDataType();
            if (type && !Undefined::isUndefined(type) && !dynamic_cast<AbstractIntegerDataType*>(type)) continue;
        }
        createVariableStorageReference(instruction, storage[i], types[i], callOffset, monitor);
    }
}

void SymbolicPropogator::addReturnReferences(Instruction* instruction, TaskMonitor* monitor) {
    if (!checkForReturnRefs) return;
    const int pointerSize = program->getDefaultPointerSize();
    Function* func = program->getFunctionManager()->getFunctionContaining(instruction->getAddress());
    PrototypeModel* convention = func ? func->getCallingConvention() : nullptr;
    if (DataType* returned = func ? func->getReturnType() : nullptr)
        if (!dynamic_cast<DefaultDataType*>(returned) && returned->getLength() < pointerSize) return;
    if (!convention) convention = program->getCompilerSpec()->getDefaultCallingConvention();
    if (!convention) return;
    const VariableStorage storage = convention->getReturnLocation(Undefined::getUndefinedDataType(pointerSize), program);
    if (!storage.isStackStorage()) createVariableStorageReference(instruction, storage, nullptr, 0, monitor);
}

// A reference where the constant was put into the storage. callOffset 0: it is the returned value.
void SymbolicPropogator::createVariableStorageReference(Instruction* instruction, const VariableStorage& storage, DataType* dataType,
                                                        int64_t callOffset, TaskMonitor* monitor) {
    if (!storage.isValid() || storage.isVoidStorage()) return;
    VarnodeContext* values = context.get();
    Constant value;
    Address lastSet;
    if (storage.isStackStorage()) {
        const Varnode slot = storage.getFirstVarnode();
        const Varnode* pointer = values->getValue(values->getStackVarnode(), nullptr);
        if (!pointer) return;
        Varnode* location = values->createVarnode(pointer->getOffset() + slot.getOffset(), pointer->getSpace(),
                                                  slot.getAddress().getPointerSize());
        Varnode* stored = values->getValue(location, evaluator);
        if (!values->isConstant(stored)) return;
        value = stored->getOffset();
        lastSet = values->getLastSetLocation(location);
    } else if (storage.isRegisterStorage()) {
        Register* reg = storage.getRegister();
        value = values->getConstant(reg, false);
        if (!value) return;
        lastSet = values->getLastSetLocation(reg, value);
    } else {
        return;
    }
    if (*value == callOffset) return;
    int64_t space = -1;
    bool known = false;
    if (dynamic_cast<TypeDef*>(dataType) && isPointer(dataType)) { // the address of the pointer
        space = program->getLanguage()->getDefaultDataSpace()->getSpaceID();
        known = true;
    }
    Instruction* setter = lastSet.isValid() ? getInstructionContaining(lastSet) : instruction;
    if (!setter) return;
    bool found = false;
    ReferenceManager* references = program->getReferenceManager();
    for (Reference* reference : references->getReferencesFrom(setter->getAddress())) {
        if (reference->getReferenceType() == &RefTypes::PARAM && !visitedBody.contains(reference->getFromAddress()))
            references->deleteReference(reference); // from an earlier analysis
        else if (reference->getToAddress().getOffset() == *value)
            found = true;
    }
    makeReference(values, setter, Reference::MNEMONIC, space, *value, 0, dataType, callOffset == 0 ? &RefTypes::DATA : &RefTypes::PARAM,
                  PcodeOp::UNIMPLEMENTED, known, found, monitor);
}

void SymbolicPropogator::addLoadStoreReference(Instruction* instruction, int pcodeType, Varnode* location, Varnode* space,
                                               Varnode* assigning, const RefType* refType, bool knownReference, TaskMonitor* monitor) {
    if (!location) return;
    VarnodeContext* values = context.get();
    const FlowType* flow = instruction->getFlowType();
    if (!(flow && flow->isCall()) && values->isSymbol(location) && !values->isStackSymbolicSpace(location) && evaluator) {
        // An offset from an unknown value may be an address itself: MOV EAX,[EBX*4 + table]
        const Address constant = program->getAddressFactory()->getAddress(static_cast<int>(space->getOffset()),
                                                                          static_cast<uint64_t>(location->getOffset()));
        const Address target = evaluator->evaluateConstant(values, instruction, pcodeType, constant, 0, nullptr, refType);
        if (target.isValid()) {
            makeReference(values, instruction, Reference::MNEMONIC, target.getAddressSpace()->getSpaceID(), target.getOffset(), 0, nullptr,
                          &RefTypes::DATA, pcodeType, false, false, monitor);
            return;
        }
    }
    makeReference(values, instruction, findOperandWithVarnodeAssignment(instruction, assigning), location, nullptr, refType, pcodeType,
                  knownReference, monitor);
}

// The operand whose address the varnode holds. The translator does not tell the p-code of single
// operands; what computes an address in a temporary is the memory operand.
int SymbolicPropogator::findOperandWithVarnodeAssignment(Instruction* instruction, const Varnode* assigning) {
    if (!assigning->isUnique()) return -1;
    for (int i = 0; i < instruction->getNumOperands(); ++i)
        if (instruction->isMemoryOperand(i)) return i;
    return -1;
}

int SymbolicPropogator::getReferenceSpaceID(Instruction*, int64_t offset) {
    if (offset <= 4 && offset >= -1) return -1;
    // With several memory spaces an offset alone names no address.
    const AddressSpace* code = program->getLanguage()->getDefaultSpace();
    const AddressSpace* data = program->getLanguage()->getDefaultDataSpace();
    return code->getSpaceID() == data->getSpaceID() ? data->getSpaceID() : -1;
}

Address SymbolicPropogator::makeReference(VarnodeContext* values, Instruction* instruction, int opIndex, Varnode* target,
                                          DataType* dataType, const RefType* refType, int pcodeop, bool knownReference,
                                          TaskMonitor* monitor) {
    if (!target->isAddress() && !VarnodeContext::isExternalSpace(target->getSpace())) {
        if (evaluator) evaluator->evaluateSymbolicReference(values, instruction, target->getAddress());
        return Address();
    }
    return makeReference(values, instruction, opIndex, target->getSpace(), target->getWordOffset(), target->getSize(), dataType, refType,
                         pcodeop, knownReference, false, monitor);
}

Address SymbolicPropogator::makeReference(VarnodeContext*, Instruction* instruction, int opIndex, int64_t knownSpaceID, int64_t wordOffset,
                                          int size, DataType* dataType, const RefType* refType, int pcodeop, bool knownReference,
                                          bool preExisting, TaskMonitor*) {
    const int64_t spaceID = knownSpaceID == -1 ? getReferenceSpaceID(instruction, wordOffset) : knownSpaceID;
    const AddressSpace* space = spaceID == -1 ? nullptr : program->getAddressFactory()->getAddressSpace(static_cast<int>(spaceID));
    if (!space || (refType->isCall() && !refType->isComputed())) return Address();
    ReferenceManager* references = program->getReferenceManager();
    Address target = addressIn(space, space->truncateOffset(wordOffset));
    if (!space->isExternalSpace()) {
        if (!space->isLoadedMemorySpace() || wordOffset == 0) return Address();
        wordOffset = target.getAddressableWordOffset();
        if (!knownReference && !refType->isFlow() && !program->getMemory()->getBlock(target) && !references->hasReferencesTo(target))
            return Address();
    }
    target = evaluateReference(instruction, knownSpaceID, wordOffset, size, dataType, refType, pcodeop, knownReference, target);
    if (!target.isValid() || preExisting) return Address();
    if (refType->isData() && !evaluatePureDataRef(instruction, wordOffset, refType, target)) return Address();
    if (refType->isJump() && refType->isComputed()) { // a switch has its targets already
        const auto known = references->getFlowReferencesFrom(instruction->getAddress());
        if (known.size() > 1 || (known.size() == 1 && known[0]->getToAddress() == target)) return target;
    }

    opIndex = findOpIndexForRef(instruction, opIndex, wordOffset, refType);
    if (opIndex == -1 && (!refType->isFlow() || target.isExternalAddress()) &&
        !(target.isExternalAddress() && references->hasReferencesFrom(instruction->getAddress())))
        opIndex = instruction->getNumOperands() - 1;
    references->addMemoryReference(instruction->getAddress(), target, refType, SourceType::ANALYSIS, opIndex);
    return target;
}

Address SymbolicPropogator::evaluateReference(Instruction* instruction, int64_t knownSpaceID, int64_t wordOffset, int size,
                                              DataType* dataType, const RefType* refType, int pcodeop, bool knownReference,
                                              const Address& target) {
    if (!evaluator) return target;
    Address chosen = target;
    if (knownSpaceID == -1 || !knownReference) {
        const Address constant = program->getAddressFactory()->getConstantAddress(static_cast<uint64_t>(wordOffset));
        const Address changed = evaluator->evaluateConstant(context.get(), instruction, pcodeop, constant, size, dataType, refType);
        if (!changed.isValid()) return Address();
        if (changed != constant) chosen = changed;
    }
    return evaluator->evaluateReference(context.get(), instruction, pcodeop, chosen, size, dataType, refType) ? chosen : Address();
}

// A constant that is only passed on may be anything. It is no address if it points into an
// instruction, into the middle of a function, or behind this instruction.
bool SymbolicPropogator::evaluatePureDataRef(Instruction* instruction, int64_t wordOffset, const RefType* refType, const Address& target) {
    if (refType->isRead() || refType->isWrite()) return true;
    const FlowType* flow = instruction->getFlowType();
    if ((!flow || flow->hasFallthrough() || instruction->getFlowOverride() != FlowOverride::NONE) &&
        instruction->getAddress().getOffset() + instruction->getDefaultFallThroughOffset() == wordOffset)
        return false;
    if (!program->getMemory()->getBlock(target)) return true;
    const Instruction* there = getInstructionContaining(target);
    if (!there) return true;
    if (there->getAddress() != target) return false;
    const Function* func = program->getFunctionManager()->getFunctionContaining(target);
    return !func || func->getEntryPoint() == target;
}

int SymbolicPropogator::findOpIndexForRef(Instruction* instruction, int opIndex, int64_t wordOffset, const RefType* refType) {
    const int count = instruction->getNumOperands();
    for (int i = 0; i < count; ++i) {
        const std::vector<Instruction::OperandObject> objects = instruction->getOperandObjects(i);
        const bool memory = instruction->isMemoryOperand(i);
        if (objects.size() == 1 && !objects[0].reg &&
            (objects[0].value == wordOffset || (!memory && objects[0].value == (wordOffset >> 1)))) return i;
        if (opIndex != Reference::MNEMONIC) continue;
        if (!memory) {
            if (objects.size() != 1 || !objects[0].reg) continue;
            Register* reg = objects[0].reg;
            if (refType->isFlow() && reg->isProgramCounter()) return i;
            if (holdsAddress(reg, wordOffset) || holdsAddress(reg->getParentRegister(), wordOffset)) {
                opIndex = i;
                if (refType->isFlow()) return i;
            }
            continue;
        }
        int64_t base = 0, plus = wordOffset, minus = wordOffset;
        for (const auto& object : objects) {
            if (object.reg) {
                const Constant value = context->getConstant(object.reg, false);
                if (!value) continue;
                base = *value;
                if ((base & pointerMask) == wordOffset) opIndex = i;
                minus -= base;
                plus -= base;
            } else {
                if (object.value == wordOffset || object.value == (wordOffset >> 1) || object.value + base == wordOffset) {
                    opIndex = i;
                    break;
                }
                minus -= object.value;
                plus += object.value;
            }
        }
        if (minus == 0 || plus == 0) return i;
        if (opIndex == Reference::MNEMONIC && i == count - 1) opIndex = i;
    }
    return opIndex;
}

bool SymbolicPropogator::holdsAddress(Register* reg, int64_t wordOffset) {
    const Constant value = context->getConstant(reg, false);
    return value && ((*value & pointerMask) == wordOffset || ((*value & pointerMask) ^ wordOffset) == 1);
}

static Value valueOf(VarnodeContext& context, Program& program, const Varnode* varnode) {
    if (!varnode) return Value(0);
    if (context.isConstant(varnode)) return Value(varnode->getOffset());
    const AddressSpace* space = varnode->getAddress().getAddressSpace();
    Register* relative = space ? program.getRegister(space->getName()) : nullptr;
    return relative ? Value(relative, varnode->getOffset()) : Value(0);
}

Value SymbolicPropogator::getRegisterValue(const Address& toAddr, Register* reg) {
    return valueOf(*context, *program, context->getRegisterVarnodeValue(reg, Address::NO_ADDRESS, toAddr, true));
}

Value SymbolicPropogator::getEndRegisterValue(const Address& toAddr, Register* reg) {
    return valueOf(*context, *program, context->getEndRegisterVarnodeValue(reg, Address::NO_ADDRESS, toAddr, true));
}

std::string SymbolicPropogator::getRegisterValueRepresentation(const Address& addr, Register* reg) {
    const Varnode* value = context->getRegisterVarnodeValue(reg, Address::NO_ADDRESS, addr, true);
    if (!value) return "-";
    if (value->isConstant()) return std::to_string(value->getOffset());
    if (context->isSymbol(value)) return value->getAddress().getAddressSpace()->getName() + " + " + std::to_string(value->getOffset());
    return "-";
}

void SymbolicPropogator::setRegister(const Address& addr, Register* reg) {
    context->flowToAddress(Address::NO_ADDRESS, addr);
    const int space = context->getAddressSpace(reg->getName(), reg->getBitLength());
    context->putValue(context->getRegisterVarnode(reg), context->createVarnode(0, space, reg->getBitLength() / 8), false);
    context->propogateResults(false);
    context->flowEnd(addr);
}

} // namespace ghidra
