#pragma once

#include <ghidra/Address.h>
#include <ghidra/AddressSet.h>
#include <ghidra/AddressSetView.h>
#include <ghidra/ContextEvaluator.h>
#include <ghidra/InstructionPcode.h>
#include <ghidra/Program.h>
#include <ghidra/RefType.h>
#include <ghidra/Register.h>
#include <ghidra/VarnodeContext.h>

#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace ghidra {

class Function;
class PrototypeModel;
class TaskMonitor;
class VariableStorage;

/// A constant, or an offset from what a register held at the start.
class Value {
public:
    Value() : relativeRegister(nullptr), value(0) {}
    Value(Register* relReg, int64_t val) : relativeRegister(relReg), value(val) {}
    explicit Value(int64_t val) : relativeRegister(nullptr), value(val) {}

    int64_t getValue() const {
        if (!isRegisterRelativeValue()) return value;
        const int unused = 64 - relativeRegister->getBitLength();
        return static_cast<int64_t>(static_cast<uint64_t>(value) << unused) >> unused;
    }
    bool isRegisterRelativeValue() const { return relativeRegister != nullptr; }
    Register* getRelativeRegister() const { return relativeRegister; }

private:
    Register* relativeRegister;
    int64_t value;
};

/// Follows the p-code of a function along all its branches and makes references where a constant
/// is used as an address. A ContextEvaluator decides about each reference.
/// Translated from ghidra.program.util.SymbolicPropogator of Ghidra 12.1. Left out: overlay
/// spaces, delay slots, and the p-code that a compiler spec injects for a call or a CALLOTHER.
class SymbolicPropogator {
public:
    /// The program needs a language and a compiler spec: see isSupported().
    explicit SymbolicPropogator(Program* program, bool recordStartEndState = true);
    ~SymbolicPropogator();
    static bool isSupported(const Program* program);

    AddressSet flowConstants(const Address& startAddr, const AddressSetView* restrictSet, ContextEvaluator* eval,
                             bool saveContext, TaskMonitor* monitor);

    Value getRegisterValue(const Address& toAddr, Register* reg);
    Value getEndRegisterValue(const Address& toAddr, Register* reg);
    std::string getRegisterValueRepresentation(const Address& addr, Register* reg);
    /// Count what the register holds from its value at the address.
    void setRegister(const Address& addr, Register* reg);

    VarnodeContext* getContext() const { return context.get(); }
    Program* getProgram() const { return program; }
    bool isCanceled() const { return canceled; }
    AddressSet* getVisitedBody() { return &visitedBody; }
    bool encounteredBranch() const { return hitCodeFlow; }
    bool readExecutable() const { return readExecutableAddress; }

    void setParamRefCheck(bool enable) { checkForParamRefs = enable; }
    void setParamPointerRefCheck(bool enable) { checkForParamPointerRefs = enable; }
    void setReturnRefCheck(bool enable) { checkForReturnRefs = enable; }
    void setStoredRefCheck(bool enable) { checkForStoredRefs = enable; }

    const InstructionPcode& getInstructionPcode(Instruction* instruction);
    Instruction* getInstructionAt(const Address& addr);
    Instruction* getInstructionContaining(const Address& addr);
    Function* getFunctionAt(const Address& addr);

    /// The target if there is a reference to it now, or an invalid address
    Address makeReference(VarnodeContext* context, Instruction* instruction, int opIndex, Varnode* target, DataType* dataType,
                          const RefType* refType, int pcodeop, bool knownReference, TaskMonitor* monitor);
    /// knownSpaceID -1: only the offset is known
    Address makeReference(VarnodeContext* context, Instruction* instruction, int opIndex, int64_t knownSpaceID, int64_t wordOffset,
                          int size, DataType* dataType, const RefType* refType, int pcodeop, bool knownReference, bool preExisting,
                          TaskMonitor* monitor);

private:
    struct SavedFlow;
    static constexpr int NOT_CONTINUING = -1;
    // Calls of inline functions are followed by recursion.
    static constexpr int MAX_FLOW_CALL_DEPTH = 512;

    AddressSet flowConstants(const Address& fromAddr, const Address& startAddr, const AddressSetView* restrictSet, TaskMonitor* monitor);
    bool applyPcode(std::vector<SavedFlow>& flows, Instruction* instruction, int startIndex, int continueAfterHittingFlow,
                    TaskMonitor* monitor);
    void save(std::vector<SavedFlow>& flows, const FlowType* type, const Address& from, const Address& to, int pcodeIndex,
              int continueAfterHittingFlow);
    /// Where the flow continues behind the instruction; invalid if it does not
    Address fallThrough(Instruction* instruction);
    bool checkSameInstructionRun(Instruction* instruction);

    void addLoadStoreReference(Instruction* instruction, int pcodeType, Varnode* location, Varnode* space, Varnode* assigning,
                               const RefType* refType, bool knownReference, TaskMonitor* monitor);
    void addParamReferences(Function* func, const Address& callTarget, Instruction* instruction, TaskMonitor* monitor);
    void addReturnReferences(Instruction* instruction, TaskMonitor* monitor);
    void createVariableStorageReference(Instruction* instruction, const VariableStorage& storage, DataType* dataType,
                                        int64_t callOffset, TaskMonitor* monitor);
    int findOperandWithVarnodeAssignment(Instruction* instruction, const Varnode* assigning);
    int getReferenceSpaceID(Instruction* instruction, int64_t offset);
    Address evaluateReference(Instruction* instruction, int64_t knownSpaceID, int64_t wordOffset, int size, DataType* dataType,
                              const RefType* refType, int pcodeop, bool knownReference, const Address& target);
    bool evaluatePureDataRef(Instruction* instruction, int64_t wordOffset, const RefType* refType, const Address& target);
    int findOpIndexForRef(Instruction* instruction, int opIndex, int64_t wordOffset, const RefType* refType);
    bool holdsAddress(Register* reg, int64_t wordOffset);

    void handleFunctionSideEffects(Instruction* instruction, const Address& target, TaskMonitor* monitor);
    int getFunctionPurge(Function* function);
    Address resolveFunctionReference(const Address& addr);

    std::unordered_map<Address, InstructionPcode> pcodeCache;
    std::unordered_map<Address, Instruction*> instructionAtCache;
    std::unordered_map<Address, Function*> functionAtCache;

    Program* program;
    std::unique_ptr<VarnodeContext> context;
    ContextEvaluator* evaluator = nullptr;
    bool recordStartEndState;
    bool canceled = false;
    bool readExecutableAddress = false;
    AddressSet visitedBody;
    bool hitCodeFlow = false;
    int flowCallDepth = 0;
    int64_t pointerMask;

    std::vector<uint8_t> lastBytes; // of the instruction before
    int sameInstructions = 0;

    bool checkForParamRefs = true;        // parameters of calls may be addresses
    bool checkForParamPointerRefs = true; // but only those that are declared as pointers
    bool checkForReturnRefs = true;
    bool checkForStoredRefs = true;
};

} // namespace ghidra
