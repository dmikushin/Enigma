#include <ghidra/X86Analyzer.h>
#include <ghidra/ConstantPropagationContextEvaluator.h>
#include <ghidra/SymbolicPropogator.h>
#include <ghidra/Program.h>
#include <ghidra/Listing.h>
#include <ghidra/Instruction.h>
#include <ghidra/Memory.h>
#include <ghidra/MemoryBlock.h>
#include <ghidra/Register.h>
#include <ghidra/VarnodeContext.h>
#include <ghidra/TaskMonitor.h>

namespace ghidra {

namespace {

class X86PropagationEvaluator : public ConstantPropagationContextEvaluator {
public:
    X86PropagationEvaluator(TaskMonitor* monitor, bool trustWriteMem, Program* program)
        : ConstantPropagationContextEvaluator(monitor, trustWriteMem), program_(program) {}

    bool evaluateContext(VarnodeContext* context, Instruction* instr) override {
        if (instr->getMnemonicString() != "lea") return false;
        const auto value = context->getConstant(instr->getRegister(0), false);
        if (!value || (*value >= 0 && *value <= 4096)) return false;
        const Address target(instr->getAddress().getAddressSpace(), *value);
        if (program_->getMemory()->getBlock(target) && instr->getOperandReferences(1).empty())
            instr->addOperandReference(1, target, &RefTypes::DATA, SourceType::ANALYSIS);
        return false;
    }

    bool evaluateReference(VarnodeContext* context, Instruction* instr, int pcodeop,
                            const Address& address, int size, DataType* dataType,
                            const RefType* refType) override {
        if (refType->isFlow() &&
            program_->getMemory()->getBlock(address) == nullptr &&
            !address.isExternalAddress()) {
            return false;
        }
        return ConstantPropagationContextEvaluator::evaluateReference(
            context, instr, pcodeop, address, size, dataType, refType);
    }

private:
    Program* program_;
};

} // anonymous namespace

X86Analyzer::X86Analyzer()
    : ConstantPropagationAnalyzer("x86") {
}

AddressSet X86Analyzer::flowConstants(Program* program, const Address& flowStart,
                                       const AddressSetView* flowSet,
                                       SymbolicPropogator* symEval,
                                       TaskMonitor* monitor) {
    X86PropagationEvaluator eval(monitor, trustWriteMemOption, program);
    eval.setTrustWritableMemory(trustWriteMemOption);
    eval.setMinSpeculativeOffset(minSpeculativeRefAddress);
    eval.setMaxSpeculativeOffset(maxSpeculativeRefAddress);
    eval.setMinStoreLoadOffset(minStoreLoadRefAddress);
    eval.setCreateComplexDataFromPointers(createComplexDataFromPointers);

    return symEval->flowConstants(flowStart, flowSet, &eval, true, monitor);
}

} // namespace ghidra
