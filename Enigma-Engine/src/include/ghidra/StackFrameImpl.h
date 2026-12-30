#pragma once

#include <ghidra/StackFrame.h>

namespace ghidra {

class CompilerSpec;

/// The stack frame of a function: a view of those variables of the function that are on the
/// stack. Offsets count from the stack pointer at the entry; where the parameters begin is up
/// to the calling convention.
class StackFrameImpl : public StackFrame {
public:
    explicit StackFrameImpl(Function* function);

    Function* getFunction() const override { return function_; }
    int getFrameSize() const override { return getLocalSize() + getParameterSize(); }
    int getLocalSize() const override;
    int getParameterSize() const override;
    int getParameterOffset() const override;
    bool isParameterOffset(int offset) const override;

    /// Space for locals that is known to be there, besides the variables
    void setLocalSize(int size) override { localSize_ = size; }
    void setReturnAddressOffset(int offset) override { returnAddrOffset_ = offset; }
    int getReturnAddressOffset() const override { return returnAddrOffset_; }

    Variable* getVariableContaining(int offset) override;
    Variable* createVariable(const std::string& name, int offset, DataType* dataType, SourceType source) override;
    void clearVariable(int offset) override;

    std::vector<Variable*> getStackVariables() override;
    std::vector<Variable*> getParameters() override;
    std::vector<Variable*> getLocals() override;

    bool growsNegative() const override;

    void setPurgeSize(int size) override { purgeSize_ = size; }
    int getPurgeSize() const override { return purgeSize_; }

private:
    const CompilerSpec* compilerSpec() const;

    Function* function_;
    int localSize_ = 0;
    int returnAddrOffset_ = 0;
    int purgeSize_ = 0;
};

} // namespace ghidra
