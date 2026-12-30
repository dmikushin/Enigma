#include <ghidra/StackFrameImpl.h>

#include <ghidra/CompilerSpec.h>
#include <ghidra/Function.h>
#include <ghidra/LocalVariableImpl.h>
#include <ghidra/Program.h>
#include <ghidra/PrototypeModel.h>

#include <algorithm>

namespace ghidra {

StackFrameImpl::StackFrameImpl(Function* function) : function_(function) {}

const CompilerSpec* StackFrameImpl::compilerSpec() const {
    const Program* program = function_->getProgram();
    return program ? program->getCompilerSpec() : nullptr;
}

bool StackFrameImpl::growsNegative() const {
    const CompilerSpec* spec = compilerSpec();
    return !spec || spec->isStackGrowsNegative();
}

int StackFrameImpl::getParameterOffset() const {
    const PrototypeModel* convention = function_->getCallingConvention();
    if (!convention) {
        const CompilerSpec* spec = compilerSpec();
        convention = spec ? spec->getDefaultCallingConvention() : nullptr;
    }
    return convention ? static_cast<int>(convention->getStackParameterOffset()) : 0;
}

bool StackFrameImpl::isParameterOffset(int offset) const {
    return growsNegative() ? offset >= getParameterOffset() : offset <= getParameterOffset();
}

int StackFrameImpl::getLocalSize() const {
    int size = localSize_;
    for (const Variable* variable : const_cast<StackFrameImpl*>(this)->getLocals())
        size = std::max(size, growsNegative() ? -variable->getStackOffset() : variable->getStackOffset() + variable->getLength());
    return size;
}

int StackFrameImpl::getParameterSize() const {
    int size = 0;
    for (const Variable* variable : const_cast<StackFrameImpl*>(this)->getParameters()) {
        const int offset = variable->getStackOffset();
        size = std::max(size, growsNegative() ? offset + variable->getLength() - getParameterOffset() : getParameterOffset() - offset);
    }
    return size;
}

Variable* StackFrameImpl::getVariableContaining(int offset) {
    for (Variable* variable : getStackVariables())
        if (variable->getStackOffset() <= offset && offset < variable->getStackOffset() + variable->getLength()) return variable;
    return nullptr;
}

Variable* StackFrameImpl::createVariable(const std::string& name, int offset, DataType* dataType, SourceType source) {
    clearVariable(offset);
    const int size = std::max(dataType ? dataType->getLength() : 1, 1);
    auto* variable = new LocalVariableImpl(name, dataType, VariableStorage(function_->getProgram(), offset, size),
                                           function_->getProgram(), source);
    function_->addLocalVariable(variable);
    return variable;
}

void StackFrameImpl::clearVariable(int offset) {
    if (Variable* variable = getVariableContaining(offset)) function_->removeVariable(variable);
}

std::vector<Variable*> StackFrameImpl::getStackVariables() {
    std::vector<Variable*> found;
    for (Variable* variable : function_->getAllVariables())
        if (variable->isStackVariable()) found.push_back(variable);
    std::sort(found.begin(), found.end(), [](const Variable* a, const Variable* b) { return a->getStackOffset() < b->getStackOffset(); });
    return found;
}

std::vector<Variable*> StackFrameImpl::getParameters() {
    std::vector<Variable*> found;
    for (Variable* variable : getStackVariables())
        if (isParameterOffset(variable->getStackOffset())) found.push_back(variable);
    return found;
}

std::vector<Variable*> StackFrameImpl::getLocals() {
    std::vector<Variable*> found;
    for (Variable* variable : getStackVariables())
        if (!isParameterOffset(variable->getStackOffset())) found.push_back(variable);
    return found;
}

} // namespace ghidra
