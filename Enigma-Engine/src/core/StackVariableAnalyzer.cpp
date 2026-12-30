#include <ghidra/StackVariableAnalyzer.h>

#include <ghidra/CompilerSpec.h>
#include <ghidra/ContextEvaluatorAdapter.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionIterator.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/Instruction.h>
#include <ghidra/Listing.h>
#include <ghidra/LocalVariableImpl.h>
#include <ghidra/MessageLog.h>
#include <ghidra/Options.h>
#include <ghidra/ParameterImpl.h>
#include <ghidra/PcodeOp.h>
#include <ghidra/Program.h>
#include <ghidra/RefTypeFactory.h>
#include <ghidra/ReferenceManager.h>
#include <ghidra/StackFrame.h>
#include <ghidra/SymbolicPropogator.h>
#include <ghidra/TaskMonitor.h>
#include <ghidra/Undefined.h>

#include <algorithm>
#include <map>
#include <sstream>

namespace ghidra {

namespace {

// Finds where the instructions of a function use its stack. Translated from Ghidra's
// NewFunctionStackAnalysisCmd.
class StackUse : public ContextEvaluatorAdapter {
public:
    StackUse(Program& program, SymbolicPropogator& propagator) : program_(program), propagator_(propagator) {}

    bool evaluateContext(VarnodeContext* context, Instruction* instruction) override {
        if (instruction->getMnemonicString() == "lea")
            if (Register* reg = instruction->getRegister(0)) use(context, instruction, context->getRegisterVarnodeValue(reg), 0);
        return false;
    }
    bool evaluateSymbolicReference(VarnodeContext* context, Instruction* instruction, const Address& address) override {
        const FlowType* flow = instruction->getFlowType();
        if (flow && flow->isTerminal()) return false;
        const Varnode at(address, 1);
        use(context, instruction, &at, -1);
        return false;
    }

    std::map<int, int> variables; // offset from the stack pointer at the entry -> size

private:
    static constexpr int64_t maxParameterOffset = 2048, maxLocalOffset = -(64 * 1024);

    void use(VarnodeContext* context, Instruction* instruction, const Varnode* location, int operand) {
        if (!location || !context->isStackSymbolicSpace(location)) return;
        if (operand == -1) operand = findOperand(context, instruction, static_cast<int>(location->getOffset()));
        if (operand == -1) return; // the push of a call, for example
        if (instruction->getMnemonicString() == "pop") {
            const Register* reg = instruction->getRegister(operand);
            if (reg && reg->getName().find("BP") != std::string::npos) return;
        }
        const int unused = 64 - context->getStackRegister()->getBitLength();
        const int64_t offset = static_cast<int64_t>(static_cast<uint64_t>(location->getOffset()) << unused) >> unused;
        if (offset > maxParameterOffset || offset < maxLocalOffset) return;
        ReferenceManager* references = program_.getReferenceManager();
        const Reference* known = references->getPrimaryReferenceFrom(instruction->getAddress(), operand);
        if (known && !known->isStackReference()) return;
        if (!known)
            references->addStackReference(instruction->getAddress(), operand, static_cast<int>(offset),
                                          RefTypeFactory::getDefaultStackRefType(instruction, operand), SourceType::ANALYSIS);
        accumulate(static_cast<int>(offset), accessSize(instruction));
    }

    // The operand whose registers and numbers add up to the offset
    static int findOperand(VarnodeContext* context, Instruction* instruction, int offset) {
        for (int i = 0; i < instruction->getNumOperands(); ++i) {
            int sum = 0;
            for (const auto& object : instruction->getOperandObjects(i)) {
                if (object.reg) {
                    const Varnode* value = context->getRegisterVarnodeValue(object.reg);
                    if (!value || !context->isStackSymbolicSpace(value)) continue;
                    sum += static_cast<int>(value->getOffset());
                } else {
                    sum += static_cast<int>(object.value);
                }
                if (sum == offset || (sum & 0xffff) == offset) return i;
            }
        }
        return -1;
    }

    int accessSize(Instruction* instruction) const {
        const InstructionPcode& pcode = propagator_.getInstructionPcode(instruction);
        for (size_t i = pcode.size(); i-- > 0;) {
            if (pcode[i]->getOpcode() == PcodeOp::LOAD) return pcode[i]->getOutput()->getSize();
            if (pcode[i]->getOpcode() == PcodeOp::STORE) return pcode[i]->getInput(2)->getSize();
        }
        return 0;
    }

    // Variables that touch become one, unless the first of them has the size already.
    void accumulate(int offset, int size) {
        int first = offset, last = offset + std::max(size, 1) - 1;
        const int end = last;
        bool merged = false;
        for (auto it = variables.begin(); it != variables.end();) {
            const int length = std::max(it->second, 1);
            if (it->first > end || it->first + length - 1 < offset) {
                ++it;
                continue;
            }
            if (!merged && length == std::max(size, 1)) return;
            merged = true;
            first = std::min(first, it->first);
            last = std::max(last, it->first + length - 1);
            it = variables.erase(it);
        }
        variables[first] = merged ? last - first + 1 : size;
    }

    Program& program_;
    SymbolicPropogator& propagator_;
};

std::string defaultName(int offset, bool parameter) {
    std::ostringstream name;
    name << (parameter ? "param_" : offset < 0 ? "local_" : "local_res") << std::hex << std::abs(offset);
    return name.str();
}

} // namespace

StackVariableAnalyzer::StackVariableAnalyzer()
    : AbstractAnalyzer("Stack",
                       "Creates stack variables for a function.",
                       AnalyzerType::FUNCTION_ANALYZER) {
    setPriority(AnalysisPriority::DATA_TYPE_PROPOGATION.after().after().after());
    setDefaultEnablement(true);
    setSupportsOneTimeAnalysis();
}

bool StackVariableAnalyzer::canAnalyze(Program* program) const {
    return SymbolicPropogator::isSupported(program) && program->getCompilerSpec()->getStackPointer();
}

bool StackVariableAnalyzer::added(Program* program, const AddressSetView& set,
                                   TaskMonitor* monitor, MessageLog& log) {
    if (!canAnalyze(program)) return false;
    FunctionIterator functions = program->getFunctionManager()->getFunctions(set);
    if (monitor) {
        monitor->initialize(static_cast<int4>(functions.remaining()));
        monitor->setMessage(getName());
    }
    int count = 0;
    while (functions.hasNext()) {
        if (monitor && monitor->isCancelled()) break;
        if (monitor) monitor->setProgress(++count);
        Function* function = functions.next();
        if (!function || function->isThunk() || !function->getStackFrame()->getStackVariables().empty()) continue;
        try {
            analyzeFunction(*program, *function, monitor);
        } catch (const std::exception& e) {
            log.append("Stack: no variables for " + function->getName() + " at " + function->getEntryPoint().toString() + ": " + e.what());
        }
    }
    return true;
}

void StackVariableAnalyzer::analyzeFunction(Program& program, Function& function, TaskMonitor* monitor) const {
    SymbolicPropogator propagator(&program, false);
    propagator.setParamRefCheck(false);
    propagator.setReturnRefCheck(false);
    propagator.setStoredRefCheck(false);
    StackUse use(program, propagator);
    propagator.setRegister(function.getEntryPoint(), program.getCompilerSpec()->getStackPointer());
    propagator.flowConstants(function.getEntryPoint(), &function.getBody(), &use, true, monitor);

    const StackFrame& frame = *function.getStackFrame();
    for (const auto& [offset, size] : use.variables) {
        const bool parameter = frame.isParameterOffset(offset);
        if (!(parameter ? doCreateStackParams_ : doCreateLocalStackVars_)) continue;
        DataType* type = Undefined::getUndefinedDataType(size);
        try {
            const VariableStorage storage(&program, offset, std::max(size, 1));
            const std::string name = defaultName(offset, parameter);
            if (parameter) function.addParameter(new ParameterImpl(name, type, storage, &program));
            else function.addLocalVariable(new LocalVariableImpl(name, type, storage, &program));
        } catch (const std::exception&) { // it would reach over the stack pointer at the entry; Ghidra makes none either
        }
    }
}

void StackVariableAnalyzer::registerOptions(Options& options, Program* program) {
    options.registerBool("Create Local Variables", doCreateLocalStackVars_,
                         "Create Function Local stack variables and references");
    options.registerBool("Create Param Variables", doCreateStackParams_,
                         "Create Function Parameter stack variables and references");
}

void StackVariableAnalyzer::optionsChanged(Options& options, Program* program) {
    if (options.hasOption("Create Local Variables"))
        doCreateLocalStackVars_ = options.getBool("Create Local Variables");
    if (options.hasOption("Create Param Variables"))
        doCreateStackParams_ = options.getBool("Create Param Variables");
}

} // namespace ghidra
