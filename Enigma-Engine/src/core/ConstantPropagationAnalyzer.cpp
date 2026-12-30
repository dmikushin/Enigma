#include <ghidra/ConstantPropagationAnalyzer.h>
#include <ghidra/ConstantPropagationContextEvaluator.h>
#include <ghidra/SymbolicPropogator.h>
#include <ghidra/Program.h>
#include <ghidra/Listing.h>
#include <ghidra/Instruction.h>
#include <ghidra/Language.h>
#include <ghidra/AddressFactory.h>
#include <ghidra/AddressSpace.h>
#include <ghidra/Memory.h>
#include <ghidra/MemoryBlock.h>
#include <ghidra/ReferenceManager.h>
#include <ghidra/Reference.h>
#include <ghidra/RefType.h>
#include <ghidra/TaskMonitor.h>
#include <ghidra/MessageLog.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/Function.h>


#include <set>
#include <string>
#include <vector>

namespace ghidra {

// The processors that have an analyzer of their own
static std::set<std::string>& claimedProcessors() {
    static std::set<std::string> names;
    return names;
}

ConstantPropagationAnalyzer::ConstantPropagationAnalyzer()
    : AbstractAnalyzer("Constant Propagation",
                       "Create references from propagated constant values in p-code.",
                       AnalyzerType::INSTRUCTION_ANALYZER) {
    setPriority(AnalysisPriority::REFERENCE_ANALYSIS.before().before().before().before());
}

ConstantPropagationAnalyzer::ConstantPropagationAnalyzer(const std::string& processorName)
    : AbstractAnalyzer("Constant Propagation (" + processorName + ")",
                       "Create references from propagated constant values in " + processorName + " p-code.",
                       AnalyzerType::INSTRUCTION_ANALYZER),
      processorName_(processorName) {
    claimedProcessors().insert(processorName);
    setPriority(AnalysisPriority::REFERENCE_ANALYSIS.before().before().before().before());
}

bool ConstantPropagationAnalyzer::canAnalyze(Program* program) const {
    if (!SymbolicPropogator::isSupported(program)) return false;
    const std::string processor = program->getLanguage()->getProcessor().getName();
    return processorName_.empty() ? claimedProcessors().count(processor) == 0 : processor == processorName_;
}

bool ConstantPropagationAnalyzer::getDefaultEnablement(Program* program) const {
    // Ghidra enables these purely on default-address-space width. Do NOT
    // reject min offset 0: ELF loads its header block at address 0, so that
    // test silently disabled every address analyzer on ELF (MIPS/PPC GOT
    // resolution, ARM literal refs, ...).
    if (!program || !program->getAddressFactory()) return false;
    return program->getAddressFactory()->getDefaultAddressSpace()->getSize() >= 32;
}

// Ghidra derives these in canAnalyze().
void ConstantPropagationAnalyzer::adaptTo(Program* program) {
    Language* language = program->getLanguage();
    const bool harvard = language->getDefaultSpace() != language->getDefaultDataSpace();
    const int pointerSize = program->getDefaultPointerSize();
    checkPointerParamRefsOption = pointerSize <= 2 || harvard;
    checkStoredRefsOption = pointerSize > 2 && !harvard;
    const int bits = program->getAddressFactory()->getDefaultAddressSpace()->getSize();
    minSpeculativeRefAddress = bits * 16;
    maxSpeculativeRefAddress = bits * 8;
}

bool ConstantPropagationAnalyzer::added(Program* program, const AddressSetView& set,
                                          TaskMonitor* monitor, MessageLog& log) {
    if (!canAnalyze(program)) return false;
    adaptTo(program);
    Listing* listing = program->getListing();
    ReferenceManager* references = program->getReferenceManager();

    // Each function as a whole, then the code outside of all functions: first from where it is called
    std::set<Address> locations;
    AddressSet outside(set), analyzed;
    for (FunctionIterator it = program->getFunctionManager()->getFunctions(set, true); it.hasNext();) {
        const Function* function = it.next();
        locations.insert(function->getEntryPoint());
        outside.remove(function->getBody());
    }
    std::vector<Instruction*> remaining = listing->getInstructions(outside);
    for (const Instruction* instruction : remaining)
        for (const Reference* reference : references->getReferencesTo(instruction->getAddress()))
            if (reference->getReferenceType()->isCall()) {
                locations.insert(instruction->getAddress());
                break;
            }
    if (monitor) monitor->initialize(static_cast<int4>(locations.size()));
    const auto analyze = [&](const Address& location, const AddressSetView* within) {
        try {
            analyzed.add(analyzeLocation(program, location, within, monitor));
        } catch (const std::exception& e) {
            log.append(getName() + ": no references from the code at " + location.toString() + ": " + e.what());
        }
    };
    int4 done = 0;
    for (const Address& location : locations) {
        if (monitor && monitor->isCancelled()) return true;
        if (monitor) monitor->setProgress(++done);
        analyze(location, nullptr);
    }
    outside.remove(analyzed);
    for (const Instruction* instruction : remaining) {
        if (monitor && monitor->isCancelled()) return true;
        if (!analyzed.contains(instruction->getAddress())) analyze(instruction->getAddress(), &outside);
    }
    return true;
}

AddressSet ConstantPropagationAnalyzer::analyzeLocation(Program* program, const Address& start, const AddressSetView* set,
                                                        TaskMonitor* monitor) {
    if (!program->getListing()->getInstructionAt(start)) return {};
    Address flowStart = start;
    if (const Function* function = program->getFunctionManager()->getFunctionContaining(start)) {
        if (function->getBody().getNumAddresses() > 1) set = &function->getBody();
        flowStart = function->getEntryPoint();
    }
    SymbolicPropogator propagator(program, false);
    propagator.setParamRefCheck(checkParamRefsOption);
    propagator.setParamPointerRefCheck(checkPointerParamRefsOption);
    propagator.setReturnRefCheck(checkParamRefsOption);
    propagator.setStoredRefCheck(checkStoredRefsOption);
    return flowConstants(program, flowStart, set, &propagator, monitor);
}

void ConstantPropagationAnalyzer::registerOptions(Options& options, Program* program) {
    AbstractAnalyzer::registerOptions(options, program);
}

void ConstantPropagationAnalyzer::optionsChanged(Options& options, Program* program) {
    AbstractAnalyzer::optionsChanged(options, program);
}

AddressSet ConstantPropagationAnalyzer::flowConstants(Program* program, const Address& flowStart,
                                                       const AddressSetView* flowSet,
                                                       SymbolicPropogator* symEval,
                                                       TaskMonitor* monitor) {
    ConstantPropagationContextEvaluator eval(monitor, trustWriteMemOption,
                                             minStoreLoadRefAddress,
                                             minSpeculativeRefAddress,
                                             maxSpeculativeRefAddress);
    eval.setTrustWritableMemory(trustWriteMemOption);
    eval.setMinSpeculativeOffset(minSpeculativeRefAddress);
    eval.setMaxSpeculativeOffset(maxSpeculativeRefAddress);
    eval.setMinStoreLoadOffset(minStoreLoadRefAddress);
    eval.setCreateComplexDataFromPointers(createComplexDataFromPointers);

    return symEval->flowConstants(flowStart, flowSet, &eval, true, monitor);
}

} // namespace ghidra
