#include <ghidra/DecompilerCallConventionAnalyzer.h>

#include <ghidra/CompilerSpec.h>
#include <ghidra/DecompInterface.h>
#include <ghidra/DemangledName.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/Language.h>
#include <ghidra/MessageLog.h>
#include <ghidra/Program.h>
#include <ghidra/SignatureSource.h>
#include <ghidra/Undefined.h>

#include <algorithm>

namespace ghidra {

DecompilerCallConventionAnalyzer::DecompilerCallConventionAnalyzer()
    : AbstractAnalyzer("Decompiler Call Convention",
                       "Uses the decompiler to find unknown calling conventions.",
                       AnalyzerType::FUNCTION_SIGNATURES_ANALYZER) {
    setPriority(AnalysisPriority::FUNCTION_ID_ANALYSIS.after().after().after());
    setDefaultEnablement(true);
    setSupportsOneTimeAnalysis(true);
}

bool DecompilerCallConventionAnalyzer::canAnalyze(Program* program) const {
    return program && program->getLanguage() && program->getLanguage()->supportsPcode() && program->getCompilerSpec() &&
           program->getCompilerSpec()->getCallingConventionNames().size() > 1;
}

// Ghidra leaves the convention unknown where the signature is: without a parameter of a known
// type, and without a name in a class or namespace that states one.
static bool hasSignature(const Function& function) {
    const std::vector<std::string> path = demangledPath(function.getName());
    // Directly in std there are functions and no classes: Ghidra's demangler leaves them open.
    if (path.size() > 1) return !(path.size() == 2 && path[0] == "std");
    // Without parameters of this name DemangledSignatureAnalyzer has refused it, for a class or
    // an enumeration that is passed by value.
    if (!path.empty() && function.getSignatureSource() == SignatureSource::UNKNOWN) return true;
    const auto& parameters = function.getParameters();
    return std::any_of(parameters.begin(), parameters.end(),
                       [](const Variable* p) { return p->getDataType() && !Undefined::isUndefined(p->getDataType()); });
}

bool DecompilerCallConventionAnalyzer::added(Program* program, const AddressSetView& set, TaskMonitor* monitor, MessageLog& log) {
    if (!canAnalyze(program)) return false;
    // With one candidate the decompiler has nothing to find out: it answers with that one.
    PrototypeModel* only = program->getCompilerSpec()->getEvaluatedCallingConvention();
    DecompInterface decompiler;
    if (!only && !decompiler.openProgram(program, false)) {
        log.append(getName() + ": the decompiler cannot open the program");
        return false;
    }
    FunctionManager* functions = program->getFunctionManager();
    for (FunctionIterator it = functions->getFunctions(set, true); it.hasNext();) {
        if (monitor && monitor->isCancelled()) break;
        Function* function = it.next();
        if (function->getCallingConvention() || function->isThunk() || function->isExternal() || function->isInline() ||
            !hasSignature(*function))
            continue;
        PrototypeModel* convention = only;
        if (!convention) {
            const DecompileResults results = decompiler.decompileFunction(function, monitor);
            if (results.decompiled) convention = functions->getCallingConvention(results.conventionName);
        }
        if (convention) function->setCallingConvention(convention);
    }
    return true;
}

} // namespace ghidra
