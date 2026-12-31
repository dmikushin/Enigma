#include <ghidra/DecompilerCallConventionAnalyzer.h>

#include <ghidra/AddressSet.h>
#include <ghidra/CompilerSpec.h>
#include <ghidra/Composite.h>
#include <ghidra/DataTypeManagerImpl.h>
#include <ghidra/DecompInterface.h>
#include <ghidra/DemangledName.h>
#include <ghidra/Enum.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionIterator.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/Language.h>
#include <ghidra/Memory.h>
#include <ghidra/MemoryBlock.h>
#include <ghidra/MessageLog.h>
#include <ghidra/Namespace.h>
#include <ghidra/ParameterImpl.h>
#include <ghidra/PointerDataType.h>
#include <ghidra/Program.h>
#include <ghidra/SignatureSource.h>
#include <ghidra/StructureDataType.h>
#include <ghidra/TypeDef.h>
#include <ghidra/Undefined.h>

#include <algorithm>
#include <string>
#include <vector>

namespace ghidra {

namespace {

// The demangled path of a function: from its mangled name, or from the namespace chain the
// GNU C++ Demangler gave it once it renamed the function to the simple name.
std::vector<std::string> functionPath(const Function& function) {
    std::vector<std::string> path = demangledPath(function.getName());
    if (!path.empty()) return path;
    const Namespace* parent = function.getParentNamespace();
    if (!parent) return {};  // never demangled: a C name, or one the loader made
    std::vector<std::string> names;
    for (const Namespace* space = parent; space && !space->isGlobal(); space = space->getParent())
        names.insert(names.begin(), space->getName());
    names.push_back(function.getName());
    return names;
}

// The `this` of a function in a class: a pointer to the structure named by its class, as
// DemangledSignatureAnalyzer makes it.
DataType* thisPointer(Program* program, const std::string& className) {
    auto* dtm = program ? dynamic_cast<DataTypeManagerImpl*>(program->getDataTypeManager()) : nullptr;
    if (!dtm) return nullptr;
    DataType* structure = dtm->getDataType(CategoryPath::ROOT(), className);
    if (structure && !dynamic_cast<Composite*>(structure) && !dynamic_cast<Enum*>(structure) &&
        !dynamic_cast<TypeDef*>(structure))
        structure = nullptr;  // the class std::string is not the built-in type "string"
    if (structure) {
        DataType* pointer = dtm->addDataType(new PointerDataType(structure, 8, dtm));
        return pointer;
    }
    DataType* fresh = new StructureDataType(CategoryPath::ROOT(), className, 0, dtm);
    DataType* kept = dtm->addDataType(fresh);
    if (kept != fresh) delete fresh;
    if (!kept) return nullptr;
    DataType* pointer = new PointerDataType(kept, 8, dtm);
    DataType* keptPointer = dtm->addDataType(pointer);
    if (keptPointer != pointer) delete pointer;
    return keptPointer;
}

} // namespace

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

// Ghidra's Call Convention ID looks at functions with an unknown convention whose signature is
// non-default and lies in a namespace, or that have a parameter of a defined type.
static bool isCandidate(const Function& function, const std::vector<std::string>& path) {
    if (path.size() > 1) return !(path.size() == 2 && path[0] == "std");
    if (!path.empty() && function.getSignatureSource() == SignatureSource::UNKNOWN) return true;
    const auto& parameters = function.getParameters();
    return std::any_of(parameters.begin(), parameters.end(),
                       [](const Variable* p) { return p->getDataType() && !Undefined::isUndefined(p->getDataType()); });
}

bool DecompilerCallConventionAnalyzer::added(Program* program, const AddressSetView& set, TaskMonitor* monitor, MessageLog& log) {
    if (!canAnalyze(program)) return false;
    FunctionManager* functions = program->getFunctionManager();
    Memory* memory = program->getMemory();
    struct Candidate {
        Function* function;
        std::vector<std::string> path;
        Function::SignatureSources sources;
    };
    std::vector<Candidate> candidates;
    for (FunctionIterator it = functions->getFunctions(set, true); it.hasNext();) {
        if (monitor && monitor->isCancelled()) break;
        Function* function = it.next();
        if (!function || function->getCallingConvention() || function->isThunk() || function->isExternal() ||
            function->isInline() || !function->getCallFixup().empty())
            continue;
        const std::vector<std::string> path = functionPath(*function);
        if (!isCandidate(*function, path)) continue;
        // Ghidra's DecompilerParallelConventionAnalysisCmd leaves the external glue blocks alone.
        MemoryBlock* block = memory ? memory->getBlock(function->getEntryPoint()) : nullptr;
        if (block) {
            const std::string& blockName = block->getName();
            if (blockName == "EXTERNAL" || blockName == ".plt" || blockName == "__stub_helper") continue;
        }
        candidates.push_back({function, path, function->signatureSources()});
    }
    // Like Ghidra's Call Convention ID (signatureSource DEFAULT), hide the signature from the
    // decompiler so that it infers the parameters from the code: a member function then has one
    // parameter more than its mangled signature states and its namespace is a class.
    for (Candidate& candidate : candidates) candidate.function->hideSignatureSources();

    // With one candidate the decompiler has nothing to find out: it answers with that one.
    // A function in a namespace still needs the decompiler's own parameter count (Ghidra's
    // Call Convention ID): that is what tells a member function from a free one.
    PrototypeModel* only = program->getCompilerSpec()->getEvaluatedCallingConvention();
    bool needDecompiler = !only;
    for (const Candidate& candidate : candidates) {
        if (candidate.path.size() > 1 && candidate.path[candidate.path.size() - 2] != "std") needDecompiler = true;
    }
    DecompInterface decompiler;
    bool opened = !needDecompiler || decompiler.openProgram(program, false);
    if (!opened) log.append(getName() + ": the decompiler cannot open the program");
    if (opened) {
        for (Candidate& candidate : candidates) {
            if (monitor && monitor->isCancelled()) break;
            Function* function = candidate.function;
            // Ghidra's Call Convention ID leaves a function directly in std alone.
            const bool standard =
                candidate.path.size() > 1 && candidate.path[candidate.path.size() - 2] == "std";
            if (standard) continue;
            const bool scoped = candidate.path.size() > 1;
            PrototypeModel* convention = nullptr;
            int inferred = -1;
            if (scoped || !only) {
                const DecompileResults results = decompiler.decompileFunction(function, monitor);
                if (!results.decompiled) continue;
                convention = functions->getCallingConvention(results.conventionName);
                inferred = results.parameterCount;
            } else {
                convention = only;
            }
            // Ghidra's Call Convention ID: the decompiler finds one parameter more than the
            // function has, and the function is in a namespace that is not directly std.
            PrototypeModel* memberModel = nullptr;
            if (inferred >= 0 && scoped && inferred == static_cast<int>(function->getParameters().size()) + 1)
                memberModel = functions->getCallingConvention("__thiscall");
            if (memberModel) {
                if (DataType* type = thisPointer(program, candidate.path[candidate.path.size() - 2]))
                    function->insertParameter(0, new ParameterImpl("this", type, program));
                function->setCallingConvention(memberModel);
            } else if (convention) {
                function->setCallingConvention(convention);
            }
        }
    }
    for (Candidate& candidate : candidates) candidate.function->setSignatureSources(candidate.sources);
    return true;
}

} // namespace ghidra
