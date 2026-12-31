#include <ghidra/DecompilerCallConventionAnalyzer.h>

#include <ghidra/AddressSet.h>
#include <ghidra/BuiltIn.h>
#include <ghidra/CompilerSpec.h>
#include <ghidra/Composite.h>
#include <ghidra/DataTypeManagerImpl.h>
#include <ghidra/DecompInterface.h>
#include <ghidra/DemangledName.h>
#include <ghidra/LanguageID.h>
#include <ghidra/Enum.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionIterator.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/Instruction.h>
#include <ghidra/Listing.h>
#include <ghidra/PcodeOp.h>
#include <ghidra/Register.h>
#include <ghidra/Varnode.h>
#include <ghidra/Language.h>
#include <ghidra/Memory.h>
#include <ghidra/MemoryBlock.h>
#include <ghidra/MessageLog.h>
#include <ghidra/Namespace.h>
#include <ghidra/ParameterImpl.h>
#include <ghidra/PointerDataType.h>
#include <ghidra/Program.h>
#include <ghidra/SignatureSource.h>
#include <ghidra/Structure.h>
#include <ghidra/StructureDataType.h>
#include <ghidra/SymbolTable.h>
#include <ghidra/TypeDef.h>
#include <ghidra/Undefined.h>

#include <algorithm>
#include <atomic>
#include <memory>
#include <set>
#include <thread>
#include <malloc.h>
#include <string>
#include <vector>

namespace ghidra {

namespace {

// Ghidra's NamespaceUtils.convertNamespaceToClass plus maybeCreateClassStructure and
// DemangledDataType.findDataType: reuse an existing class structure by name, preferring one under
// the parent namespace's category (/Demangler/<namespace path>), and otherwise place the
// placeholder under that category. The `this` pointer has the data organization's pointer size.
DataType* thisPointer(Program* program, Namespace* scope) {
    auto* dtm = program ? dynamic_cast<DataTypeManagerImpl*>(program->getDataTypeManager()) : nullptr;
    if (!dtm || !scope || !scope->isClass()) return nullptr;
    const std::string className = scope->getName();
    std::vector<std::string> parents;
    for (const Namespace* p = scope->getParent(); p && !p->isGlobal(); p = p->getParent())
        parents.insert(parents.begin(), p->getName());
    auto namespaceCategoryMatch = [&](const CategoryPath& category) {
        CategoryPath cp = category;
        for (size_t i = parents.size(); i-- > 0;) {
            if (cp.isRoot() || cp.getName() != parents[i]) return false;
            cp = cp.getParent();
        }
        return true;
    };
    DataType* existing = nullptr;
    DataType* any = nullptr;
    for (DataType* dt : dtm->getDataTypes()) {
        if (!dt || dt->getName() != className || dynamic_cast<BuiltIn*>(dt)) continue;
        if (parents.empty()) {
            if (dt->getCategoryPath().isRoot()) { existing = dt; break; }
            any = dt;
        } else if (!existing && namespaceCategoryMatch(dt->getCategoryPath())) {
            existing = dt;
        }
    }
    if (!existing && parents.empty()) existing = any;
    if (existing && !dynamic_cast<Structure*>(existing)) return nullptr;
    DataType* structure = existing;
    if (!structure) {
        CategoryPath path = parents.empty() ? CategoryPath::ROOT()
            : CategoryPath(CategoryPath("/Demangler"), parents);
        DataType* fresh = new StructureDataType(path, className, 0, dtm);
        DataType* kept = dtm->addDataType(fresh);
        if (kept != fresh) delete fresh;
        structure = kept;
    }
    if (!structure) return nullptr;
    DataOrganization* org = dtm->getDataOrganization();
    const int pointerSize = org ? org->getPointerSize() : 8;
    DataType* pointer = new PointerDataType(structure, pointerSize, dtm);
    DataType* keptPointer = dtm->addDataType(pointer);
    if (keptPointer != pointer) delete pointer;
    return keptPointer;
}

// A SysV x86-64 function returning a non-trivial object by value receives the hidden result
// buffer in RDI and returns that same pointer in RAX. A static member function can be such a
// function (std::_Function_handler::_M_invoke does exactly this: mov %rdi,%rbx; ...;
// mov %rbx,%rax; ret). Its extra first input is then a return buffer, not `this`: track whether
// the initial RDI value reaches RAX at a return through register copies and never mistake it for
// a class method. Ghidra has no static flag in the model or mangling, so this is the observable
// difference between a `this` object and a hidden return pointer.
bool returnsFirstArgument(Program* program, const Function& function) {
    Listing* listing = program ? program->getListing() : nullptr;
    Register* rdi = program ? program->getRegister("RDI") : nullptr;
    Register* rax = program ? program->getRegister("RAX") : nullptr;
    if (!listing || !rdi || !rax) return false;
    const int rdiSpace = rdi->getAddress().getAddressSpace() ? rdi->getAddress().getAddressSpace()->getSpaceID() : 0;
    const int raxSpace = rax->getAddress().getAddressSpace() ? rax->getAddress().getAddressSpace()->getSpaceID() : 0;
    const long rdiOffset = rdi->getAddress().getOffset();
    const long raxOffset = rax->getAddress().getOffset();
    auto key = [](const Varnode& v) { return std::make_pair(v.getSpace(), v.getOffset()); };
    // `returned` tracks the RDI value itself (direct copies only, so an address of a member
    // computed with `lea offset(%rdi), %rax` is not a return of RDI). `address` also follows
    // pointer arithmetic, to recognize memory accesses through the pointer.
    std::set<std::pair<int, long>> returnedValue{{rdiSpace, rdiOffset}};
    std::set<std::pair<int, long>> address{{rdiSpace, rdiOffset}};
    bool returned = false;
    bool returnBufferEvidence = false;
    for (Instruction* instruction : listing->getInstructions(function.getBody())) {
        if (!instruction) continue;
        bool isReturn = false;
        bool isCall = false;
        auto pcode = instruction->getPcode();
        for (PcodeOp* op : pcode) {
            if (!op) continue;
            const int opcode = op->getOpcode();
            Varnode* output = op->getOutput();
            bool inputValue = false;
            bool inputAddress = false;
            for (Varnode* v : op->getInputs()) {
                if (!v) continue;
                if (returnedValue.count(key(*v))) inputValue = true;
                if (address.count(key(*v))) inputAddress = true;
            }
            // Only the address operand of a load/store is evidence; storing RDI itself into a
            // stack slot (`mov %rdi,-0x120(%rbp)`) is not a write through the return buffer.
            if (opcode == PcodeOp::LOAD || opcode == PcodeOp::STORE) {
                const auto& operands = op->getInputs();
                if (operands.size() > 1 && operands[1] && address.count(key(*operands[1])))
                    returnBufferEvidence = true;
            }
            if (opcode == PcodeOp::CALL || opcode == PcodeOp::CALLIND || opcode == PcodeOp::CALLOTHER)
                isCall = true;
            const bool valueCopy = opcode == PcodeOp::COPY || opcode == PcodeOp::CAST ||
                opcode == PcodeOp::SUBPIECE;
            const bool pointerStep = valueCopy || opcode == PcodeOp::INT_ADD || opcode == PcodeOp::INT_SUB ||
                opcode == PcodeOp::PTRADD || opcode == PcodeOp::PTRSUB;
            if (output) {
                if (valueCopy && inputValue) returnedValue.insert(key(*output));
                else returnedValue.erase(key(*output));
                if (pointerStep && inputAddress) address.insert(key(*output));
                else address.erase(key(*output));
            }
            if (opcode == PcodeOp::RETURN) isReturn = true;
        }
        if (isCall && returnedValue.count({rdiSpace, rdiOffset})) returnBufferEvidence = true;
        if (isReturn && returnedValue.count({raxSpace, raxOffset})) returned = true;
        if (isReturn) {
            returnedValue.erase({raxSpace, raxOffset});
            address.erase({raxSpace, raxOffset});
        }
    }
    return returned && returnBufferEvidence;
}// Ghidra's Call Convention ID: a function whose signature is non-default and lies in a
// namespace, or that has a parameter of a defined type.
bool hasNonDefaultSignatureWithinNamespace(const Function& function, const std::vector<std::string>& path) {
    if (function.getSignatureSource() == SignatureSource::UNKNOWN) return false;
    const Namespace* parent = function.getParentNamespace();
    if (parent) return !parent->isGlobal();
    return path.size() > 1;
}

bool hasDefinedParameterTypes(const Function& function) {
    const auto& parameters = function.getParameters();
    return std::any_of(parameters.begin(), parameters.end(),
                       [](const Variable* p) { return p->getDataType() && !Undefined::isUndefined(p->getDataType()); });
}

// Ghidra's DecompilerCallConventionAnalyzer.isInStdNameSpace: the immediate parent is std and
// its own parent is global.
bool isInStdNameSpace(const Function& function, const std::vector<std::string>& path) {
    const Namespace* parent = function.getParentNamespace();
    if (parent && !parent->isGlobal()) {
        const Namespace* above = parent->getParent();
        return parent->getName() == "std" && (!above || above->isGlobal());
    }
    return path.size() == 2 && path[0] == "std";
}

// The functions the previous analyzer looked at: a mangled name in a non-std namespace states a
// signature, and so does a name whose signature was refused (a class by value). They still get a
// convention, as on main; only the `this` decision uses the candidate rule above.
bool hasSignature(const Function& function, const std::vector<std::string>& path) {
    if (path.size() > 1) return !(path.size() == 2 && path[0] == "std");
    if (!path.empty() && function.getSignatureSource() == SignatureSource::UNKNOWN) return true;
    return hasDefinedParameterTypes(function);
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

bool DecompilerCallConventionAnalyzer::added(Program* program, const AddressSetView& set, TaskMonitor* monitor, MessageLog& log) {
    if (!canAnalyze(program)) return false;
    FunctionManager* functions = program->getFunctionManager();
    Memory* memory = program->getMemory();
    SymbolTable* symbols = program->getSymbolTable();
    struct Candidate {
        Function* function;
        std::vector<std::string> path;
        Function::SignatureSources sources;
        bool candidate;  // Ghidra's findLocations: may take `this`
    };
    std::vector<Candidate> candidates;
    for (FunctionIterator it = functions->getFunctions(set, true); it.hasNext();) {
        if (monitor && monitor->isCancelled()) break;
        Function* function = it.next();
        if (!function || function->getCallingConvention() || function->isThunk() || function->isExternal() ||
            function->isInline() || function->hasCustomVariableStorage() || !function->getCallFixup().empty())
            continue;
        const std::vector<std::string> path = functionPath(*function);
        if (isInStdNameSpace(*function, path)) continue;
        const bool candidate = hasNonDefaultSignatureWithinNamespace(*function, path) || hasDefinedParameterTypes(*function);
        if (!candidate && !hasSignature(*function, path)) continue;
        // Ghidra's DecompilerParallelConventionAnalysisCmd leaves the external glue blocks alone.
        MemoryBlock* block = memory ? memory->getBlock(function->getEntryPoint()) : nullptr;
        if (block) {
            const std::string& blockName = block->getName();
            if (blockName == "EXTERNAL" || blockName == ".plt" || blockName == "__stub_helper") continue;
        }
        candidates.push_back({function, path, function->signatureSources(), candidate});
    }
    // Like Ghidra's Call Convention ID (signatureSource DEFAULT), hide the signature from the
    // decompiler so that it infers the parameters from the code: a member function then has one
    // parameter more than its mangled signature states and its namespace is a class.
    for (Candidate& candidate : candidates)
        if (candidate.candidate) candidate.function->hideSignatureSources();

    PrototypeModel* only = program->getCompilerSpec()->getEvaluatedCallingConvention();
    std::vector<size_t> tasks;
    for (size_t i = 0; i < candidates.size(); ++i) {
        const Candidate& candidate = candidates[i];
        if (!candidate.candidate) { if (!only) tasks.push_back(i); continue; }
        // Ghidra's Call Convention ID decompiles an eligible function; a function outside a
        // namespace cannot take `this`, so with one convention its result is already known.
        if (!only || candidate.path.size() > 1) tasks.push_back(i);
    }
    // A decompiler architecture keeps the symbols and types the recovered prototypes added
    // for every function it has decompiled; over a whole window that cache is several hundred
    // megabytes per pool. Process the candidates in waves of small batches and let the worker
    // architectures go (and trim the allocator) between waves.
    std::vector<DecompileResults> results(candidates.size());
    bool opened = true;
    const size_t workerCount = tasks.size() >= 64 ? 4 : 1;
    const size_t batchSize = 32;
    for (size_t base = 0; opened && base < tasks.size(); base += workerCount * batchSize) {
        if (monitor && monitor->isCancelled()) break;
        const size_t remaining = tasks.size() - base;
        const size_t waveWorkers = std::min(workerCount, (remaining + batchSize - 1) / batchSize);
        std::vector<std::unique_ptr<DecompInterface>> workers;
        for (size_t w = 0; w < waveWorkers; ++w) {
            workers.push_back(std::make_unique<DecompInterface>());
            workers.back()->setConventionAnalysis(true);
            if (!workers.back()->openProgram(program, false)) { opened = false; break; }
        }
        if (!opened) break;
        if (waveWorkers == 1) {
            const size_t end = std::min(base + batchSize, tasks.size());
            for (size_t at = base; at < end; ++at) {
                if (monitor && monitor->isCancelled()) break;
                const size_t i = tasks[at];
                results[i] = workers[0]->decompileFunction(candidates[i].function, monitor);
            }
        } else {
            std::vector<std::thread> pool;
            for (size_t w = 0; w < waveWorkers; ++w) {
                pool.emplace_back([&, w] {
                    const size_t begin = base + w * batchSize;
                    const size_t end = std::min(begin + batchSize, tasks.size());
                    for (size_t at = begin; at < end; ++at) {
                        if (monitor && monitor->isCancelled()) break;
                        const size_t i = tasks[at];
                        results[i] = workers[w]->decompileFunction(candidates[i].function, nullptr);
                    }
                });
            }
            for (std::thread& t : pool) t.join();
        }
        workers.clear();
        malloc_trim(0);
    }
    if (!opened) log.append(getName() + ": the decompiler cannot open the program");
    // Put the program's sources back after the waves: every architecture opened while they were
    // hidden, and the convention-only decompile never runs declareLostArguments().
    for (Candidate& candidate : candidates)
        if (candidate.candidate) candidate.function->setSignatureSources(candidate.sources);
    if (opened) {
        for (size_t i = 0; i < candidates.size(); ++i) {
            Candidate& candidate = candidates[i];
            if (monitor && monitor->isCancelled()) break;
            Function* function = candidate.function;
            PrototypeModel* convention = nullptr;
            int inferred = -1;
            const bool scoped = candidate.path.size() > 1;
            const Namespace* parent = function->getParentNamespace();
            const bool inNamespace = parent ? !parent->isGlobal() : scoped;
            const bool parentIsClassLike = parent ? parent->getName() != "std" : true;
            if (!candidate.candidate) {
                if (only) {
                    convention = only;
                } else {
                    if (!results[i].decompiled) continue;
                    convention = functions->getCallingConvention(results[i].conventionName);
                }
            } else if (!only || scoped) {
                if (!results[i].decompiled) continue;
                convention = functions->getCallingConvention(results[i].conventionName);
                inferred = results[i].parameterCount;
            } else {
                convention = only;
            }
            // Ghidra's Call Convention ID: the decompiler finds one parameter more than the
            // function has, and the function is in a namespace that is not directly std.
            // A hidden sret result buffer in RDI (std::_Function_handler::_M_invoke 08162de0
            // and createPortConnectAttribute 08149d10) is not `this`: returnsFirstArgument needs
            // the RDI value back in RAX and evidence that it is a return buffer (memory operand
            // through it or a call while it still holds RDI). A method that only returns RDI
            // (`mov %rax,%rdi; ret`) keeps its `this`. The remaining differences are: 8 of the 10
            // vcs1fe functions have a Ghidra decompile pcode error at a jump target outside the
            // 1 MB window ("Could not follow disassembly flow into non-existing memory", e.g.
            // 0812a060 -> 047d63c0 and 08149960 -> 041de830); 081bf0f0, 081fa4e0 and vcs1 be90590
            // use RDI as `this` in their machine code while Ghidra's model lists the parameters
            // unshifted; static sret wrappers 0815c9d0/0815ce60 are __stdcall here while Ghidra's
            // model still calls them __thiscall.
            // A hidden sret return is not `this` only when the decompiler counted the sret
            // pointer (RDI) among its parameters; for a member returning a class by value the
            // decompiler already puts the sret pointer in the return storage and the extra
            // parameter is the real `this` (e.g. in RSI).
            const bool sretParameter = returnsFirstArgument(program, *function) &&
                [&]() {
                    Register* rdi = program->getRegister("RDI");
                    return rdi && results[i].firstParameterStorage == rdi->getAddress().getOffset();
                }();
            PrototypeModel* memberModel = nullptr;
            if (inferred >= 0 && inNamespace && parentIsClassLike &&
                inferred == static_cast<int>(function->getParameters().size()) + 1 &&
                !sretParameter)
                memberModel = functions->getCallingConvention("__thiscall");
            if (!memberModel && convention && convention->getName() == "__stdcall" &&
                function->getStackPurgeSize() == 0 && !function->getParameters().empty() &&
                program->getLanguageID().getIdAsString().compare(0, 9, "x86:LE:32") == 0) {
                // Ghidra's updateCallingConvention: a 32-bit x86 stdcall function with parameters
                // and no purge cannot be stdcall; it becomes cdecl (or thiscall above).
                if (PrototypeModel* cdeclModel = functions->getCallingConvention("__cdecl"))
                    convention = cdeclModel;
            }
            if (memberModel) {
                if (parent && !parent->isGlobal()) {
                    if (symbols) symbols->convertNamespaceToClass(const_cast<Namespace*>(parent));
                    if (DataType* type = thisPointer(program, const_cast<Namespace*>(parent)))
                        function->insertParameter(0, new ParameterImpl("this", type, program));
                }
                function->setCallingConvention(memberModel);
                // Ghidra's updateCallingConvention turns an unset source into ANALYSIS when it
                // sets the convention; the other fields keep the sources they had.
                SignatureSource highest = SignatureSource::UNKNOWN;
                for (SignatureSource v : {candidate.sources.signature, candidate.sources.returnType,
                                          candidate.sources.callingConvention, candidate.sources.parameter,
                                          candidate.sources.noReturn})
                    if (signatureSourceRank(v) > signatureSourceRank(highest)) highest = v;
                if (highest == SignatureSource::UNKNOWN)
                    candidate.sources = Function::SignatureSources{SignatureSource::ANALYSIS, SignatureSource::ANALYSIS,
                        SignatureSource::ANALYSIS, SignatureSource::ANALYSIS, SignatureSource::ANALYSIS};
            } else if (convention) {
                function->setCallingConvention(convention);
            }
        }
    }
    for (Candidate& candidate : candidates) candidate.function->setSignatureSources(candidate.sources);
    return true;
}

} // namespace ghidra
