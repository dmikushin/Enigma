#include <ghidra/NoReturnFunctionAnalyzer.h>
#include <ghidra/Program.h>
#include <ghidra/Listing.h>
#include <ghidra/Instruction.h>
#include <ghidra/Memory.h>
#include <ghidra/MemoryBlock.h>
#include <ghidra/SymbolTable.h>
#include <ghidra/SymbolIterator.h>
#include <ghidra/Symbol.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/Function.h>
#include <ghidra/BookmarkManager.h>
#include <ghidra/AddressSet.h>
#include <ghidra/Options.h>
#include <ghidra/TaskMonitor.h>
#include <ghidra/MessageLog.h>

namespace ghidra {

NoReturnFunctionAnalyzer::NoReturnFunctionAnalyzer()
    : AbstractAnalyzer("Non-Returning Functions - Known",
                       "Locates known functions by name, that generally do not return (exit, abort, etc).",
                       AnalyzerType::BYTE_ANALYZER) {
    setDefaultEnablement(true);
    // After the DWARF and PDB analyzers, which name functions the symbol table does not have.
    setPriority(AnalysisPriority::FORMAT_ANALYSIS.after().after().after().after());
    functionNames_ = defaultNoReturnNames();
}

std::unordered_set<std::string> NoReturnFunctionAnalyzer::defaultNoReturnNames() {
    return {
        "exit", "abort", "ExitProcess", "TerminateProcess",
        "_exit", "_Exit", "quick_exit", "longjmp",
        "siglongjmp", "execve", "execvp", "execvpe",
        "execl", "execlp", "execle", "execv",
        "fexecve", "pthread_exit", "thr_exit",
        "__assert_fail", "__assert", "_wassert",
        "halt", "panic", "bug", "_terminate",
        "cexit", "DoExit", "FatalExit",
        "ExitThread", "exit_thread",
        "raise", "StackOverflow",
        "__cxa_throw", "terminate", "unexpected",
        "__cxa_call_unexpected",
        "Exit", "exit"
    };
}

// Ghidra's data/ElfFunctionsThatDoNotReturn. Leading underscores are stripped
// before the comparison. exec*() and raise() of the list above do return.
static const std::unordered_set<std::string> kElfNoReturnNames = {
    "exit", "cexit", "c_exit", "abort", "reboot", "longjmp", "longjmp_chk", "siglongjmp", "panic",
    "stack_chk_fail", "cxa_throw", "cxa_terminate", "cxa_call_unexpected", "cxa_bad_cast",
    "Unwind_Resume", "assert_fail", "assert_rtn", "fortify_fail", "ZSt9terminatev",
    "ZN10__cxxabiv111__terminateEPFvvE", "pthread_exit",
};

bool NoReturnFunctionAnalyzer::canAnalyze(Program* program) const {
    return true;
}

bool NoReturnFunctionAnalyzer::added(Program* program, const AddressSetView& set,
                                      TaskMonitor* monitor, MessageLog& log) {
    if (!program) return false;

    auto* symTable = program->getSymbolTable();
    auto* funcMgr = program->getFunctionManager();
    auto* listing = program->getListing();
    if (!symTable || !funcMgr || !listing) return false;

    if (monitor) {
        monitor->setMessage("Finding known non-returning functions");
    }

    // Loaders create functions without a symbol table entry: look at both.
    std::vector<std::pair<Address, std::string>> names;
    FunctionIterator functions = funcMgr->getFunctions(true);
    while (functions.hasNext())
        if (Function* func = functions.next()) names.emplace_back(func->getEntryPoint(), func->getName());
    SymbolIterator symIter = symTable->getAllProgramSymbols(true);
    while (symIter.hasNext())
        if (Symbol* sym = symIter.next()) names.emplace_back(sym->getAddress(), sym->getName());

    const auto& known = program->getExecutableFormat() == "ELF" ? kElfNoReturnNames : functionNames_;
    for (auto& entry : names) {
        if (monitor && monitor->isCancelled()) break;
        const Address& addr = entry.first;
        std::string name = entry.second;
        if (name.empty() || !set.contains(addr)) continue;

        size_t startIndex = 0;
        while (startIndex < name.size() && name[startIndex] == '_') {
            ++startIndex;
        }
        if (startIndex > 0) {
            name = name.substr(startIndex);
        }
        if (name.empty()) continue;

        if (known.find(name) != known.end()) {
            markNoReturn(program, addr, name, log);
            continue;
        }

        for (const auto& pattern : wildcardFunctionNames_) {
            if (name.find(pattern) == 0) {
                markNoReturn(program, addr, name, log);
                break;
            }
        }
    }

    return true;
}

void NoReturnFunctionAnalyzer::markNoReturn(Program* program, const Address& addr, const std::string& name,
                                             MessageLog& log) {
    // An imported name can sit on a data slot (GOT), which is no function.
    MemoryBlock* block = program->getMemory()->getBlock(addr);
    if (!block || !block->isExecute()) return;

    auto* funcMgr = program->getFunctionManager();
    Function* func = funcMgr->getFunctionAt(addr);
    if (!func) {
        func = funcMgr->createFunction("", addr, AddressSet(addr, addr), SourceType::ANALYSIS);
    }
    if (!func) {
        log.append("Failed to create function for " + name + " at " + addr.toString());
        return;
    }

    func->setHasNoReturn(true);

    if (createBookmarksEnabled_) {
        program->getBookmarkManager()->setBookmark(
            addr, "Analysis", "Non-Returning Function Identified");
    }
}

void NoReturnFunctionAnalyzer::registerOptions(Options& options, Program* program) {
    options.registerBool("Create Analysis Bookmarks", createBookmarksEnabled_,
                         "Create a bookmark for each function marked as non-returning.");
}

void NoReturnFunctionAnalyzer::optionsChanged(Options& options, Program* program) {
    if (options.hasOption("Create Analysis Bookmarks"))
        createBookmarksEnabled_ = options.getBool("Create Analysis Bookmarks");
}

} // namespace ghidra
