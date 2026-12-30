#include <ghidra/GnuDemanglerAnalyzer.h>
#include <ghidra/Program.h>
#include <ghidra/DemangledName.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionIterator.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/SymbolTable.h>
#include <ghidra/Symbol.h>
#include <ghidra/SymbolIterator.h>
#include <ghidra/Address.h>
#include <ghidra/AddressFactory.h>
#include <ghidra/NamingService.h>
#include <ghidra/TaskMonitor.h>
#include <ghidra/MessageLog.h>
#include <ghidra/SourceType.h>
#include <ghidra/Msg.h>
#include <string>
#include <vector>
#include <cxxabi.h>
#include <cstdlib>

namespace ghidra {

GnuDemanglerAnalyzer::GnuDemanglerAnalyzer()
    : AbstractDemanglerAnalyzer("GNU C++ Demangler", "Demangles Itanium/GNU C++ symbols using __cxa_demangle.") {
}

bool GnuDemanglerAnalyzer::canAnalyze(Program* program) const {
    if (!program) return false;
    return true;
}

static std::string demangleGnu(const std::string& mangled) {
    if (mangled.size() < 3 || mangled[0] != '_' || mangled[1] != 'Z') {
        return "";
    }

    int status = -1;
    char* result = abi::__cxa_demangle(mangled.c_str(), nullptr, nullptr, &status);
    if (status == 0 && result) {
        std::string demangled(result);
        std::free(result);
        return demangled;
    }

    return "";
}

bool GnuDemanglerAnalyzer::added(Program* program, const AddressSetView& set, TaskMonitor* monitor, MessageLog& log) {
    if (!program) return false;
    if (monitor) monitor->setMessage("Demangling GNU C++ symbols using __cxa_demangle...");

    auto* symTable = program->getSymbolTable();
    if (!symTable) return false;

    // Ghidra's Demangler GNU renames the function itself to the last component of the demangled
    // path (its namespace is separate); Enigma kept the mangled name in the function, which is the
    // name of its model record: external NAME, the EXTERNAL-block function and the PLT stub all
    // read "_Z..." instead of Ghidra's simple name (466 external records paired by demangled name,
    // 412 PLT stubs on vcs1). This runs before the symbol alias pass below, which the windows stop
    // with an exception when a full demangled name contains spaces (a pre-existing defect of that
    // alias pass: a full demangled signature is not a symbol name).
    FunctionManager* funcMgr = program->getFunctionManager();
    int renamed = 0;
    if (funcMgr) {
        FunctionIterator funcs = funcMgr->getFunctions(true);
        while (funcs.hasNext()) {
            if (monitor && monitor->isCancelled()) break;
            Function* func = funcs.next();
            if (!func) continue;
            // Only the functions of imported records: the external function, its EXTERNAL-block
            // function and its PLT stub are thunks or external. Later analyzers of program functions
            // read the mangled name of a code function (Decompiler Call Convention, Demangled
            // Signatures), so a code function keeps its name.
            if (!func->isExternal() && !func->isThunk()) continue;
            const std::string mangled = func->getName();
            if (mangled.size() < 3 || mangled[0] != '_' || mangled[1] != 'Z') continue;
            const std::vector<std::string> path = demangledPath(mangled);
            if (path.empty() || path.back().empty() || path.back() == mangled) continue;
            func->setName(path.back());
            ++renamed;
        }
    }
    Msg::info(getName(), "Renamed " + std::to_string(renamed) + " functions to their Ghidra demangled name.");

    NamingService naming(program);
    auto it = symTable->getAllProgramSymbols(false);
    int count = 0;
    while (it.hasNext()) {
        Symbol* sym = it.next();
        if (monitor && monitor->isCancelled()) break;
        std::string name = sym->getName();
        if (name.size() >= 3 && name[0] == '_' && name[1] == 'Z') {
            std::string demangled = demangleGnu(name);
            if (!demangled.empty()) {
                naming.assignAlias(sym->getAddress().getOffset(), demangled, SourceType::ANALYSIS);
                ++count;
            }
        }
    }

    Msg::info(getName(), "Demangled " + std::to_string(count) + " GNU C++ symbols using __cxa_demangle.");
    return true;
}

} // namespace ghidra