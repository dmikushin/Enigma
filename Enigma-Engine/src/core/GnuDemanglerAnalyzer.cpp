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
#include <ghidra/Namespace.h>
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

    // Ghidra's Demangler GNU renames every demangled function to the last component of the
    // demangled path and puts it in the namespaces in front (DemangledFunction.applyDemangledName);
    // Enigma kept the mangled name in code functions, which is the name of its model record
    // (`name:mangled-in-enigma`). The imported records were renamed first (d3c5bbbf); defined C++
    // functions get the same simple name and their namespace chain here. This runs before the
    // symbol alias pass below, which the windows stop with an exception when a full demangled name
    // contains spaces (a pre-existing defect of that alias pass: a full demangled signature is not
    // a symbol name).
    FunctionManager* funcMgr = program->getFunctionManager();
    int renamed = 0;
    if (funcMgr) {
        Namespace* global = symTable->getGlobalNamespace();
        FunctionIterator funcs = funcMgr->getFunctions(true);
        while (funcs.hasNext()) {
            if (monitor && monitor->isCancelled()) break;
            Function* func = funcs.next();
            if (!func) continue;
            const std::string mangled = func->getName();
            if (mangled.size() < 3 || mangled[0] != '_' || mangled[1] != 'Z') continue;
            const std::vector<std::string> path = demangledPath(mangled);
            if (path.empty() || path.back().empty() || path.back() == mangled) continue;
            func->setMangledName(mangled);
            func->setName(path.back());
            // The imported records keep the library namespace of their external location; a
            // defined function lives in the namespace chain that precedes its name (the global
            // namespace for a name with no scope, which tells later analyzers that it was
            // demangled).
            if (!func->isExternal() && !func->isThunk() && global) {
                Namespace* scope = global;
                bool known = true;
                for (size_t i = 0; i + 1 < path.size(); ++i) {
                    Namespace* child = symTable->getNamespace(path[i], scope);
                    if (!child) {
                        try {
                            child = symTable->createNameSpace(scope, path[i], SourceType::ANALYSIS);
                        } catch (const std::exception&) {
                            child = nullptr;
                        }
                    }
                    if (!child) { known = false; break; }
                    scope = child;
                }
                if (known) func->setParentNamespace(scope);
            }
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