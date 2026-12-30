#include <ghidra/DecompilerSwitchAnalyzer.h>
#include <ghidra/DecompInterface.h>
#include <ghidra/DisassemblyAnalyzer.h>
#include <ghidra/ProgramDB.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionIterator.h>
#include <ghidra/Instruction.h>
#include <ghidra/Listing.h>
#include <ghidra/SourceType.h>
#include <ghidra/ReferenceManager.h>
#include <ghidra/RefType.h>
#include <ghidra/AddressSet.h>
#include <ghidra/Msg.h>
#include <algorithm>
#include <set>
#include <string>
#include <vector>
#include <utility>
#include <sstream>
#include <iomanip>
#include <ghidra/Namespace.h>
#include <ghidra/SymbolTable.h>

namespace ghidra {

static Function* lastFunctionBefore(FunctionManager* functions, const Address& address) {
    Function* last = nullptr;
    FunctionIterator it = functions->getFunctions(true);
    while (it.hasNext()) {
        Function* function = it.next();
        if (function && !function->isExternal() && function->getEntryPoint() <= address &&
            (!last || last->getEntryPoint() < function->getEntryPoint()))
            last = function;
    }
    return last;
}

DecompilerSwitchAnalyzer::DecompilerSwitchAnalyzer()
    : AbstractAnalyzer("Decompiler Switch Analysis",
                       "Uses the decompiler to resolve indirect jumps and jump tables.",
                       AnalyzerType::INSTRUCTION_ANALYZER) {
    // The code behind a jump table exists only after this pass, so it comes
    // before the analyzers that read instructions.
    setPriority(AnalysisPriority::DISASSEMBLY);
    setDefaultEnablement(true);
    setSupportsOneTimeAnalysis(true);
}

bool DecompilerSwitchAnalyzer::canAnalyze(Program* program) const {
    return program != nullptr;
}

// Names for the cases, as Ghidra's DecompilerSwitchAnalysisCmd.labelSwitch() gives them:
// caseD_VALUE in the namespace switchD_ADDRESS. The first name at an address is the one shown.
static void labelSwitch(SymbolTable* symbols, const Address& jump, const DecompiledSwitch& table) {
    if (!symbols) return;
    std::ostringstream name;
    name << "switchD_" << std::hex << std::setw(8) << std::setfill('0') << table.address;
    if (symbols->getNamespace(name.str(), nullptr)) return;
    Namespace* space = symbols->createNameSpace(nullptr, name.str(), SourceType::ANALYSIS);
    std::set<std::pair<uint64_t, std::string>> made;
    for (size_t i = 0; i < table.targets.size(); ++i) {
        std::ostringstream label;
        if (i == table.values.size()) label << "default";
        else label << "caseD_" << std::hex << (i < table.values.size() ? table.values[i] : static_cast<uint32_t>(i));
        if (made.emplace(table.targets[i], label.str()).second)
            symbols->createLabel(Address(jump.getAddressSpace(), static_cast<int64_t>(table.targets[i])), label.str(), space,
                                 SourceType::ANALYSIS);
    }
}

bool DecompilerSwitchAnalyzer::added(Program* program, const AddressSetView& set, TaskMonitor* monitor, MessageLog& log) {
    if (!program) return false;
    FunctionManager* funcMgr = program->getFunctionManager();
    ReferenceManager* refMgr = program->getReferenceManager();
    Listing* listing = program->getListing();
    if (!funcMgr || !refMgr || !listing) return false;

    // Code behind one table can hold the next switch: repeat while new ones appear.
    std::set<Address> seen;
    int tables = 0;
    for (int round = 0; round < 8; ++round) {
        std::set<Address> entries;
        for (Instruction* instr : listing->getInstructions(set)) {
            FlowType* flow = instr ? instr->getFlowType() : nullptr;
            if (!flow || !flow->isJump() || !flow->isComputed() || !seen.insert(instr->getAddress()).second)
                continue;
            // Bodies are not final yet: that of a symbol without a size is only its entry.
            Function* func = funcMgr->getFunctionContaining(instr->getAddress());
            if (!func) func = lastFunctionBefore(funcMgr, instr->getAddress());
            if (func) entries.insert(func->getEntryPoint());
        }
        if (entries.empty()) break;

        DecompInterface decompiler;
        if (!decompiler.openProgram(program, false)) {
            log.append(getName(), "DecompInterface did not open the program");
            return false;
        }
        std::vector<uint64_t> targets;
        for (const Address& entry : entries) {
            if (monitor && monitor->isCancelled()) return true;
            for (const auto& table : decompiler.decompileFunction(entry, monitor).jumpTables) {
                Address from(entry.getAddressSpace(), static_cast<int64_t>(table.address));
                std::set<uint64_t> cases(table.targets.begin(), table.targets.end());
                labelSwitch(program->getSymbolTable(), from, table);
                for (uint64_t to : cases)
                    refMgr->addMemoryReference(from, Address(entry.getAddressSpace(), static_cast<int64_t>(to)),
                                               &RefTypes::COMPUTED_JUMP, SourceType::ANALYSIS, -1);
                targets.insert(targets.end(), cases.begin(), cases.end());
                ++tables;
            }
        }
        if (targets.empty()) break;
        DisassemblyAnalyzer disassembly;
        disassembly.follow(std::move(targets));
        disassembly.added(program, set, monitor, log);
    }

    Msg::info(getName(), "recovered " + std::to_string(tables) + " jump tables");
    return true;
}

} // namespace ghidra
