#include <ghidra/FunctionBodyFinalizer.h>
#include <ghidra/Program.h>
#include <ghidra/ProgramDB.h>
#include <ghidra/Listing.h>
#include <ghidra/Instruction.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionIterator.h>
#include <ghidra/AddressSet.h>
#include <ghidra/AddressSetView.h>
#include <ghidra/AddressFactory.h>
#include <ghidra/TaskMonitor.h>
#include <ghidra/MessageLog.h>
#include <ghidra/SourceType.h>
#include <ghidra/Msg.h>
#include <ghidra/Memory.h>
#include <ghidra/MemoryBlock.h>
#include <ghidra/ReferenceManager.h>
#include <ghidra/Reference.h>
#include <ghidra/RefType.h>

#include <string>
#include <vector>
#include <algorithm>
#include <iterator>
#include <map>
#include <memory>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <cstdint>

namespace ghidra {

// Maximum body extension past the entry when the next function entry is far
// away. 512 truncated large real functions (large_x86_64.elf: ~46 functions
// stalled at ~120 decoded instructions each although the sweep had decoded
// everything — the listing exporter only emits body-covered instructions).
// 8192 covers the largest observed bodies (~4.3KB); the next-entry clamp
// still prevents crossing known boundaries, and extension only follows
// actually-decoded instructions.
static constexpr uint64_t kBodyFinalizerMaxScan = 8192;

FunctionBodyFinalizer::FunctionBodyFinalizer()
    : AbstractAnalyzer(
          "Function Body Finalizer",
          "Extends function bodies to cover all decoded instructions between "
          "the function entry and the next function boundary.",
          AnalyzerType::FUNCTION_ANALYZER) {
    setDefaultEnablement(true);
    setSupportsOneTimeAnalysis(true);
    setPriority(AnalysisPriority::FUNCTION_ANALYSIS.after());
}

bool FunctionBodyFinalizer::canAnalyze(Program* program) const {
    return program != nullptr;
}

// A conditional branch never leaves its function. If an analysis-created
// function entry is targeted by a conditional branch from inside another
// function, it is an interior basic block that the byte-pattern pass carved
// out before the function bodies existed. large_x86_64.elf: `jz 0x4004c0`
// from 0x4004a7 made the shared `xor eax,eax; ret` epilogue its own function,
// splitting memcmp at 0x400490. Ghidra keeps 0x4004c0 inside 0x400490.
//
// Drop such entries before body expansion for two reasons:
//  - the source function can then absorb the block, matching Ghidra's body;
//  - decompiler entry registers stay tied to the real function instead of
//    degrading to unaff_RDI/unaff_RSI.
// Never drop a symbol the user created or a function that is also a call
// target. Unconditional jump targets are left alone: those are tail calls.
// The same holds for an entry the code before it runs into: jumps back to it from further
// on are the loop or the common end of that code, not tail calls.
static bool runsInto(Listing* listing, const Address& entry) {
    const Instruction* before = listing ? listing->getInstructionContaining(entry.add(-1)) : nullptr;
    if (!before || !(before->getAddress().add(before->getLength()) == entry)) return false;
    const FlowType* flow = before->getFlowType();
    // Padding separates functions, except behind a call that does not return; but then the
    // next one is aligned.
    if (!flow || !flow->hasFallthrough() || (flow->isCall() && entry.getOffset() % 16 == 0)) return false;
    const std::string& name = before->getMnemonicString();
    return name.find("nop") == std::string::npos && name != "int3" && name.compare(0, 4, "xchg") != 0;
}

static int removeConditionalBranchTargetFunctions(Program* program, MessageLog& log) {
    FunctionManager* funcMgr = program->getFunctionManager();
    ReferenceManager* refMgr = program->getReferenceManager();
    if (!funcMgr || !refMgr) return 0;

    std::vector<uint64_t> entries;
    {
        FunctionIterator fit = funcMgr->getFunctions(true);
        while (fit.hasNext()) {
            Function* f = fit.next();
            if (!f) continue;
            entries.push_back(static_cast<uint64_t>(f->getEntryPoint().getOffset()));
        }
        std::sort(entries.begin(), entries.end());
    }
    if (entries.empty()) return 0;

    std::vector<Address> doomed;
    FunctionIterator fit = funcMgr->getFunctions(true);
    while (fit.hasNext()) {
        Function* func = fit.next();
        if (!func || func->isExternal()) continue;
        if (isUserDefined(func->getSource())) continue;

        // Only synthetic entries are eligible. A named image function (entry,
        // _start, an exported symbol) is authoritative even in odd shared-code
        // cases.
        const std::string& name = func->getName();
        if (name.rfind("func_0x", 0) != 0) continue;

        Address entryAddr = func->getEntryPoint();
        uint64_t entry = static_cast<uint64_t>(entryAddr.getOffset());
        const bool reached = runsInto(program->getListing(), entryAddr);
        bool interiorBranch = false;
        bool directCall = false, jumpedTo = false;
        bool externalJump = false;

        for (Reference* ref : refMgr->getReferencesTo(entryAddr)) {
            if (!ref) continue;
            const RefType* rt = ref->getReferenceType();
            if (!rt || !rt->isFlow()) continue;
            if (rt->isCall()) {
                directCall = true;
                continue;
            }

            jumpedTo = true;

            uint64_t from = static_cast<uint64_t>(ref->getFromAddress().getOffset());
            auto it = std::upper_bound(entries.begin(), entries.end(), from);
            if (it == entries.begin()) continue;
            --it;
            if (*it == entry) continue; // source is this same entry interval

            if (rt->isConditional()) {
                interiorBranch = true;
            } else if (rt->isJump()) {
                // Another function tail-jumps here: FunctionStartAnalyzer has
                // already decided this is a real cross-function entry.
                externalJump = true;
            }
        }

        if (!directCall && ((reached && jumpedTo) || (interiorBranch && !externalJump))) {
            doomed.push_back(entryAddr);
        }
    }

    int removed = 0;
    for (const Address& entry : doomed) {
        if (funcMgr->removeFunction(entry)) ++removed;
    }
    if (removed > 0) {
        log.append("Function Body Finalizer",
                   "Removed " + std::to_string(removed) +
                   " conditional-branch target function(s)");
    }
    return removed;
}

// The instructions the flow from the entry reaches, as Ghidra's
// CreateFunctionCmd.getFunctionBody() collects them: jumps are followed unless
// they enter another function, calls are not, and nothing follows a call that
// does not return. Padding stays out, a .cold part is included. Empty when an
// indirect jump without known targets leaves the extent open.
static AddressSet followFlow(Program* program, Function* func) {
    Listing* listing = program->getListing();
    FunctionManager* funcMgr = program->getFunctionManager();
    ReferenceManager* refMgr = program->getReferenceManager();
    AddressSet body;
    std::vector<Address> pending{func->getEntryPoint()};
    std::unordered_set<uint64_t> seen;
    while (!pending.empty()) {
        Address at = pending.back();
        pending.pop_back();
        while (seen.insert(static_cast<uint64_t>(at.getOffset())).second) {
            Instruction* instr = listing->getInstructionAt(at);
            if (!instr) break;
            Address next = at.add(instr->getLength());
            body.addRange(at, next.add(-1));
            FlowType* flow = instr->getFlowType();
            if (!flow || instr->getFlowOverride() == FlowOverride::CALL_RETURN) break;
            bool known = false, returns = true;
            if (flow->isCall() || flow->isJump()) {
                for (Reference* ref : refMgr->getFlowReferencesFrom(at)) {
                    Address target = ref->getToAddress();
                    Function* other = funcMgr->getFunctionAt(target);
                    known = true;
                    if (flow->isCall()) {
                        if (other && other->hasNoReturn()) returns = false;
                    } else if (!other || other == func) {
                        pending.push_back(target);
                    }
                }
            }
            if (flow->isJump() && flow->isComputed() && !known) return AddressSet();
            if (!flow->hasFallthrough() || !returns) break;
            if (funcMgr->getFunctionAt(next)) break;
            at = next;
        }
    }
    return body;
}

// Every address belongs to one function, as Ghidra's CreateFunctionCmd.subtractBodyFromExisting
// leaves it: of the functions whose flow reaches an address, it belongs to the one whose entry
// is the closest in front of it, and if all of them begin behind it, to the first by entry.
// Flow bodies follow jumps into the middle of another function's flow (a landing pad that
// jumps into a shared tail), which would otherwise give the later function bytes in front of
// its entry. Returns how many bodies lost addresses.
static int separateBodies(const std::vector<Function*>& functions) {
    struct Bounds {
        std::vector<uint64_t> begin, end;  // entries whose body begins, or has ended, at an address
    };
    std::map<uint64_t, Bounds> bounds;
    std::map<uint64_t, Function*> byEntry;
    for (Function* func : functions) {
        if (func->isExternal() || func->getBody().isEmpty()) continue;
        const uint64_t entry = static_cast<uint64_t>(func->getEntryPoint().getOffset());
        byEntry[entry] = func;
        bounds[entry];  // an entry is a boundary even where this body began in front of it
        std::unique_ptr<AddressRangeIterator> ranges(func->getBody().getAddressRanges());
        while (ranges->hasNext()) {
            const AddressRange& range = ranges->next();
            bounds[static_cast<uint64_t>(range.getMinAddress().getOffset())].begin.push_back(entry);
            const uint64_t next = static_cast<uint64_t>(range.getMaxAddress().getOffset()) + 1;
            if (next) bounds[next].end.push_back(entry);  // 0: the body ends with the address space
        }
    }

    std::map<uint64_t, AddressSet> bodies;
    std::set<uint64_t> reaching, loses;  // functions that reach the address; those that lose bytes
    for (auto it = bounds.begin(); it != bounds.end(); ++it) {
        for (uint64_t entry : it->second.end) reaching.erase(entry);
        for (uint64_t entry : it->second.begin) reaching.insert(entry);
        if (reaching.empty()) continue;
        const auto behind = reaching.upper_bound(it->first);
        const uint64_t owner = behind == reaching.begin() ? *behind : *std::prev(behind);
        for (uint64_t entry : reaching)
            if (entry != owner) loses.insert(entry);
        const auto next = std::next(it);
        const uint64_t last = next == bounds.end() ? UINT64_MAX : next->first - 1;
        AddressSpace* space = byEntry[owner]->getEntryPoint().getAddressSpace();
        bodies[owner].addRange(Address(space, static_cast<int64_t>(it->first)),
                               Address(space, static_cast<int64_t>(last)));
    }
    for (uint64_t entry : loses) byEntry[entry]->setBody(bodies[entry]);
    return static_cast<int>(loses.size());
}

bool FunctionBodyFinalizer::added(Program* program, const AddressSetView& set,
                                  TaskMonitor* monitor, MessageLog& log)
{
    if (!program) return false;

    FunctionManager* funcMgr = program->getFunctionManager();
    Listing* listing = program->getListing();
    AddressFactory* af = program->getAddressFactory();
    if (!funcMgr || !listing || !af) return false;

    if (monitor) monitor->setMessage(getName() + ": Starting");

    // Merge interior branch targets into their containing functions before
    // computing final bodies.
    removeConditionalBranchTargetFunctions(program, log);

    // 1. Collect all functions and their entry points.
    std::vector<Function*> allFuncs;
    {
        FunctionIterator fit = funcMgr->getFunctions(true);
        while (fit.hasNext()) {
            Function* f = fit.next();
            if (f) allFuncs.push_back(f);
        }
    }

    if (allFuncs.empty()) {
        if (monitor) monitor->setMessage(getName() + ": No functions found");
        return true;
    }

    std::vector<uint64_t> funcEntries;
    std::unordered_map<uint64_t, Function*> entryToFunc;
    for (Function* f : allFuncs) {
        uint64_t ep = static_cast<uint64_t>(f->getEntryPoint().getOffset());
        funcEntries.push_back(ep);
        entryToFunc[ep] = f;
    }
    std::sort(funcEntries.begin(), funcEntries.end());

    // 2. Single pass over all decoded instructions: attribute each to the
    //     nearest preceding function entry, then record the extent.
    //     This is O(N log M) — N instructions, M function entries.
    std::unordered_map<uint64_t, uint64_t> funcMaxAddr;  // entry → last covered addr
    Memory* memory = program->getMemory();

    std::vector<Instruction*> allInsts = listing->getAllInstructions();
    for (Instruction* inst : allInsts) {
        if (!inst) continue;
        uint64_t addr = static_cast<uint64_t>(inst->getAddress().getOffset());
        uint64_t addrEnd = addr + inst->getLength() - 1;

        // Skip instructions in non-executable memory blocks
        // (e.g. import thunks decoded data in .idata as garbage instructions)
        Address instAddr = inst->getAddress();
        MemoryBlock* block = memory ? memory->getBlock(instAddr) : nullptr;
        if (block && !block->isExecute()) continue;

        // Nearest function entry ≤ addr
        auto it = std::upper_bound(funcEntries.begin(), funcEntries.end(), addr);
        if (it == funcEntries.begin()) continue;
        --it;
        uint64_t entry = *it;

        // Clamp to the next function boundary or max scan distance
        auto nextIt = std::upper_bound(funcEntries.begin(), funcEntries.end(), entry);
        uint64_t maxBound = entry + kBodyFinalizerMaxScan;
        if (nextIt != funcEntries.end()) {
            uint64_t nextEntry = *nextIt;
            if (nextEntry > entry && nextEntry - 1 < maxBound)
                maxBound = nextEntry - 1;
        }

        if (addrEnd > maxBound)
            addrEnd = maxBound;

        auto& stored = funcMaxAddr[entry];
        if (addrEnd > stored)
            stored = addrEnd;
    }

    // 3. Give each function the body its flow reaches; where that is not known,
    //     expand a body that is smaller than its instruction range.
    const bool isMips = program->getLanguageID().getIdAsString().find("MIPS") != std::string::npos;
    int followed = 0;
    int extended = 0;
    int skipped = 0;
    int noInstr = 0;

    for (Function* func : allFuncs) {
        if (monitor && monitor->isCancelled()) break;

        uint64_t entry = static_cast<uint64_t>(func->getEntryPoint().getOffset());

        if (!isMips) {  // its delay slots follow the branch, which followFlow() ends at
            AddressSet reached = followFlow(program, func);
            if (!reached.isEmpty()) {
                func->setBody(reached);
                followed++;
                continue;
            }
        }

        const AddressSet& body = func->getBody();
        uint64_t bodyStart = body.getMinAddress().isValid()
                                 ? static_cast<uint64_t>(body.getMinAddress().getOffset())
                                 : entry;
        uint64_t bodyEnd = body.getMaxAddress().isValid()
                               ? static_cast<uint64_t>(body.getMaxAddress().getOffset())
                               : entry;
        uint64_t bodySize = (bodyEnd >= bodyStart) ? (bodyEnd - bodyStart + 1) : 0;

        auto maxIt = funcMaxAddr.find(entry);
        if (maxIt == funcMaxAddr.end()) {
            if (bodySize <= 2)
                noInstr++;
            continue;
        }

        uint64_t realEnd = maxIt->second;
        if (realEnd <= entry) continue;

        uint64_t newSize = realEnd - entry + 1;
        if (newSize <= bodySize) {
            skipped++;
            continue;
        }

        // Expand the body
        Address entryAddr = af->oldGetAddressFromLong(entry);
        AddressSet newBody(entryAddr, af->oldGetAddressFromLong(realEnd));

        // In place: a function made anew would lose the signature, the no-return
        // flag and everything else earlier analyzers stored in it.
        func->setBody(newBody);
        extended++;
    }

    const int separated = separateBodies(allFuncs);

    Msg::info(getName(), "Complete: followed=" + std::to_string(followed) +
              " extended=" + std::to_string(extended) +
              " skipped=" + std::to_string(skipped) +
              " noInstr=" + std::to_string(noInstr) +
              " separated=" + std::to_string(separated));
    if (monitor) monitor->setMessage(getName() + ": Done (" + std::to_string(extended) + " extended)");
    return true;
}

} // namespace ghidra