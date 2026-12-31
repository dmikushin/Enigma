#include <ghidra/SharedReturnAnalyzer.h>
#include <ghidra/Program.h>
#include <ghidra/Listing.h>
#include <ghidra/Instruction.h>
#include <ghidra/ReferenceManager.h>
#include <ghidra/Reference.h>
#include <ghidra/AddressIterator.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/FunctionIterator.h>
#include <ghidra/Function.h>
#include <ghidra/AddressSet.h>
#include <ghidra/Memory.h>
#include <ghidra/MemoryBlock.h>
#include <ghidra/RefType.h>
#include <ghidra/FlowOverride.h>
#include <ghidra/SourceType.h>
#include <ghidra/Options.h>
#include <ghidra/TaskMonitor.h>
#include <ghidra/MessageLog.h>

#include <algorithm>
#include <stdexcept>
#include <vector>

namespace ghidra {

namespace {

// SharedReturnAnalysisCmd.checkIfCouldHaveFallThruTo: an entry without an instruction yet,
// reached by fallthrough, or a single terminal instruction, may still become part of a body.
bool couldHaveFallThruTo(Program* program, const Address& location) {
    Listing* listing = program->getListing();
    Instruction* instr = listing ? listing->getInstructionAt(location) : nullptr;
    if (!instr) return true;
    Address fallFrom = instr->getFallFrom();
    if (fallFrom.isValid()) {
        Instruction* fallInstr = listing->getInstructionContaining(fallFrom);
        if (fallInstr && fallInstr->getFallThrough() == location) return true;
    }
    FlowType* flow = instr->getFlowType();
    if (flow && flow->getValue() == RefType::__TERMINATOR) return true;
    return false;
}

// SharedReturnAnalysisCmd.getSingleFlowReferenceFrom: the only flow reference of the instruction.
Reference* singleFlowReference(ReferenceManager* refMgr, Instruction* instr) {
    Reference* flow = nullptr;
    int count = 0;
    for (Reference* ref : refMgr->getReferencesFrom(instr->getAddress())) {
        if (!ref || !ref->isMemoryReference()) continue;
        const RefType* type = ref->getReferenceType();
        if (!type || !type->isFlow()) continue;
        if (++count > 1) return nullptr;
        flow = ref;
    }
    return flow;
}

// SharedReturnAnalysisCmd.processFunctionJumpReferences: an unconditional jump to a function
// entry from another function is a tail call; its flow becomes CALL_RETURN.
void setCallReturnForJumpsTo(Program* program, const Address& entry, bool considerConditional) {
    Listing* listing = program->getListing();
    ReferenceManager* refMgr = program->getReferenceManager();
    FunctionManager* funcMgr = program->getFunctionManager();
    if (!listing || !refMgr || !funcMgr) return;
    const std::vector<Reference*> refs = refMgr->getReferencesTo(entry);
    for (Reference* ref : refs) {
        if (!ref) continue;
        const RefType* refType = ref->getReferenceType();
        if (!refType || !refType->isJump()) continue;
        if (refType->isConditional() && !considerConditional) continue;
        Address fromAddr = ref->getFromAddress();
        Instruction* instr = listing->getInstructionAt(fromAddr);
        if (!instr) continue;
        Reference* check = singleFlowReference(refMgr, instr);
        if (!check || !(check->getToAddress() == ref->getToAddress())) continue;
        if (funcMgr->getFunctionAt(fromAddr)) continue; // a thunk at its own entry
        Function* containing = funcMgr->getFunctionContaining(fromAddr);
        if (containing && containing->getEntryPoint() == entry) continue; // internal jump to top
        if (instr->getFlowOverride() != FlowOverride::NONE) continue;
        instr->setFlowOverride(FlowOverride::CALL_RETURN);
    }
}

} // namespace

SharedReturnAnalyzer::SharedReturnAnalyzer()
    : AbstractAnalyzer("Shared Return Calls",
                       "Converts branches to calls, followed by an immediate return, "
                       "when the destination is a function.",
                       AnalyzerType::FUNCTION_ANALYZER) {
    setPriority(AnalysisPriority::CODE_ANALYSIS.before().before());
    setSupportsOneTimeAnalysis();
}

SharedReturnAnalyzer::SharedReturnAnalyzer(const std::string& name, const std::string& description, AnalyzerType type)
    : AbstractAnalyzer(name, description, type) {
    setPriority(AnalysisPriority::CODE_ANALYSIS.before().before());
    setSupportsOneTimeAnalysis(true);
}

bool SharedReturnAnalyzer::added(Program* program, const AddressSetView& set,
                                  TaskMonitor* monitor, MessageLog& log) {
    if (!program) return false;

    auto* listing = program->getListing();
    auto* refMgr = program->getReferenceManager();
    auto* funcMgr = program->getFunctionManager();
    if (!listing || !refMgr || !funcMgr) return false;

    FunctionIterator funcIter = funcMgr->getFunctions(set);
    if (monitor) {
        monitor->initialize(static_cast<int4>(funcIter.remaining()));
    }

    int count = 0;
    while (funcIter.hasNext()) {
        if (monitor && monitor->isCancelled()) break;
        if (monitor) monitor->setProgress(++count);

        Function* func = funcIter.next();
        if (!func) continue;

        Address entry = func->getEntryPoint();
        auto refsTo = refMgr->getReferencesTo(entry);

        for (auto* ref : refsTo) {
            if (!ref) continue;
            const RefType* refType = ref->getReferenceType();
            if (!refType) continue;

            if (!refType->isJump()) continue;
            if (refType->isCall()) continue;
            if (!considerConditionalBranches_ && refType->isConditional()) continue;

            Address fromAddr = ref->getFromAddress();
            Instruction* instr = listing->getInstructionAt(fromAddr);
            if (!instr) continue;

            Address fallThru = instr->getFallThrough();
            if (!fallThru.isValid()) continue;

            if (assumeContiguousFunctions_) {
                Function* containingFunc = funcMgr->getFunctionContaining(fallThru);
                if (containingFunc && containingFunc->getEntryPoint() == fallThru) {
                    instr->setFlowOverride(FlowOverride::CALL_RETURN);
                }
            } else {
                Function* targetFunc = funcMgr->getFunctionContaining(fallThru);
                if (targetFunc && targetFunc != funcMgr->getFunctionContaining(fromAddr)) {
                    instr->setFlowOverride(FlowOverride::CALL_RETURN);
                }
            }
        }
    }

    // SharedReturnAnalysisCmd with Assume Contiguous Functions Only: an unconditional jump
    // that crosses a function entry starts a function of its own at the destination. Such a
    // target is often a cold trap block in another section (vcsnew-566c9a0: the tail jump
    // at 0x566d215 to 0x680b760, past the function at 0x56aab00); without the entry, the
    // body of the jumping function absorbs the block and the decompiler reads its ud2.
    if (assumeContiguousFunctions_) {
        std::vector<Function*> functions;
        for (FunctionIterator it = funcMgr->getFunctions(true); it.hasNext();) {
            Function* f = it.next();
            if (f && !f->isExternal() && f->getEntryPoint().isValid()) functions.push_back(f);
        }
        const auto byEntry = [](const Function* a, const Function* b) {
            return a->getEntryPoint() < b->getEntryPoint();
        };
        std::sort(functions.begin(), functions.end(), byEntry);
        const auto nextFunction = [&functions](const Address& addr) -> Function* {
            auto it = std::upper_bound(functions.begin(), functions.end(), addr,
                [](const Address& a, const Function* f) { return a < f->getEntryPoint(); });
            if (it == functions.end() || (*it)->getEntryPoint().getAddressSpace() != addr.getAddressSpace())
                return nullptr;
            return *it;
        };
        const auto previousFunction = [&functions](const Address& addr) -> Function* {
            auto it = std::lower_bound(functions.begin(), functions.end(), addr,
                [](const Function* f, const Address& a) { return f->getEntryPoint() < a; });
            if (it == functions.begin()) return nullptr;
            --it;
            if ((*it)->getEntryPoint().getAddressSpace() != addr.getAddressSpace()) return nullptr;
            return *it;
        };
        const auto createAt = [&](const Address& entry) {
            if (!entry.isValid()) return;
            // An existing entry is converted by the first loop and SharedReturnJumpAnalyzer.
            if (funcMgr->getFunctionAt(entry)) return;
            // A jump into the start of a separate code block is a .cold part that
            // FunctionBodyFinalizer deliberately keeps in the function body (cleanup
            // paths are inlined there, and Enigma's text is better for it). An interior
            // target is a trap stub the body would otherwise absorb and decompile as
            // an invented indirect call (vcsnew-566c9a0: 0x680b760 inside .s680b732).
            MemoryBlock* block = program->getMemory() ? program->getMemory()->getBlock(entry) : nullptr;
            if (!block || block->getStart() == entry) return;
            if (couldHaveFallThruTo(program, entry)) return;
            try {
                Function* created = funcMgr->createFunction("", entry, AddressSet(entry, entry),
                                                            SourceType::ANALYSIS);
                if (created) {
                    functions.insert(std::lower_bound(functions.begin(), functions.end(), created, byEntry),
                                     created);
                    setCallReturnForJumpsTo(program, entry, considerConditionalBranches_);
                }
            } catch (const std::exception&) {
                // An entry that lies inside another function body is left as it is.
            }
        };

        auto iter = refMgr->getReferenceSourceIterator(set, true);
        while (iter && iter->hasNext()) {
            if (monitor && monitor->isCancelled()) break;
            Address srcAddr = iter->next();
            const RefType* flow = nullptr;
            Address destAddr;
            bool multiple = false;
            for (Reference* ref : refMgr->getReferencesFrom(srcAddr)) {
                if (!ref) continue;
                const RefType* type = ref->getReferenceType();
                if (!type || !type->isFlow()) continue;
                if (flow) { multiple = true; break; }
                flow = type;
                destAddr = ref->getToAddress();
            }
            if (multiple || !flow || !flow->isJump() || !flow->isUnConditional()) continue;
            if (!destAddr.isValid() || srcAddr.getAddressSpace() != destAddr.getAddressSpace()) continue;
            if (srcAddr < destAddr) {
                Function* after = nextFunction(srcAddr);
                if (!after) continue;
                if (!(destAddr < after->getEntryPoint())) createAt(destAddr);
            } else if (destAddr < srcAddr) {
                Function* before = previousFunction(srcAddr);
                if (!before) continue;
                if (destAddr < before->getEntryPoint()) createAt(destAddr);
            }
        }
    }

    return true;
}

bool SharedReturnAnalyzer::getDefaultEnablement(Program* program) const {
    return true;
}

void SharedReturnAnalyzer::registerOptions(Options& options, Program* program) {
    options.registerBool("Assume Contiguous Functions Only", assumeContiguousFunctions_,
                         "Assume all function bodies are contiguous.");
    options.registerBool("Allow Conditional Jumps", considerConditionalBranches_,
                         "Allow conditional jumps to be considered for shared return.");
}

void SharedReturnAnalyzer::optionsChanged(Options& options, Program* program) {
    if (options.hasOption("Assume Contiguous Functions Only"))
        assumeContiguousFunctions_ = options.getBool("Assume Contiguous Functions Only");
    if (options.hasOption("Allow Conditional Jumps"))
        considerConditionalBranches_ = options.getBool("Allow Conditional Jumps");
}

} // namespace ghidra
