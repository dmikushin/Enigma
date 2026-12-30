#include <ghidra/DecompInterface.h>
#include <ghidra/Memory.h>
#include <ghidra/AddressFactory.h>
#include <ghidra/AddressSpace.h>
#include <ghidra/SymbolTable.h>
#include <ghidra/Symbol.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionIterator.h>
#include <ghidra/LanguageID.h>
#include <ghidra/AddressSet.h>
#include <ghidra/AnalysisBridge.h>
#include <ghidra/DemangledName.h>
#include <ghidra/DemangledSignatureAnalyzer.h>
#include <ghidra/StackLocals.h>
#include <ghidra/Variable.h>
#include <ghidra/Instruction.h>
#include <ghidra/Listing.h>
#include <ghidra/PassedArguments.h>
#include <ghidra/ReferenceManager.h>
#include <ghidra/AutoAnalysisManager.h>
#include <ghidra/TaskMonitor.h>
#include <ghidra/LoadImageFill.h>
#include <ghidra/TrackedRegisterSeeder.h>
#include <ghidra/TypeDatabase.h>
#include <ghidra/ProgramDB.h>

#include <libdecomp.hh>
#include <sleigh_arch.hh>
#include <raw_arch.hh>
#include <loadimage.hh>
#include <printc.hh>
#include <funcdata.hh>
#include <fspec.hh>
#include <varmap.hh>
#include <globalcontext.hh>

#include <translate.hh>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <cctype>
#include <cstring>
#include <mutex>
#include <algorithm>
#include <cstdlib>
#include <iomanip>
#include <map>
#include <sstream>
#include <set>

namespace ghidra {

static std::mutex s_initMutex;
static bool s_libraryInitialized = false;

static std::mutex s_specificationMutex;
static std::string s_specificationDirectory;

void DecompInterface::setSpecificationDirectory(const std::string& directory) {
    std::lock_guard<std::mutex> lock(s_specificationMutex);
    s_specificationDirectory = directory;
}

std::string DecompInterface::specificationDirectory() {
    std::lock_guard<std::mutex> lock(s_specificationMutex);
    return s_specificationDirectory;
}

static std::string findSleighDir() {
    if (std::string directory = DecompInterface::specificationDirectory(); !directory.empty())
        return directory;
    if (const char* envPath = std::getenv("ENIGMA_SLEIGH_DIR")) {
        if (*envPath && std::filesystem::exists(envPath))
            return envPath;
    }
#ifndef ENIGMA_SLEIGH_DIR
#define ENIGMA_SLEIGH_DIR ""
#endif
    std::string compilePath = ENIGMA_SLEIGH_DIR;
    if (!compilePath.empty() && std::filesystem::exists(compilePath))
        return compilePath;
    auto cwd = std::filesystem::current_path() / "sleigh";
    if (std::filesystem::is_directory(cwd))
        return cwd.string();
    return {};
}

static bool hasLdefs(const std::filesystem::path& dir) {
    std::error_code ec;
    if (!std::filesystem::is_directory(dir, ec)) return false;
    for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
        if (!ec && entry.is_regular_file(ec) && entry.path().extension() == ".ldefs")
            return true;
    }
    return false;
}

static std::string registerSleighPaths() {
    std::string root = findSleighDir();
    if (root.empty()) return {};
    std::filesystem::path rootPath(root);
    if (hasLdefs(rootPath))
        ghidra_decompiler::SleighArchitecture::scanForSleighDirectories(root);
    for (const auto& entry : std::filesystem::directory_iterator(rootPath)) {
        std::error_code ec;
        if (entry.is_directory(ec) && hasLdefs(entry.path()))
            ghidra_decompiler::SleighArchitecture::scanForSleighDirectories(entry.path().string());
    }
    return root;
}

class LoadImageFromProgram : public ghidra_decompiler::LoadImage {
    Memory* memory_;
    ghidra::AddressSpace* ghidraSpace_;
public:
    LoadImageFromProgram(const std::string& fname, Memory* mem, ghidra::AddressSpace* space)
        : ghidra_decompiler::LoadImage(fname), memory_(mem), ghidraSpace_(space) {}

    void loadFill(ghidra_decompiler::uint1* ptr, ghidra_decompiler::int4 size,
                  const ghidra_decompiler::Address& addr) override {
        ghidra::Address gAddr(ghidraSpace_, static_cast<int64_t>(addr.getOffset()));
        int nread = 0;
        if (memory_) {
            try {
                nread = memory_->getBytes(gAddr, ptr, size);
            } catch (...) {
                nread = 0;
            }
        }
        // Ghidra's client reports unmapped memory instead of inventing bytes. The
        // decompiler ends the flow there with halt_baddata(); zeros decode as
        // "ADD [RAX],AL" and the flow runs on until the instruction limit.
        finishLoadFill(ptr, size, nread, addr);
    }

    std::string getArchType() const override { return "raw"; }
    void adjustVma(long) override {}
};

class ProgramArch : public ghidra_decompiler::RawBinaryArchitecture {
    ghidra_decompiler::LoadImage* customLoader_;
public:
    ProgramArch(const std::string& fname, const std::string& targ,
                std::ostream* estream, ghidra_decompiler::LoadImage* loader)
        : ghidra_decompiler::RawBinaryArchitecture(fname, targ, estream),
          customLoader_(loader) {}

    void buildLoader(ghidra_decompiler::DocumentStorage& store) override {
        collectSpecFiles(*errorstream);
        loader = customLoader_;
    }

    void postSpecFile() override {
        ghidra_decompiler::Architecture::postSpecFile();
    }
};

// Symbols for the global variables a decompiled function reads or writes, with the size the
// first instruction uses. Ghidra's constant propagation finds these references before it
// decompiles, also those through a pointer in the GOT; here the decompiler finds them.
// Returns whether anything changed: then the analysis of the function has been cleared.
static bool declareUsedData(ghidra_decompiler::Architecture& arch, ghidra_decompiler::Funcdata& fd, Program& program) {
    namespace dec = ghidra_decompiler;
    constexpr uint64_t lowest = 0x1000; // below it an offset from a null pointer is more likely
    const dec::AddrSpace* space = arch.getDefaultDataSpace();
    std::map<uint64_t, std::pair<uint64_t, int>> used; // address -> first instruction, size
    for (auto it = fd.beginLoc(); it != fd.endLoc(); ++it) {
        const dec::Varnode* vn = *it;
        const int size = vn->getSize();
        if (vn->getSpace() != space || vn->getOffset() < lowest || (size != 1 && size != 2 && size != 4 && size != 8))
            continue;
        const auto use = [&](const dec::PcodeOp* op) {
            if (op->code() == dec::CPUI_MULTIEQUAL || op->code() == dec::CPUI_INDIRECT) return;
            const std::pair<uint64_t, int> here(op->getAddr().getOffset(), size);
            auto& known = used.emplace(vn->getOffset(), here).first->second;
            if (here.first < known.first) known = here;
        };
        if (vn->isWritten()) use(vn->getDef());
        for (auto op = vn->beginDescend(); op != vn->endDescend(); ++op) use(*op);
    }

    const auto* spaces = program.getAddressFactory();
    auto* ram = spaces ? const_cast<AddressSpace*>(spaces->getDefaultAddressSpace()) : nullptr;
    if (!ram) return false;
    dec::Scope* global = arch.symboltab->getGlobalScope();
    bool changed = false;
    const auto clearOnce = [&] { // the analysis refers to the symbols that are about to change
        if (!changed) arch.clearAnalysis(&fd);
        changed = true;
    };
    for (const auto& [offset, first] : used) {
        const MemoryBlock* block = program.getMemory()->getBlock(Address(ram, static_cast<int64_t>(offset)));
        if (block && block->isExecute()) continue;
        const dec::Address at(arch.getDefaultDataSpace(), offset);
        dec::Datatype* type = block ? AnalysisBridge::usedDataType(arch, program, Address(ram, static_cast<int64_t>(offset)), first.second)
                                    : nullptr;
        dec::SymbolEntry* entry = global->queryContainer(at, 1, dec::Address());
        if (entry && entry->getAddr() == at && !entry->getSymbol()->isNameLocked()) {
            clearOnce(); // the decompiler made this symbol itself, a moment ago: uRam...
            entry->getSymbol()->getScope()->removeSymbol(entry->getSymbol());
            entry = nullptr;
        }
        if (entry) {
            dec::Symbol* symbol = entry->getSymbol();
            if (!block || !(entry->getAddr() == at) || symbol->getType()->getSize() != 1 ||
                symbol->getType()->getMetatype() != dec::TYPE_UNKNOWN || type == symbol->getType())
                continue;
            clearOnce();
            symbol->getScope()->retypeSymbol(symbol, type);
        } else {
            clearOnce();
            std::ostringstream name;
            name << "DAT_" << std::hex << std::setw(8) << std::setfill('0') << offset;
            // Nothing can be laid out in memory the file does not have: there Ghidra only has a label.
            dec::Symbol* added = type ? global->addSymbol(name.str(), type, at, dec::Address())->getSymbol()
                                      : global->addCodeLabel(at, name.str());
            global->setAttribute(added, dec::Varnode::namelock | dec::Varnode::typelock);
        }
    }
    return changed;
}

// Finds out from the instructions what a register holds in front of a call: Written if every
// path writes all of it after the last call before this one, Kept if some path still has the
// value the function was entered with, Lost if on some path a call has destroyed it.
class HeldBefore {
public:
    enum Held { Written, Kept, Lost };
    HeldBefore(ghidra_decompiler::Funcdata& fd, Program& program, AddressSpace* ram)
        : fd_(fd), listing_(program.getListing()), references_(program.getReferenceManager()), ram_(ram) {
        for (ghidra_decompiler::int4 i = 0; i < fd.numJumpTables(); ++i) {
            const ghidra_decompiler::JumpTable* table = fd.getJumpTable(i);
            for (ghidra_decompiler::int4 k = 0; k < table->numEntries(); ++k)
                switches_[table->getAddressByIndex(k).getOffset()].insert(table->getOpAddress().getOffset());
        }
    }

    Held operator()(uint64_t call, const ghidra_decompiler::VarnodeData& reg) {
        Held held = Written;
        std::set<uint64_t> seen;
        std::vector<uint64_t> todo;
        const uint64_t entry = fd_.getAddress().getOffset();
        if (call == entry) return Kept;
        if (!addPredecessors(call, todo)) return Lost;
        while (!todo.empty()) {
            const uint64_t at = todo.back();
            todo.pop_back();
            if (!seen.insert(at).second) continue;
            Effect effect{reg};
            fd_.getArch()->translate->oneInstruction(effect, ghidra_decompiler::Address(fd_.getAddress().getSpace(), at));
            if (effect.calls) return Lost;
            if (effect.writes) continue;
            if (at == entry) held = Kept;
            if (!addPredecessors(at, todo) && at != entry) return Lost;
        }
        return held;
    }

private:
    struct Effect : ghidra_decompiler::PcodeEmit {
        explicit Effect(const ghidra_decompiler::VarnodeData& r) : reg(r) {}
        void dump(const ghidra_decompiler::Address&, ghidra_decompiler::OpCode op, ghidra_decompiler::VarnodeData* out,
                  ghidra_decompiler::VarnodeData*, ghidra_decompiler::int4) override {
            calls |= op == ghidra_decompiler::CPUI_CALL || op == ghidra_decompiler::CPUI_CALLIND ||
                     op == ghidra_decompiler::CPUI_CALLOTHER;
            conditional |= op == ghidra_decompiler::CPUI_CBRANCH; // CMOV: what follows may not happen
            // MOV CL,1 leaves the rest of ECX as it was.
            writes |= !conditional && out && out->space == reg.space && out->offset <= reg.offset &&
                      out->offset + out->size >= reg.offset + reg.size;
        }
        const ghidra_decompiler::VarnodeData& reg;
        bool calls = false, writes = false, conditional = false;
    };

    // The instructions that lead to `at`; false if there is none that we know.
    bool addPredecessors(uint64_t at, std::vector<uint64_t>& todo) {
        const size_t before = todo.size();
        const Address address(ram_, static_cast<int64_t>(at));
        const Instruction* previous = listing_->getInstructionContaining(address.add(-1));
        if (previous && previous->getFlowType() && previous->getFlowType()->hasFallthrough() &&
            previous->getAddress().add(previous->getLength()) == address)
            todo.push_back(static_cast<uint64_t>(previous->getAddress().getOffset()));
        for (Reference* reference : references_->getReferencesTo(address))
            if (reference && reference->getReferenceType() && reference->getReferenceType()->isJump())
                todo.push_back(static_cast<uint64_t>(reference->getFromAddress().getOffset()));
        const auto cases = switches_.find(at);
        if (cases != switches_.end()) todo.insert(todo.end(), cases->second.begin(), cases->second.end());
        return todo.size() > before;
    }

    ghidra_decompiler::Funcdata& fd_;
    Listing* listing_;
    ReferenceManager* references_;
    AddressSpace* ram_;
    std::map<uint64_t, std::set<uint64_t>> switches_; // case -> its indirect jumps
};

static PassedArguments passedArguments(const ghidra_decompiler::Funcdata& fd) {
    PassedArguments passed;
    for (ghidra_decompiler::int4 i = 0; i < fd.numCalls(); ++i) {
        const ghidra_decompiler::PcodeOp* op = fd.getCallSpecs(i)->getOp();
        const int count = op->numInput() - 1;
        const auto known = passed.emplace(op->getAddr().getOffset(), count).first;
        known->second = std::min(known->second, count);
    }
    return passed;
}

// The decompiler infers the arguments of a call whose prototype is unknown and may lose some.
// Where the callee's mangled name states more parameters, and the register of a missing one is
// written for this very call, the call gets the name's prototype up to the last such
// parameter. By the order of the registers it passes those before as well: written, or as the
// function was entered with them. It is given to that call alone: at another call of the
// function the registers may hold nothing. Returns whether any call got one.
static bool declareLostArguments(ghidra_decompiler::Funcdata& fd, Program& program, AnalysisBridge& bridge,
                                 const std::set<uint64_t>& members) {
    auto* functions = program.getFunctionManager();
    const auto* spaces = program.getAddressFactory();
    auto* ram = spaces ? const_cast<AddressSpace*>(spaces->getDefaultAddressSpace()) : nullptr;
    if (!functions || !ram || !program.getListing() || !program.getReferenceManager()) return false;
    HeldBefore heldBefore(fd, program, ram);
    ghidra_decompiler::Architecture* arch = fd.getArch();
    bool any = false;
    for (ghidra_decompiler::int4 i = 0; i < fd.numCalls(); ++i) {
        const ghidra_decompiler::FuncCallSpecs* call = fd.getCallSpecs(i);
        if (call->isInputLocked() || call->getEntryAddress().isInvalid()) continue;
        const uint64_t entry = call->getEntryAddress().getOffset();
        Function* callee = functions->getFunctionAt(Address(ram, static_cast<int64_t>(entry)));
        if (!callee || callee->getSignatureSource() != SignatureSource::UNKNOWN) continue;
        if (callee->getName().find('.') != std::string::npos) continue; // GCC's clones have parameters of their own
        if (!DemangledSignatureAnalyzer::apply(&program, callee, members.count(entry) != 0, DemangledSignatureAnalyzer::ByValue::Register)) continue;
        ghidra_decompiler::PrototypePieces pieces;
        bool returnKnown = false;
        const bool complete = bridge.prototypeOf(callee, members, pieces, returnKnown);
        // In A::f(E) the A may be a class, and `this` missing from the list: then the value in
        // the first register is no E. Only a name without a scope or with `this` is certain.
        const bool certain = demangledPath(callee->getName()).size() == 1 ||
                             (!pieces.innames.empty() && pieces.innames[0] == "this");
        while (!callee->getParameters().empty()) callee->removeVariable(callee->getParameters().front());
        callee->setSignatureSource(SignatureSource::UNKNOWN);

        const size_t passed = call->getOp()->numInput() - 1;
        if (!complete || !certain || pieces.intypes.size() <= passed) continue;
        std::vector<ghidra_decompiler::ParameterPieces> storage; // [0] is the returned value
        pieces.model->assignParameterStorage(pieces, storage, true);
        if (storage.size() != pieces.intypes.size() + 1) continue;
        size_t proven = 0;
        for (size_t k = passed + 1; k < storage.size(); ++k) {
            const ghidra_decompiler::Address& at = storage[k].addr;
            if (at.isInvalid() || at.getSpace() == arch->getDefaultDataSpace() ||
                at.getSpace()->getType() != ghidra_decompiler::IPTR_PROCESSOR) break;
            const auto held = heldBefore(call->getOp()->getAddr().getOffset(),
                {at.getSpace(), at.getOffset(), static_cast<ghidra_decompiler::uint4>(storage[k].type->getSize())});
            if (held == HeldBefore::Lost) break;
            if (held == HeldBefore::Written) proven = k;
        }
        if (!proven) continue;
        if (proven < pieces.intypes.size()) {
            pieces.intypes.resize(proven);
            pieces.innames.resize(proven);
            pieces.firstVarArgSlot = -1;
        }
        auto* prototype = new ghidra_decompiler::FuncProto;
        prototype->setInternal(pieces.model, arch->types->getTypeVoid());
        prototype->setPieces(pieces);
        if (!returnKnown) prototype->setOutputLock(false);
        fd.getOverride().insertProtoOverride(call->getOp()->getAddr(), prototype); // takes ownership
        any = true;
    }
    return any;
}

// The decompiler gives a variable whose type is undefined a better one of the same size, for good.
// What one pass guessed must not be declared to the next, nor to the next function.
class UndefinedData {
public:
    void remember(ghidra_decompiler::Scope* scope) {
        symbols_.clear();
        collect(scope);
    }
    void restore() {
        for (const auto& [symbol, type] : symbols_)
            if (symbol->getType() != type) symbol->getScope()->retypeSymbol(symbol, type);
    }

private:
    void collect(ghidra_decompiler::Scope* scope) {
        for (auto it = scope->begin(); it != scope->end(); ++it) {
            ghidra_decompiler::Symbol* symbol = (*it)->getSymbol();
            if (symbol->isTypeLocked() && symbol->getType()->getMetatype() == ghidra_decompiler::TYPE_UNKNOWN)
                symbols_.emplace_back(symbol, symbol->getType());
        }
        for (auto it = scope->childrenBegin(); it != scope->childrenEnd(); ++it)
            if (!dynamic_cast<const ghidra_decompiler::ScopeLocal*>(it->second)) collect(it->second);
    }
    std::vector<std::pair<ghidra_decompiler::Symbol*, ghidra_decompiler::Datatype*>> symbols_;
};

struct DecompInterface::Impl {
    UndefinedData undefinedData;
    ghidra_decompiler::Funcdata* decompiled = nullptr; // the last one; belongs to arch
    Program* program;
    LoadImageFromProgram* loader;  // NOT owned — ownership transfers to Architecture
    std::unique_ptr<ProgramArch> arch;
    ghidra_decompiler::DocumentStorage store;
    bool archInitialized;
    std::exception_ptr openFailure;
    std::set<uint64_t> memberFunctions;
    std::map<uint64_t, std::string> symbolNames;

    Impl() : program(nullptr), loader(nullptr), archInitialized(false) {}

    bool setup(Program* prog) {
        if (!DecompInterface::initializeLibrary()) return false;

        program = prog;
        if (!program || !program->getMemory()) return false;

        Memory* mem = program->getMemory();
        AddressFactory* af = program->getAddressFactory();
        ghidra::AddressSpace* gSpace = af ? const_cast<ghidra::AddressSpace*>(
            af->getDefaultAddressSpace()) : nullptr;

        LanguageID lid = program->getLanguageID();
        std::string langId = lid.getIdAsString();
        if (langId.empty() || langId == "unknown")
            langId = "x86:LE:64:default";
        else if (auto* db = dynamic_cast<ProgramDB*>(program))
            langId = db->getArchitectureId();

        auto* rawLoader = new LoadImageFromProgram(program->getName(), mem, gSpace);
        loader = rawLoader;
        decompiled = nullptr;
        arch = std::make_unique<ProgramArch>(
            program->getName(), langId, &std::cerr, rawLoader);

        try {
            arch->init(store);
        } catch (const ghidra_decompiler::LowlevelError& le) {
            openFailure = std::current_exception();
            std::cerr << "DecompInterface: Architecture init failed: " << le.explain << std::endl;
            return false;
        } catch (const std::exception& e) {
            openFailure = std::current_exception();
            std::cerr << "DecompInterface: Architecture init failed: " << e.what() << std::endl;
            return false;
        }

        // DecompileOptions "Respect readonly flags", which Ghidra sets by default:
        // a load from read-only memory becomes the constant stored there.
        arch->readonlypropagate = true;

        // GP-6766 MIPS16e: paint ISA_MODE=1 over the STO_MIPS16 ranges the
        // loader recorded, so the 16-bit SLEIGH tables decode there. With
        // the default context (ISA_MODE=0) those bytes mis-decode as 32-bit.
        if (langId.find("MIPS") != std::string::npos) {
            if (auto* pdb = dynamic_cast<ProgramDB*>(program)) {
                const auto& ranges = pdb->getMips16Ranges();
                ghidra_decompiler::AddrSpace* cs = arch->getDefaultCodeSpace();
                if (!ranges.empty() && cs && arch->context) {
                    try {
                        for (const auto& r : ranges) {
                            ghidra_decompiler::Address a1(cs,
                                static_cast<ghidra_decompiler::int8>(r.first));
                            ghidra_decompiler::Address a2(cs,
                                static_cast<ghidra_decompiler::int8>(r.second));
                            arch->context->setVariableRegion("ISA_MODE", a1, a2, 1);
                        }
                    } catch (...) {
                        // No ISA_MODE variable (unexpected for MIPS); ignore.
                    }
                }
            }

        }

        // Seed ABI-mandated tracked registers (MIPS $t9; PowerPC r30/r2).
        // AnalysisBridge also seeds these for direct bridge users; this call
        // covers DecompInterface consumers whose Program is not a ProgramDB.
        TrackedRegisterSeeder::seed(program, arch.get(),
            [](uint64_t addr) { return addr; });

        // Build symbol map from Program functions and register them
        FunctionManager* fm = program->getFunctionManager();
        if (fm) {
            FunctionIterator fit = fm->getFunctions(true);
            while (fit.hasNext()) {
                Function* func = fit.next();
                if (!func) continue;
                uint64_t off = func->getEntryPoint().getOffset();
                std::string name = func->getName();
                if (off != 0 && !name.empty())
                    symbolNames[off] = name;
            }
        }

        // Pre-register known function symbols in decompiler's symbol table
        ghidra_decompiler::AddrSpace* codeSpace = arch->getDefaultCodeSpace();
        if (codeSpace) {
            for (const auto& pair : symbolNames) {
                if (pair.first == 0 || pair.second.empty()) continue;
                ghidra_decompiler::Address sAddr(codeSpace,
                    static_cast<ghidra_decompiler::int8>(pair.first));
                ghidra::AnalysisBridge::addFunctionSymbol(arch.get(), sAddr, pair.second);
            }
        }

        // Set up PrintC symbol provider so output uses real function names
        if (auto* pc = dynamic_cast<ghidra_decompiler::PrintC*>(arch->print)) {
            auto* symNames = &symbolNames;
            pc->setSymbolProvider([symNames](const ghidra_decompiler::Address& addr) {
                uint64_t off = addr.getOffset();
                auto it = symNames->find(off);
                return (it != symNames->end()) ? it->second : std::string("");
            });
        }

        // Bridge analysis results and API import signatures into the decompiler.
        // Gives imported functions typed parameters (e.g. VirtualProtect takes
        // LPVOID, SIZE_T, DWORD, PDWORD) so call sites show real types.
        if (auto* progDB = dynamic_cast<ghidra::ProgramDB*>(program)) {
            uint64_t imgBase = program->getImageBase().getOffset();
            ghidra::AnalysisBridge bridge(progDB, arch.get(), symbolNames,
                imgBase, imgBase, false);

            std::unique_ptr<ghidra::TypeDatabase> typeDB;
            std::string fmt = program->getExecutableFormat();
            for (auto& c : fmt) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            if (fmt.find("PE") != std::string::npos)
                typeDB = ghidra::createWindowsTypeDatabase();
            else if (fmt.find("ELF") != std::string::npos)
                typeDB = ghidra::createLinuxTypeDatabase();
            else if (fmt.find("MACH-O") != std::string::npos ||
                     fmt.find("FAT") != std::string::npos ||
                     fmt.find("PEF") != std::string::npos)
                typeDB = ghidra::createMacOSTypeDatabase();

            if (typeDB) bridge.setTypeDatabase(typeDB.get());

            try {
                bridge.bridgeFunctions();
                bridge.bridgeImports();
                bridge.bridgeFlowOverrides();
                bridge.bridgeTypes();
                bridge.bridgeFunctionSignatures(memberFunctions);
                bridge.bridgeImportSignatures();
                bridge.bridgeNoReturnFlags();
                bridge.bridgeReadOnlyRanges();  // first: a symbol takes the property when it is added
                bridge.bridgeData();
                bridge.bridgeLabels();
            } catch (const std::exception& e) {
                std::cerr << "DecompInterface: type bridge failed: " << e.what() << "\n";
            } catch (const ghidra_decompiler::LowlevelError& e) { // not a std::exception
                std::cerr << "DecompInterface: type bridge failed: " << e.explain << "\n";
            } catch (...) {
                std::cerr << "DecompInterface: type bridge failed (unknown exception)\n";
            }
        }

        archInitialized = true;
        return true;
    }

    DecompileResults decompile(const Address& entryPoint, TaskMonitor* monitor) {
        DecompileResults results;
        results.entryPoint = entryPoint;

        if (!archInitialized || !arch) {
            results.decompiled = false;
            return results;
        }

        ghidra_decompiler::AddrSpace* codeSpace = arch->getDefaultCodeSpace();
        if (!codeSpace) {
            results.decompiled = false;
            return results;
        }

        uint64_t entryOff = entryPoint.getOffset();
        if (program && program->getMemory()) {
            try {
                if (!program->getMemory()->getBlock(entryPoint)) {
                    results.decompiled = false;
                    return results;
                }
            } catch (...) {
                results.decompiled = false;
                return results;
            }
        }

        ghidra_decompiler::Address decAddr(codeSpace,
            static_cast<ghidra_decompiler::int8>(entryOff));

        if (monitor)
            monitor->setMessage("Decompiling function at 0x" + std::to_string(entryOff));

    ghidra_decompiler::Funcdata* fd = nullptr;
    try {
        fd = arch->symboltab->getGlobalScope()->queryFunction(decAddr);
            if (!fd) {
                std::string funcName = "entry";
                FunctionManager* fm = program ? program->getFunctionManager() : nullptr;
                if (fm) {
                    Address progAddr = entryPoint;
                    Function* progFunc = fm->getFunctionAt(progAddr);
                    if (progFunc) {
                        std::string n = progFunc->getName();
                        if (!n.empty()) funcName = n;
                    }
                }

                auto* fsym = ghidra::AnalysisBridge::addFunctionSymbol(arch.get(), decAddr, funcName);
                if (!fsym) {
                    results.decompiled = false;
                    return results;
                }
                fd = fsym->getFunction();
            }
        } catch (const ghidra_decompiler::LowlevelError& le) {
            if (monitor) monitor->setMessage("Function lookup error: " + le.explain);
            results.decompiled = false;
            return results;
        } catch (const std::exception& e) {
            if (monitor) monitor->setMessage("Function lookup error: " + std::string(e.what()));
            results.decompiled = false;
            return results;
        }
        if (!fd) {
            results.decompiled = false;
            return results;
        }

        try {
            fd->getOverride().clearProtoOverrides(); // of an earlier decompilation, see declareLostArguments()
            arch->clearAnalysis(fd);
            if (decompiled && decompiled != fd) AnalysisBridge::unlockDefaultNames(decompiled->getFuncProto());
            decompiled = fd;
            for (ghidra_decompiler::int4 i = 0; i < fd->getFuncProto().numParams(); ++i)
                fd->getFuncProto().getParam(i)->setNameLock(true);
            if (program) declareStackLocals(*fd, *program);
            undefinedData.restore();
            const auto perform = [&] {
                undefinedData.remember(arch->symboltab->getGlobalScope());
                arch->allacts.getCurrent()->reset(*fd);
                arch->allacts.getCurrent()->perform(*fd);
            };
            perform();
            if (program && fd->isProcStarted() && !fd->hasNoCode()) {
                const PassedArguments before = passedArguments(*fd);
                auto* database = dynamic_cast<ProgramDB*>(program);
                bool signatures = false;
                if (database) {
                    const uint64_t base = program->getImageBase().getOffset();
                    AnalysisBridge bridge(database, arch.get(), symbolNames, base, base, false);
                    signatures = declareLostArguments(*fd, *program, bridge, memberFunctions);
                }
                undefinedData.restore();
                const bool data = declareUsedData(*arch, *fd, *program);
                if (signatures && !data) arch->clearAnalysis(fd);
                if (signatures || data) perform();
                // An argument given to one call must not be taken from another, nor a call vanish.
                if (signatures && losesArguments(before, passedArguments(*fd))) {
                    if (std::getenv("ENIGMA_DEBUG")) std::cerr << "[DecompInterface] prototypes of calls withdrawn\n";
                    fd->getOverride().clearProtoOverrides();
                    undefinedData.restore();
                    arch->clearAnalysis(fd);
                    perform();
                }
            }
        } catch (const ghidra_decompiler::LowlevelError& le) {
            if (monitor) monitor->setMessage("Decompile error: " + le.explain);
            results.decompiled = false;
            return results;
        } catch (const std::exception& e) {
            if (monitor) monitor->setMessage("Decompile error: " + std::string(e.what()));
            results.decompiled = false;
            return results;
        } catch (...) {
            if (monitor) monitor->setMessage("Decompile error: unknown exception");
            results.decompiled = false;
            return results;
        }

        results.decompiled = fd->isProcStarted() && !fd->hasNoCode();
        if (!results.decompiled) return results;

        results.functionName = fd->getName();
        results.functionSize = fd->getSize();

        const ghidra_decompiler::FuncProto& proto = fd->getFuncProto();
        if (proto.hasModel())
            results.conventionName = proto.getModelName();
        results.stackPurgeSize = proto.getExtraPop();

        ghidra::AddressSpace* gSpace = program
            ? const_cast<ghidra::AddressSpace*>(
                program->getAddressFactory()->getDefaultAddressSpace())
            : nullptr;
        for (ghidra_decompiler::int4 i = 0; i < fd->numCalls(); ++i) {
            ghidra_decompiler::FuncCallSpecs* fc = fd->getCallSpecs(i);
            if (!fc) continue;
            DecompiledCall call;
            if (gSpace) {
                ghidra::Address callAddr(gSpace,
                    static_cast<int64_t>(fc->getEntryAddress().getOffset()));
                call.entryAddress = callAddr;
            }
            call.name = fc->getName();
            call.stackPurgeSize = fc->getEffectiveExtraPop();
            results.calls.push_back(call);
        }
        results.callCount = static_cast<int>(results.calls.size());

        for (ghidra_decompiler::int4 i = 0; i < fd->numJumpTables(); ++i) {
            const ghidra_decompiler::JumpTable* table = fd->getJumpTable(i);
            DecompiledSwitch found;
            found.address = table->getOpAddress().getOffset();
            for (ghidra_decompiler::int4 j = 0; j < table->numEntries(); ++j) {
                found.targets.push_back(table->getAddressByIndex(j).getOffset());
                if (table->isLabelled() && table->getLabelByIndex(j) != ghidra_decompiler::JumpValues::NO_LABEL)
                    found.values.push_back(static_cast<uint32_t>(table->getLabelByIndex(j)));
            }
            results.jumpTables.push_back(std::move(found));
        }

        const ghidra_decompiler::BlockGraph& blockGraph = fd->getBasicBlocks();
        for (ghidra_decompiler::int4 i = 0; i < blockGraph.getSize(); ++i) {
            ghidra_decompiler::FlowBlock* fb = blockGraph.getBlock(i);
            ghidra_decompiler::BlockBasic* block = dynamic_cast<ghidra_decompiler::BlockBasic*>(fb);
            if (!block) continue;
            for (auto iter = block->beginOp(); iter != block->endOp(); ++iter) {
                ghidra_decompiler::PcodeOp* op = *iter;
                if (!op) continue;
                uint64_t opref = static_cast<uint64_t>(op->getTime());
                uint64_t opaddr = static_cast<uint64_t>(op->getSeqNum().getAddr().getOffset());
                if (opref != 0 && opaddr != 0)
                    results.opAddresses.push_back({opref, opaddr});
            }
        }

        std::ostringstream xmlStream, textStream;
        try {
            arch->print->setMarkup(true);
            arch->print->setOutputStream(&xmlStream);
            arch->print->setPackedOutput(false);
            arch->print->docFunction(fd);
            // The C text is printed as text: the markup escapes '<', '>' and '&'.
            arch->print->setMarkup(false);
            arch->print->setOutputStream(&textStream);
            arch->print->docFunction(fd);
        } catch (const std::exception& e) {
            if (monitor) monitor->setMessage("C code generation error: " + std::string(e.what()));
            results.decompiled = false;
            return results;
        } catch (...) {
            if (monitor) monitor->setMessage("C code generation error: unknown exception");
            results.decompiled = false;
            return results;
        }
        results.markupXml = xmlStream.str();
        results.cCode = textStream.str();

        return results;
    }

    std::vector<DecompFunctionSummary> listFunctions() const {
        std::vector<DecompFunctionSummary> result;
        if (!program) return result;

        FunctionManager* fm = program->getFunctionManager();
        if (!fm) return result;

        FunctionIterator fit = fm->getFunctions(true);
        while (fit.hasNext()) {
            Function* func = fit.next();
            if (!func) continue;

            DecompFunctionSummary item;
            item.entryAddress = func->getEntryPoint();
            item.name = func->getName();
            item.bodyAddressCount = static_cast<int>(func->getBody().getNumAddresses());
            item.external = func->isExternal();
            item.thunk = func->isThunk();
            result.push_back(item);
        }
        return result;
    }
};

DecompileResults::DecompileResults()
    : decompiled(false), functionSize(0), stackPurgeSize(0), callCount(0) {}

DecompInterface::DecompInterface()
    : impl(std::make_unique<Impl>()) {}

DecompInterface::~DecompInterface() {
    closeProgram();
}

bool DecompInterface::openProgram(Program* program, bool analyze) {
    closeProgram();
    impl->openFailure = nullptr;
    if (analyze && program && !program->isAnalyzed()) {
        AutoAnalysisManager manager(program);
        manager.initializeDefaultAnalyzers();
        manager.analyze(&getDummyMonitor());
    }
    return impl->setup(program);
}

void DecompInterface::setMemberFunctions(std::set<uint64_t> entryPoints) {
    impl->memberFunctions = std::move(entryPoints);
}

std::exception_ptr DecompInterface::openFailure() const {
    return impl->openFailure;
}

void DecompInterface::closeProgram() {
    impl->decompiled = nullptr;
    impl->arch.reset();    // Architecture destructor deletes the loader
    impl->loader = nullptr;
    impl->program = nullptr;
    impl->archInitialized = false;
    impl->symbolNames.clear();
}

bool DecompInterface::isOpen() const {
    return impl->archInitialized && impl->program != nullptr;
}

void DecompInterface::refreshFunctionSymbols() {
    if (!impl->archInitialized || !impl->arch || !impl->program) return;
    Program* saved = impl->program;
    closeProgram();
    openProgram(saved, false);
}

std::vector<DecompFunctionSummary> DecompInterface::getFunctions() const {
    return impl->listFunctions();
}

DecompileResults DecompInterface::decompileFunction(const Address& entryPoint, TaskMonitor* monitor) {
    return impl->decompile(entryPoint, monitor);
}

DecompileResults DecompInterface::decompileFunction(Function* function, TaskMonitor* monitor) {
    if (!function) return DecompileResults();
    return impl->decompile(function->getEntryPoint(), monitor);
}

struct AsmEmit : ghidra_decompiler::AssemblyEmit {
    std::ostringstream& out;
    AsmEmit(std::ostringstream& s) : out(s) {}
    void dump(const ghidra_decompiler::Address& addr, const std::string& mnem, const std::string& body) override {
        auto off = addr.getOffset();
        out << "0x" << std::hex << off << std::dec << ":  " << mnem;
        if (!body.empty()) out << "  " << body;
        out << "\n";
    }
};

std::string DecompInterface::encodeState() {
    if (!impl || !impl->arch) return "";
    impl->undefinedData.restore();
    if (impl->decompiled) { // without what the decompiler found out itself
        impl->arch->clearAnalysis(impl->decompiled);
        if (impl->program) declareStackLocals(*impl->decompiled, *impl->program, true);
    }
    std::ostringstream out;
    ghidra_decompiler::XmlEncode encoder(out);
    impl->arch->encode(encoder);
    // RawBinaryArchitecture wraps the state in an element of its own.
    const std::string text = out.str();
    const std::string end = "</save_state>";
    const size_t begin = text.find("<save_state"), stop = text.rfind(end);
    return begin == std::string::npos || stop == std::string::npos ? "" : text.substr(begin, stop + end.size() - begin);
}

std::string DecompInterface::disassembleAt(const Address& addr, int numInstructions) {
    return disassembleAt(addr, numInstructions, 0);
}

std::string DecompInterface::disassembleAt(const Address& addr, int numInstructions, int maxBytes) {
    if (!impl->archInitialized || !impl->arch || !impl->arch->translate) {
        return "; No disassembler available";
    }
    std::ostringstream out;
    AsmEmit emit(out);
    const ghidra_decompiler::Translate* trans = impl->arch->translate;
    ghidra_decompiler::AddrSpace* space = impl->arch->getDefaultCodeSpace();
    if (!space) return "; No code space";

    uint64_t offset = addr.getOffset();
    uint64_t endOffset = (maxBytes > 0) ? offset + maxBytes : 0;
    int errorCount = 0;
    const int maxErrors = 100;
    for (int i = 0; i < numInstructions; i++) {
        if (endOffset > 0 && offset >= endOffset) break;
        try {
            ghidra_decompiler::Address decAddr(space, static_cast<ghidra_decompiler::int8>(offset));
            ghidra_decompiler::int4 len = trans->printAssembly(emit, decAddr);
            if (len <= 0) {
                if (errorCount == 0)
                    std::cerr << "[disassembleAt] first decode failure at 0x" << std::hex << offset << std::dec << std::endl;
                if (++errorCount >= maxErrors) break;
                offset++;
                continue;
            }
            offset += len;
        } catch (const ghidra_decompiler::LowlevelError& le) {
            if (errorCount == 0)
                std::cerr << "[disassembleAt] first error at 0x" << std::hex << offset << ": " << le.explain << std::dec << std::endl;
            if (++errorCount >= maxErrors) break;
            offset++;
        } catch (const std::exception& e) {
            if (errorCount == 0)
                std::cerr << "[disassembleAt] first exception at 0x" << std::hex << offset << ": " << e.what() << std::dec << std::endl;
            if (++errorCount >= maxErrors) break;
            offset++;
        }
    }
    if (errorCount > 0) {
        std::cerr << "[disassembleAt] skipped " << errorCount << " unresolvable bytes at 0x" << std::hex << addr.getOffset() << std::dec << std::endl;
    }

    std::string result = out.str();
    if (result.empty()) {
        std::cerr << "[disassembleAt] WARNING: returning empty string for addr=0x" << std::hex << addr.getOffset()
                  << " offset=0x" << offset << " space=" << space->getName() << std::dec << std::endl;
    }
    return result;
}

int DecompInterface::instructionLengthAt(uint64_t offset) const {
    if (!impl || !impl->archInitialized || !impl->arch) return 0;
    ghidra_decompiler::AddrSpace* space = impl->arch->getDefaultCodeSpace();
    if (!space) return 0;
    ghidra_decompiler::Address addr(space, offset);
    return impl->arch->translate->instructionLength(addr);
}

bool DecompInterface::initializeLibrary() {
    std::lock_guard<std::mutex> lock(s_initMutex);
    if (s_libraryInitialized) return true;

    try {
        ghidra_decompiler::AttributeId::initialize();
        ghidra_decompiler::ElementId::initialize();
        ghidra_decompiler::CapabilityPoint::initializeAll();
        ghidra_decompiler::ArchitectureCapability::sortCapabilities();

        volatile auto pcc = &ghidra_decompiler::PrintCCapability::printCCapability;
        (void)pcc;

        std::string sleighDir = registerSleighPaths();
        if (sleighDir.empty()) {
            std::cerr << "DecompInterface: No SLEIGH specs found. Set ENIGMA_SLEIGH_DIR." << std::endl;
            return false;
        }
        s_libraryInitialized = true;
        return true;
    } catch (const ghidra_decompiler::LowlevelError& le) {
        std::cerr << "DecompInterface: Library init failed: " << le.explain << std::endl;
        return false;
    }
}

void DecompInterface::shutdownLibrary() {
    std::lock_guard<std::mutex> lock(s_initMutex);
    s_libraryInitialized = false;
}

} // namespace ghidra
