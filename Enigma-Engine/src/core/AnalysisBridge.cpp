#include <ghidra/AnalysisBridge.h>
#include <ghidra/TrackedRegisterSeeder.h>
#include <ghidra/TaskMonitor.h>
#include <ghidra/MessageLog.h>
#include <ghidra/AddressSet.h>
#include <ghidra/AddressSpace.h>
#include <ghidra/Memory.h>
#include <ghidra/MemoryBlock.h>
#include <ghidra/ProgramAddressFactory.h>
#include <ghidra/DataTypeManager.h>
#include <ghidra/TypeDef.h>
#include <ghidra/Structure.h>
#include <ghidra/Union.h>
#include <ghidra/Enum.h>
#include <ghidra/Array.h>
#include <ghidra/Pointer.h>
#include <ghidra/DataTypeComponent.h>
#include <ghidra/Composite.h>
#include <ghidra/UnsignedCharDataType.h>
#include <ghidra/FunctionSignature.h>
#include <ghidra/FunctionDefinition.h>
#include <ghidra/AbstractFloatDataType.h>
#include <ghidra/AbstractIntegerDataType.h>
#include <ghidra/Variable.h>
#include <ghidra/Data.h>
#include <ghidra/StringDataType.h>
#include <ghidra/ParameterDefinition.h>
#include <ghidra/Instruction.h>
#include <ghidra/ReferenceManager.h>
#include <ghidra/ClibArchive.h>
#include <ghidra/DemangledName.h>
#include <ghidra/DemangledSignatureAnalyzer.h>
#include <ghidra/Reference.h>

#include <libdecomp.hh>
#include <funcdata.hh>
#include <fspec.hh>
#include <override.hh>
#include <sleigh_arch.hh>
#include <type.hh>

#include <mutex>
#include <unordered_map>
#include <sstream>
#include <iomanip>
#include <unordered_set>

namespace ghidra {

AnalysisBridge::AnalysisBridge(ProgramDB* program, ghidra_decompiler::Architecture* arch,
                               std::map<uint64_t, std::string>& symbolNames,
                               uint64_t baseAddr, uint64_t detectedBase, bool userSetBase)
    : program_(program), arch_(arch), symbolNames_(symbolNames),
      baseAddr_(baseAddr), detectedBase_(detectedBase), userSetBase_(userSetBase) {}

AddressSpace* AnalysisBridge::getRamSpace() const {
    if (!program_) return nullptr;
    auto* addrFactory = dynamic_cast<ProgramAddressFactory*>(program_->getAddressFactory());
    if (!addrFactory) return nullptr;
    for (const auto* space : addrFactory->getAddressSpaces()) {
        if (space && space->isMemorySpace())
            return const_cast<AddressSpace*>(space);
    }
    return nullptr;
}

uint64_t AnalysisBridge::mapAddress(uint64_t addr) const {
    if (userSetBase_ && addr >= detectedBase_)
        return baseAddr_ + (addr - detectedBase_);
    return addr;
}

ghidra_decompiler::AddrSpace* AnalysisBridge::getCodeSpace() const {
    return arch_ ? arch_->getDefaultCodeSpace() : nullptr;
}

ghidra_decompiler::Scope* AnalysisBridge::getGlobalScope() const {
    return arch_ ? arch_->symboltab->getGlobalScope() : nullptr;
}

void AnalysisBridge::runAnalysis() {
    if (!program_) return;

    AutoAnalysisManager aam(program_);
    aam.initializeDefaultAnalyzers();
    StubTaskMonitor monitor;
    aam.startAnalysis(&monitor);
    aam.waitForAnalysis(0, &monitor);

    if (std::getenv("ENIGMA_DEBUG")) {
        std::cerr << "[AnalysisBridge] Analysis pipeline complete. Functions: "
                  << program_->getFunctionManager()->getFunctionCount()
                  << ", Symbols: " << program_->getSymbolTable()->getNumSymbols() << "\n";
    }
}

void AnalysisBridge::enrichSymbolNames() {
    if (!program_) return;

    SymbolTable* symTable = program_->getSymbolTable();
    if (!symTable) return;

    // Extract dwarf.* labels -> use name after dot as the real name.
    // Extract all other labels -> use as-is.
    SymbolIterator symIter = symTable->getAllProgramSymbols();
    while (symIter.hasNext()) {
        Symbol* sym = symIter.next();
        if (!sym) continue;
        uint64_t addrVal = static_cast<uint64_t>(sym->getAddress().getOffset());
        if (addrVal == 0) continue;
        // These names become functions of the decompiler; see bridgeData() for variables.
        if (sym->getSymbolType() == SymbolType::GLOBAL_VARIABLE) continue;
        const Function* around = program_->getFunctionManager()->getFunctionContaining(sym->getAddress());
        if (around && !(around->getEntryPoint() == sym->getAddress())) continue;  // a label inside a function
        std::string name = sym->getName();
        if (name.empty()) continue;

        uint64_t mappedAddr = mapAddress(addrVal);
        if (symbolNames_.find(mappedAddr) != symbolNames_.end()) continue;

        // Handle dwarf.* prefix
        size_t dotPos = name.find('.');
        if (dotPos != std::string::npos && dotPos > 0) {
            std::string prefix = name.substr(0, dotPos);
            if (prefix == "dwarf" && dotPos + 1 < name.size()) {
                std::string realName = name.substr(dotPos + 1);
                symbolNames_[mappedAddr] = realName;
                continue;
            }
        }
        symbolNames_[mappedAddr] = name;
    }
}

constexpr uint64_t namespaceIds = uint64_t(1) << 63; // functions have the ids below

static void collectNamespaces(const ghidra_decompiler::Scope* scope, const std::string& qualified,
                              std::unordered_map<std::string, uint64_t>& ids) {
    for (auto it = scope->childrenBegin(); it != scope->childrenEnd(); ++it) {
        const ghidra_decompiler::Scope* child = it->second;
        if (child->getId() <= namespaceIds) continue;
        const std::string name = qualified + child->getName() + "::";
        ids.emplace(name, child->getId());
        collectNamespaces(child, name, ids);
    }
}

// The scope of a namespace, given its name with all that enclose it.
//
// The decompiler numbers the symbols of a scope from the low 16 bits of the scope's id, and a
// function's own scope has the id of its symbol. So these bits must differ, or the first
// functions of two namespaces get one id and Database::attachScope() throws "Duplicate scope
// id": with a hash as the id that happens from a few hundred namespaces on. Ghidra's client
// sends the numbers of its database. Here the namespaces of a decompiler are counted.
static ghidra_decompiler::Scope* namespaceScope(ghidra_decompiler::Architecture* arch, const std::string& qualified,
                                                const std::string& name, ghidra_decompiler::Scope* parent) {
    static std::mutex mutex;
    static const ghidra_decompiler::Database* database = nullptr; // whose namespaces these are
    static std::unordered_map<std::string, uint64_t> ids;
    const std::lock_guard<std::mutex> lock(mutex);
    // A new one may have the address of a deleted one; then it has no namespace yet.
    if (database != arch->symboltab || !arch->symboltab->resolveScope(namespaceIds + 1)) {
        database = arch->symboltab;
        ids.clear();
        collectNamespaces(arch->symboltab->getGlobalScope(), "", ids);
    }
    const auto known = ids.find(qualified);
    if (known != ids.end()) return arch->symboltab->resolveScope(known->second);
    if (ids.size() >= 0xffff) return arch->symboltab->getGlobalScope(); // no numbers left: without its namespace
    const uint64_t id = namespaceIds + ids.size() + 1;
    ids.emplace(qualified, id);
    return arch->symboltab->findCreateScope(id, name, parent);
}

// The scope of a symbol with this demangled path, and what to call the symbol in it. The
// address becomes the scope's: queries from anywhere find the symbol there.
static ghidra_decompiler::Scope* scopeOf(ghidra_decompiler::Architecture* arch,
                                         const std::vector<std::string>& path, const std::string& name,
                                         std::string& nameInScope) {
    ghidra_decompiler::Scope* scope = arch->symboltab->getGlobalScope();
    nameInScope = printableName(path.empty() ? name : path.back());
    std::string qualified;
    for (size_t i = 0; i + 1 < path.size(); ++i) {
        qualified += path[i] + "::";
        scope = namespaceScope(arch, qualified, path[i], scope);
    }
    return scope;
}

// For a data symbol or label, whose mangled name is all there is.
static ghidra_decompiler::Scope* scopeOf(ghidra_decompiler::Architecture* arch, const std::string& name,
                                         std::string& nameInScope) {
    return scopeOf(arch, demangledPath(name), name, nameInScope);
}

static void giveToScope(ghidra_decompiler::Architecture* arch, ghidra_decompiler::Scope* scope,
                        const ghidra_decompiler::Address& address) {
    if (scope != arch->symboltab->getGlobalScope())
        arch->symboltab->addRange(scope, address.getSpace(), address.getOffset(), address.getOffset());
}

// A function, or data of a type, with a name and another label to print: "f.part.0" and
// "f_part_0". Ghidra's client sends both; only decoding sets a label.
static ghidra_decompiler::Symbol* addLabelledSymbol(ghidra_decompiler::Architecture* arch, ghidra_decompiler::Scope* scope,
        const ghidra_decompiler::Address& address, const std::string& name, const std::string& label, ghidra_decompiler::Datatype* type) {
    namespace dec = ghidra_decompiler;
    const dec::ElementId& element = type ? dec::ELEM_SYMBOL : dec::ELEM_FUNCTIONSHELL;
    std::ostringstream xml;
    dec::XmlEncode encoder(xml, false);
    encoder.openElement(dec::ELEM_MAPSYM);
    encoder.openElement(element);
    encoder.writeString(dec::ATTRIB_NAME, name);
    encoder.writeString(dec::ATTRIB_LABEL, label);
    if (type) {
        encoder.writeBool(dec::ATTRIB_TYPELOCK, true);
        encoder.writeBool(dec::ATTRIB_NAMELOCK, true);
        encoder.writeSignedInteger(dec::ATTRIB_CAT, -1);
        type->encodeRef(encoder);
    }
    encoder.closeElement(element);
    address.encode(encoder);
    encoder.openElement(dec::ELEM_RANGELIST);
    encoder.closeElement(dec::ELEM_RANGELIST);
    encoder.closeElement(dec::ELEM_MAPSYM);
    std::istringstream in(xml.str());
    dec::XmlDecode decoder(arch);
    decoder.ingestStream(in);
    return scope->addMapSym(decoder);
}

ghidra_decompiler::FunctionSymbol* AnalysisBridge::addFunctionSymbol(ghidra_decompiler::Architecture* arch,
        const ghidra_decompiler::Address& address, const std::string& name,
        const std::vector<std::string>& path) {
    namespace dec = ghidra_decompiler;
    std::string label;
    dec::Scope* scope = scopeOf(arch, path, name, label);
    const std::string& given = path.empty() ? name : path.back();
    dec::FunctionSymbol* symbol = nullptr;
    if (given == label) {
        symbol = scope->addFunction(address, label);
    } else {
        symbol = dynamic_cast<dec::FunctionSymbol*>(addLabelledSymbol(arch, scope, address, given, label, nullptr));
    }
    giveToScope(arch, scope, address);
    return symbol;
}

void AnalysisBridge::bridgeFunctions() {
    if (!program_ || !arch_) return;

    FunctionManager* fm = program_->getFunctionManager();
    if (!fm) return;

    ghidra_decompiler::AddrSpace* codeSpc = getCodeSpace();
    ghidra_decompiler::Scope* globalScope = getGlobalScope();
    if (!codeSpc || !globalScope) return;

    // Seed the ABI-mandated register values Ghidra's address analyzers write
    // into ProgramContext (MIPS $t9; PowerPC r30/r2 GOT base). Shared with
    // DecompInterface so non-audit consumers get the same call resolution.
    TrackedRegisterSeeder::seed(program_, arch_,
        [this](uint64_t addr) { return mapAddress(addr); });

    FunctionIterator fit = fm->getFunctions(true);
    int bridgedCount = 0;

    while (fit.hasNext()) {
        Function* func = fit.next();
        if (!func) continue;

        uint64_t addrVal = static_cast<uint64_t>(func->getEntryPoint().getOffset());
        if (addrVal == 0) continue;

        uint64_t mappedAddr = mapAddress(addrVal);
        std::string funcName = func->getName();
        if (funcName.empty()) continue;

        ghidra_decompiler::Address decompAddr(codeSpc, mappedAddr);

        ghidra_decompiler::Funcdata* existingFd = globalScope->queryFunction(decompAddr);
        if (existingFd) {
            auto it = symbolNames_.find(mappedAddr);
            if (it == symbolNames_.end() ||
                (it->second.rfind("func_0x", 0) == 0 && funcName.rfind("func_0x", 0) != 0)) {
                symbolNames_[mappedAddr] = funcName;
            }
            continue;
        }

        try {
            ghidra_decompiler::FunctionSymbol* fsym =
                addFunctionSymbol(arch_, decompAddr, funcName, functionPath(*func));
            if (fsym) {
                symbolNames_[mappedAddr] = funcName;
                bridgedCount++;
            }
        } catch (const ghidra_decompiler::DuplicateFunctionError&) {
            auto it = symbolNames_.find(mappedAddr);
            if (it == symbolNames_.end()) {
                symbolNames_[mappedAddr] = funcName;
            }
        }
    }

    if (std::getenv("ENIGMA_DEBUG") && bridgedCount > 0) {
        std::cerr << "[AnalysisBridge] Bridged " << bridgedCount << " functions into arch->symboltab\n";
    }
}

void AnalysisBridge::bridgeImports() {
    if (!program_ || !arch_ || program_->getExecutableFormat() != "PE") return;
    SymbolTable* symbols = program_->getSymbolTable();
    Memory* memory = program_->getMemory();
    ghidra_decompiler::Scope* globalScope = getGlobalScope();
    if (!symbols || !memory || !globalScope) return;

    // In the file an entry of the table holds the address of the import's name,
    // or, with the top bit set, an ordinal, which is not unique among libraries.
    const int size = arch_->getDefaultCodeSpace()->getAddrSize();
    SymbolIterator it = symbols->getAllProgramSymbols();
    while (it.hasNext()) {
        Symbol* symbol = it.next();
        if (!symbol || symbol->getSymbolType() != SymbolType::LABEL || symbol->getSource() != SourceType::IMPORTED)
            continue;
        MemoryBlock* block = memory->getBlock(symbol->getAddress());
        uint8_t bytes[8] = {};
        if (!block || block->isExecute() || size > 8 ||
            memory->getBytes(symbol->getAddress(), bytes, size) != size)
            continue;
        uint64_t target = 0;
        for (int i = size; i-- > 0;) target = target << 8 | bytes[i];
        if (target == 0 || target >> (8 * size - 1)) continue;
        target = mapAddress(target);
        ghidra_decompiler::Address at(getCodeSpace(), target);
        if (globalScope->queryFunction(at)) continue;
        ghidra_decompiler::Funcdata* fd = globalScope->addFunction(at, symbol->getName())->getFunction();
        symbolNames_[target] = symbol->getName();
        applyLibraryPrototype(fd);
        if (typeDB_ && typeDB_->isNoReturn(symbol->getName())) fd->getFuncProto().setNoReturn(true);
    }
}

// Forward Ghidra-compatible instruction flow overrides into the standalone
// decompiler. Its SLEIGH translation only produces BRANCH for x86 JMP, so
// ProgramDB's CALL_RETURN override is what turns a tail-call JMP into a call
// followed by a return. Other analyzers (no-return calls, ARM link-register
// returns, MIPS/PPC thunk calls) populate the same override field.
void AnalysisBridge::bridgeFlowOverridesForFunction(
    Program* program, ghidra_decompiler::Architecture* arch, Function* func,
    const std::function<uint64_t(uint64_t)>& mapAddress) {
    if (!program || !arch || !func) return;

    FunctionManager* fm = program->getFunctionManager();
    Listing* listing = program->getListing();
    ReferenceManager* refMgr = program->getReferenceManager();
    ghidra_decompiler::AddrSpace* codeSpc = arch->getDefaultCodeSpace();
    ghidra_decompiler::Scope* globalScope = arch->symboltab
        ? arch->symboltab->getGlobalScope() : nullptr;
    if (!listing || !codeSpc || !globalScope) return;

    uint64_t entry = func->getEntryPoint().getOffset();
    uint64_t mappedEntry = mapAddress ? mapAddress(entry) : entry;
    ghidra_decompiler::Funcdata* fd =
        globalScope->queryFunction(ghidra_decompiler::Address(codeSpc, mappedEntry));
    if (!fd) return;

    std::vector<Instruction*> instructions = listing->getInstructions(func->getBody());

    // Mark tail calls against the *final* function map. Doing this during
    // disassembly is too early: FunctionStartAnalyzer can create a transient
    // entry inside another function (large_x86_64.elf: 0x4004c3), which is
    // later absorbed into 0x4004c0. Ghidra's late flow analysis only treats an
    // unconditional jump as a tail call when the target survives as a distinct
    // function entry (0x40027e/0x400288 -> 0x400190).
    if (fm && refMgr) {
        for (Instruction* instr : instructions) {
            if (!instr) continue;
            FlowType* ft = instr->getFlowType();
            if (!ft || !ft->isJump() || ft->isConditional() || ft->isComputed()) {
                continue;
            }

            std::vector<Reference*> refs =
                refMgr->getFlowReferencesFrom(instr->getAddress());
            for (Reference* ref : refs) {
                if (!ref) continue;
                const RefType* rt = ref->getReferenceType();
                if (!rt || !rt->isJump() || rt->isConditional()) continue;

                Address target = ref->getToAddress();
                Function* targetFunc = fm->getFunctionAt(target);
                if (!targetFunc || targetFunc == func || targetFunc->isExternal()) {
                    continue;
                }
                if (func->getBody().contains(target)) continue;

                instr->setFlowType(
                    const_cast<FlowType*>(&RefTypes::CALL_TERMINATOR));
                instr->setFlowOverride(FlowOverride::CALL_RETURN);
                break;
            }
        }
    }

    for (Instruction* instr : instructions) {
        if (!instr) continue;
        ghidra_decompiler::uint4 type = ghidra_decompiler::Override::NONE;
        switch (instr->getFlowOverride()) {
        case FlowOverride::BRANCH:
            type = ghidra_decompiler::Override::BRANCH;
            break;
        case FlowOverride::CALL:
            type = ghidra_decompiler::Override::CALL;
            break;
        case FlowOverride::CALL_RETURN:
            type = ghidra_decompiler::Override::CALL_RETURN;
            break;
        case FlowOverride::RETURN:
            type = ghidra_decompiler::Override::RETURN;
            break;
        case FlowOverride::NONE:
            continue;
        }
        if (type == ghidra_decompiler::Override::NONE) continue;

        uint64_t off = instr->getAddress().getOffset();
        uint64_t mappedOff = mapAddress ? mapAddress(off) : off;
        fd->getOverride().insertFlowOverride(
            ghidra_decompiler::Address(codeSpc, mappedOff), type);
    }
}

void AnalysisBridge::bridgeFlowOverrides() {
    if (!program_ || !arch_) return;

    FunctionManager* fm = program_->getFunctionManager();
    if (!fm) return;

    FunctionIterator fit = fm->getFunctions(true);
    while (fit.hasNext()) {
        Function* func = fit.next();
        if (!func || func->isExternal()) continue;
        bridgeFlowOverridesForFunction(
            program_, arch_, func,
            [this](uint64_t addr) { return mapAddress(addr); });
    }
}

void AnalysisBridge::bridgeTypes() {
    if (!program_ || !arch_ || !arch_->types) return;

    DataTypeManager* dtm = program_->getDataTypeManager();
    if (!dtm) return;

    int bridgedCount = 0;
    for (DataType* dt : dtm->getDataTypes()) {
        if (dt && dt->getLength() != 0 && toDecompilerDatatype(dt)) bridgedCount++;
    }

    if (std::getenv("ENIGMA_DEBUG") && bridgedCount > 0) {
        std::cerr << "[AnalysisBridge] Bridged " << bridgedCount << " types into arch->types\n";
    }
}

// Whether Ghidra's OperandReferenceAnalyzer makes a pointer of the word at an address that code
// refers to (checkForPointer). Enigma runs that analyzer for PE files only.
// Size and byte order are the architecture's: the program says 4 and big-endian for x86-64.
static bool holdsPointer(const ghidra_decompiler::Architecture& arch, Program& program, const Address& at) {
    Memory* memory = program.getMemory();
    const int size = arch.types->getSizeOfPointer();
    const bool big = arch.translate->isBigEndian();
    if (size != 4 && size != 8) return false;
    MemoryBlock* block = memory->getBlock(at);
    if (!block || !block->isInitialized() || !block->contains(at.add(size - 1))) return false;
    const uint64_t value = size == 8 ? memory->getLong(at, big) : memory->getInt(at, big);
    if (value < 4096) return false;
    const Address to(const_cast<AddressSpace*>(at.getAddressSpace()), static_cast<int64_t>(value));
    if (!memory->getBlock(to)) {
        const Symbol* symbol = program.getSymbolTable()->getPrimarySymbol(to);
        if (!symbol || symbol->getSource() == SourceType::DEFAULT) return false;
    }
    // Another reference goes into the middle of the word.
    for (int i = 1; i < size; ++i)
        if (!program.getReferenceManager()->getReferencesTo(at.add(i)).empty()) return false;
    const CodeUnit* unit = program.getListing()->getCodeUnitContaining(to);
    if (unit && !(unit->getAddress() == to)) return false;
    const Instruction* instruction = program.getListing()->getInstructionAt(to);
    if (!instruction || program.getFunctionManager()->getFunctionAt(to)) return true;
    // Code that is no function must be reached by nothing but jumps, and lie outside of functions.
    return !instruction->getFallFrom().isValid() && !program.getFunctionManager()->getFunctionContaining(to);
}

ghidra_decompiler::Datatype* AnalysisBridge::usedDataType(ghidra_decompiler::Architecture& arch, Program& program,
                                                          const Address& at, int size) {
    ghidra_decompiler::TypeFactory* types = arch.types;
    ghidra_decompiler::Datatype* undefined = types->getBase(1, ghidra_decompiler::TYPE_UNKNOWN, "undefined");
    if (holdsPointer(arch, program, at))
        return types->getTypePointer(types->getSizeOfPointer(), undefined, arch.getDefaultDataSpace()->getWordSize());
    // Ghidra can lay out data across blocks, but not into a gap between them.
    if (!size) return undefined;
    for (int i = 0; i < size; ++i)
        if (!program.getMemory()->getBlock(at.add(i))) return undefined;
    return size == 1 ? types->getBase(1, ghidra_decompiler::TYPE_UNKNOWN, "undefined1")
                     : types->getBase(size, ghidra_decompiler::TYPE_UNKNOWN);
}

std::string AnalysisBridge::defaultDataName(ghidra_decompiler::Architecture& arch, Program& program, const Address& at,
                                            const ghidra_decompiler::Datatype* type) {
    std::ostringstream name;
    if (type && type->getMetatype() == ghidra_decompiler::TYPE_PTR) {
        const bool big = arch.translate->isBigEndian();
        const uint64_t to = type->getSize() == 8 ? program.getMemory()->getLong(at, big)
                                                 : static_cast<uint32_t>(program.getMemory()->getInt(at, big));
        const Address target(const_cast<AddressSpace*>(at.getAddressSpace()), static_cast<int64_t>(to));
        const Symbol* symbol = program.getSymbolTable()->getPrimarySymbol(target);
        name << "PTR_" << (symbol && symbol->getSource() != SourceType::DEFAULT ? symbol->getName()
                           : program.getFunctionManager()->getFunctionAt(target) ? "FUN"
                           : program.getListing()->getInstructionAt(target) ? "LAB" : "DAT") << "_";
    } else {
        name << "DAT_";
    }
    name << std::hex << std::setw(8) << std::setfill('0') << at.getOffset();
    return name.str();
}

void AnalysisBridge::bridgeData() {
    if (!program_ || !arch_ || !arch_->types) return;
    ghidra_decompiler::Scope* globalScope = getGlobalScope();
    ghidra_decompiler::AddrSpace* dataSpace = arch_->getDefaultDataSpace();
    Memory* memory = program_->getMemory();
    SymbolTable* symbols = program_->getSymbolTable();
    if (!globalScope || !memory || !symbols) return;

    // A symbol lets the decompiler recognize the constant that addresses it, and
    // the type of a string makes it print the text. Name and type are locked, as in Ghidra's
    // HighCodeSymbol: for an undefined type this fixes the size.
    auto add = [&](const Address& at, const std::string& name, ghidra_decompiler::Datatype* type) {
        ghidra_decompiler::Address to(dataSpace, mapAddress(static_cast<uint64_t>(at.getOffset())));
        if (globalScope->queryContainer(to, 1, ghidra_decompiler::Address())) return;
        std::string nameInScope;
        ghidra_decompiler::Scope* scope = scopeOf(arch_, name, nameInScope);
        const std::vector<std::string> path = demangledPath(name);
        const std::string& given = path.empty() ? name : path.back();
        if (given == nameInScope) {
            ghidra_decompiler::SymbolEntry* entry = scope->addSymbol(nameInScope, type, to, ghidra_decompiler::Address());
            scope->setAttribute(entry->getSymbol(), ghidra_decompiler::Varnode::namelock | ghidra_decompiler::Varnode::typelock);
        } else {
            addLabelledSymbol(arch_, scope, to, given, nameInScope, type);
        }
        giveToScope(arch_, scope, to);
    };
    auto isData = [&](const Address& at) {
        MemoryBlock* block = memory->getBlock(at);
        return block && !block->isExecute();
    };

    for (Data* data : program_->getListing()->getAllData()) {
        if (!data || !dynamic_cast<StringDataType*>(data->getDataType()) || !isData(data->getAddress())) continue;
        std::ostringstream name;
        name << "s_" << std::hex << data->getAddress().getOffset();
        const Symbol* symbol = symbols->getPrimarySymbol(data->getAddress());
        add(data->getAddress(), symbol && symbol->getSource() != SourceType::DEFAULT ? symbol->getName() : name.str(),
            arch_->types->getTypeArray(data->getLength(), arch_->types->getTypeChar(1)));
    }
    // As Ghidra's reference analyzers create data: the first instruction that reads or
    // writes an address gives the size of what is there, and an address without a symbol
    // gets a name.
    std::map<Address, std::pair<Address, int>> used; // address -> first instruction, size
    Listing* listing = program_->getListing();
    for (Reference* reference : program_->getReferenceManager()->getAllReferences()) {
        if (!reference || !reference->getReferenceType() || reference->getReferenceType()->isFlow() ||
            !reference->getToAddress().isMemoryAddress() || !isData(reference->getToAddress()))
            continue;
        const Instruction* user = listing->getInstructionAt(reference->getFromAddress());
        if (!user) continue;
        const RefType* use = reference->getReferenceType();
        // Ghidra creates data where an instruction reads, not where it only writes.
        int size = use->isRead() && !use->isWrite() ? user->getOperandSize(reference->getOperandIndex()) : 0;
        if (size != 1 && size != 2 && size != 4 && size != 8) size = 0;
        auto& known = used.emplace(reference->getToAddress(), std::make_pair(reference->getFromAddress(), 0)).first->second;
        if (size && (!known.second || reference->getFromAddress() < known.first))
            known = {reference->getFromAddress(), size};
    }
    auto undefined = [&](const Address& at) {
        const auto use = used.find(at);
        if (use == used.end()) return arch_->types->getBase(1, ghidra_decompiler::TYPE_UNKNOWN, "undefined");
        return usedDataType(*arch_, *program_, at, use->second.second);
    };
    SymbolIterator it = symbols->getAllProgramSymbols();
    while (it.hasNext()) {
        Symbol* symbol = it.next();
        if (symbol && symbol->getSymbolType() == SymbolType::GLOBAL_VARIABLE && isData(symbol->getAddress()))
            add(symbol->getAddress(), symbol->getName(), undefined(symbol->getAddress()));
    }
    for (const auto& use : used) {
        ghidra_decompiler::Datatype* type = undefined(use.first);
        add(use.first, defaultDataName(*arch_, *program_, use.first, type), type);
    }
}

void AnalysisBridge::bridgeLabels() {
    if (!program_ || !arch_) return;

    SymbolTable* symTable = program_->getSymbolTable();
    if (!symTable) return;

    ghidra_decompiler::AddrSpace* codeSpc = getCodeSpace();
    ghidra_decompiler::Scope* globalScope = getGlobalScope();
    if (!codeSpc || !globalScope) return;

    SymbolIterator symIter = symTable->getAllProgramSymbols();
    int bridgedCount = 0;

    while (symIter.hasNext()) {
        Symbol* sym = symIter.next();
        if (!sym || !sym->isPrimary()) continue;

        uint64_t addrVal = static_cast<uint64_t>(sym->getAddress().getOffset());
        if (addrVal == 0) continue;

        uint64_t mappedAddr = mapAddress(addrVal);
        if (symbolNames_.find(mappedAddr) != symbolNames_.end()) continue;

        std::string symName = sym->getName();
        if (symName.empty()) continue;

        ghidra_decompiler::Address decompAddr(codeSpc, mappedAddr);
        if (globalScope->queryFunction(decompAddr)) continue;
        if (globalScope->queryCodeLabel(decompAddr)) continue;
        if (globalScope->queryContainer(decompAddr, 1, ghidra_decompiler::Address())) continue;  // data

        SymbolType symType = sym->getSymbolType();
        if (isFunctionType(symType)) continue;

        try {
            if (symType == SymbolType::LABEL) {
                // A case lies in the namespace of its switch, and shows it in its name.
                const Namespace* space = sym->getParentNamespace();
                if (space && space->getName().compare(0, 8, "switchD_") == 0) {
                    symName = space->getName() + "_" + symName;
                    ghidra_decompiler::Scope* scope = namespaceScope(arch_, space->getName() + "::", space->getName(), globalScope);
                    scope->addCodeLabel(decompAddr, symName);
                    giveToScope(arch_, scope, decompAddr);
                } else {
                    globalScope->addCodeLabel(decompAddr, symName);
                }
                symbolNames_[mappedAddr] = symName;
                bridgedCount++;
            }
        } catch (...) {
        }
    }

    // A jump gives its target a name, as in Ghidra's listing.
    for (Reference* reference : program_->getReferenceManager()->getAllReferences()) {
        const RefType* flow = reference ? reference->getReferenceType() : nullptr;
        if (!flow || !flow->isJump() || flow->isComputed() || !reference->getToAddress().isMemoryAddress()) continue;
        const uint64_t target = mapAddress(static_cast<uint64_t>(reference->getToAddress().getOffset()));
        ghidra_decompiler::Address at(codeSpc, target);
        const MemoryBlock* block = program_->getMemory()->getBlock(reference->getToAddress());
        if (!block || !block->isExecute() || globalScope->queryFunction(at) || globalScope->queryCodeLabel(at) ||
            globalScope->queryContainer(at, 1, ghidra_decompiler::Address()))
            continue;
        std::ostringstream name;
        name << "LAB_" << std::hex << std::setw(8) << std::setfill('0') << target;
        globalScope->addCodeLabel(at, name.str());
        bridgedCount++;
    }

    if (std::getenv("ENIGMA_DEBUG") && bridgedCount > 0) {
        std::cerr << "[AnalysisBridge] Bridged " << bridgedCount << " labels into arch->symboltab\n";
    }
}

void AnalysisBridge::bridgeReadOnlyRanges() {
    if (!program_ || !arch_) return;

    Memory* mem = program_->getMemory();
    if (!mem) return;

    ghidra_decompiler::AddrSpace* dataSpace = arch_->getDefaultDataSpace();
    if (!dataSpace) return;

    int rangeCount = 0;
    for (const auto& block : mem->getBlocks()) {
        if (!block) continue;
        if (block->isWrite() || block->getSize() == 0) continue;
        // The loader's view of the file header at address 0 is not memory of the
        // image: a load through a null pointer has no constant value.
        if (block->getName() == "ELF_HEADER") continue;

        uint64_t startVal = static_cast<uint64_t>(block->getStart().getOffset());
        uint64_t endVal = static_cast<uint64_t>(block->getEnd().getOffset());

        uint64_t startMapped = mapAddress(startVal);
        uint64_t endMapped = mapAddress(endVal);

        if (endMapped <= startMapped) continue;

        ghidra_decompiler::Range range(dataSpace, startMapped, endMapped);
        arch_->symboltab->setPropertyRange(ghidra_decompiler::Varnode::readonly, range);
        rangeCount++;
    }

    // As Ghidra's MappedEntry.getMutabilityOfAddress(): what an instruction writes is not
    // constant, whatever its section says. Else its first value is folded into the code,
    // and the branches that value does not take disappear.
    if (ReferenceManager* references = program_->getReferenceManager()) {
        for (Reference* reference : references->getAllReferences()) {
            const RefType* type = reference ? reference->getReferenceType() : nullptr;
            if (!type || !type->isWrite() || !reference->getToAddress().isMemoryAddress()) continue;
            const uint64_t at = mapAddress(static_cast<uint64_t>(reference->getToAddress().getOffset()));
            arch_->symboltab->clearPropertyRange(ghidra_decompiler::Varnode::readonly,
                                                 ghidra_decompiler::Range(dataSpace, at, at));
        }
    }

    if (std::getenv("ENIGMA_DEBUG") && rangeCount > 0) {
        std::cerr << "[AnalysisBridge] Marked " << rangeCount << " read-only ranges\n";
    }
}

ghidra_decompiler::Datatype* AnalysisBridge::toDecompilerDatatype(DataType* dt) {
    namespace dec = ghidra_decompiler;
    static const std::unordered_map<std::string, dec::type_metatype> pointerSizedTypedefs = {
        {"size_t", dec::TYPE_UINT}, {"ssize_t", dec::TYPE_INT},
        {"ptrdiff_t", dec::TYPE_INT}, {"intptr_t", dec::TYPE_INT},
        {"uintptr_t", dec::TYPE_UINT}, {"SIZE_T", dec::TYPE_UINT},
        {"DWORD_PTR", dec::TYPE_UINT}, {"INT_PTR", dec::TYPE_INT},
        {"UINT_PTR", dec::TYPE_UINT}, {"LONG_PTR", dec::TYPE_INT},
        {"ULONG_PTR", dec::TYPE_UINT}, {"LPARAM", dec::TYPE_INT},
        {"WPARAM", dec::TYPE_UINT}, {"LRESULT", dec::TYPE_INT}
    };
    if (!dt || !arch_ || !arch_->types) return nullptr;

    std::string name = dt->getName();
    if (name.empty()) return nullptr;
    dec::TypeFactory* tf = arch_->types;

    auto known = typeCache_.find(name);
    if (known != typeCache_.end()) return known->second;
    dec::Datatype* result = nullptr;
    int size = dt->getLength();

    // Structures, unions and enumerations travel as the XML Ghidra's client sends:
    // only that form keeps member offsets, the total size and "incomplete".
    std::ostringstream xml;
    dec::XmlEncode encoder(xml, false);
    auto open = [&](const char* metatype) {
        encoder.openElement(dec::ELEM_TYPE);
        encoder.writeString(dec::ATTRIB_NAME, name);
        encoder.writeSignedInteger(dec::ATTRIB_SIZE, size);
        encoder.writeString(dec::ATTRIB_METATYPE, metatype);
    };
    auto finish = [&]() -> dec::Datatype* {
        encoder.closeElement(dec::ELEM_TYPE);
        std::istringstream in(xml.str());
        dec::XmlDecode decoder(arch_);
        decoder.ingestStream(in);
        return tf->decodeType(decoder);
    };
    auto composite = [&](Composite* comp, const char* metatype) {
        // Fields may point back: let them find a stub under this name.
        bool isUnion = comp->isNotYetDefined() ? false : dynamic_cast<Union*>(dt) != nullptr;
        if (!comp->isNotYetDefined())
            typeCache_[name] = isUnion ? static_cast<dec::Datatype*>(tf->getTypeUnion(name))
                                       : static_cast<dec::Datatype*>(tf->getTypeStruct(name));
        std::vector<std::pair<DataTypeComponent*, dec::Datatype*>> fields;
        for (DataTypeComponent* member : comp->getComponents()) {
            if (!member || member->isUndefined()) continue;
            if (auto* type = toDecompilerDatatype(member->getDataType())) fields.emplace_back(member, type);
        }
        open(metatype);
        if (comp->isNotYetDefined()) encoder.writeBool(dec::ATTRIB_INCOMPLETE, true);
        for (const auto& field : fields) {
            int offset = field.first->getOffset();
            std::string fieldName = field.first->getFieldName();
            encoder.openElement(dec::ELEM_FIELD);
            encoder.writeString(dec::ATTRIB_NAME, fieldName.empty() ? "field_" + std::to_string(offset) : fieldName);
            encoder.writeSignedInteger(dec::ATTRIB_OFFSET, isUnion ? 0 : offset);
            if (isUnion) encoder.writeSignedInteger(dec::ATTRIB_ID, field.first->getOrdinal());
            field.second->encodeRef(encoder);
            encoder.closeElement(dec::ELEM_FIELD);
        }
        return finish();
    };

    try {
        if (auto* existing = tf->findByName(name)) {
            result = existing;
        } else if (auto* td = dynamic_cast<TypeDef*>(dt)) {
            DataType* base = td->getBaseDataType();
            auto* target = base && base != dt ? toDecompilerDatatype(base) : nullptr;
            // ApplyDataArchiveAnalyzer describes these by the "int"/"uint" of a 32-bit target
            auto pointerSized = pointerSizedTypedefs.find(name);
            if (pointerSized != pointerSizedTypedefs.end() && dynamic_cast<AbstractIntegerDataType*>(base))
                target = tf->getBase(tf->getSizeOfPointer(), pointerSized->second);
            if (target) result = tf->getTypedef(target, name, 0, 0);
        } else if (auto* st = dynamic_cast<Structure*>(dt)) {
            result = composite(st, "struct");
        } else if (auto* un = dynamic_cast<Union*>(dt)) {
            result = composite(un, "union");
        } else if (auto* en = dynamic_cast<Enum*>(dt)) {
            open("enum_uint");
            std::vector<long long> values = en->getValues();
            std::vector<std::string> names = en->getNames();
            for (size_t i = 0; i < std::min(values.size(), names.size()); ++i) {
                encoder.openElement(dec::ELEM_VAL);
                encoder.writeString(dec::ATTRIB_NAME, names[i]);
                encoder.writeSignedInteger(dec::ATTRIB_VALUE, values[i]);
                encoder.closeElement(dec::ELEM_VAL);
            }
            result = finish();
        } else if (auto* arr = dynamic_cast<Array*>(dt)) {
            if (auto* element = toDecompilerDatatype(arr->getDataType()))
                result = tf->getTypeArray(arr->getNumElements(), element);
        } else if (auto* ptr = dynamic_cast<Pointer*>(dt)) {
            DataType* target = ptr->getDataType();
            // The type manager takes 8 bytes for every program; the target knows better.
            if (dt->hasLanguageDependantLength()) size = tf->getSizeOfPointer();
            dec::Datatype* to = target && target != dt ? toDecompilerDatatype(target) : nullptr;
            result = tf->getTypePointer(size, to ? to : tf->getTypeVoid(), arch_->getDefaultDataSpace()->getWordSize());
        } else if (dynamic_cast<FunctionDefinition*>(dt)) {
            result = tf->getTypeCode();
        } else if (name == "undefined") {
            result = tf->getBase(1, dec::TYPE_UNKNOWN);
        } else if (name.compare(0, 9, "undefined") == 0) {
            result = tf->getBase(size, dec::TYPE_UNKNOWN);
        } else if (dynamic_cast<UnsignedCharDataType*>(dt)) {
            // The core only knows "byte", which is a number; this is a character.
            encoder.openElement(dec::ELEM_TYPE);
            encoder.writeString(dec::ATTRIB_NAME, name);
            encoder.writeSignedInteger(dec::ATTRIB_SIZE, size);
            encoder.writeString(dec::ATTRIB_METATYPE, "uint");
            encoder.writeBool(dec::ATTRIB_CHAR, true);
            result = finish();
        } else if (auto* integer = dynamic_cast<AbstractIntegerDataType*>(dt)) {
            // The core has its own names for these ("int8"); only size and sign matter.
            result = tf->getBase(size, integer->isSigned() ? dec::TYPE_INT : dec::TYPE_UINT);
        } else if (dynamic_cast<AbstractFloatDataType*>(dt)) {
            result = tf->getBase(size, dec::TYPE_FLOAT);
        }
    } catch (const dec::LowlevelError& e) {
        std::cerr << "AnalysisBridge::toDecompilerDatatype: the decompiler refused type " << name
                  << ": " << e.explain << "\n";
    }
    if (result) typeCache_[name] = result;
    else typeCache_.erase(name);
    return result;
}

bool AnalysisBridge::prototypeOf(Function* func, const std::set<uint64_t>& members,
                                 ghidra_decompiler::PrototypePieces& pieces, bool& returnKnown) {
    pieces.model = arch_->defaultfp;
    pieces.name = func->getName();
    // A mangled name leaves the return type open: it stays to be inferred.
    returnKnown = func->getReturnType() != nullptr;
    pieces.outtype = returnKnown ? toDecompilerDatatype(func->getReturnType()) : arch_->types->getTypeVoid();
    bool complete = pieces.outtype != nullptr;
    const auto& params = func->getParameters();
    if (members.count(static_cast<uint64_t>(func->getEntryPoint().getOffset())) &&
        (params.empty() || params[0]->getName() != "this")) {
        ghidra_decompiler::TypeFactory* types = arch_->types;
        pieces.model = arch_->getModel("__thiscall"); // every Architecture has one
        // Ghidra makes a namespace a class when the demangler finds a function in it that must
        // take `this`, a constructor for example. Then this function's `this` points to it, too.
        const std::vector<std::string> path = functionPath(*func);
        DataType* owner = nullptr;
        for (FunctionIterator it = program_->getFunctionManager()->getFunctions(true); path.size() > 1 && !owner && it.hasNext();) {
            const Function* other = it.next();
            if (!other || other->getParameters().empty() || other->getParameters()[0]->getName() != "this") continue;
            const std::vector<std::string> theirs = functionPath(*other);
            if (theirs.size() == path.size() && std::equal(path.begin(), path.end() - 1, theirs.begin()))
                if (const auto* pointer = dynamic_cast<const Pointer*>(other->getParameters()[0]->getDataType())) owner = pointer->getDataType();
        }
        ghidra_decompiler::Datatype* target = owner ? toDecompilerDatatype(owner) : nullptr;
        pieces.intypes.push_back(types->getTypePointer(types->getSizeOfPointer(), target ? target : types->getTypeVoid(),
                                                       arch_->getDefaultDataSpace()->getWordSize()));
        pieces.innames.push_back("this");
    }
    if (!params.empty() && params[0]->getName() == "this") pieces.model = arch_->getModel("__thiscall");
    for (Variable* param : func->getParameters()) {
        pieces.intypes.push_back(toDecompilerDatatype(param->getDataType()));
        pieces.innames.push_back(param->getName());
        complete = complete && pieces.intypes.back();
    }
    pieces.firstVarArgSlot = func->getSignature() && func->getSignature()->hasVarArgs()
        ? static_cast<int>(pieces.intypes.size()) : -1;
    return complete;
}

// The convention is known if the function takes `this`, if it has a signature and lies in a
// namespace, or if the type of a parameter is known; Ghidra's demangler and its Call
// Convention ID analyzer leave all others "unknown", and the decompiler finds out.
void AnalysisBridge::setConvention(ghidra_decompiler::Funcdata& fd, const std::vector<std::string>& path) {
    ghidra_decompiler::FuncProto& prototype = fd.getFuncProto();
    // A mangled name states a signature even if a class passed by value keeps us from using it;
    // only "v" stands for no parameters.
    // Directly in std there are functions and no classes: Ghidra's demangler does not ask for `this`
    // there, and leaves the convention open.
    const bool standard = path.size() == 2 && path[0] == "std";
    bool known = prototype.hasThisPointer() || (path.size() > 1 && !standard) || (!path.empty() && !prototype.isInputLocked());
    // The analyzer passes over thunks.
    FunctionManager* functions = program_ ? program_->getFunctionManager() : nullptr;
    const Function* function = functions
        ? functions->getFunctionAt(Address(getRamSpace(), static_cast<int64_t>(fd.getAddress().getOffset()))) : nullptr;
    const bool thunk = function && function->isThunk();
    if (thunk) known = prototype.hasThisPointer();
    for (int i = 0; !known && !standard && !thunk && prototype.isInputLocked() && i < prototype.numParams(); ++i)
        known = prototype.getParam(i)->getType()->getMetatype() != ghidra_decompiler::TYPE_UNKNOWN;
    if (!known) {
        static const std::string unknown = "unknown";
        ghidra_decompiler::ProtoModel* model = arch_->getModel(unknown);
        prototype.setModel(model ? model : arch_->createUnknownModel(unknown));
    }
    prototype.setModelLock(known);
}

// Names made up for want of a better one are no more than a proposal (Ghidra:
// LocalSymbolMap.isUserDefinedName).
void AnalysisBridge::unlockDefaultNames(ghidra_decompiler::FuncProto& prototype) {
    for (int i = 0; i < prototype.numParams(); ++i)
        if (prototype.getParam(i)->getName().compare(0, 6, "param_") == 0) prototype.getParam(i)->setNameLock(false);
}

void AnalysisBridge::bridgeFunctionSignatures(const std::set<uint64_t>& members, bool readOnly) {
    if (!program_ || !arch_) return;
    FunctionManager* fm = program_->getFunctionManager();
    ghidra_decompiler::Scope* globalScope = getGlobalScope();
    if (!fm || !globalScope) return;

    FunctionIterator fit = fm->getFunctions(true);
    while (fit.hasNext()) {
        Function* func = fit.next();
        if (!func) continue;
        // Only a declared signature replaces what the decompiler infers; library
        // prototypes come from bridgeImportSignatures().
        SignatureSource source = func->getSignatureSource();
        ghidra_decompiler::Funcdata* fd = globalScope->queryFunction(ghidra_decompiler::Address(
            getCodeSpace(), mapAddress(static_cast<uint64_t>(func->getEntryPoint().getOffset()))));
        if (!fd) continue;
        if (!isDeclaredSignature(source) && source != SignatureSource::IMPORT_HEURISTIC) {
            if (fd->getFuncProto().isInputLocked()) continue;
            // Ghidra's client sends the parameters up to one whose storage is unknown, a class by
            // value, and locks none of them. prototypeOf() adds the `this` of listed members.
            if (!readOnly && func->getParameters().empty() && !func->getReturnType() &&
                DemangledSignatureAnalyzer::apply(program_, func, false, DemangledSignatureAnalyzer::ByValue::Stop)) {
                ghidra_decompiler::PrototypePieces known;
                bool returns = false;
                if (prototypeOf(func, members, known, returns)) {
                    fd->getFuncProto().setPieces(known);
                    fd->getFuncProto().setInputLock(false); // takes the locks of the names with it
                    for (int i = 0; i < fd->getFuncProto().numParams(); ++i) fd->getFuncProto().getParam(i)->setNameLock(true);
                    if (!returns) fd->getFuncProto().setOutputLock(false);
                    unlockDefaultNames(fd->getFuncProto());
                }
                while (!func->getParameters().empty()) func->removeVariable(func->getParameters().front());
                func->setSignatureSource(SignatureSource::UNKNOWN);
                func->setReturnType(nullptr);
            } else if (!func->getParameters().empty() || func->getReturnType()) {
                // Ghidra's FunctionPrototype.grabFromFunction for a DEFAULT source: the
                // parameters and return are sent, but their types are not locked, so the
                // decompiler may recover the prototype itself (LocalSymbolMap.grabFromFunction).
                ghidra_decompiler::PrototypePieces known;
                bool returns = false;
                if (prototypeOf(func, members, known, returns)) {
                    fd->getFuncProto().setPieces(known);
                    fd->getFuncProto().setInputLock(false);
                    if (!returns) fd->getFuncProto().setOutputLock(false);
                    unlockDefaultNames(fd->getFuncProto());
                }
            }
            if (readOnly && !func->getCallingConvention()) {
                // Ghidra's FunctionPrototype.grabFromFunction for a function without a calling
                // convention: model name "unknown", model lock off (the decompiler chooses).
                ghidra_decompiler::FuncProto& proto = fd->getFuncProto();
                static const std::string unknownName = "unknown";
                ghidra_decompiler::ProtoModel* model = arch_->getModel(unknownName);
                proto.setModel(model ? model : arch_->createUnknownModel(unknownName));
                proto.setModelLock(false);
            } else {
                setConvention(*fd, functionPath(*func));
            }
            continue;
        }

        ghidra_decompiler::PrototypePieces pieces;
        bool returnKnown = false;
        if (!prototypeOf(func, members, pieces, returnKnown)) continue;
        fd->getFuncProto().setPieces(pieces);
        if (!returnKnown) fd->getFuncProto().setOutputLock(false);
        if (!isDeclaredSignature(source)) setConvention(*fd, functionPath(*func));
        unlockDefaultNames(fd->getFuncProto());
    }
}

void AnalysisBridge::bridgeNoReturnFlags() {
    if (!program_ || !arch_) return;
    FunctionManager* fm = program_->getFunctionManager();
    if (!fm) return;

    ghidra_decompiler::AddrSpace* codeSpc = getCodeSpace();
    ghidra_decompiler::Scope* globalScope = getGlobalScope();
    if (!codeSpc || !globalScope) return;

    FunctionIterator fit = fm->getFunctions(true);
    int totalFuncs = 0, noReturnSet = 0;

    while (fit.hasNext()) {
        Function* func = fit.next();
        if (!func) continue;
        uint64_t addrVal = static_cast<uint64_t>(func->getEntryPoint().getOffset());
        if (addrVal == 0) continue;
        uint64_t mappedAddr = mapAddress(addrVal);
        ghidra_decompiler::Address decompAddr(codeSpc, mappedAddr);
        ghidra_decompiler::Funcdata* fd = globalScope->queryFunction(decompAddr);
        if (!fd) continue;
        totalFuncs++;

        if (func->hasNoReturn()) {
            fd->getFuncProto().setNoReturn(true);
            noReturnSet++;
        }
    }

    // Also apply TypeDatabase no-return info for external functions
    if (typeDB_) {
        for (const auto& pair : symbolNames_) {
            if (pair.first == 0) continue;
            ghidra_decompiler::Address addr(codeSpc, pair.first);
            ghidra_decompiler::Funcdata* fd = globalScope->queryFunction(addr);
            if (!fd) continue;
            if (typeDB_->isNoReturn(pair.second)) {
                fd->getFuncProto().setNoReturn(true);
                noReturnSet++;
            }
        }
    }

    if (std::getenv("ENIGMA_DEBUG"))
        std::cerr << "[AnalysisBridge] bridgeNoReturnFlags: " << totalFuncs << " funcs, "
                  << noReturnSet << " no-return set\n";
}

ghidra_decompiler::Datatype* AnalysisBridge::resolveTypeName(const std::string& typeName) {
    if (!arch_ || !arch_->types) return nullptr;
    ghidra_decompiler::TypeFactory* tf = arch_->types;

    // Check cache
    auto cacheIt = typeCache_.find(typeName);
    if (cacheIt != typeCache_.end()) return cacheIt->second;

    // Check if already in TypeFactory
    ghidra_decompiler::Datatype* existing = tf->findByName(typeName);
    if (existing) {
        typeCache_[typeName] = existing;
        return existing;
    }

    // Map common Windows type names to decompiler types
         if (typeName == "void" || typeName == "Void")                         { auto* t = tf->getTypeVoid(); typeCache_[typeName] = t; return t; }
    else if (typeName == "BOOL" || typeName == "BOOLEAN" || typeName == "bool") { auto* t = tf->getBase(1, ghidra_decompiler::TYPE_BOOL); typeCache_[typeName] = t; return t; }
    else if (typeName == "BYTE"  || typeName == "CHAR"  || typeName == "char")  { auto* t = tf->getBase(1, ghidra_decompiler::TYPE_UINT); typeCache_[typeName] = t; return t; }
    else if (typeName == "WORD"  || typeName == "wchar_t" || typeName == "WCHAR" ||
             typeName == "short" || typeName == "SHORT" || typeName == "USHORT") { auto* t = tf->getBase(2, ghidra_decompiler::TYPE_UINT); typeCache_[typeName] = t; return t; }
    else if (typeName == "INT"   || typeName == "int"   || typeName == "INT32" ||
             typeName == "LONG"  || typeName == "long"  || typeName == "HRESULT" ||
             typeName == "NTSTATUS" || typeName == "SCODE" || typeName == "BOOL32")
                                                                              { auto* t = tf->getBase(4, ghidra_decompiler::TYPE_INT); typeCache_[typeName] = t; return t; }
    else if (typeName == "UINT"  || typeName == "UINT32"|| typeName == "DWORD" ||
             typeName == "ULONG" || typeName == "COLORREF"||typeName == "LSTATUS"||
             typeName == "ATOM"  || typeName == "REGSAM"|| typeName == "SECURITY_INFORMATION")
                                                                              { auto* t = tf->getBase(4, ghidra_decompiler::TYPE_UINT); typeCache_[typeName] = t; return t; }
    else if (typeName == "LONGLONG"  || typeName == "INT64" || typeName == "LONG64" ||
             typeName == "LONG_PTR"  || typeName == "LARGE_INTEGER" || typeName == "time_t") { auto* t = tf->getBase(8, ghidra_decompiler::TYPE_INT); typeCache_[typeName] = t; return t; }
    else if (typeName == "ULONGLONG" || typeName == "UINT64" || typeName == "DWORD64" ||
             typeName == "DWORD_PTR" || typeName == "ULONG_PTR" || typeName == "SIZE_T"  ||
             typeName == "size_t"    || typeName == "ULARGE_INTEGER")
                                                                              { auto* t = tf->getBase(8, ghidra_decompiler::TYPE_UINT); typeCache_[typeName] = t; return t; }
    else if (typeName == "float"  || typeName == "FLOAT")                       { auto* t = tf->getBase(4, ghidra_decompiler::TYPE_FLOAT); typeCache_[typeName] = t; return t; }
    else if (typeName == "double" || typeName == "DOUBLE"||typeName=="LONGDOUBLE") { auto* t = tf->getBase(8, ghidra_decompiler::TYPE_FLOAT); typeCache_[typeName] = t; return t; }
    else if (typeName == "SOCKET" || typeName == "HANDLE" || typeName == "HANDLE" ||
             typeName == "HWND"   || typeName == "HMODULE"|| typeName == "HINSTANCE"||
             typeName == "HKEY"   || typeName == "HDC"    || typeName == "HFONT" ||
             typeName == "HBRUSH" || typeName == "HCURSOR"|| typeName == "HICON" ||
             typeName == "HGDIOBJ"|| typeName == "HBITMAP"|| typeName == "HMENU" ||
             typeName == "HRSRC"  || typeName == "HLOCAL" || typeName == "HGLOBAL"||
             typeName == "HIMAGELIST"||typeName == "SC_HANDLE"||typeName=="HPROVIDER"||
             typeName == "HCRYPTPROV"||typeName=="HCRYPTKEY"||typeName=="HCRYPTHASH"||
             typeName == "BCRYPT_ALG_HANDLE"||typeName=="BCRYPT_KEY_HANDLE"||
             typeName == "BCRYPT_HASH_HANDLE"||typeName=="BCRYPT_HANDLE")       { auto* p = tf->getTypePointer(tf->getSizeOfPointer(), tf->getTypeVoid(), 1); typeCache_[typeName] = p; return p; }
    // String pointer types: map to char*/wchar16* so call sites show real strings
    else if (typeName == "const char*"  || typeName == "char*"      ||
             typeName == "LPCSTR"       || typeName == "LPSTR"      ||
             typeName == "PCSTR"        || typeName == "PSTR"       ||
             typeName == "LPCCH"        || typeName == "LPCH"       ||
             typeName == "const wchar_t*" || typeName == "wchar_t*" ||
             typeName == "LPCWSTR"      || typeName == "LPWSTR"     ||
             typeName == "PCWSTR"       || typeName == "PWSTR"      ||
             typeName == "LPCWCH"       || typeName == "LPWCH") {
        bool wide = (typeName.find('W') != std::string::npos ||
                     typeName.find("wchar") != std::string::npos);
        // "char" and "wchar16" are cached core types; fall back to a
        // plain 1/2-byte integer if unavailable.
        ghidra_decompiler::Datatype* ch = tf->findByName(wide ? "wchar16" : "char");
        if (!ch)
            ch = tf->getBase(wide ? 2 : 1, ghidra_decompiler::TYPE_INT);
        auto* p = tf->getTypePointer(tf->getSizeOfPointer(), ch, 1);
        typeCache_[typeName] = p;
        return p;
    }
    else if (typeName.find("LP") == 0 || typeName.find("P") == 0 ||
             typeName.find("LPC") == 0 || typeName.find("*") != std::string::npos ||
             typeName.find("H") == 0 || typeName.find("PF") == 0) {
        // Handle pointer types generically
        if (typeName == "LPVOID" || typeName == "PVOID" || typeName == "LPCVOID" ||
            typeName == "FARPROC" || typeName == "PSID" || typeName == "PACL" ||
            typeName == "PHANDLE" || typeName == "PHKEY" || typeName == "PULONG" ||
            typeName == "LPDWORD" || typeName == "PDWORD" || typeName == "PDWORD_PTR" ||
            typeName == "PLONG" || typeName == "LPLONG" || typeName == "PBOOL" ||
            typeName == "LPBOOL" || typeName == "LPBYTE" || typeName == "PBYTE" ||
            typeName == "PSTR" || typeName == "LPSTR" || typeName == "PWSTR" ||
            typeName == "LPWSTR" || typeName == "LPCSTR" || typeName == "LPCWSTR" ||
            typeName == "PCSTR" || typeName == "PCWSTR" || typeName == "PUCHAR" ||
            typeName == "PCHAR" || typeName == "LPARAM" || typeName == "WPARAM" ||
            typeName == "LRESULT" || typeName == "LPMSG" || typeName == "LPRECT" ||
            typeName == "LPPOINT" || typeName == "LPSIZE" || typeName == "LPSYSTEMTIME" ||
            typeName == "LPSTARTUPINFOA" || typeName == "LPSTARTUPINFOW" ||
            typeName == "LPPROCESS_INFORMATION" || typeName == "LPSECURITY_ATTRIBUTES" ||
            typeName == "LPOVERLAPPED" || typeName == "LPPAINTSTRUCT" ||
            typeName == "LPDEBUG_EVENT" || typeName == "LPEXCEPTION_POINTERS" ||
            typeName == "LPTOP_LEVEL_EXCEPTION_FILTER" || typeName == "PEXCEPTION_POINTERS" ||
            typeName == "LPCRITICAL_SECTION" || typeName == "LPSERVICE_STATUS" ||
            typeName == "LPWSADATA" || typeName == "LPWIN32_FIND_DATAA" ||
            typeName == "LPWIN32_FIND_DATAW" || typeName == "LPITEMIDLIST" ||
            typeName == "LPBROWSEINFOA" || typeName == "LPBROWSEINFOW" ||
            typeName == "LPINITCOMMONCONTROLSEX" || typeName == "LPTHREAD_START_ROUTINE" ||
            typeName == "LPTHREADENTRY32" || typeName == "LPMODULEENTRY32W" ||
            typeName == "LPPROCESSENTRY32W" || typeName == "PFLS_CALLBACK_FUNCTION" ||
            typeName == "PIO_APC_ROUTINE" || typeName == "PIO_STATUS_BLOCK" ||
            typeName == "POBJECT_ATTRIBUTES" || typeName == "PMEMORY_BASIC_INFORMATION" ||
            typeName == "PSLIST_HEADER" || typeName == "PSLIST_ENTRY" ||
            typeName == "LPTEXTMETRICA" || typeName == "LPTEXTMETRICW" ||
            typeName == "PULARGE_INTEGER" || typeName == "LPOVERLAPPED_COMPLETION_ROUTINE" ||
            typeName == "PVOID" || typeName == "PBYTE" || typeName == "PCHAR" ||
            typeName == "FILE*" || typeName == "struct hostent*") {
            int ptrSize = tf->getSizeOfPointer();
            ghidra_decompiler::Datatype* voidType = tf->getTypeVoid();
            auto* tp = tf->getTypePointer(ptrSize, voidType, 1);
            typeCache_[typeName] = tp;
            return tp;
        }
    // Handle string types with known prefixes
    } else if (typeName == "string" || typeName == "String" || typeName == "std::string") {
        // As a simplification, treat as char pointer (opaque)
        int ptrSize = tf->getSizeOfPointer();
        ghidra_decompiler::Datatype* ch = tf->getBase(1, ghidra_decompiler::TYPE_INT);
        auto* tp = tf->getTypePointer(ptrSize, ch, 1);
        typeCache_[typeName] = tp;
        return tp;
    }

    // Fallback: pointer-sized opaque type for any unrecognized name
    int ptrSize = tf->getSizeOfPointer();
    ghidra_decompiler::Datatype* voidType = tf->getTypeVoid();
    auto* tp = tf->getTypePointer(ptrSize, voidType, 1);
    typeCache_[typeName] = tp;
    return tp;
}

/// Strip import name decorations (thunk_ prefix, _thunk suffix, DelayLoad_ prefix)
/// to recover the raw API name for TypeDatabase lookup.
static std::string cleanImportName(const std::string& raw) {
    std::string name = raw;
    // Strip known prefixes
    static const char* prefixes[] = {"thunk_", "DelayLoad_", "__imp_", "imp_"};
    for (const char* pfx : prefixes) {
        size_t len = std::strlen(pfx);
        if (name.size() > len && name.rfind(pfx, 0) == 0) {
            name = name.substr(len);
            break;
        }
    }
    // Strip known suffixes
    static const char* suffixes[] = {"_thunk"};
    for (const char* sfx : suffixes) {
        size_t len = std::strlen(sfx);
        if (name.size() > len && name.rfind(sfx) == name.size() - len) {
            name = name.substr(0, name.size() - len);
            break;
        }
    }
    return name;
}

// Lock the prototype the TypeDatabase has for the name of the function.
ghidra_decompiler::Datatype* AnalysisBridge::clibType(const std::string& text) {
    namespace dec = ghidra_decompiler;
    dec::TypeFactory* types = arch_->types;
    if (text.size() > 2 && text.compare(text.size() - 2, 2, " *") == 0) {
        dec::Datatype* to = clibType(text.substr(0, text.size() - 2));
        return to ? types->getTypePointer(types->getSizeOfPointer(), to, 1) : nullptr;
    }
    if (text.back() == ']') {
        const size_t open = text.rfind(" [");
        dec::Datatype* element = clibType(text.substr(0, open));
        const int count = std::atoi(text.c_str() + open + 2);
        return element && element->getSize() > 0 && count > 0 ? types->getTypeArray(count, element) : nullptr;
    }
    if (text == "void") return types->getTypeVoid();
    // The program's own type of this name comes first; the decompiler allows no second one.
    if (dec::Datatype* known = types->findByName(text)) return known;
    const ClibArchive::Type* type = ClibArchive::instance().type(text);
    if (!type) return nullptr;
    switch (type->kind) {
    case 'T': {
        // A function type of the same name, or a pointer to it
        if (type->target == text) return types->getTypeCode();
        if (type->target == text + " *") return types->getTypePointer(type->size, types->getTypeCode(), 1, text);
        dec::Datatype* target = clibType(type->target);
        if (dec::Datatype* known = types->findByName(text)) return known; // made on the way: it names itself
        return target && target->getSize() > 0 ? types->getTypedef(target, text, 0, 0) : target;
    }
    case 'S': {
        dec::TypeStruct* structure = types->getTypeStruct(text); // fields may point back to it
        std::vector<dec::TypeField> fields;
        for (const auto& field : type->fields)
            if (dec::Datatype* t = clibType(field.type))
                if (t->getSize() > 0) fields.emplace_back(field.offset, field.offset, field.name, t);
        if (type->size > 0) types->setFields(fields, {}, structure, type->size, type->size % 8 ? 4 : 8, 0);
        return structure;
    }
    case 'E': return types->getTypedef(types->getBase(type->size, dec::TYPE_UINT), text, 0, 0);
    case 'F': return types->getTypeCode();
    default: return type->size > 0 ? types->getBase(type->size, dec::TYPE_UNKNOWN) : types->getTypeVoid();
    }
}

bool AnalysisBridge::applyClibPrototype(ghidra_decompiler::Funcdata* fd, const std::string& name) {
    const ClibArchive::Prototype* known = ClibArchive::instance().prototype(name);
    if (!known) return false;
    ghidra_decompiler::PrototypePieces pieces;
    pieces.model = arch_->defaultfp;
    pieces.name = name;
    try {
        pieces.outtype = clibType(known->returnType);
        for (const auto& parameter : known->parameters) {
            ghidra_decompiler::Datatype* type = clibType(parameter.first);
            // As C passes it, and as Ghidra's ApplyFunctionSignatureCmd settles it
            // (settleCDataType): an array parameter, also through a typedef, is a pointer to
            // its element. The archive spells _setjmp's __env as __jmp_buf_tag [1]; kept as
            // an array, a 200-byte parameter goes on the stack instead of RDI.
            if (type) {
                ghidra_decompiler::Datatype* base = type;
                for (int i = 0; i < 32; ++i) {
                    ghidra_decompiler::Datatype* next = base->getTypedef();
                    if (!next || next == base) break;
                    base = next;
                }
                if (base->getMetatype() == ghidra_decompiler::TYPE_ARRAY) {
                    ghidra_decompiler::Datatype* element =
                        static_cast<ghidra_decompiler::TypeArray*>(base)->getBase();
                    if (element)
                        type = arch_->types->getTypePointer(arch_->types->getSizeOfPointer(), element, 1);
                }
            }
            pieces.intypes.push_back(type);
            pieces.innames.push_back(parameter.second);
            if (!pieces.intypes.back()) return false;
        }
        pieces.firstVarArgSlot = known->variadic ? static_cast<int>(pieces.intypes.size()) : -1;
        if (!pieces.outtype) return false;
        fd->getFuncProto().setPieces(pieces);
        setConvention(*fd, demangledPath(name)); // the archive does not state it
    } catch (const ghidra_decompiler::LowlevelError& e) {
        std::cerr << "AnalysisBridge::applyClibPrototype: the decompiler refused the archive's prototype of "
                  << name << ": " << e.explain << "\n";
        return false;
    }
    return true;
}

bool AnalysisBridge::applyLibraryPrototype(ghidra_decompiler::Funcdata* fd) {
    if (!typeDB_) return false;
    // Strip import name decorations for TypeDatabase lookup
    std::string cleanName = cleanImportName(fd->getName());
    if (cleanName.empty()) return false;

    if (arch_->types->getSizeOfPointer() == 8 && typeDB_->getPlatformName() == "Linux" &&
        applyClibPrototype(fd, cleanName))
        return true;

    std::string returnTypeStr;
    std::vector<std::string> paramTypes;
    if (!typeDB_->getFunctionType(cleanName, returnTypeStr, paramTypes))
        return false;

    // Resolve return type
    ghidra_decompiler::Datatype* retType = resolveTypeName(returnTypeStr);
    if (!retType) return false;

    // Resolve parameter types
    std::vector<ghidra_decompiler::Datatype*> resolvedParams;
    bool allResolved = true;
    for (const auto& pt : paramTypes) {
        ghidra_decompiler::Datatype* pdt = resolveTypeName(pt);
        if (!pdt) { allResolved = false; break; }
        resolvedParams.push_back(pdt);
    }
    if (!allResolved) return false;

    // Build PrototypePieces
    ghidra_decompiler::PrototypePieces pieces;
    pieces.name = cleanName;
    pieces.outtype = retType;
    pieces.intypes = resolvedParams;
    pieces.firstVarArgSlot = typeDB_->isVariadic(cleanName)
        ? static_cast<int>(paramTypes.size()) : -1;

    for (size_t i = 0; i < paramTypes.size(); i++)
        pieces.innames.push_back("param_" + std::to_string(i + 1));

    pieces.model = arch_->defaultfp;

    try {
        fd->getFuncProto().setPieces(pieces);
    } catch (const ghidra_decompiler::LowlevelError&) {
        return false;
    }
    return true;
}

void AnalysisBridge::bridgeImportSignatures() {
    if (!program_ || !arch_ || !typeDB_) return;

    ghidra_decompiler::AddrSpace* codeSpc = getCodeSpace();
    ghidra_decompiler::Scope* globalScope = getGlobalScope();
    if (!codeSpc || !globalScope) return;

    // Iterate the decompiler's global scope for FunctionSymbols.
    // The FunctionManager has import thunks named e.g. "thunk_CloseHandle"
    // or "CloseHandle_thunk"; strip decorations before TypeDatabase lookup.
    int totalFuncs = 0, typeApplied = 0;

    for (ghidra_decompiler::MapIterator it = globalScope->begin();
         it != globalScope->end(); ++it) {
        const ghidra_decompiler::SymbolEntry* entry = *it;
        if (!entry) continue;
        ghidra_decompiler::Symbol* sym = entry->getSymbol();
        if (!sym) continue;
        ghidra_decompiler::FunctionSymbol* fsym =
            dynamic_cast<ghidra_decompiler::FunctionSymbol*>(sym);
        if (!fsym) continue;
        ghidra_decompiler::Funcdata* fd = fsym->getFunction();
        if (!fd) continue;
        totalFuncs++;

        std::string funcName = fd->getName();
        if (funcName.empty()) continue;

        // Skip auto-generated names
        if (funcName.rfind("func_0x", 0) == 0)
            continue;

        // An image function takes the library prototype only if the file itself
        // names it: Ghidra applies its C library archive to every function
        // symbol of that name, but a name that analysis made up proves nothing.
        // A thunk, such as the PLT entry of an import, has the prototype of the function
        // behind it: callers call the thunk, and pass nothing if it states no parameters.
        // A declared signature, locked by bridgeFunctionSignatures(), is better
        // than the archive.
        {
            Function* pfunc = nullptr;
            if (FunctionManager* fm = program_->getFunctionManager()) {
                Address pa(getRamSpace(),
                           static_cast<int64_t>(fd->getAddress().getOffset()));
                pfunc = fm->getFunctionAt(pa);
            }
            if (pfunc && isDeclaredSignature(pfunc->getSignatureSource()))
                continue;
            // The decompiler knows send(void*, int, Kind) by the name of the C function send;
            // a C++ function keeps its mangled name when it was demangled.
            if (pfunc && (!pfunc->getMangledName().empty() || pfunc->getName().compare(0, 2, "_Z") == 0))
                continue;
            if (pfunc && !pfunc->isExternal() && !pfunc->isThunk() &&
                pfunc->getSource() != SourceType::IMPORTED)
                continue;
        }

        if (applyLibraryPrototype(fd)) typeApplied++;
    }

    if (std::getenv("ENIGMA_DEBUG"))
        std::cerr << "[AnalysisBridge] bridgeImportSignatures: " << totalFuncs
                  << " funcs, " << typeApplied << " types applied\n";
}

void AnalysisBridge::execute() {
    runAnalysis();
    enrichSymbolNames();
    bridgeFunctions();
    bridgeImports();
    bridgeFlowOverrides();
    bridgeTypes();
    bridgeFunctionSignatures();
    bridgeImportSignatures();
    bridgeNoReturnFlags();
    bridgeLabels();
    bridgeReadOnlyRanges();
}

} // namespace ghidra
