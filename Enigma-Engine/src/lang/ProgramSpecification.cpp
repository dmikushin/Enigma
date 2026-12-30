#include <ghidra/ProgramSpecification.h>

#include <ghidra/AbstractFloatDataType.h>
#include <ghidra/CompilerSpec.h>
#include <ghidra/DecompInterface.h>
#include <ghidra/DefaultProgramContext.h>
#include <ghidra/InstructionPcode.h>
#include <ghidra/Language.h>
#include <ghidra/LoadImageFill.h>
#include <ghidra/Memory.h>
#include <ghidra/MemoryBlockDefinition.h>
#include <ghidra/ParamList.h>
#include <ghidra/ParameterPieces.h>
#include <ghidra/Pointer.h>
#include <ghidra/ProgramAddressFactory.h>
#include <ghidra/ProgramDB.h>
#include <ghidra/PrototypePieces.h>
#include <ghidra/Register.h>
#include <ghidra/SleighLanguageDescription.h>
#include <ghidra/VoidDataType.h>

#include <fspec.hh>
#include <funcdata.hh>
#include <globalcontext.hh>
#include <libdecomp.hh>
#include <raw_arch.hh>
#include <sleigh.hh>
#include <sleigh_arch.hh>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <iostream>
#include <map>
#include <set>
#include <unordered_map>

namespace ghidra {

namespace dec = ghidra_decompiler;

namespace {

class MemoryImage : public dec::LoadImage {
public:
    explicit MemoryImage(const ProgramDB& program) : dec::LoadImage(program.getName()), program_(program) {}
    void loadFill(dec::uint1* ptr, dec::int4 size, const dec::Address& addr) override {
        auto* space = const_cast<AddressSpace*>(program_.getAddressFactory()->getDefaultAddressSpace());
        int available = 0;
        try {
            available = program_.getMemory()->getBytes(Address(space, static_cast<int64_t>(addr.getOffset())), ptr, size);
        } catch (const std::exception&) { // no block there
        }
        finishLoadFill(ptr, size, available, addr);
    }
    std::string getArchType() const override { return "raw"; }
    void adjustVma(long) override {}

private:
    const ProgramDB& program_;
};

class ProgramArchitecture : public dec::RawBinaryArchitecture {
public:
    ProgramArchitecture(const ProgramDB& program, std::ostream* errors)
        : dec::RawBinaryArchitecture(program.getName(), program.getArchitectureId(), errors), program_(program) {}
    void buildLoader(dec::DocumentStorage&) override {
        collectSpecFiles(*errorstream);
        loader = new MemoryImage(program_); // the architecture deletes it
    }
    void postSpecFile() override { dec::Architecture::postSpecFile(); }

private:
    const ProgramDB& program_;
};

// The spaces of the translator as address spaces of the program. Its code is in the default
// space of the program, which the loader has made.
class Spaces {
public:
    Spaces(const dec::Architecture& arch, AddressSpace* ram) {
        for (int i = 0; i < arch.numSpaces(); ++i) {
            const dec::AddrSpace* space = arch.getSpace(i);
            if (!space) continue;
            if (space == arch.getDefaultCodeSpace()) {
                known_[space] = ram;
                continue;
            }
            const int bits = static_cast<int>(space->getAddrSize()) * 8;
            const std::string& name = space->getName();
            if (space->getType() == dec::IPTR_CONSTANT) known_[space] = constant = make(name, 64, AddressSpace::TYPE_CONSTANT, i);
            else if (space->getType() == dec::IPTR_INTERNAL) known_[space] = unique = make(name, bits, AddressSpace::TYPE_UNIQUE, i);
            else if (space->getType() == dec::IPTR_SPACEBASE) known_[space] = stack = make(name, bits, AddressSpace::TYPE_STACK, i);
            else if (space->getType() == dec::IPTR_PROCESSOR && name == "register")
                known_[space] = registers = make(name, bits, AddressSpace::TYPE_REGISTER, i);
            else if (space->getType() == dec::IPTR_PROCESSOR && !space->isOtherSpace())
                known_[space] = make(name, bits, AddressSpace::TYPE_RAM, i);
        }
        const auto data = known_.find(arch.getDefaultDataSpace());
        defaultData = data == known_.end() ? ram : data->second;
    }
    // Null for the spaces that exist only inside the decompiler: join, fspec, iop
    AddressSpace* find(const dec::AddrSpace* space) const {
        const auto it = known_.find(space);
        return it == known_.end() ? nullptr : it->second;
    }
    Address address(const dec::AddrSpace* space, dec::uintb offset) const {
        AddressSpace* found = find(space);
        return found ? Address(found, static_cast<int64_t>(offset)) : Address::NO_ADDRESS;
    }

    AddressSpace *constant = nullptr, *unique = nullptr, *stack = nullptr, *registers = nullptr, *defaultData = nullptr;

private:
    AddressSpace* make(const std::string& name, int bits, int type, int index) {
        owned_.push_back(std::make_unique<GenericAddressSpace>(name, bits, type, index));
        return owned_.back().get();
    }
    std::map<const dec::AddrSpace*, AddressSpace*> known_;
    std::vector<std::unique_ptr<AddressSpace>> owned_;
};

struct PcodeCollector : dec::PcodeEmit {
    PcodeCollector(const Spaces& s, const Address& at) : spaces(s), instruction(at) {}
    void dump(const dec::Address&, dec::OpCode code, dec::VarnodeData* out, dec::VarnodeData* in, dec::int4 count) override {
        std::vector<Varnode*> inputs;
        inputs.reserve(static_cast<size_t>(count));
        for (dec::int4 i = 0; i < count; ++i) {
            if (i == 0 && (code == dec::CPUI_LOAD || code == dec::CPUI_STORE)) {
                // The first input names a space: the decompiler has a pointer to it, Ghidra the ID.
                const AddressSpace* space = spaces.find(in[0].getSpaceFromConst());
                inputs.push_back(pcode.addVarnode(Address(spaces.constant, space ? space->getSpaceID() : 0),
                                                  static_cast<int>(in[0].size)));
            } else {
                inputs.push_back(varnode(in[i]));
            }
        }
        pcode.addOperation(instruction, static_cast<int>(code), inputs, out ? varnode(*out) : nullptr);
    }
    Varnode* varnode(const dec::VarnodeData& data) {
        return pcode.addVarnode(spaces.address(data.space, data.offset), static_cast<int>(data.size));
    }
    const Spaces& spaces;
    const Address instruction;
    InstructionPcode pcode;
};

// Ghidra's RegisterManager: finds the smallest register that begins at an address and has the size.
class Registers {
public:
    Registers(const dec::Translate& translate, const Spaces& spaces, const std::string& programCounter, const std::string& stackPointer) {
        std::map<dec::VarnodeData, std::string> list;
        translate.getAllRegisters(list);
        for (const auto& [where, name] : list) {
            const Address address = spaces.address(where.space, where.offset);
            if (!address.isValid()) continue;
            const int flags = name == programCounter ? Register::TYPE_PC : name == stackPointer ? Register::TYPE_SP
                            : name == "contextreg" ? Register::TYPE_CONTEXT : Register::TYPE_NONE;
            owned_.push_back(std::make_unique<Register>(name, name, address, static_cast<int>(where.size), translate.isBigEndian(), flags));
            all.push_back(owned_.back().get());
        }
        for (Register* reg : all) byName_[reg->getName()] = reg;
        for (Register* reg : all) { // Ghidra also finds a name written in one case
            std::string lower = reg->getName(), upper = lower;
            for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            for (char& c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            byName_.emplace(lower, reg);
            byName_.emplace(upper, reg);
        }
        std::vector<Register*> sorted = all; // the largest first, so that the smaller ones replace them
        std::stable_sort(sorted.begin(), sorted.end(), [](Register* a, Register* b) { return a->getNumBytes() > b->getNumBytes(); });
        for (Register* reg : sorted) {
            if (reg->isProcessorContext()) continue;
            const int size = reg->getNumBytes(), space = reg->getAddressSpace()->getSpaceID();
            for (int part = 1; part <= size; ++part)
                bySize_[{space, reg->getAddress().getOffset() + (reg->isBigEndian() ? size - part : 0), part}] = reg;
        }
        for (auto it = sorted.rbegin(); it != sorted.rend(); ++it)
            bySize_[{(*it)->getAddressSpace()->getSpaceID(), (*it)->getAddress().getOffset(), 0}] = *it;
        setParents(sorted);
    }
    Register* find(const std::string& name) const {
        const auto it = byName_.find(name);
        return it == byName_.end() ? nullptr : it->second;
    }
    Register* find(const AddressSpace* space, int64_t offset, int size) const {
        const auto it = space ? bySize_.find({space->getSpaceID(), offset, std::max(size, 0)}) : bySize_.end();
        return it == bySize_.end() ? nullptr : it->second;
    }
    std::vector<Register*> all;

private:
    struct Key {
        int space;
        int64_t offset;
        int size;
        bool operator==(const Key& k) const { return space == k.space && offset == k.offset && size == k.size; }
    };
    struct Hash {
        size_t operator()(const Key& k) const {
            return static_cast<size_t>(((static_cast<uint64_t>(k.offset) * 1024 + static_cast<uint64_t>(k.size)) ^
                                        (static_cast<uint64_t>(k.space) << 48)) * 0x9E3779B97F4A7C15ull);
        }
    };
    // The parent is the smallest register that contains this one.
    static void setParents(const std::vector<Register*>& sorted) {
        std::map<std::pair<int, int64_t>, std::vector<Register*>> covering; // byte -> registers over it, largest first
        std::map<Register*, std::vector<Register*>> children;
        for (Register* reg : sorted) {
            const int space = reg->getAddressSpace()->getSpaceID();
            const int64_t begin = reg->getAddress().getOffset();
            const auto& candidates = covering[{space, begin}];
            for (auto it = candidates.rbegin(); it != candidates.rend(); ++it) {
                if ((*it)->getNumBytes() == reg->getNumBytes() ||
                    (*it)->getAddress().getOffset() + (*it)->getNumBytes() < begin + reg->getNumBytes()) continue;
                children[*it].push_back(reg);
                break;
            }
            for (int i = 0; i < reg->getNumBytes(); ++i) covering[{space, begin + i}].push_back(reg);
        }
        for (Register* reg : sorted) { // parents before their children: the base register is inherited
            const auto it = children.find(reg);
            if (it == children.end()) continue;
            reg->setChildRegisters(it->second);
        }
    }
    std::vector<std::unique_ptr<Register>> owned_;
    std::unordered_map<std::string, Register*> byName_;
    std::unordered_map<Key, Register*, Hash> bySize_;
};

class TranslatorLanguage : public Language {
public:
    TranslatorLanguage(const ProgramDB& program, const dec::Architecture& arch, const dec::LanguageDescription& entry,
                       const Spaces& spaces, const Registers& registers, Register* programCounter)
        : program_(program), arch_(arch), spaces_(spaces), registers_(registers), programCounter_(programCounter),
          description_(LanguageID(entry.getId()), entry.getDescription(), Processor(entry.getProcessor()),
                       entry.isBigEndian() ? Endian::BIG : Endian::LITTLE, entry.isBigEndian() ? Endian::BIG : Endian::LITTLE,
                       entry.getSize(), entry.getVariant(), std::atoi(entry.getVersion().c_str()),
                       entry.getVersion().find('.') == std::string::npos ? 0
                           : std::atoi(entry.getVersion().c_str() + entry.getVersion().find('.') + 1)) {
        arch.translate->getUserOpNames(userOperations_);
    }

    InstructionPcode getPcode(const Address& instruction) override {
        PcodeCollector collector(spaces_, instruction);
        try {
            arch_.translate->oneInstruction(collector, dec::Address(arch_.getDefaultCodeSpace(),
                                                                    static_cast<dec::uintb>(instruction.getOffset())));
        } catch (const dec::LowlevelError&) { // not implemented, no instruction, or no memory: no p-code
            return {};
        }
        return std::move(collector.pcode);
    }

    std::vector<std::pair<Register*, uint64_t>> getTrackedRegisters(const Address& at) override {
        std::vector<std::pair<Register*, uint64_t>> known;
        const dec::Address address(arch_.getDefaultCodeSpace(), static_cast<dec::uintb>(at.getOffset()));
        for (const dec::TrackedContext& tracked : arch_.context->getTrackedSet(address))
            if (Register* reg = registers_.find(spaces_.find(tracked.loc.space), static_cast<int64_t>(tracked.loc.offset),
                                                static_cast<int>(tracked.loc.size)))
                known.emplace_back(reg, tracked.val);
        return known;
    }

    LanguageID getLanguageID() override { return description_.getLanguageID(); }
    LanguageDescription* getLanguageDescription() override { return &description_; }
    ParallelInstructionLanguageHelper* getParallelInstructionHelper() override { return nullptr; }
    Processor getProcessor() override { return description_.getProcessor(); }
    int getVersion() override { return description_.getVersion(); }
    int getMinorVersion() override { return description_.getMinorVersion(); }
    AddressFactory* getAddressFactory() override { return program_.getAddressFactory(); }
    AddressSpace* getDefaultSpace() override { return spaces_.find(arch_.getDefaultCodeSpace()); }
    AddressSpace* getDefaultDataSpace() override { return spaces_.defaultData; }
    bool isBigEndian() override { return arch_.translate->isBigEndian(); }
    int getInstructionAlignment() override { return arch_.translate->getAlignment(); }
    bool supportsPcode() override { return true; }
    bool isVolatile(Address) override { return false; }
    InstructionPrototype* parse(MemBuffer*, ProcessorContext*, bool) override { return nullptr; }
    int getNumberOfUserDefinedOpNames() override { return static_cast<int>(userOperations_.size()); }
    std::string getUserDefinedOpName(int index) override {
        return index >= 0 && index < getNumberOfUserDefinedOpNames() ? userOperations_[static_cast<size_t>(index)] : "";
    }
    std::vector<Register*> getRegisters(Address address) override {
        std::vector<Register*> found;
        for (Register* reg : registers_.all)
            if (reg->getAddress() == address) found.push_back(reg);
        return found;
    }
    Register* getRegister(AddressSpace* space, long offset, int size) override { return registers_.find(space, offset, size); }
    std::vector<Register*> getRegisters() override { return registers_.all; }
    std::vector<std::string> getRegisterNames() override {
        std::vector<std::string> names;
        for (const Register* reg : registers_.all) names.push_back(reg->getName());
        std::sort(names.begin(), names.end());
        return names;
    }
    Register* getRegister(const std::string& name) override { return registers_.find(name); }
    Register* getRegister(Address address, int size) override {
        return registers_.find(address.getAddressSpace(), address.getOffset(), size);
    }
    Register* getProgramCounter() override { return programCounter_; }
    Register* getContextBaseRegister() override { return registers_.find("contextreg"); }
    std::vector<Register*> getContextRegisters() override {
        Register* context = getContextBaseRegister();
        return context ? std::vector<Register*>{context} : std::vector<Register*>{};
    }
    std::vector<MemoryBlockDefinition*> getDefaultMemoryBlocks() override { return {}; }
    std::vector<AddressLabelInfo> getDefaultSymbols() override { return {}; }
    std::string getSegmentedSpace() override { return ""; }
    AddressSet getVolatileAddresses() override { return {}; }
    void applyContextSettings(DefaultProgramContext*) override {}
    void reloadLanguage(TaskMonitor*) override {}
    std::string toString() const override { return description_.getLanguageID().toString(); }
    ManualEntry getManualEntry() override { return {}; }

private:
    const ProgramDB& program_;
    const dec::Architecture& arch_;
    const Spaces& spaces_;
    const Registers& registers_;
    Register* programCounter_;
    SleighLanguageDescription description_;
    std::vector<std::string> userOperations_;
};

// Parameters where the decompiler's prototype model puts them
class ModelParamList : public ParamList {
public:
    ModelParamList(dec::Architecture& arch, dec::ProtoModel& model, const Spaces& spaces, Language& language, bool output)
        : arch_(arch), model_(model), spaces_(spaces), language_(language), output_(output) {
        if (output) return;
        const std::vector<Address> words = storage(std::vector<DataType*>(32, nullptr));
        const auto first = std::find_if(words.begin(), words.end(), [](const Address& a) { return a.isStackAddress(); });
        if (first == words.end()) return;
        stackOffset_ = first->getOffset();
        if (std::next(first) != words.end()) stackAlignment_ = static_cast<int>(std::abs(std::next(first)->getOffset() - stackOffset_));
    }
    ParamList* clone() const override { return new ModelParamList(*this); }

    void assignMap(const PrototypePieces& proto, DataTypeManager*, std::vector<ParameterPieces>& res, bool) override {
        if (output_) {
            ParameterPieces piece;
            piece.type = proto.outtype;
            dec::PrototypePieces pieces = start();
            pieces.outtype = type(proto.outtype);
            piece.address = assign(pieces).at(0);
            res.push_back(piece);
            return;
        }
        const std::vector<Address> addresses = storage(proto.intypes);
        for (size_t i = 0; i < proto.intypes.size(); ++i) {
            ParameterPieces piece;
            piece.type = proto.intypes[i];
            piece.address = addresses[i];
            res.push_back(piece);
        }
    }
    void encode(Encoder*, bool) override {}
    void restoreXml(class XmlPullParser*, CompilerSpec*) override {}
    std::vector<VariableStorage> getPotentialRegisterStorage(Program* program) override {
        std::vector<VariableStorage> found;
        for (const Address& address : storage(std::vector<DataType*>(32, nullptr)))
            if (address.isRegisterAddress()) found.emplace_back(program, address, arch_.getDefaultDataSpace()->getAddrSize());
        return found;
    }
    int getStackParameterAlignment() const override { return stackAlignment_; }
    int64_t getStackParameterOffset() const override { return stackOffset_; }
    bool possibleParamWithSlot(const Address& loc, int size, WithSlotRec& rec) override {
        for (int i = 0; i < arch_.numSpaces(); ++i) {
            dec::AddrSpace* space = arch_.getSpace(i);
            if (!space || spaces_.find(space) != loc.getAddressSpace() || !loc.isValid()) continue;
            const dec::Address at(space, static_cast<dec::uintb>(loc.getOffset()));
            return output_ ? model_.possibleOutputParamWithSlot(at, size, rec.slot, rec.slotsize)
                           : model_.possibleInputParamWithSlot(at, size, rec.slot, rec.slotsize);
        }
        return false;
    }
    Language* getLanguage() override { return &language_; }
    AddressSpace* getSpacebase() override { return spaces_.find(model_.getSpacebase()); }
    bool isThisBeforeRetPointer() const override { return false; }
    bool isEquivalent(const ParamList* other) const override {
        const auto* list = dynamic_cast<const ModelParamList*>(other);
        return list && &list->model_ == &model_ && list->output_ == output_;
    }

private:
    dec::PrototypePieces start() const {
        dec::PrototypePieces pieces;
        pieces.model = &model_;
        pieces.outtype = arch_.types->getTypeVoid();
        pieces.firstVarArgSlot = -1;
        return pieces;
    }
    // A missing type is a word; of all others only the class and the size matter.
    dec::Datatype* type(DataType* dataType) const {
        const int word = static_cast<int>(arch_.getDefaultDataSpace()->getAddrSize());
        if (!dataType) return arch_.types->getBase(word, dec::TYPE_UNKNOWN);
        if (VoidDataType::isVoidDataType(dataType)) return arch_.types->getTypeVoid();
        if (dynamic_cast<Pointer*>(dataType))
            return arch_.types->getTypePointer(word, arch_.types->getTypeVoid(), arch_.getDefaultDataSpace()->getWordSize());
        const int size = std::max(dataType->getLength(), 1);
        if (dynamic_cast<AbstractFloatDataType*>(dataType)) return arch_.types->getBase(size, dec::TYPE_FLOAT);
        if (size <= word) return arch_.types->getBase(size, dec::TYPE_UNKNOWN);
        return arch_.types->getTypeArray(size, arch_.types->getBase(1, dec::TYPE_UNKNOWN));
    }
    std::vector<Address> storage(const std::vector<DataType*>& types) const {
        dec::PrototypePieces pieces = start();
        for (DataType* t : types) pieces.intypes.push_back(type(t));
        std::vector<Address> addresses = assign(pieces);
        addresses.erase(addresses.begin());
        addresses.resize(types.size(), Address::NO_ADDRESS);
        return addresses;
    }
    // Of the returned value and then of the parameters; NO_ADDRESS where the model has none
    std::vector<Address> assign(const dec::PrototypePieces& pieces) const {
        std::vector<dec::ParameterPieces> assigned;
        try {
            model_.assignParameterStorage(pieces, assigned, true);
        } catch (const dec::LowlevelError&) { // more parameters than the model has room for
            assigned.clear();
        }
        std::vector<Address> addresses(pieces.intypes.size() + 1, Address::NO_ADDRESS);
        if (assigned.size() != addresses.size()) return addresses; // a hidden pointer to the returned value
        for (size_t i = 0; i < assigned.size(); ++i)
            if (!assigned[i].addr.isInvalid()) addresses[i] = spaces_.address(assigned[i].addr.getSpace(), assigned[i].addr.getOffset());
        return addresses;
    }

    dec::Architecture& arch_;
    dec::ProtoModel& model_;
    const Spaces& spaces_;
    Language& language_;
    bool output_;
    int64_t stackOffset_ = 0;
    int stackAlignment_ = -1;
};

const std::string* attribute(const dec::Element* element, const std::string& name) {
    for (dec::int4 i = 0; i < element->getNumAttributes(); ++i)
        if (element->getAttributeName(i) == name) return &element->getAttributeValue(i);
    return nullptr;
}

const dec::Element* child(const dec::Element* element, const std::string& name) {
    if (element)
        for (const dec::Element* c : element->getChildren())
            if (c->getName() == name) return c;
    return nullptr;
}

// The stackshift of each <prototype>: the decompiler does not keep it. It is what a call
// leaves on the stack besides the parameters, the return address.
void readStackShifts(const dec::Element* element, std::map<std::string, int>& shifts) {
    if (!element) return;
    for (const dec::Element* c : element->getChildren()) {
        const std::string* name = c->getName() == "prototype" ? attribute(c, "name") : nullptr;
        const std::string* shift = name ? attribute(c, "stackshift") : nullptr;
        if (shift) shifts[*name] = static_cast<int>(std::strtol(shift->c_str(), nullptr, 0));
        else if (!name) readStackShifts(c, shifts);
    }
}

const dec::LanguageDescription* findDescription(const std::string& id) {
    for (const dec::LanguageDescription& description : dec::SleighArchitecture::getDescriptions())
        if (description.getId() == id) return &description;
    return nullptr;
}

} // namespace

struct ProgramSpecification::Impl {
    dec::DocumentStorage store;
    std::unique_ptr<ProgramArchitecture> arch;
    std::unique_ptr<Spaces> spaces;
    std::unique_ptr<Registers> registers;
    std::unique_ptr<TranslatorLanguage> language;
    std::unique_ptr<CompilerSpec> compilerSpec;

    void addConventions() {
        std::map<std::string, int> shifts;
        readStackShifts(store.getTag("compiler_spec"), shifts);
        for (const auto& [name, model] : arch->protoModels) {
            if (model->isMerged() || model->isUnknown()) continue;
            auto convention = std::make_unique<PrototypeModel>(name, name);
            convention->setExtraPop(model->getExtraPop());
            const dec::ProtoModel* original = model->getAliasParent() ? model->getAliasParent() : model;
            const auto shift = shifts.find(original->getName());
            convention->setStackshift(shift == shifts.end() ? 0 : shift->second);
            convention->setHasThisParameter(model->hasThisPointer());
            convention->setConstructor(model->isConstructor());
            convention->setHasUponEntry(model->getInjectUponEntry() >= 0);
            convention->setHasUponReturn(model->getInjectUponReturn() >= 0);
            std::vector<Varnode> killed;
            for (auto it = model->effectBegin(); it != model->effectEnd(); ++it) {
                const Address address = it->getType() == dec::EffectRecord::killedbycall
                    ? spaces->address(it->getAddress().getSpace(), it->getAddress().getOffset()) : Address::NO_ADDRESS;
                if (address.isValid()) killed.emplace_back(address, it->getSize());
            }
            convention->setKilledByCallList(std::move(killed));
            convention->setInputParams(std::make_unique<ModelParamList>(*arch, *model, *spaces, *language, false));
            convention->setOutputParams(std::make_unique<ModelParamList>(*arch, *model, *spaces, *language, true));
            compilerSpec->addCallingConvention(name, std::move(convention));
        }
        if (arch->defaultfp) compilerSpec->setDefaultCallingConvention(arch->defaultfp->getName());
        // Without a merged model to choose from, the decompiler answers with this one.
        const dec::ProtoModel* evaluated = arch->evalfp_current ? arch->evalfp_current : arch->defaultfp;
        if (evaluated && !evaluated->isMerged()) compilerSpec->setEvaluatedCallingConvention(evaluated->getName());
    }
};

ProgramSpecification::ProgramSpecification(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
ProgramSpecification::~ProgramSpecification() = default;
Language* ProgramSpecification::language() const { return impl_->language.get(); }
CompilerSpec* ProgramSpecification::compilerSpec() const { return impl_->compilerSpec.get(); }

void ProgramSpecification::addSpacesTo(ProgramAddressFactory& factory) const {
    factory.setConstantSpace(impl_->spaces->constant);
    factory.setUniqueSpace(impl_->spaces->unique);
    factory.setRegisterSpace(impl_->spaces->registers);
    factory.setStackSpace(impl_->spaces->stack);
}

std::unique_ptr<ProgramSpecification> ProgramSpecification::open(const ProgramDB& program) {
    const auto* factory = program.getAddressFactory();
    auto* ram = factory ? const_cast<AddressSpace*>(factory->getDefaultAddressSpace()) : nullptr;
    const std::string id = program.getLanguageID().getIdAsString();
    if (!ram || !program.getMemory() || id.empty() || id == "unknown" || !DecompInterface::initializeLibrary()) return nullptr;
    const auto refuse = [&](const std::string& reason) {
        std::cerr << "ProgramSpecification: " << program.getName() << " gets no language " << program.getArchitectureId()
                  << ": " << reason << "\n";
        return nullptr;
    };
    auto impl = std::make_unique<Impl>();
    try {
        impl->arch = std::make_unique<ProgramArchitecture>(program, &std::cerr);
        impl->arch->init(impl->store);
        const dec::LanguageDescription* entry = findDescription(id);
        if (!entry) return refuse("no .ldefs file has it");
        // GP-6766: the ranges the loader found in MIPS16e code
        if (!program.getMips16Ranges().empty())
            for (const auto& [begin, end] : program.getMips16Ranges())
                impl->arch->context->setVariableRegion("ISA_MODE", dec::Address(impl->arch->getDefaultCodeSpace(), begin),
                                                       dec::Address(impl->arch->getDefaultCodeSpace(), end), 1);

        impl->spaces = std::make_unique<Spaces>(*impl->arch, ram);
        std::string pointer, counter;
        dec::AddrSpace* stack = impl->arch->getStackSpace();
        if (stack && stack->numSpacebase() > 0) {
            const dec::VarnodeData& base = stack->getSpacebase(0);
            pointer = impl->arch->translate->getRegisterName(base.space, base.offset, static_cast<dec::int4>(base.size));
        }
        if (const dec::Element* element = child(impl->store.getTag("processor_spec"), "programcounter"))
            if (const std::string* name = attribute(element, "register")) counter = *name;
        impl->registers = std::make_unique<Registers>(*impl->arch->translate, *impl->spaces, counter, pointer);
        impl->language = std::make_unique<TranslatorLanguage>(program, *impl->arch, *entry, *impl->spaces, *impl->registers,
                                                              impl->registers->find(counter));

        impl->compilerSpec = std::make_unique<CompilerSpec>(program.getCompilerSpecID());
        impl->compilerSpec->setName(program.getCompilerSpecID().getIdAsString());
        impl->compilerSpec->setStackPointer(impl->registers->find(pointer));
        impl->compilerSpec->setProgramCounter(impl->registers->find(counter));
        impl->compilerSpec->setStackSpace(impl->spaces->stack);
        impl->compilerSpec->setStackGrowsNegative(!stack || stack->stackGrowsNegative());
        impl->compilerSpec->setBigEndian(impl->arch->translate->isBigEndian());
        impl->addConventions();
    } catch (const dec::LowlevelError& e) {
        return refuse(e.explain);
    } catch (const dec::DecoderError& e) {
        return refuse(e.explain);
    }
    return std::unique_ptr<ProgramSpecification>(new ProgramSpecification(std::move(impl)));
}

} // namespace ghidra
