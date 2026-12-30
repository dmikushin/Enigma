#include <ghidra/VarnodeContext.h>

#include <ghidra/CompilerSpec.h>
#include <ghidra/Language.h>
#include <ghidra/Listing.h>
#include <ghidra/Memory.h>
#include <ghidra/MemoryBlock.h>
#include <ghidra/PrototypeModel.h>
#include <ghidra/RefType.h>
#include <ghidra/ReferenceManager.h>
#include <ghidra/Undefined.h>
#include <ghidra/VariableStorage.h>

#include <algorithm>

namespace ghidra {

namespace {

// Java's shifts: the distance counts modulo 64, and nothing is undefined.
int64_t shiftLeft(int64_t v, int64_t n) { return static_cast<int64_t>(static_cast<uint64_t>(v) << (n & 63)); }
int64_t sum(int64_t a, int64_t b) { return static_cast<int64_t>(static_cast<uint64_t>(a) + static_cast<uint64_t>(b)); }
int64_t difference(int64_t a, int64_t b) { return static_cast<int64_t>(static_cast<uint64_t>(a) - static_cast<uint64_t>(b)); }
int64_t maskOf(int size) { return static_cast<int64_t>(~uint64_t(0) >> (((8 - size) * 8) & 63)); }
int64_t signExtend(int64_t v, int size) { return shiftLeft(v, (8 - size) * 8) >> (((8 - size) * 8) & 63); }

constexpr int flattenAfter = 32; // layers a lookup may have to search

} // namespace

// The name of what a register held after an instruction is composed only if somebody asks.
struct VarnodeContext::SymbolicSpace : GenericAddressSpace {
    SymbolicSpace(const std::string& name, const Register* r, const Address& at, int bits, int unique)
        : GenericAddressSpace(name, std::clamp(bits, 8, 64), TYPE_SYMBOL, unique), reg(r), address(at) {}
    std::string getName() const override {
        return reg ? reg->getName() + "-" + address.toString() : GenericAddressSpace::getName();
    }
    const Register* reg;
    Address address;
};

template <class Map> VarnodeContext::State<Map> VarnodeContext::layerOn(const State<Map>& below) {
    auto layer = std::make_shared<Layer<Map>>();
    if (below->depth < flattenAfter) {
        layer->below = below;
        layer->depth = below->depth + 1;
        return layer;
    }
    auto whole = std::make_shared<Layer<Map>>();
    for (const Layer<Map>* l = below.get(); l; l = l->below.get()) whole->changes.insert(l->changes.begin(), l->changes.end());
    layer->below = std::move(whole);
    layer->depth = 1;
    return layer;
}

template <class Map, class Key> const typename Map::mapped_type* VarnodeContext::lookup(const Layer<Map>* layer, const Key& key) {
    for (; layer; layer = layer->below.get()) {
        const auto it = layer->changes.find(key);
        if (it != layer->changes.end()) return &it->second;
    }
    return nullptr;
}

VarnodeContext::VarnodeContext(Program* p, bool record)
    : program(p), memoryVals(std::make_shared<Layer<Bytes>>()), regVals(std::make_shared<Layer<Bytes>>()),
      lastSet(std::make_shared<Layer<SetBy>>()), pointerBitSize(p->getDefaultPointerSize() * 8),
      isBE(p->getLanguage()->isBigEndian()), recordStartEndState(record) {
    const AddressFactory* factory = program->getAddressFactory();
    constantSpace = const_cast<AddressSpace*>(factory->getConstantSpace());
    defaultSpace = const_cast<AddressSpace*>(factory->getDefaultAddressSpace());
    badSpace = std::make_unique<GenericAddressSpace>("BAD_ADDRESS_SPACE", 64, AddressSpace::TYPE_UNKNOWN, 0);
    badOffsetSpace = std::make_unique<GenericAddressSpace>("(Bad Address Offset)", 64, AddressSpace::TYPE_SYMBOL, 0xFFFFFF);
    suspectSpace = std::make_unique<GenericAddressSpace>("SuspectConst", 64, AddressSpace::TYPE_JOIN, 0);
    badSpaceID = badSpace->getSpaceID();
    badOffsetSpaceID = badOffsetSpace->getSpaceID();
    suspectSpaceID = suspectSpace->getSpaceID();
    badVarnode = keep(Address(badSpace.get(), 0), 0);

    if (const CompilerSpec* compilerSpec = program->getCompilerSpec()) stackReg = compilerSpec->getStackPointer();
    if (stackReg) {
        stackNames.insert(stackReg->getName());
        for (const Register* child : stackReg->getChildRegisters()) stackNames.insert(child->getName());
    }
}

VarnodeContext::~VarnodeContext() = default;

Instruction* VarnodeContext::getCurrentInstruction(const Address& addr) {
    if (!currentInstruction) currentInstruction = program->getListing()->getInstructionContaining(addr);
    return currentInstruction;
}

std::vector<Address> VarnodeContext::getKnownFlowToAddresses(const Address& toAddr) const {
    const auto it = flowToFromLists.find(toAddr);
    return it == flowToFromLists.end() ? std::vector<Address>{} : it->second;
}

void VarnodeContext::flowToAddress(const Address& fromAddr, const Address& toAddr) {
    currentAddress = toAddr;
    // As in Ghidra, a new list is filed under the address the flow comes from.
    auto it = flowToFromLists.find(toAddr);
    if (it == flowToFromLists.end()) it = flowToFromLists.insert_or_assign(fromAddr, std::vector<Address>{}).first;
    it->second.push_back(fromAddr);
}

void VarnodeContext::flowStart(const Address& toAddr) {
    currentAddress = toAddr;
    if (!recordStartEndState) return;
    addrStartState[toAddr] = regVals;
    regVals = layerOn(regVals);
}

void VarnodeContext::flowEnd(const Address& address) {
    if (recordStartEndState) addrEndState[address] = regVals;
    currentAddress = Address();
}

std::vector<Varnode*> VarnodeContext::getReturnVarnode(Function* func) {
    PrototypeModel* standard = program->getCompilerSpec()->getDefaultCallingConvention();
    const auto locate = [&](PrototypeModel* convention) {
        std::vector<Varnode*> found;
        DataType* word = Undefined::getUndefinedDataType(program->getDefaultPointerSize());
        const VariableStorage storage = convention->getReturnLocation(word, program);
        if (storage.isValid() && !storage.isVoidStorage())
            for (const Varnode& v : storage.getVarnodes()) found.push_back(keep(v.getAddress(), v.getSize()));
        return found;
    };
    PrototypeModel* convention = func ? func->getCallingConvention() : nullptr;
    if (convention && convention != standard) {
        std::vector<Varnode*> own = locate(convention);
        if (!own.empty()) return own;
    }
    if (!retVarnodes) retVarnodes = standard ? locate(standard) : std::vector<Varnode*>{};
    return *retVarnodes;
}

std::vector<Varnode*> VarnodeContext::getKilledVarnodes(Function* func) {
    const auto list = [&](const PrototypeModel* convention) {
        std::vector<Varnode*> found;
        for (const Varnode& v : convention->getKilledByCallList()) found.push_back(keep(v.getAddress(), v.getSize()));
        return found;
    };
    if (const PrototypeModel* convention = func ? func->getCallingConvention() : nullptr) return list(convention);
    if (!killedVarnodes) {
        const PrototypeModel* standard = program->getCompilerSpec()->getDefaultCallingConvention();
        killedVarnodes = standard ? list(standard) : std::vector<Varnode*>{};
        const std::vector<Varnode*> returned = getReturnVarnode(nullptr);
        auto& killed = *killedVarnodes;
        killed.erase(std::remove_if(killed.begin(), killed.end(), [&](const Varnode* k) {
            return std::any_of(returned.begin(), returned.end(), [&](const Varnode* r) { return *r == *k; });
        }), killed.end());
    }
    return *killedVarnodes;
}

Varnode* VarnodeContext::getStackVarnode() {
    if (!stackVarnode && stackReg) stackVarnode = getRegisterVarnode(stackReg);
    return stackVarnode;
}

std::optional<int64_t> VarnodeContext::unknownValue(ContextEvaluator* evaluator, Varnode* node) {
    if (!evaluator) return std::nullopt;
    const std::unique_ptr<int64_t> value(evaluator->unknownValue(this, getCurrentInstruction(currentAddress), node));
    return value ? std::optional<int64_t>(*value) : std::nullopt;
}

Varnode* VarnodeContext::getValue(Varnode* varnode, bool isSigned, ContextEvaluator* evaluator) {
    if (!varnode) return nullptr;
    if (isConstant(varnode)) return varnode;

    if (Varnode* value = getMemoryValue(varnode->isUnique() ? tempUniqueVals : tempVals, varnode, isSigned))
        return value->getSpace() == badSpaceID ? nullptr : value;

    if (isRegister(varnode)) {
        Varnode* value = getMemoryValue(regVals, varnode, isSigned);
        if (!value) return varnode;
        if (value->isConstant()) {
            const int64_t constant = value->getOffset();
            if (constant == -1 || constant == 0) value = createVarnode(constant, suspectSpaceID, value->getSize());
            else if (isSigned) value = createConstantVarnode(signExtend(constant, value->getSize()), value->getSize());
        }
        return value->getSpace() == badSpaceID ? varnode : value;
    }

    const bool isAddress = varnode->isAddress(), isSymbolic = isSymbolicSpace(varnode->getSpace());
    if (isAddress || isSymbolic) {
        if (isAddress && (varnode->getOffset() == 0 || varnode->getOffset() == -1)) return nullptr;
        if (Varnode* value = getMemoryValue(memoryVals, varnode, isSigned)) {
            if (isSymbolic && isConstant(value) && (value->getOffset() == 0 || value->getOffset() == -1)) return nullptr;
            return value;
        }
        if (isSymbolic) return nullptr;
        const Address addr = varnode->getAddress();
        if (!hitDest && program->getListing()->getInstructionContaining(addr)) hitDest = true;
        const auto references = program->getReferenceManager()->getReferencesFrom(addr);
        if (!references.empty() && references[0]->isExternalReference()) {
            const Address external = references[0]->getToAddress();
            return keep(external, 0);
        }
        const bool readOnly = isReadOnly(addr);
        if (!readOnly && currentAddress.isValid() && addr.hasSameAddressSpace(currentAddress)) {
            const int64_t distance = addr.subtract(currentAddress);
            if ((distance < 0 || distance > 4096) && evaluator && !evaluator->allowAccess(this, addr)) return nullptr;
        }
        const int size = varnode->getSize();
        Memory* memory = program->getMemory();
        const MemoryBlock* block = memory->getBlock(addr);
        if ((size == 1 || size == 2 || size == 4 || size == 8) && block && block->isInitialized()) {
            int64_t value = 0;
            try {
                if (size == 1) value = memory->getByte(addr);
                else if (size == 2) value = memory->getShort(addr);
                else if (size == 4) value = static_cast<int32_t>(memory->getInt(addr)); // extended by its sign in Ghidra
                else value = static_cast<int64_t>(memory->getLong(addr));
            } catch (const std::exception&) { // the value reaches behind the block
                return nullptr;
            }
            if (value == 0) return nullptr;
            if (isSigned) value = signExtend(value, size);
            const bool trusted = readOnly || (evaluator && evaluator->allowAccess(this, addr));
            return trusted ? createConstantVarnode(value, size) : createVarnode(value, suspectSpaceID, size);
        }
        return nullptr;
    }

    if (evaluator && !unknownValue(evaluator, varnode) && !varnode->isUnique()) return varnode;
    return nullptr;
}

std::optional<int64_t> VarnodeContext::getConstant(Varnode* vnode, ContextEvaluator* evaluator) {
    if (!vnode) return std::nullopt;
    return isConstant(vnode) ? std::optional<int64_t>(vnode->getOffset()) : unknownValue(evaluator, vnode);
}

std::optional<int64_t> VarnodeContext::getConstant(Register* reg, bool isSigned) const {
    if (!reg) return std::nullopt;
    Varnode* value = const_cast<VarnodeContext*>(this)->getValue(getRegisterVarnode(reg), isSigned, nullptr);
    return isConstant(value) ? std::optional<int64_t>(value->getOffset()) : std::nullopt;
}

// The value whose parts lie at the bytes of the varnode; null if there is a gap, or parts of several values
template <class Find> Varnode* VarnodeContext::assemble(const Varnode* varnode, bool isSigned, Find find) const {
    const int size = varnode->getSize(), space = varnode->getSpace();
    if (size <= 0) return nullptr;
    const AddressSpace* addressSpace = varnode->getAddress().getAddressSpace();
    Varnode* first = nullptr;
    int64_t constant = 0;
    for (int i = 0; i < size; ++i) {
        Varnode* part = find(Location{space, addressSpace->makeValidOffset(sum(varnode->getOffset(), i))});
        if (!part) return nullptr;
        if (!first) {
            first = part;
            if (!first->isConstant() && first->getSize() != 0 && first->getSize() != size) return nullptr;
        }
        if (first->isConstant()) {
            if (!part->isConstant()) return nullptr;
            constant |= shiftLeft(part->getOffset(), (isBE ? size - i - 1 : i) * 8);
        } else if (part != first) {
            return nullptr;
        }
    }
    auto* self = const_cast<VarnodeContext*>(this);
    if (first->isConstant()) return self->createConstantVarnode(isSigned ? signExtend(constant, size) : constant, size);
    if (isSigned && first->getSize() != 0 && first->getSize() < 8 && !(first->getSpace() == badSpaceID))
        return self->createVarnode(signExtend(first->getOffset(), size), first->getSpace(), first->getSize());
    return first;
}

Varnode* VarnodeContext::getMemoryValue(const Bytes& values, const Varnode* varnode, bool isSigned) const {
    if (values.empty()) return nullptr;
    return assemble(varnode, isSigned, [&](const Location& at) {
        const auto it = values.find(at);
        return it == values.end() ? nullptr : it->second;
    });
}

Varnode* VarnodeContext::getMemoryValue(const State<Bytes>& state, const Varnode* varnode, bool isSigned) const {
    return assemble(varnode, isSigned, [&](const Location& at) {
        Varnode* const* value = lookup(state.get(), at);
        return value ? *value : nullptr;
    });
}

void VarnodeContext::putMemoryValue(Bytes& values, const Varnode* out, Varnode* value) {
    const int size = out->getSize();
    const AddressSpace* addressSpace = out->getAddress().getAddressSpace();
    for (int i = 0; i < size; ++i) {
        const Location at{out->getSpace(), addressSpace->makeValidOffset(sum(out->getOffset(), i))};
        values[at] = size > 1 && value->isConstant()
            ? createConstantVarnode(value->getOffset() >> std::min((isBE ? size - i - 1 : i) * 8, 63), 1) : value;
    }
}

bool VarnodeContext::isReadOnly(const Address& addr) {
    const MemoryBlock* block = program->getMemory()->getBlock(addr);
    if (!block || block->isWrite()) return false;
    const auto references = program->getReferenceManager()->getReferencesTo(addr);
    for (size_t i = 0; i < references.size() && i < 100; ++i)
        if (references[i]->getReferenceType()->isWrite()) return false;
    return true;
}

const AddressSpace* VarnodeContext::findSpace(int spaceID) const {
    if (spaceID == defaultSpace->getSpaceID()) return defaultSpace;
    if (spaceID == suspectSpaceID) return suspectSpace.get();
    if (spaceID == badOffsetSpaceID) return badOffsetSpace.get();
    if (isSymbolicSpace(spaceID)) {
        const auto index = static_cast<size_t>(spaceID >> AddressSpace::ID_UNIQUE_SHIFT);
        return index < symbolicSpaces.size() ? symbolicSpaces[index].get() : nullptr;
    }
    return program->getAddressFactory()->getAddressSpace(spaceID);
}

Varnode* VarnodeContext::createVarnode(int64_t value, int spaceID, int size) {
    if (spaceID == constantSpace->getSpaceID()) return createConstantVarnode(value, size);
    const AddressSpace* space = spaceID == badSpaceID ? nullptr : findSpace(spaceID);
    if (!space) return keep(badVarnode->getAddress(), size);
    return keep(Address(const_cast<AddressSpace*>(space), value), size);
}

Varnode* VarnodeContext::createConstantVarnode(int64_t value, int size) {
    if (size != 1) return keep(Address(constantSpace, value), size);
    Varnode*& known = byteVarnodes[value & 0xff];
    if (!known) known = keep(Address(constantSpace, value & 0xff), 1);
    return known;
}

Varnode* VarnodeContext::getVarnode(int spaceID, int64_t offset, int size) {
    const AddressSpace* space = findSpace(spaceID);
    return space ? keep(Address(const_cast<AddressSpace*>(space), offset), size) : nullptr;
}

Varnode* VarnodeContext::getVarnode(Varnode* space, Varnode* offset, int size, ContextEvaluator* evaluator) {
    if (!offset) return nullptr;
    if (isRegister(offset)) {
        Register* reg = getRegister(offset);
        return reg ? getVarnode(spaceOf(reg), 0, size) : nullptr;
    }
    if (isConstant(offset)) return getVarnode(static_cast<int>(space->getOffset()), offset->getOffset(), size);
    if (!isSymbolicSpace(offset->getSpace()) || !evaluator) return nullptr;
    if (const auto known = unknownValue(evaluator, offset))
        return getVarnode(static_cast<int>(space->getOffset()), sum(offset->getOffset(), *known), size);
    return getVarnode(offset->getSpace(), offset->getOffset(), size);
}

void VarnodeContext::putValue(Varnode* out, Varnode* result, bool mustClear) {
    if (!out) return;
    if (!result) {
        result = badVarnode;
        mustClear = false;
    }
    if ((out->isAddress() || isSymbolicSpace(out->getSpace())) && !isRegister(out)) {
        addSetVarnodeToLastSetLocations(out, currentAddress);
        if (out->getSpace() == badOffsetSpaceID) return;
        putMemoryValue(memoryVals->changes, out, result);
        return;
    }
    if (result->isUnique()) result = badVarnode;
    if (out->isUnique()) {
        putMemoryValue(tempUniqueVals, out, mustClear ? badVarnode : result);
    } else {
        if (result->getSpace() == badSpaceID) {
            // From now on count from what the instruction has left in the register. Not in a flag.
            Register* reg = getRegister(out);
            if (reg && (reg->getBitLength() > 8 || reg->getParentRegister()) && currentAddress.isValid())
                result = createVarnode(0, spaceSince(reg, currentAddress), out->getSize());
        }
        addSetVarnodeToLastSetLocations(out, currentAddress);
        putMemoryValue(tempVals, out, result);
    }
    if (mustClear) clearVals.push_back(out);
}

void VarnodeContext::copy(Varnode* out, Varnode* in, bool mustClear, ContextEvaluator* evaluator) {
    if (*out == *in) return;
    Varnode* value = getValue(in, evaluator);
    if (value && in->getSize() > out->getSize() && isConstant(value))
        value = createVarnode(value->getOffset(), value->getSpace(), out->getSize());
    putValue(out, value, mustClear);
}

void VarnodeContext::propogateResults(bool clearContext) {
    for (const Varnode* node : clearVals)
        if (Register* reg = getRegister(node)) clearRegister(reg);
    for (const auto& [at, value] : tempVals) regVals->changes[at] = value;
    if (!clearContext) return;
    tempUniqueVals.clear();
    tempVals.clear();
    clearVals.clear();
}

void VarnodeContext::addSetVarnodeToLastSetLocations(const Varnode* node, const Address& address) {
    if (!address.isValid()) return;
    const SizedLocation at{node->getSpace(), node->getOffset(), node->getSize()};
    lastSet->changes[at] = address;
    allLastSet[at].insert(address);
    if (!node->isRegister() || node->getSize() > 8) return;
    const Register* reg = getRegister(node);
    Register* parent = reg ? reg->getParentRegister() : nullptr;
    if (parent && parent->getBitLength() <= 64) addSetVarnodeToLastSetLocations(getRegisterVarnode(parent), address);
}

Address VarnodeContext::getLastSetLocation(const Varnode* location) const {
    const Address* known = lookup(lastSet.get(), SizedLocation{location->getSpace(), location->getOffset(), location->getSize()});
    return known ? *known : Address();
}

Address VarnodeContext::getLastSetLocation(Register* reg, std::optional<int64_t> value) const {
    const Varnode* node = getRegisterVarnode(reg);
    const Address last = getLastSetLocation(node);
    if (last.isValid()) return last;
    const auto all = allLastSet.find({node->getSpace(), node->getOffset(), node->getSize()});
    if (all == allLastSet.end()) return Address();
    for (const Address& address : all->second) { // on another path
        const Varnode* then = getRegisterVarnodeValue(reg, Address::NO_ADDRESS, address, false);
        if (isConstant(then) && (!value || *value == then->getOffset())) return address;
    }
    return Address();
}

// add(), subtract(), and_(): a value plus a constant is a value of the same kind.

Varnode* VarnodeContext::add(Varnode* val1, Varnode* val2, ContextEvaluator* evaluator) {
    if (!val1 || !val2) return nullptr;
    if (isConstant(val1) || val1->isAddress()) std::swap(val1, val2);
    int spaceID = val1->getSpace();
    int64_t base = 0;
    if (isRegister(val1)) {
        if (!(*val1 == *val2)) {
            Register* reg = getRegister(val1);
            if (!reg) return nullptr;
            spaceID = spaceOf(reg);
            if (const auto known = unknownValue(evaluator, val1)) {
                base = *known;
                spaceID = val2->getSpace();
            }
        }
    } else if (val1->getSpace() == badSpaceID) {
        spaceID = badOffsetSpaceID;
        if (const auto known = unknownValue(evaluator, val1)) {
            base = *known;
            spaceID = val2->getSpace();
        }
    } else if (isConstant(val1)) {
        base = val1->getOffset();
        if (!isSuspectConstant(val1)) spaceID = val2->getSpace();
    } else if (isSymbolicSpace(spaceID)) {
        base = val1->getOffset();
        if (const auto known = unknownValue(evaluator, val1)) {
            const Register* reg = val2->isRegister() ? getRegister(val2) : nullptr;
            const std::string name = reg ? findSpace(spaceID)->getName() : "";
            if (reg && (name == reg->getName() || name.rfind(reg->getName() + "-", 0) == 0))
                return createConstantVarnode(sum(base, sum(*known, *known)), val1->getSize());
            return add(createConstantVarnode(*known, val1->getSize()), val2, evaluator);
        }
    } else {
        return nullptr;
    }
    const auto constant = getConstant(val2, nullptr);
    return constant ? createVarnode(sum(base, *constant) & maskOf(val1->getSize()), spaceID, val1->getSize()) : nullptr;
}

Varnode* VarnodeContext::subtract(Varnode* val1, Varnode* val2, ContextEvaluator* evaluator) {
    if (!val1 || !val2) return nullptr;
    if (*val1 == *val2) return isBadAddress(val1) ? val1 : createConstantVarnode(0, std::max(val1->getSize(), 1));
    int spaceID = val1->getSpace();
    int64_t base = 0;
    if (isConstant(val1)) {
        base = val1->getOffset();
        if (!isSuspectConstant(val1)) spaceID = val2->getSpace();
    } else if (isRegister(val1)) {
        Register* reg = getRegister(val1);
        if (!reg) return nullptr;
        spaceID = spaceOf(reg);
    } else if (isSymbolicSpace(spaceID)) {
        base = val1->getOffset();
        if (const auto known = unknownValue(evaluator, val1))
            return add(createConstantVarnode(*known, val1->getSize()), val2, evaluator);
    } else {
        return nullptr;
    }
    const auto constant = getConstant(val2, nullptr);
    return constant ? createVarnode(difference(base, *constant) & maskOf(val1->getSize()), spaceID, val1->getSize()) : nullptr;
}

Varnode* VarnodeContext::and_(Varnode* val1, Varnode* val2, ContextEvaluator*) {
    if (!val1 || !val2) return nullptr;
    if (*val1 == *val2) return val1;
    if (isConstant(val1) || val1->isAddress()) std::swap(val1, val2);
    int spaceID = val1->getSpace();
    int64_t base = 0;
    const auto constant = getConstant(val2, nullptr);
    if (isRegister(val1)) {
        Register* reg = getRegister(val1);
        if (!reg) return nullptr;
        spaceID = spaceOf(reg);
    } else if (val1->isConstant()) {
        base = val1->getOffset();
        spaceID = val2->getSpace();
    } else if (isSymbolicSpace(spaceID)) {
        base = val1->getOffset();
        // Only a mask that aligns leaves an offset: AND RSP,-16
        if (val2->isConstant() && constant && (*constant & 1) && (*constant & 3)) return nullptr;
    } else if (isExternalSpace(spaceID)) {
        return val1;
    } else {
        return nullptr;
    }
    return constant ? createVarnode(base & *constant & maskOf(val1->getSize()), spaceID, val1->getSize()) : nullptr;
}

Varnode* VarnodeContext::or_(Varnode* val1, Varnode* val2, ContextEvaluator* evaluator) {
    if (!val1 || !val2) return nullptr;
    if (*val1 == *val2) return val1;
    if (isConstant(val1) || val1->isAddress()) std::swap(val1, val2);
    int spaceID = val1->getSpace();
    const auto second = getConstant(val2, nullptr);
    if (!second) return nullptr;
    if (*second == 0) {
        if (!isSuspectConstant(val2)) return val1;
        spaceID = val2->getSpace();
    }
    const auto first = getConstant(val1, evaluator);
    return first ? createVarnode(*first | *second, spaceID, val1->getSize()) : nullptr;
}

Varnode* VarnodeContext::left(Varnode* val1, Varnode* val2, ContextEvaluator* evaluator) {
    const auto value = getConstant(val1, evaluator), distance = getConstant(val2, evaluator);
    if (!value || !distance) return nullptr;
    return createVarnode(shiftLeft(*value, *distance) & maskOf(val1->getSize()), val1->getSpace(), val1->getSize());
}

Varnode* VarnodeContext::extendValue(Varnode* out, const std::vector<Varnode*>& in, bool extendSign, ContextEvaluator* evaluator) {
    Varnode* value = getValue(in[0], extendSign, evaluator);
    if (!value) return nullptr;
    if (isConstant(value) && in[0]->getSize() < out->getSize()) {
        int64_t extended = value->getOffset();
        const int size = value->getSize();
        if (size > 0 && size <= 8) extended = extendSign ? signExtend(extended, size) : extended & maskOf(size);
        return createVarnode(extended, value->getSpace(), out->getSize());
    }
    if (value->isRegister() && value->getSize() < out->getSize()) {
        Register* reg = getRegister(value);
        return reg ? createVarnode(0, spaceOf(reg), out->getSize()) : nullptr;
    }
    return value;
}

int VarnodeContext::getAddressSpace(const std::string& name, int bitSize) {
    const auto known = spaceByName.find(name);
    if (known != spaceByName.end()) return known->second;
    symbolicSpaces.push_back(std::make_unique<SymbolicSpace>(name, nullptr, Address(), std::max(bitSize, pointerBitSize),
                                                             static_cast<int>(symbolicSpaces.size())));
    return spaceByName[name] = symbolicSpaces.back()->getSpaceID();
}

int VarnodeContext::spaceOf(Register* reg) { return getAddressSpace(reg->getName(), reg->getBitLength()); }

int VarnodeContext::spaceSince(Register* reg, const Address& address) {
    const auto [it, isNew] = spaceByAddress[reg].emplace(address.getOffset(), 0);
    if (isNew) {
        symbolicSpaces.push_back(std::make_unique<SymbolicSpace>("", reg, address, address.getSize(),
                                                                 static_cast<int>(symbolicSpaces.size())));
        it->second = symbolicSpaces.back()->getSpaceID();
    }
    return it->second;
}

bool VarnodeContext::isStackSymbolicSpace(const Varnode* varnode) const {
    if (!isSymbol(varnode)) return false;
    const auto* space = dynamic_cast<const SymbolicSpace*>(findSpace(varnode->getSpace()));
    return space && !space->reg && isStackSpaceName(space->getName());
}

bool VarnodeContext::isRegister(const Varnode* varnode) const {
    return varnode && varnode->isRegister(); // no space of the languages here has registers mapped into memory
}

Register* VarnodeContext::getRegister(const Varnode* vnode) const {
    return vnode && vnode->isRegister() ? program->getRegister(vnode->getAddress(), vnode->getSize()) : nullptr;
}

Register* VarnodeContext::getRegister(const std::string& name) { return program->getRegister(name); }
std::vector<Register*> VarnodeContext::getRegisters() { return program->getLanguage()->getRegisters(); }

Varnode* VarnodeContext::getRegisterVarnode(Register* reg) const {
    return reg ? keep(reg->getAddress(), reg->getMinimumByteSize()) : nullptr;
}

Varnode* VarnodeContext::getRegisterVarnodeValue(Register* reg) const {
    return const_cast<VarnodeContext*>(this)->getValue(getRegisterVarnode(reg), false, nullptr);
}

Varnode* VarnodeContext::sized(Varnode* value, const Register* reg) const {
    return value && (value->getSize() == reg->getBitLength() / 8 || value->getSize() == 0) ? value : nullptr;
}

Varnode* VarnodeContext::getRegisterVarnodeValue(Register* reg, const Address&, const Address& toAddr, bool isSigned) const {
    if (!reg) return nullptr;
    const auto recorded = addrStartState.find(toAddr);
    return sized(getMemoryValue(recorded == addrStartState.end() ? regVals : recorded->second, getRegisterVarnode(reg), isSigned), reg);
}

Varnode* VarnodeContext::getEndRegisterVarnodeValue(Register* reg, const Address&, const Address& toAddr, bool isSigned) const {
    const auto recorded = addrEndState.find(toAddr);
    if (!reg || recorded == addrEndState.end()) return nullptr;
    return sized(getMemoryValue(recorded->second, getRegisterVarnode(reg), isSigned), reg);
}

uint64_t VarnodeContext::getValue(Register* reg, bool isSigned) const {
    return static_cast<uint64_t>(getConstant(reg, isSigned).value_or(0));
}

bool VarnodeContext::hasValue(Register* reg) const { return getConstant(reg, false).has_value(); }

RegisterValue* VarnodeContext::getRegisterValue(Register* reg) const {
    const auto value = getConstant(reg, false);
    return value ? new RegisterValue(reg, static_cast<uint64_t>(*value), reg->getMinimumByteSize()) : nullptr;
}

void VarnodeContext::setValue(Register* reg, uint64_t value) {
    Varnode* node = getRegisterVarnode(reg);
    putValue(node, createConstantVarnode(static_cast<int64_t>(value), node->getSize()), false);
    propogateResults(false);
}

void VarnodeContext::setRegisterValue(RegisterValue* value) {
    if (value && value->getRegister()) setValue(value->getRegister(), value->getUnsignedOffset());
}

void VarnodeContext::clearRegister(Register* reg) {
    if (!reg || !currentAddress.isValid()) return;
    const Varnode* node = getRegisterVarnode(reg);
    putMemoryValue(regVals->changes, node, createVarnode(0, spaceSince(reg, currentAddress), node->getSize()));
}

void VarnodeContext::pushMemState(bool saveTempUniques) {
    saved.push_back({layerOn(memoryVals), regVals, lastSet, saveTempUniques ? tempUniqueVals : Bytes{}});
    memoryVals = layerOn(memoryVals);
    regVals = layerOn(regVals);
    lastSet = layerOn(lastSet);
}

void VarnodeContext::popMemState() {
    memoryVals = std::move(saved.back().memory);
    regVals = std::move(saved.back().registers);
    lastSet = std::move(saved.back().lastSet);
    tempUniqueVals = std::move(saved.back().uniques);
    saved.pop_back();
    tempVals.clear();
    clearVals.clear();
}

} // namespace ghidra
