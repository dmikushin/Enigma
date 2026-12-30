#pragma once

#include <ghidra/Address.h>
#include <ghidra/AddressFactory.h>
#include <ghidra/AddressSpace.h>
#include <ghidra/ContextEvaluator.h>
#include <ghidra/Function.h>
#include <ghidra/Instruction.h>
#include <ghidra/ProcessorContext.h>
#include <ghidra/Program.h>
#include <ghidra/Register.h>
#include <ghidra/RegisterValue.h>
#include <ghidra/Varnode.h>

#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace ghidra {

/// What the registers and the memory hold while SymbolicPropogator follows the p-code.
/// Translated from ghidra.program.util.VarnodeContext of Ghidra 12.1; deviations are noted.
///
/// A value is a varnode: a constant; a "suspect" constant, which may not be one; or an offset in
/// a symbolic space, whose name tells from what the offset counts: a register at the start, or
/// "RAX-00401000", what RAX held after the instruction at 401000 has changed it in an unknown way.
/// All varnodes belong to the context.
class VarnodeContext : public ProcessorContext {
public:
    VarnodeContext(Program* program, bool recordStartEndState);
    ~VarnodeContext() override;

    void setCurrentInstruction(Instruction* instr) { currentInstruction = instr; }
    Instruction* getCurrentInstruction(const Address& addr);

    void flowToAddress(const Address& fromAddr, const Address& toAddr);
    void flowStart(const Address& toAddr);
    void flowEnd(const Address& address);
    std::vector<Address> getKnownFlowToAddresses(const Address& toAddr) const;

    /// Null if the value is unknown. A register whose value is unknown is its own value.
    Varnode* getValue(Varnode* varnode, ContextEvaluator* evaluator) { return getValue(varnode, false, evaluator); }
    Varnode* getValue(Varnode* varnode, bool isSigned, ContextEvaluator* evaluator);
    std::optional<int64_t> getConstant(Varnode* vnode, ContextEvaluator* evaluator);
    /// The constant a register holds, if it holds one
    std::optional<int64_t> getConstant(Register* reg, bool isSigned) const;

    void putValue(Varnode* out, Varnode* result, bool mustClear);
    void copy(Varnode* out, Varnode* in, bool mustClear, ContextEvaluator* evaluator);
    void propogateResults(bool clearContext);

    Varnode* add(Varnode* val1, Varnode* val2, ContextEvaluator* evaluator);
    Varnode* subtract(Varnode* val1, Varnode* val2, ContextEvaluator* evaluator);
    Varnode* and_(Varnode* val1, Varnode* val2, ContextEvaluator* evaluator);
    Varnode* or_(Varnode* val1, Varnode* val2, ContextEvaluator* evaluator);
    Varnode* left(Varnode* val1, Varnode* val2, ContextEvaluator* evaluator);
    Varnode* extendValue(Varnode* out, const std::vector<Varnode*>& in, bool signExtend, ContextEvaluator* evaluator);

    Varnode* createVarnode(int64_t value, int spaceID, int size);
    Varnode* createConstantVarnode(int64_t value, int size);
    Varnode* createBadVarnode() { return badVarnode; }
    Varnode* getVarnode(int spaceID, int64_t offset, int size);
    Varnode* getVarnode(Varnode* space, Varnode* offset, int size, ContextEvaluator* evaluator);

    bool isConstant(const Varnode* varnode) const { return varnode && (varnode->isConstant() || isSuspectConstant(varnode)); }
    bool isSuspectConstant(const Varnode* varnode) const { return varnode && varnode->getSpace() == suspectSpaceID; }
    bool isRegister(const Varnode* varnode) const;
    bool isBadAddress(const Varnode* varnode) const {
        return varnode && (varnode->getSpace() == badSpaceID || varnode->getSpace() == badOffsetSpaceID);
    }
    static bool isSymbolicSpace(int spaceID) { return (AddressSpace::ID_TYPE_MASK & spaceID) == AddressSpace::TYPE_SYMBOL; }
    static bool isSymbolicSpace(const AddressSpace* space) { return space && isSymbolicSpace(space->getSpaceID()); }
    bool isSymbol(const Varnode* varnode) const { return varnode && isSymbolicSpace(varnode->getSpace()); }
    static bool isExternalSpace(int spaceID) { return (AddressSpace::ID_TYPE_MASK & spaceID) == AddressSpace::TYPE_EXTERNAL; }
    bool isStackSymbolicSpace(const Varnode* varnode) const;
    bool isStackSpaceName(const std::string& name) const { return stackNames.count(name) != 0; }
    /// The ID of the symbolic space with this name, made when it is new
    int getAddressSpace(const std::string& name, int bitSize);

    bool readExecutableCode() const { return hitDest; }
    void setReadExecutableCode() { hitDest = true; }
    void clearReadExecutableCode() { hitDest = false; }

    Register* getRegister(const Varnode* vnode) const;
    Varnode* getRegisterVarnode(Register* reg) const;
    Varnode* getStackVarnode();
    Register* getStackRegister() const { return stackReg; }
    std::vector<Varnode*> getReturnVarnode(Function* func);
    std::vector<Varnode*> getKilledVarnodes(Function* func);

    /// The value of the register now, null if unknown
    Varnode* getRegisterVarnodeValue(Register* reg) const;
    /// The value before the instruction at toAddr if the states are recorded, else the value now
    Varnode* getRegisterVarnodeValue(Register* reg, const Address& fromAddr, const Address& toAddr, bool isSigned) const;
    /// The value after the instruction at toAddr; only if the states are recorded
    Varnode* getEndRegisterVarnodeValue(Register* reg, const Address& fromAddr, const Address& toAddr, bool isSigned) const;

    /// The instruction that gave the location its value; invalid if unknown
    Address getLastSetLocation(const Varnode* location) const;
    Address getLastSetLocation(Register* reg, std::optional<int64_t> value) const;

    // ProcessorContext. A value that is no constant reads as 0, and hasValue() is false.
    Register* getBaseContextRegister() override { return nullptr; }
    std::vector<Register*> getRegisters() override;
    Register* getRegister(const std::string& name) override;
    uint64_t getValue(Register* reg, bool isSigned) const override;
    RegisterValue* getRegisterValue(Register* reg) const override; // the caller owns it
    bool hasValue(Register* reg) const override;
    void setValue(Register* reg, uint64_t value) override;
    void setRegisterValue(RegisterValue* value) override;
    void clearRegister(Register* reg) override;

    /// Keep the state for a flow that is followed later, and return to it. In reverse order.
    void pushMemState(bool saveTempUniques);
    void popMemState();

    Program* getProgram() const { return program; }

private:
    struct Location {
        int space;
        int64_t offset;
        bool operator==(const Location& l) const { return space == l.space && offset == l.offset; }
    };
    struct SizedLocation {
        int space;
        int64_t offset;
        int size;
        bool operator==(const SizedLocation& l) const { return space == l.space && offset == l.offset && size == l.size; }
    };
    struct Hash {
        static size_t mix(uint64_t a, uint64_t b) {
            const uint64_t h = (a ^ (b << 40) ^ (b >> 24)) * 0x9E3779B97F4A7C15ull;
            return static_cast<size_t>(h ^ (h >> 32));
        }
        size_t operator()(const Location& l) const { return mix(static_cast<uint64_t>(l.offset), static_cast<uint32_t>(l.space)); }
        size_t operator()(const SizedLocation& l) const {
            return mix(static_cast<uint64_t>(l.offset) * 64 + static_cast<uint64_t>(l.size), static_cast<uint32_t>(l.space));
        }
    };
    using Bytes = std::unordered_map<Location, Varnode*, Hash>; // the value each byte is part of
    using SetBy = std::unordered_map<SizedLocation, Address, Hash>;

    // A state is a layer of changes on top of the state it began with, which several share.
    template <class Map> struct Layer {
        Map changes;
        std::shared_ptr<Layer> below;
        int depth = 0; // layers down to one that has everything
        ~Layer() {     // not recursively: a function may have as many layers as branches
            while (below && below.use_count() == 1) {
                std::shared_ptr<Layer> next = std::move(below->below);
                below = std::move(next);
            }
        }
    };
    template <class Map> using State = std::shared_ptr<Layer<Map>>;
    template <class Map> static State<Map> layerOn(const State<Map>& below);
    template <class Map, class Key> static const typename Map::mapped_type* lookup(const Layer<Map>* layer, const Key& key);

    template <class Find> Varnode* assemble(const Varnode* varnode, bool isSigned, Find find) const;
    Varnode* getMemoryValue(const Bytes& values, const Varnode* varnode, bool isSigned) const;
    Varnode* getMemoryValue(const State<Bytes>& state, const Varnode* varnode, bool isSigned) const;
    void putMemoryValue(Bytes& values, const Varnode* out, Varnode* value);
    Varnode* sized(Varnode* value, const Register* reg) const;
    bool isReadOnly(const Address& addr);
    std::optional<int64_t> unknownValue(ContextEvaluator* evaluator, Varnode* node);
    void addSetVarnodeToLastSetLocations(const Varnode* node, const Address& address);
    const AddressSpace* findSpace(int spaceID) const;
    int spaceOf(Register* reg); // counts from the register at the start
    int spaceSince(Register* reg, const Address& address); // counts from what the address left in it
    Varnode* keep(const Address& address, int size) const { return &varnodes.emplace_back(address, size); }

    struct SymbolicSpace;
    Program* program;
    AddressSpace* constantSpace = nullptr;
    AddressSpace* defaultSpace = nullptr;
    std::unique_ptr<AddressSpace> badSpace, badOffsetSpace, suspectSpace;
    int badSpaceID = 0, badOffsetSpaceID = 0, suspectSpaceID = 0;
    std::vector<std::unique_ptr<SymbolicSpace>> symbolicSpaces; // the unique number is the index
    std::unordered_map<std::string, int> spaceByName;
    std::unordered_map<const Register*, std::unordered_map<int64_t, int>> spaceByAddress;

    mutable std::deque<Varnode> varnodes;
    mutable Varnode* byteVarnodes[256] = {};
    Varnode* badVarnode = nullptr;

    State<Bytes> memoryVals, regVals;
    State<SetBy> lastSet;
    Bytes tempVals, tempUniqueVals; // of the current instruction
    std::vector<Varnode*> clearVals;
    struct Saved {
        State<Bytes> memory, registers;
        State<SetBy> lastSet;
        Bytes uniques;
    };
    std::vector<Saved> saved;
    std::unordered_map<SizedLocation, std::set<Address>, Hash> allLastSet;
    std::unordered_map<Address, std::vector<Address>> flowToFromLists;
    std::unordered_map<Address, State<Bytes>> addrStartState, addrEndState;

    std::unordered_set<std::string> stackNames;
    Register* stackReg = nullptr;
    Varnode* stackVarnode = nullptr;
    std::optional<std::vector<Varnode*>> retVarnodes, killedVarnodes;

    Address currentAddress;
    Instruction* currentInstruction = nullptr;
    bool hitDest = false;
    int pointerBitSize;
    bool isBE;
    bool recordStartEndState;
};

} // namespace ghidra
