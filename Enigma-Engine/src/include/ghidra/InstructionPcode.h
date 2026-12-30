#pragma once

#include <ghidra/PcodeOp.h>
#include <ghidra/Varnode.h>

#include <deque>
#include <memory>
#include <vector>

namespace ghidra {

/// The p-code of one instruction, together with its operations and varnodes. Copies share them.
class InstructionPcode {
public:
    /// New varnodes and operations belong to this object.
    Varnode* addVarnode(const Address& address, int size) {
        return &storage().varnodes.emplace_back(address, size);
    }
    void addOperation(const Address& instruction, int opcode, const std::vector<Varnode*>& inputs, Varnode* output) {
        operations_.push_back(&storage().operations.emplace_back(instruction, static_cast<int>(operations_.size()), opcode,
                                                                 inputs, output));
    }

    bool empty() const { return operations_.empty(); }
    size_t size() const { return operations_.size(); }
    PcodeOp* operator[](size_t index) const { return operations_[index]; }
    std::vector<PcodeOp*>::const_iterator begin() const { return operations_.begin(); }
    std::vector<PcodeOp*>::const_iterator end() const { return operations_.end(); }

private:
    struct Storage {
        std::deque<Varnode> varnodes;
        std::deque<PcodeOp> operations;
    };
    Storage& storage() {
        if (!storage_) storage_ = std::make_shared<Storage>();
        return *storage_;
    }

    std::shared_ptr<Storage> storage_;
    std::vector<PcodeOp*> operations_;
};

} // namespace ghidra
