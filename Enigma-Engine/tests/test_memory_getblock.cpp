// DefaultMemory::getBlock's one-entry cache must return the block that it validated, even when
// another thread changes the cache while contains() is running. The deterministic interleaving:
// thread A enters contains() on block A (which blocks), thread B looks up block B and moves the
// cache to block B, then A resumes. A reloaded lastFound_ returns block B (which does not contain
// A's address); returning the validated local block returns block A.
#include <ghidra/Address.h>
#include <ghidra/AddressSpace.h>
#include <ghidra/Memory.h>

#include <atomic>
#include <iostream>
#include <memory>
#include <thread>

using namespace ghidra;

class BlockingBlock : public DefaultMemoryBlock {
public:
    BlockingBlock(const std::string& name, const Address& start, long long size)
        : DefaultMemoryBlock(name, start, size, true) {}
    mutable std::atomic<bool> armed{false};
    mutable std::atomic<bool> entered{false};
    mutable std::atomic<bool> release{false};
    bool contains(const Address& addr) const override {
        const bool inside = DefaultMemoryBlock::contains(addr);
        if (inside && armed.load() && addr.getOffset() == getStart().getOffset()) {
            entered.store(true);
            while (!release.load()) std::this_thread::yield();
        }
        return inside;
    }
};

int main() {
    GenericAddressSpace ram("ram", 64, AddressSpace::TYPE_RAM, 1);
    const Address addrA(&ram, 0x1000);
    const Address addrB(&ram, 0x5000);
    DefaultMemory memory(false);
    auto blockAOwner = std::make_unique<BlockingBlock>("A", Address(&ram, 0x1000), 0x1000);
    BlockingBlock* blockA = blockAOwner.get();
    memory.addBlock(std::move(blockAOwner));
    MemoryBlock* blockB = memory.createInitializedBlock("B", Address(&ram, 0x5000), 0x1000);

    // Prime the one-entry cache with block A.
    if (memory.getBlock(addrA) != static_cast<MemoryBlock*>(blockA)) {
        std::cout << "[FAIL] priming getBlock(A)\n";
        return 1;
    }
    blockA->armed.store(true);
    MemoryBlock* firstResult = nullptr;
    std::thread first([&] { firstResult = memory.getBlock(addrA); });
    while (!blockA->entered.load()) std::this_thread::yield();
    MemoryBlock* secondResult = memory.getBlock(addrB);
    blockA->release.store(true);
    first.join();

    const bool ok = firstResult == blockA && firstResult && firstResult->contains(addrA) &&
                    secondResult == blockB;
    std::cout << (ok ? "[PASS]" : "[FAIL]")
              << " concurrent getBlock returns the validated block"
              << " first=" << (firstResult ? firstResult->getName() : "null")
              << " second=" << (secondResult ? secondResult->getName() : "null") << "\n";
    return ok ? 0 : 1;
}
