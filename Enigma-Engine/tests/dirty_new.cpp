// Preloaded by the test enigma_test_dirty_heap: new objects start as 0xff instead of whatever the heap
// holds (mostly zeros), so that a member the constructor forgot reads as -1 in every run.
#include <cstdlib>
#include <cstring>
#include <new>

void* operator new(std::size_t size) {
    void* p = std::malloc(size ? size : 1);
    if (!p) throw std::bad_alloc();
    return std::memset(p, 0xff, size);
}
