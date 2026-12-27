// Many calls in one process: the text of a function depends neither on the calls
// before it nor on their failures, and nothing the calls created stays allocated.
//
//     enigma_driver_repeated_calls DAMAGED_ELF TEXT_DIRECTORY {ELF ADDRESS(hex)}...
//
// Writes the text of the Nth function to TEXT_DIRECTORY/N.c, for comparison with
// the output of enigma-decompile-one.
#include <enigma/Decompiler.h>

#include <atomic>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <new>
#include <string>
#include <vector>

// Every C++ object on the heap passes through these.
static std::atomic<long> live{0};
void* operator new(std::size_t size) {
    void* p = std::malloc(size ? size : 1);
    if (!p) throw std::bad_alloc();
    ++live;
    return p;
}
void* operator new(std::size_t size, const std::nothrow_t&) noexcept {
    void* p = std::malloc(size ? size : 1);
    if (p) ++live;
    return p;
}
void operator delete(void* p) noexcept {
    if (p) --live;
    std::free(p);
}
void operator delete(void* p, std::size_t) noexcept { operator delete(p); }

using enigma::ErrorCode;

static int failures = 0;
static void check(bool holds, const std::string& what) {
    if (holds) return;
    ++failures;
    std::cerr << "FAILED: " << what << "\n";
}

int main(int argc, char** argv) {
    if (argc < 5 || argc % 2 == 0) return 2;
    const std::string damaged = argv[1], directory = argv[2];
    struct Function { std::string elf; uint64_t address; std::string text; };
    std::vector<Function> functions;
    for (int i = 3; i < argc; i += 2)
        functions.push_back({argv[i], std::strtoull(argv[i + 1], nullptr, 16), {}});

    const enigma::Decompiler decompiler;
    const auto fails = [&](const std::string& elf, uint64_t address, ErrorCode expected) {
        try {
            decompiler.decompile(elf, address);
            check(false, elf + ": no error");
        } catch (const enigma::Error& e) {
            check(e.code() == expected && *e.what(), elf + ": error " + std::to_string(static_cast<int>(e.code())) +
                      ", expected " + std::to_string(static_cast<int>(expected)) + ": " + e.what());
        }
    };
    // Round 0 fills the engine's process-wide tables. Round 1 must leave as many
    // objects behind as it found, and goes backwards, so that each function has
    // other predecessors.
    for (int round = 0; round < 2; ++round) {
        const long before = live;
        for (size_t n = 0; n < functions.size(); ++n) {
            const size_t i = round == 1 ? functions.size() - 1 - n : n;
            Function& f = functions[i];
            const std::string name = f.elf + " at " + argv[4 + 2 * i];
            std::string text;
            try {
                text = decompiler.decompile(f.elf, f.address).c;
            } catch (const enigma::Error& e) {
                check(false, name + ": " + e.what());
            }
            check(!text.empty(), name + ": no text");
            if (round == 0) {
                f.text = text;
                std::ofstream(directory + "/" + std::to_string(i) + ".c") << text;
            } else {
                check(text == f.text, name + ": the text differs in the second round");
            }
        }
        fails(functions[0].elf, 0, ErrorCode::InvalidAddress);
        fails(damaged, functions[0].address, ErrorCode::InvalidFile);
        fails(directory + "/absent", 0, ErrorCode::InvalidFile);
        const long left = live - before;
        std::cerr << "round " << round << ": " << left << " objects more than before\n";
        if (round == 1) check(left == 0, "the calls left objects behind");
    }
    return failures ? 1 : 0;
}
