// Print the decompiled C of one function of an ELF file.
//
//     enigma-decompile-one ELF ADDRESS
//
// ADDRESS is hexadecimal, in the address space Enigma loads the file at (for a
// file linked at fixed addresses: the address nm prints). A function is created
// at ADDRESS if the analysis did not find one. Standard output receives the C
// text and nothing else; the engine's messages go to standard error.
//
// The analyzers run over the whole file, so the cost follows the size of the
// file: give the driver a small ELF that holds the function and what it refers to.
//
// Exit status: 0 the function was printed, 1 it was not, 2 wrong usage.

#include "function_decompiler.h"

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <system_error>

namespace {

// An installed driver finds the processor specifications relative to itself, so
// the installation can be moved. ENIGMA_SLEIGH_DIR in the environment wins; in
// the build tree the engine falls back to the path compiled into it.
void useInstalledSpecifications() {
#ifdef __linux__
    std::error_code ec;
    const auto self = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (ec) return;
    const auto specs = self.parent_path() / ENIGMA_DRIVER_SPECS_FROM_BIN;
    if (std::filesystem::is_directory(specs, ec))
        setenv("ENIGMA_SLEIGH_DIR", specs.lexically_normal().c_str(), 0);
#endif
}

} // namespace

int main(int argc, char** argv) {
    uint64_t offset = 0;
    char* end = nullptr;
    errno = 0;
    if (argc == 3) offset = std::strtoull(argv[2], &end, 16);
    if (argc != 3 || end == argv[2] || *end || errno || argv[2][0] == '-') {
        std::cerr << "usage: enigma-decompile-one ELF ADDRESS(hex)\n";
        return 2;
    }
    // The engine has debug output on std::cout; only the C text may appear there.
    std::streambuf* const output = std::cout.rdbuf(std::cerr.rdbuf());
    useInstalledSpecifications();
    const auto result = enigma_driver::decompileFunction(argv[1], offset);
    std::cout.rdbuf(output);
    if (!result) {
        std::cerr << "enigma-decompile-one: " << argv[1] << " at " << argv[2] << ": " << result.message << "\n";
        return 1;
    }
    std::cout << result.c << std::flush;
    if (!std::cout) {
        std::cerr << "enigma-decompile-one: cannot write to standard output\n";
        return 1;
    }
    return 0;
}
