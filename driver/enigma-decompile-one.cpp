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

#include <enigma/Decompiler.h>

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>

int main(int argc, char** argv) {
    uint64_t offset = 0;
    char* end = nullptr;
    errno = 0;
    if (argc == 3) offset = std::strtoull(argv[2], &end, 16);
    if (argc != 3 || end == argv[2] || *end || errno || argv[2][0] == '-') {
        std::cerr << "usage: enigma-decompile-one ELF ADDRESS(hex)\n";
        return 2;
    }
    std::string text;
    try {
        text = enigma::Decompiler().decompile(argv[1], offset).c;
    } catch (const enigma::Error& e) {
        std::cerr << "enigma-decompile-one: " << argv[1] << " at " << argv[2] << ": " << e.what() << "\n";
        return 1;
    }
    std::cout << text << std::flush;
    if (!std::cout) {
        std::cerr << "enigma-decompile-one: cannot write to standard output\n";
        return 1;
    }
    return 0;
}
