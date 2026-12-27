// Print the decompiled C of one function of an ELF file.
//
//     enigma-decompile-one ELF ADDRESS [MEMBERS]
//
// ADDRESS is hexadecimal, in the address space Enigma loads the file at (for a
// file linked at fixed addresses: the address nm prints). A function is created
// at ADDRESS if the analysis did not find one. Standard output receives the C
// text and nothing else; the engine's messages go to standard error.
//
// MEMBERS is the file DecompileOne.java reads: one hexadecimal address per line, of the
// functions that take `this`, which a mangled name does not tell. Lines that are not an
// address are an error; addresses without a function are ignored.
//
// The analyzers run over the whole file, so the cost follows the size of the
// file: give the driver a small ELF that holds the function and what it refers to.
//
// Exit status: 0 the function was printed, 1 it was not, 2 wrong usage.

#include <enigma/Decompiler.h>

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

static bool parseAddress(const std::string& text, uint64_t& address) {
    char* end = nullptr;
    errno = 0;
    address = std::strtoull(text.c_str(), &end, 16);
    return end != text.c_str() && !*end && !errno && text[0] != '-';
}

static std::vector<uint64_t> readMembers(const std::string& path) {
    std::ifstream file(path);
    std::vector<uint64_t> members;
    uint64_t address = 0;
    for (std::string line; std::getline(file, line); members.push_back(address))
        if (!parseAddress(line, address))
            throw std::runtime_error(path + ": \"" + line + "\" is not a hexadecimal address");
    if (!file.eof()) throw std::runtime_error("cannot read " + path);
    return members;
}

int main(int argc, char** argv) {
    uint64_t offset = 0;
    if ((argc != 3 && argc != 4) || !parseAddress(argv[2], offset)) {
        std::cerr << "usage: enigma-decompile-one ELF ADDRESS(hex) [MEMBERS]\n";
        return 2;
    }
    std::string text;
    try {
        text = enigma::Decompiler().decompile(argv[1], offset, argc == 4 ? readMembers(argv[3]) : std::vector<uint64_t>()).c;
    } catch (const std::exception& e) {  // enigma::Error, or that of readMembers()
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
