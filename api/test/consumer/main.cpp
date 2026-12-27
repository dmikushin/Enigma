#include <enigma/Decompiler.h>
#include <iostream>

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    try {
        std::cout << enigma::Decompiler().decompile(argv[1], std::stoull(argv[2], nullptr, 16)).c;
    } catch (const enigma::Error& e) {
        std::cerr << "consumer: " << e.what() << "\n";
        return 1;
    }
}
