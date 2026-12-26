// tests/corpus/pe_test.bin (source: tests/data/pe_test.c) calls its imports through
// the import address table, ends with two calls of ExitProcess(), and has no C runtime.
// Checked through DecompInterface and, with its path as argument, enigma_decompile_full.
#include <ghidra/BinaryLoader.h>
#include <ghidra/DecompInterface.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/ProgramAddressFactory.h>
#include <ghidra/ProgramDB.h>

#include <cctype>
#include <cstdio>
#include <iostream>
#include <string>

using namespace ghidra;

static int passed = 0, total = 0;
#define TEST(n, x) do { total++; if(x){std::cout<<"[PASS] "<<n<<"\n"<<std::flush;passed++;} \
  else{std::cout<<"[FAIL] "<<n<<"\n"<<std::flush;} } while(0)

static std::string compact(const std::string& text) {
    std::string out;
    for (char c : text)
        if (!std::isspace(static_cast<unsigned char>(c))) out += c;
    return out;
}

static size_t count(const std::string& text, const std::string& part) {
    size_t n = 0;
    for (size_t at = 0; (at = text.find(part, at)) != std::string::npos; at += part.size()) ++n;
    return n;
}

static void checkEntry(const std::string& who, const std::string& code) {
    std::cout << "  " << code << "\n";
    TEST(who + ": imports are called by name", count(code, "GetModuleFileNameA(") == 1 && !count(code, "(code*)"));
    TEST(who + ": both ExitProcess() calls keep their argument",
         count(code, "ExitProcess(") == 2 && !count(code, "ExitProcess()"));
    TEST(who + ": nothing follows a call that does not return", count(code, "Sleep(") == 1 && !count(code, "return;"));
    TEST(who + ": without a C runtime no function is main()", !count(code, "main("));
}

int main(int argc, char** argv) {
    GenericAddressSpace ram("ram", 64, AddressSpace::TYPE_RAM, 1);
    ProgramDB program("pe_test", nullptr, nullptr);
    auto* spaces = dynamic_cast<ProgramAddressFactory*>(program.getAddressFactory());
    spaces->addAddressSpace(&ram);
    spaces->setDefaultSpace(&ram);
    auto loader = createLoader();
    DecompInterface decomp;
    bool opened = loader->load(ENIGMA_PE_TEST) && loader->populateProgram(&program) && decomp.openProgram(&program);
    TEST("pe_test.bin opens", opened);
    if (opened)
        checkEntry("DecompInterface", compact(decomp.decompileFunction(Address(&ram, 0x1400010a2), nullptr).cCode));

    for (const std::string option : {"", " -no-bridge"}) {
        if (argc < 2) break;
        std::string text, command = "'" + std::string(argv[1]) + "'" + option + " -max-func 1 '" ENIGMA_PE_TEST "' 2>&1";
#ifdef _WIN32
        FILE* tool = _popen(command.c_str(), "r");
#else
        FILE* tool = popen(command.c_str(), "r");
#endif
        for (int c; tool && (c = std::fgetc(tool)) != EOF;) text += static_cast<char>(c);
        if (tool) {
#ifdef _WIN32
            _pclose(tool);
#else
            pclose(tool);
#endif
        }
        size_t start = text.find("void entry(");
        checkEntry("enigma_decompile_full" + option, compact(start == std::string::npos ? text : text.substr(start)));
    }
    std::cout << passed << "/" << total << " tests passed\n";
    return passed == total ? 0 : 1;
}
