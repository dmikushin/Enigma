// Which function MainRecognitionAnalyzer names main(). Sources of the images:
// tests/data/start.s and tests/data/crt_hello.c; all are stripped.
#include <ghidra/BinaryLoader.h>
#include <ghidra/DecompInterface.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionIterator.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/ProgramAddressFactory.h>
#include <ghidra/ProgramDB.h>

#include <iostream>
#include <string>
#include <vector>

using namespace ghidra;

static int passed = 0, total = 0;
#define TEST(n, x) do { total++; if(x){std::cout<<"[PASS] "<<n<<"\n"<<std::flush;passed++;} \
  else{std::cout<<"[FAIL] "<<n<<"\n"<<std::flush;} } while(0)

struct Found {
    std::vector<uint64_t> mains;
    uint64_t bodySize = 0;  // of the last one
};

static Found findMain(const std::string& file) {
    GenericAddressSpace ram("ram", 64, AddressSpace::TYPE_RAM, 1);
    ProgramDB program(file, nullptr, nullptr);
    auto* spaces = dynamic_cast<ProgramAddressFactory*>(program.getAddressFactory());
    spaces->addAddressSpace(&ram);
    spaces->setDefaultSpace(&ram);
    auto loader = createLoader();
    DecompInterface decomp;  // openProgram() runs the analyzers
    TEST(file + " opens", loader->load(ENIGMA_TEST_DATA_DIR "/" + file) && loader->populateProgram(&program) &&
                              decomp.openProgram(&program));
    Found found;
    FunctionIterator it = program.getFunctionManager()->getFunctions(true);
    while (it.hasNext()) {
        Function* function = it.next();
        if (function->getName() != "main") continue;
        found.mains.push_back(static_cast<uint64_t>(function->getEntryPoint().getOffset()));
        found.bodySize = static_cast<uint64_t>(function->getBody().getNumAddresses());
        std::cout << "  main() at 0x" << std::hex << found.mains.back() << std::dec << "\n";
    }
    return found;
}

int main() {
    using Addresses = std::vector<uint64_t>;
    TEST("MinGW runtime: the callee of __tmainCRTStartup()",
         findMain("crt_hello.bin").mains == Addresses{0x1400015ae});
    Found libc = findMain("start_libc.elf");
    TEST("libc: the first argument of __libc_start_main()", libc.mains == Addresses{0x401050});
    TEST("libc: main() is disassembled", libc.bodySize == 4);
    TEST("no runtime: neither a callee of the entry point nor of _work()", findMain("start_plain.elf").mains.empty());

    std::cout << passed << "/" << total << " tests passed\n";
    return passed == total ? 0 : 1;
}
