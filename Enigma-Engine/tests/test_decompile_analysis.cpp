// Decompiles tests/data/onefunc.elf through the library path
// BinaryLoader -> ProgramDB/AutoAnalysisManager -> DecompInterface.
#include <ghidra/BinaryLoader.h>
#include <ghidra/DecompInterface.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/ProgramAddressFactory.h>
#include <ghidra/ProgramDB.h>
#include <ghidra/ReferenceManager.h>

#include <cctype>
#include <iostream>
#include <string>

using namespace ghidra;

static int passed = 0, total = 0;
#define TEST(n, x) do { total++; if(x){std::cout<<"[PASS] "<<n<<"\n"<<std::flush;passed++;} \
  else{std::cout<<"[FAIL] "<<n<<"\n"<<std::flush;} } while(0)

struct Image {
    GenericAddressSpace ram{"ram", 64, AddressSpace::TYPE_RAM, 1};
    ProgramDB program{"onefunc", nullptr, nullptr};
    std::unique_ptr<BinaryLoader> loader = createLoader();
    bool loaded = false;

    explicit Image(const std::string& path) {
        auto* spaces = dynamic_cast<ProgramAddressFactory*>(program.getAddressFactory());
        spaces->addAddressSpace(&ram);
        spaces->setDefaultSpace(&ram);
        loaded = loader->load(path) && loader->populateProgram(&program);
    }
    Address at(int64_t offset) { return Address(&ram, offset); }
    Function* function(int64_t offset) { return program.getFunctionManager()->getFunctionAt(at(offset)); }
};

// The C text of one function without white space, whose layout is not tested here.
static std::string decompile(DecompInterface& decomp, const Address& entry) {
    DecompileResults res = decomp.decompileFunction(entry, nullptr);
    std::string out;
    for (char c : res.cCode)
        if (!std::isspace(static_cast<unsigned char>(c))) out += c;
    std::cout << "  " << out << "\n";
    return out;
}

static bool has(const std::string& text, const std::string& part) {
    return text.find(part) != std::string::npos;
}

int main() {
    const std::string path = std::string(ENIGMA_TEST_DATA_DIR) + "/onefunc.elf";

    {
        Image image(path);
        TEST("onefunc.elf loads", image.loaded);
        DecompInterface decomp;
        TEST("openProgram succeeds", decomp.openProgram(&image.program));
        TEST("openProgram analyzed the program", image.program.isAnalyzed());
        TEST("the call in greet() is a reference to strlen()",
             image.program.getReferenceManager()->hasReferencesTo(image.at(0x401000)));

        // Nothing is mapped behind the last call: the flow ends there.
        std::string last = decompile(decomp, image.at(0x406000));
        TEST("flow into unmapped memory ends in halt_baddata", has(last, "stop(") && has(last, "halt_baddata"));
    }

    {
        Image image(path);
        DecompInterface decomp;
        TEST("openProgram without analysis succeeds", decomp.openProgram(&image.program, false));
        TEST("the caller can keep the analysis for itself", !image.program.isAnalyzed());
    }

    std::cout << passed << "/" << total << " tests passed\n";
    return passed == total ? 0 : 1;
}
