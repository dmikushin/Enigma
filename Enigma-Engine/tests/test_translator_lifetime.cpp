// The SLEIGH translator of an architecture: deleted when its initialization throws, and
// not shared with an architecture on another thread, from the first use of the library on.
#include <ghidra/BinaryLoader.h>
#include <ghidra/DecompInterface.h>
#include <ghidra/ProgramAddressFactory.h>
#include <ghidra/ProgramDB.h>

#include <raw_arch.hh>
#include <sleigh.hh>

#include <atomic>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

static int passed = 0, total = 0;
#define TEST(n, x) do { total++; if(x){std::cout<<"[PASS] "<<n<<"\n"<<std::flush;passed++;} \
  else{std::cout<<"[FAIL] "<<n<<"\n"<<std::flush;} } while(0)

static std::string decompileScale() {
    using namespace ghidra;
    GenericAddressSpace ram("ram", 64, AddressSpace::TYPE_RAM, 1);
    ProgramDB program("onefunc", nullptr, nullptr);
    auto* spaces = dynamic_cast<ProgramAddressFactory*>(program.getAddressFactory());
    spaces->addAddressSpace(&ram);
    spaces->setDefaultSpace(&ram);
    auto loader = createLoader();
    if (!loader->load(ENIGMA_TEST_DATA_DIR "/onefunc.elf") || !loader->populateProgram(&program)) return "";
    std::string text;
    for (int i = 0; i < 4; ++i) {
        DecompInterface decomp;
        if (!decomp.openProgram(&program, false)) return "";
        text = decomp.decompileFunction(Address(&ram, 0x402000), nullptr).cCode;
        if (text.empty()) return "";
    }
    return text;
}

namespace {
using namespace ghidra_decompiler;

bool deleted = false;

struct BrokenTranslator : Sleigh {
    using Sleigh::Sleigh;
    ~BrokenTranslator() { deleted = true; }
    void initialize(DocumentStorage&) override { throw LowlevelError("broken specification"); }
};

struct BrokenArchitecture : RawBinaryArchitecture {
    using RawBinaryArchitecture::RawBinaryArchitecture;
    void buildLoader(DocumentStorage&) override {
        collectSpecFiles(*errorstream);
        loader = new RawLoadImage("none");
    }
    Translate* buildTranslator(DocumentStorage&) override { return new BrokenTranslator(loader, context); }
};
} // namespace

int main() {
    // First: the threads must find the library uninitialized.
    std::vector<std::string> texts(8);
    std::vector<std::thread> threads;
    std::atomic<bool> start{false};
    for (std::string& text : texts)
        threads.emplace_back([&] {
            while (!start) std::this_thread::yield();
            text = decompileScale();
        });
    start = true;
    for (std::thread& thread : threads) thread.join();
    bool same = true;
    for (const std::string& text : texts) same = same && text == texts[0];
    TEST("eight threads decompile the same text", same && texts[0].find("scale") != std::string::npos);

    bool thrown = false;
    {
        BrokenArchitecture architecture("none", "x86:LE:64:default:gcc", &std::cerr);
        DocumentStorage store;
        try {
            architecture.init(store);
        } catch (const LowlevelError& e) {
            thrown = e.explain == "broken specification";
        }
    }
    TEST("the error of the translator arrives", thrown);
    TEST("a translator that failed to initialize is deleted", deleted);

    std::cout << passed << "/" << total << " tests passed\n";
    return passed == total ? 0 : 1;
}
