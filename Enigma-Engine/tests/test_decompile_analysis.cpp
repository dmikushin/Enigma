// Decompiles tests/data/onefunc.elf through the library path
// BinaryLoader -> ProgramDB/AutoAnalysisManager -> DecompInterface.
#include <ghidra/AutoAnalysisManager.h>
#include <ghidra/BinaryLoader.h>
#include <ghidra/DataType.h>
#include <ghidra/DataTypeManager.h>
#include <ghidra/DecompInterface.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/Memory.h>
#include <ghidra/MemoryBlock.h>
#include <ghidra/ParameterImpl.h>
#include <ghidra/ProgramAddressFactory.h>
#include <ghidra/ProgramDB.h>
#include <ghidra/ReferenceManager.h>
#include <ghidra/storage/SnapshotReader.h>
#include <ghidra/storage/SnapshotWriter.h>
#include <ghidra/SignatureSource.h>
#include <ghidra/TaskMonitor.h>
#include <ghidra/Variable.h>

#include <cctype>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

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
    for (const auto& entity : {std::make_pair("&gt;", ">"), std::make_pair("&quot;", "\"")})
        for (size_t at; (at = out.find(entity.first)) != std::string::npos;)
            out.replace(at, std::string(entity.first).size(), entity.second);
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
             image.program.getReferenceManager()->hasReferencesTo(image.at(0x401001)));
        TEST("__stack_chk_fail() is known not to return", image.function(0x401004)->hasNoReturn());
        TEST("strlen() returns", !image.function(0x401001)->hasNoReturn());

        // Nothing is mapped behind the last call: the flow ends there.
        std::string last = decompile(decomp, image.at(0x406000));
        TEST("flow into unmapped memory ends in halt_baddata", has(last, "stop(") && has(last, "halt_baddata"));

        // Signatures from DWARF 5 (clang: strx, addrx, a specification for the member).
        Function* scale = image.function(0x402000);
        TEST("scale() has both parameters", scale->getParameters().size() == 2 &&
             scale->getParameters()[0]->getName() == "count" && scale->getParameters()[1]->getName() == "factor");
        TEST("scale() returns double", scale->getReturnType() && scale->getReturnType()->getName() == "double");
        TEST("scale() decompiles with them", has(decompile(decomp, image.at(0x402000)), "returnfactor*("));
        std::string untyped = decompile(decomp, image.at(0x404000));
        TEST("untyped() keeps its declared (void)", has(untyped, "untyped(void)") && has(untyped, "return;"));
        std::string find = decompile(decomp, image.at(0x405000));
        TEST("Node::find() knows its types", has(find, "Node*head") && has(find, "char*text"));
        TEST("Node::find() names members", has(find, "head->next") && has(find, "head->id") && has(find, "head->name"));
        TEST("the body of Node::find() leaves the alignment padding out",
             image.function(0x405000)->getBody().getNumAddresses() == 43 - 14);

        // Strings, and a tail call.
        TEST("greet() passes the string", has(decompile(decomp, image.at(0x403000)), "report(\"hellofromgreet\""));

        // The code behind JMP RAX: its tail calls, and short strings that only the
        // parameter type of the mangled callee identifies.
        std::string pick = decompile(decomp, image.at(0x405800));
        TEST("pick() is a switch with six cases", has(pick, "switch(") && has(pick, "case0:") && has(pick, "case5:"));
        TEST("pick() makes its tail calls", has(pick, "(\"secondcase\",1)") && has(pick, "(\"sixthcase\",3)"));
        TEST("pick() passes the short strings", has(pick, "(\"a\",7)") && has(pick, "(\"bc\",9)") && has(pick, "(\"def\",2)"));
    }

    {
        Image image(path);
        DecompInterface decomp;
        TEST("openProgram without analysis succeeds", decomp.openProgram(&image.program, false));
        TEST("the caller can keep the analysis for itself", !image.program.isAnalyzed());
    }

    {
        // The known no-return functions are looked up after DWARF has named its functions.
        Image image(path);
        image.program.getFunctionManager()->removeFunction(image.at(0x405c00));
        DecompInterface decomp;
        decomp.openProgram(&image.program);
        Function* panic = image.function(0x405c00);
        TEST("panic() comes from the debug information", panic && panic->getName() == "panic");
        TEST("panic() does not return", panic && panic->hasNoReturn());
    }

    {
        // The archive declares size_t by the "uint" of a 32-bit target. With that size
        // the pointer in RDI would not fit the parameter.
        Image image(path);
        AutoAnalysisManager analysis(&image.program);
        analysis.initializeDefaultAnalyzers();
        analysis.analyze(&getDummyMonitor());
        DataTypeManager* types = image.program.getDataTypeManager();
        auto declare = [&](Function* function, const char* result, std::vector<std::pair<const char*, const char*>> list,
                           SignatureSource source) {
            auto type = [&](const char* name) -> DataType* {
                for (DataType* t : types->getDataTypes())
                    if (t->getName() == name) return t;
                return nullptr;
            };
            function->setReturnType(type(result), source);
            for (const auto& p : list)
                function->addParameter(new ParameterImpl(p.first, type(p.second), &image.program), source);
        };
        declare(image.function(0x404000), "int", {{"address", "size_t"}}, SignatureSource::USER);
        // A PDB declares strlen() otherwise than the C library archive does.
        declare(image.function(0x401001), "int", {{"text", "long"}, {"limit", "int"}}, SignatureSource::PDB);

        DecompInterface decomp;
        decomp.openProgram(&image.program);
        std::string untyped = decompile(decomp, image.at(0x404000));
        TEST("size_t has the size of a pointer", has(untyped, "(size_taddress)") && has(untyped, "return*(int*)address;"));
        std::string imported = decompile(decomp, image.at(0x401001));
        TEST("a PDB signature is not replaced by the library prototype", has(imported, "strlen(longtext,intlimit)"));
    }

    {
        // Two interfaces of one language at a time: the GUI keeps one open while an analyzer uses another.
        Image first(path), second(path);
        const uint8_t ret = 0xc3;
        second.program.getMemory()->getBlock(second.at(0x402000))->setWrite(true);
        second.program.getMemory()->setBytes(second.at(0x402000), &ret, 1);
        DecompInterface firstDecomp, secondDecomp;
        firstDecomp.openProgram(&first.program);
        secondDecomp.openProgram(&second.program);
        TEST("a second interface leaves the first its own memory",
             has(decompile(firstDecomp, first.at(0x402000)), "returnfactor*("));
    }

    {
        // "Auto Analyze" of the GUI runs the analyzers again on the same program.
        Image image(path);
        for (int run = 0; run < 2; ++run) {
            AutoAnalysisManager analysis(&image.program);
            analysis.initializeDefaultAnalyzers();
            analysis.analyze(&getDummyMonitor());
        }
        TEST("a second analysis does not repeat the parameters", image.function(0x402000)->getParameters().size() == 2);
    }

    {
        // Saved before its analysis and reopened: the signatures of the debug information are still found.
        Image image(path);
        auto data = storage::SnapshotWriter::serialize(image.program);
        auto reopened = storage::SnapshotReader::deserialize(data.data(), data.size());
        DecompInterface decomp;
        decomp.openProgram(reopened.get());
        Address scale(const_cast<AddressSpace*>(reopened->getAddressFactory()->getDefaultAddressSpace()), 0x402000);
        TEST("an unanalyzed snapshot keeps the debug information",
             has(decompile(decomp, scale), "doublescale(intcount,doublefactor)"));
        auto analyzed = storage::SnapshotWriter::serialize(*reopened);
        TEST("an analyzed snapshot does without it", storage::SnapshotReader::deserialize(
             analyzed.data(), analyzed.size())->getDebugSections().empty());
    }

    std::cout << passed << "/" << total << " tests passed\n";
    return passed == total ? 0 : 1;
}
