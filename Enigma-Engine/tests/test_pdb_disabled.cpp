// PdbUniversalAnalyzer must leave a PE file alone: see its header for the reasons.
// The PE names "sig.pdb", which really describes it. With and without that file in
// the places the analyzer used to search, no program is started, nothing is written
// and no signature comes from the PDB, even if the analyzer is called directly.
#include <ghidra/AddressSet.h>
#include <ghidra/BinaryLoader.h>
#include <ghidra/DecompInterface.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionIterator.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/MessageLog.h>
#include <ghidra/PdbUniversalAnalyzer.h>
#include <ghidra/ProgramAddressFactory.h>
#include <ghidra/ProgramDB.h>
#include <ghidra/TaskMonitor.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

using namespace ghidra;
namespace fs = std::filesystem;

static int passed = 0, total = 0;
#define TEST(n, x) do { total++; if(x){std::cout<<"[PASS] "<<n<<"\n"<<std::flush;passed++;} \
  else{std::cout<<"[FAIL] "<<n<<"\n"<<std::flush;} } while(0)

// The functions with everything a PDB could have changed.
static std::string analyze(const std::string& what) {
    GenericAddressSpace ram("ram", 64, AddressSpace::TYPE_RAM, 1);
    ProgramDB program("sig", nullptr, nullptr);
    auto* spaces = dynamic_cast<ProgramAddressFactory*>(program.getAddressFactory());
    spaces->addAddressSpace(&ram);
    spaces->setDefaultSpace(&ram);
    auto loader = createLoader();
    DecompInterface decomp;  // openProgram() runs the default analyzers
    TEST(what + ": opens", loader->load(ENIGMA_TEST_DATA_DIR "/pdb_sig.bin") &&
                               loader->populateProgram(&program) && decomp.openProgram(&program));

    PdbUniversalAnalyzer analyzer;
    TEST(what + ": not offered for PE", program.getExecutableFormat() == "PE" && !analyzer.canAnalyze(&program));
    MessageLog log;
    AddressSet all(Address(&ram, 0x140001000), Address(&ram, 0x140001fff));
    analyzer.added(&program, all, &getDummyMonitor(), log);

    std::string functions;
    bool fromPdb = false;
    FunctionIterator it = program.getFunctionManager()->getFunctions(true);
    while (it.hasNext()) {
        Function* function = it.next();
        fromPdb = fromPdb || function->getSignatureSource() == SignatureSource::PDB;
        functions += function->getEntryPoint().toString() + " " + function->getName() + " " +
                     std::to_string(function->getParameters().size()) + "\n";
    }
    TEST(what + ": no signature from the PDB", !functions.empty() && !fromPdb);
    return functions;
}

int main() {
    const fs::path start = fs::current_path(), work = start / "pdb_disabled_work";
    fs::remove_all(work);
    fs::create_directories(work / "run");
    fs::create_directories(work / "bin");
#ifndef _WIN32
    // Stands in for the program the analyzer used to download with.
    const fs::path curl = work / "bin/curl";
    std::ofstream(curl) << "#!/bin/sh\necho \"$@\" >> '" << (work / "network").string() << "'\nexit 1\n";
    fs::permissions(curl, fs::perms::owner_all);
    const char* path = std::getenv("PATH");
    setenv("PATH", ((work / "bin").string() + ":" + (path ? path : "")).c_str(), 1);
    TEST("the stand-in for curl records its calls",
         std::system("curl probe") != 0 && fs::remove(work / "network"));
#endif
    fs::current_path(work / "run");

    const std::string without = analyze("no PDB");
    TEST("no PDB: no network program is started", !fs::exists(work / "network"));
    TEST("no PDB: nothing is written", fs::is_empty(work / "run"));

    fs::create_directories("pdbs");
    fs::copy_file(ENIGMA_TEST_DATA_DIR "/pdb_sig.pdb.bin", "sig.pdb");
    fs::copy_file(ENIGMA_TEST_DATA_DIR "/pdb_sig.pdb.bin", "pdbs/sig.pdb");
    TEST("local PDB: changes nothing", analyze("local PDB") == without);
    TEST("local PDB: no network program is started", !fs::exists(work / "network"));

    fs::current_path(start);
    fs::remove_all(work);
    std::cout << passed << "/" << total << " tests passed\n";
    return passed == total ? 0 : 1;
}
