/// enigma_dump_decompile.cpp
/// Per-function decompiler export through the library path
/// BinaryLoader -> ProgramDB/AutoAnalysisManager -> DecompInterface,
/// mirroring tools/headless/DumpDecompile.java for tools/parity_decomp_diff.py:
/// writes <out_dir>/<entryhex>.c for every requested entry (all functions when
/// none is given) and <out_dir>/facts with what the analyzers left in the
/// program: function bodies, no-return flags and memory references.
/// Usage: enigma_dump_decompile <binary> <out_dir> [-members <file>] [entryhex...]
/// <file> lists the entries (hex, one per line) of functions that take `this`,
/// which a mangled name does not say.

#include <ghidra/AutoAnalysisManager.h>
#include <ghidra/BinaryLoader.h>
#include <ghidra/DecompInterface.h>
#include <ghidra/DemangledSignatureAnalyzer.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionIterator.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/Instruction.h>
#include <ghidra/Listing.h>
#include <ghidra/ProgramAddressFactory.h>
#include <ghidra/ProgramDB.h>
#include <ghidra/Reference.h>
#include <ghidra/ReferenceManager.h>
#include <ghidra/TaskMonitor.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

using namespace ghidra;

int main(int argc, char* argv[]) {
    if (argc < 3) {
        std::cerr << "Usage: enigma_dump_decompile <binary> <out_dir> [-members <file>] [entryhex...]\n";
        return 1;
    }
    int firstEntry = 3;
    std::ifstream members;
    if (argc > 4 && std::string(argv[3]) == "-members") {
        members.open(argv[4]);
        if (!members) {
            std::cerr << "enigma_dump_decompile: cannot read " << argv[4] << "\n";
            return 1;
        }
        firstEntry = 5;
    }
    auto loader = createLoader();
    if (!loader || !loader->load(argv[1])) {
        std::cerr << "enigma_dump_decompile: BinaryLoader cannot load " << argv[1] << "\n";
        return 1;
    }
    std::filesystem::path outDir = argv[2];
    std::filesystem::create_directories(outDir);

    GenericAddressSpace ram("ram", 64, AddressSpace::TYPE_RAM, 1);
    ProgramDB prog("parity", nullptr, nullptr);
    auto* spaces = dynamic_cast<ProgramAddressFactory*>(prog.getAddressFactory());
    spaces->addAddressSpace(&ram);
    spaces->setDefaultSpace(&ram);
    if (!loader->populateProgram(&prog)) {
        std::cerr << "enigma_dump_decompile: BinaryLoader::populateProgram failed\n";
        return 1;
    }

    AutoAnalysisManager analysis(&prog);
    analysis.initializeDefaultAnalyzers();
    analysis.analyze(&getDummyMonitor());
    for (std::string line; std::getline(members, line);) {
        Address at(&ram, static_cast<int64_t>(std::stoull(line, nullptr, 16)));
        DemangledSignatureAnalyzer::apply(&prog, prog.getFunctionManager()->getFunctionAt(at), true);
    }

    DecompInterface decomp;
    if (!decomp.openProgram(&prog)) {
        std::cerr << "enigma_dump_decompile: DecompInterface::openProgram failed\n";
        return 1;
    }

    std::vector<uint64_t> entries;
    for (int i = firstEntry; i < argc; ++i) entries.push_back(std::stoull(argv[i], nullptr, 16));
    std::ofstream facts(outDir / "facts");
    facts << std::hex;
    bool all = entries.empty();
    FunctionIterator it = prog.getFunctionManager()->getFunctions(true);
    while (it.hasNext()) {
        Function* f = it.next();
        uint64_t entry = f->getEntryPoint().getOffset();
        if (all) entries.push_back(entry);
        facts << "func " << entry << " " << f->getName() << " " << std::dec
              << f->getBody().getNumAddresses() << std::hex << " "
              << (f->hasNoReturn() ? "true" : "false") << "\n";
    }

    int failed = 0;
    for (uint64_t entry : entries) {
        Address at(&ram, static_cast<int64_t>(entry));
        if (Function* f = prog.getFunctionManager()->getFunctionAt(at)) {
            facts << "body " << entry << " " << f->getBody().getMaxAddress().getOffset() << "\n";
            for (Instruction* inst : prog.getListing()->getInstructions(f->getBody()))
                for (Reference* ref : prog.getReferenceManager()->getReferencesFrom(inst->getAddress()))
                    facts << "ref " << inst->getAddress().getOffset() << " "
                          << ref->getToAddress().getOffset() << " "
                          << ref->getReferenceType()->getName() << "\n";
        }
        DecompileResults res = decomp.decompileFunction(at, nullptr);
        if (!res.decompiled) {
            std::cerr << "enigma_dump_decompile: no C for 0x" << std::hex << entry << std::dec << "\n";
            ++failed;
            continue;
        }
        std::ostringstream name;
        name << std::hex << entry << ".c";
        std::ofstream(outDir / name.str(), std::ios::binary) << res.cCode;
    }
    return failed ? 1 : 0;
}
