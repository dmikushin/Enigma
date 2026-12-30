// Snapshot round trip of an ELF with imports: every external function of the library and the
// EXTERNAL-block thunk at the same offset must survive, at their own addresses (the external in the
// EXTERNAL space, the thunk in memory), with the thunk linked to the external function. Before the
// fix both were restored into memory at the same address, the external function was overwritten by
// the thunk (12 of 21 functions restored) and the overwritten function left a dangling idIndex_ entry.
#include <ghidra/BinaryLoader.h>
#include <ghidra/ProgramDB.h>
#include <ghidra/AddressFactory.h>
#include <ghidra/AddressSpace.h>
#include <ghidra/AddressSet.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionIterator.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/Memory.h>
#include <ghidra/ProgramAddressFactory.h>
#include <ghidra/storage/SnapshotReader.h>
#include <ghidra/storage/SnapshotWriter.h>

#include <cstdint>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

using namespace ghidra;

static int passed = 0, total = 0;
#define TEST(n, x) do { total++; if (x) { std::cout << "[PASS] " << n << "\n"; ++passed; } \
    else { std::cout << "[FAIL] " << n << "\n"; } } while (0)

int main(int argc, char** argv) {
    std::string path = argc > 1 ? argv[1] : ENIGMA_CORPUS_DIR "/x64_dyn.elf";
    auto loader = createLoader();
    if (!loader || !loader->load(path)) {
        std::cout << "[FAIL] load " << path << "\n";
        return 1;
    }
    GenericAddressSpace ram("ram", 64, AddressSpace::TYPE_RAM, 1);
    ProgramDB program(path, nullptr, nullptr);
    auto* spaces = dynamic_cast<ProgramAddressFactory*>(program.getAddressFactory());
    if (!spaces) return 1;
    spaces->addAddressSpace(&ram);
    spaces->setDefaultSpace(&ram);
    if (!loader->populateProgram(&program)) {
        std::cout << "[FAIL] populateProgram\n";
        return 1;
    }

    FunctionManager* fm = program.getFunctionManager();
    const int before = fm->getFunctionCount();
    TEST("original.count", before == 21);
    std::vector<std::pair<std::string, uint64_t>> imports;
    for (FunctionIterator it = fm->getFunctions(true); it.hasNext();) {
        Function* f = it.next();
        if (!f || !f->isExternal()) continue;
        if (!f->getEntryPoint().isExternalAddress()) continue;
        imports.emplace_back(f->getName(), static_cast<uint64_t>(f->getEntryPoint().getOffset()));
    }
    TEST("original.external_functions", imports.size() == 9);

    std::vector<uint8_t> data = storage::SnapshotWriter::serialize(program);
    TEST("snapshot.nonempty", !data.empty());
    auto restored = storage::SnapshotReader::deserialize(data.data(), data.size());
    TEST("restore.deserialized", restored != nullptr);
    if (!restored) return 1;

    FunctionManager* rfm = restored->getFunctionManager();
    const int after = rfm->getFunctionCount();
    TEST("restore.count", after == before);
    if (after != before) {
        std::cout << "  before=" << before << " after=" << after << "\n";
    }

    // Every restored function has a live ID in idIndex_ (an overwritten function used to leave a
    // dangling pointer that crashes getFunction()).
    int live = 0;
    for (long id = 1; id <= after; ++id)
        if (rfm->getFunction(id)) ++live;
    TEST("restore.ids_live", live == after);

    auto* rspaces = dynamic_cast<ProgramAddressFactory*>(restored->getAddressFactory());
    AddressSpace* rext = rspaces ? const_cast<AddressSpace*>(rspaces->getAddressSpace("EXTERNAL")) : nullptr;
    AddressSpace* rram = rspaces ? const_cast<AddressSpace*>(rspaces->getDefaultAddressSpace()) : nullptr;
    TEST("restore.spaces", rext != nullptr && rram != nullptr);
    if (!rext || !rram) return 1;
    int pairs = 0;
    for (const auto& imp : imports) {
        Address extAddr(rext, static_cast<int64_t>(imp.second));
        Address blockAddr(rram, static_cast<int64_t>(imp.second));
        Function* ext = rfm->getFunctionAt(extAddr);
        Function* block = rfm->getFunctionAt(blockAddr);
        if (!ext || !block) continue;
        if (!ext->isExternal() || block->isExternal()) continue;
        if (!block->isThunk()) continue;
        if (block->getThunkedFunction() != ext) continue;
        if (ext->getName() != imp.first || block->getName() != imp.first) continue;
        ++pairs;
    }
    TEST("restore.external_block_pairs", pairs == 9);
    if (pairs != 9)
        std::cout << "  pairs=" << pairs << "\n";
    std::cout << passed << "/" << total << " passed\n";
    return passed == total ? 0 : 1;
}
