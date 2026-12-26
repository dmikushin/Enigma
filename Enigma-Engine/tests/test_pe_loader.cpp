/**
 * Enigma Engine - PE Loader Export-Forwarder Test (GP-5900 / Task 2.1)
 * A synthetic PE32+ with one normal export and one forwarded export
 * ("NTDLL.RtlAllocateHeap") verifies that:
 *   - parseExports detects the forwarder (RVA inside the export directory);
 *   - no bogus image-space function/label is created at the forwarder RVA;
 *   - the forwarder becomes a thunk function in EXTERNAL space whose
 *     thunked function is external and named after the forwarding string.
 */
#include <iostream>
#include <string>
#include <vector>
#include <cstdint>
#include <fstream>
#include <algorithm>
#include <cstring>
#include <cstdlib>
#include <new>
#include <sys/mman.h>

#include "ghidra/BinaryLoader.h"
#include "ghidra/ProgramDB.h"
#include "ghidra/AddressSpace.h"
#include "ghidra/ProgramAddressFactory.h"
#include "ghidra/ExternalManager.h"
#include "ghidra/SymbolTable.h"
#include "ghidra/FunctionManager.h"
#include "ghidra/Function.h"

int passed = 0, total = 0;
#define TEST(n, x) do { total++; if(x){std::cout<<"[PASS] "<<n<<"\n"<<std::flush;passed++;}else{std::cout<<"[FAIL] "<<n<<"\n"<<std::flush;} } while(0)

using namespace ghidra;

static void putU16(std::vector<uint8_t>& b, size_t off, uint16_t v) {
    b[off] = static_cast<uint8_t>(v & 0xFF);
    b[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
}
static void putU32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
    for (int i = 0; i < 4; ++i) b[off + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
}
static void putU64(std::vector<uint8_t>& b, size_t off, uint64_t v) {
    for (int i = 0; i < 8; ++i) b[off + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
}
static void putStr(std::vector<uint8_t>& b, size_t off, const char* s) {
    std::memcpy(b.data() + off, s, std::strlen(s) + 1);
}

// Section RVA 0x1000 <-> file offset 0x200.
static std::vector<uint8_t> buildForwarderPE() {
    std::vector<uint8_t> b(0x400, 0);

    // DOS header
    putU16(b, 0x00, 0x5A4D);             // "MZ"
    putU32(b, 0x3C, 0x40);               // e_lfanew

    // PE signature + COFF header
    putU32(b, 0x40, 0x00004550);         // "PE\0\0"
    putU16(b, 0x44, 0x8664);             // Machine: AMD64
    putU16(b, 0x46, 1);                  // NumberOfSections
    putU16(b, 0x54, 0xF0);               // SizeOfOptionalHeader
    putU16(b, 0x56, 0x2022);             // Characteristics

    // Optional header (PE32+)
    putU16(b, 0x58, 0x20B);              // Magic
    putU32(b, 0x5C, 0x200);              // SizeOfCode
    putU32(b, 0x60, 0);                  // SizeOfInitializedData
    putU32(b, 0x64, 0);                  // SizeOfUninitializedData
    putU32(b, 0x68, 0x1000);             // AddressOfEntryPoint
    putU32(b, 0x6C, 0x1000);             // BaseOfCode
    putU64(b, 0x70, 0x140000000ULL);     // ImageBase
    putU32(b, 0x78, 0x1000);             // SectionAlignment
    putU32(b, 0x7C, 0x200);              // FileAlignment
    putU16(b, 0x80, 6);                  // MajorOperatingSystemVersion
    putU16(b, 0x86, 6);                  // MajorSubsystemVersion
    putU32(b, 0x90, 0x2000);             // SizeOfImage
    putU32(b, 0x94, 0x200);              // SizeOfHeaders
    putU16(b, 0x9C, 3);                  // Subsystem: console
    putU64(b, 0xA0, 0x100000);           // SizeOfStackReserve
    putU64(b, 0xA8, 0x1000);             // SizeOfStackCommit
    putU64(b, 0xB0, 0x100000);           // SizeOfHeapReserve
    putU64(b, 0xB8, 0x1000);             // SizeOfHeapCommit
    putU32(b, 0xC4, 16);                 // NumberOfRvaAndSizes
    putU32(b, 0xC8, 0x1000);             // Export dir RVA (opt+112)
    putU32(b, 0xCC, 0x80);               // Export dir Size  (opt+116)

    // Section table: ".exp"
    std::memcpy(b.data() + 0x148, ".exp", 4);
    putU32(b, 0x150, 0x80);              // VirtualSize
    putU32(b, 0x154, 0x1000);            // VirtualAddress
    putU32(b, 0x158, 0x200);             // SizeOfRawData
    putU32(b, 0x15C, 0x200);             // PointerToRawData
    putU32(b, 0x16C, 0x40000040);        // INITIALIZED_DATA | READ

    // Export directory (RVA 0x1000 = file 0x200)
    putU32(b, 0x20C, 0x1050);            // Name RVA: "KERNEL32.dll"
    putU32(b, 0x210, 1);                 // Base ordinal
    putU32(b, 0x214, 2);                 // NumberOfFunctions
    putU32(b, 0x218, 2);                 // NumberOfNames
    putU32(b, 0x21C, 0x1028);            // AddressOfFunctions
    putU32(b, 0x220, 0x1030);            // AddressOfNames
    putU32(b, 0x224, 0x1038);            // AddressOfNameOrdinals

    // Functions: [0] normal in-image code RVA, [1] forwarder RVA
    putU32(b, 0x228, 0x1100);
    putU32(b, 0x22C, 0x1070);

    // Names: "NormalFunc", "ForwardedFunc"
    putU32(b, 0x230, 0x1040);
    putU32(b, 0x234, 0x1060);

    // Ordinals: 0, 1
    putU16(b, 0x238, 0);
    putU16(b, 0x23A, 1);

    // Strings
    putStr(b, 0x240, "NormalFunc");
    putStr(b, 0x250, "KERNEL32.dll");
    putStr(b, 0x260, "ForwardedFunc");
    putStr(b, 0x270, "NTDLL.RtlAllocateHeap");

    return b;
}

// While guardedSize is set, a new allocation of that size ends at an unreadable
// page, so a read past the loaded file crashes instead of passing unnoticed.
static size_t guardedSize = 0;
static void* guardedBlock = nullptr;
static const size_t PAGE = 4096;

void* operator new(size_t size) {
    if (size == guardedSize && !guardedBlock) {
        const size_t body = (size + PAGE - 1) / PAGE * PAGE;
        void* map = mmap(nullptr, body + PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (map == MAP_FAILED) throw std::bad_alloc();
        mprotect(static_cast<char*>(map) + body, PAGE, PROT_NONE);
        guardedBlock = static_cast<char*>(map) + body - size;
        return guardedBlock;
    }
    if (void* p = std::malloc(size ? size : 1)) return p;
    throw std::bad_alloc();
}
void operator delete(void* p) noexcept {
    if (p && p == guardedBlock) {
        const uintptr_t at = reinterpret_cast<uintptr_t>(p);
        const size_t body = (guardedSize + PAGE - 1) / PAGE * PAGE;
        guardedBlock = nullptr;
        munmap(reinterpret_cast<void*>(at + guardedSize - body), body + PAGE);
        return;
    }
    std::free(p);
}
void operator delete(void* p, size_t) noexcept { operator delete(p); }

struct TestProgram {
    GenericAddressSpace ramSpace;
    GenericAddressSpace constSpace;
    GenericAddressSpace uniqueSpace;
    GenericAddressSpace registerSpace;
    GenericAddressSpace stackSpace;
    ProgramDB prog;

    TestProgram()
        : ramSpace("ram", 64, AddressSpace::TYPE_RAM, 1),
          constSpace("const", 64, AddressSpace::TYPE_CONSTANT, 2),
          uniqueSpace("unique", 64, AddressSpace::TYPE_UNIQUE, 3),
          registerSpace("register", 64, AddressSpace::TYPE_REGISTER, 4),
          stackSpace("stack", 64, AddressSpace::TYPE_STACK, 5),
          prog("pe_forwarder_test", nullptr, nullptr) {
        auto* addrFactory = dynamic_cast<ProgramAddressFactory*>(prog.getAddressFactory());
        if (addrFactory) {
            addrFactory->addAddressSpace(&ramSpace);
            addrFactory->setDefaultSpace(&ramSpace);
            addrFactory->setConstantSpace(&constSpace);
            addrFactory->setUniqueSpace(&uniqueSpace);
            addrFactory->setRegisterSpace(&registerSpace);
            addrFactory->setStackSpace(&stackSpace);
        }
    }

    Address ram(uint64_t off) {
        return Address(&ramSpace, static_cast<int64_t>(off));
    }
};

// Load and map `image`; -1: the loader refused it, else the bytes held in memory.
// `blocks` receives (start address, holds bytes) of each block.
static long long mapPE(const std::vector<uint8_t>& image, std::vector<std::pair<uint64_t, bool>>* blocks = nullptr) {
    const char* path = "pe_bounds.tmp";
    std::ofstream(path, std::ios::binary).write(reinterpret_cast<const char*>(image.data()),
                                                static_cast<std::streamsize>(image.size()));
    long long held = -1;
    {
        auto loader = createLoader();
        guardedSize = image.size();
        const bool ok = loader->load(path);
        if (ok) {
            TestProgram program;
            if (loader->populateProgram(&program.prog)) {
                held = 0;
                for (auto* block : program.prog.getMemory()->getBlocks()) {
                    if (block->isInitialized()) held += block->getSize();
                    if (blocks) blocks->push_back({block->getStart().getOffset(), block->isInitialized()});
                }
            }
        }
    }
    guardedSize = 0;
    std::remove(path);
    return held;
}

static void testBounds() {
    std::vector<uint8_t> b(64, 0);       // hand_pe_lfanew_wrap
    putU16(b, 0, 0x5A4D);
    putU32(b, 0x3C, 0xFFFFFFF0);
    TEST("e_lfanew + 24 that wraps is refused", mapPE(b) == -1);

    b.assign(88, 0);                     // hand_pe32_opt0_exact
    putU16(b, 0, 0x5A4D);
    putU32(b, 0x3C, 0x40);
    putU32(b, 0x40, 0x00004550);
    putU16(b, 0x44, 0x14C);
    TEST("a file that ends before the optional header loads", mapPE(b) == 0);

    const auto good = buildForwarderPE();
    for (size_t n = 64; n < good.size(); ++n)
        mapPE(std::vector<uint8_t>(good.begin(), good.begin() + static_cast<std::ptrdiff_t>(n)));
    TEST("every truncation of the file stays inside it", true);

    const long long limit = (256LL << 20) + 2 * static_cast<long long>(good.size());
    b = good;
    putU32(b, 0x150, 0xFFFFFFFF);        // VirtualSize
    std::vector<std::pair<uint64_t, bool>> blocks;
    long long held = mapPE(b, &blocks);
    TEST("a 4 GiB VirtualSize holds no 4 GiB", held >= 0 && held <= limit);
    auto has = [&](uint64_t va, bool bytes) {
        return std::find(blocks.begin(), blocks.end(), std::make_pair(va, bytes)) != blocks.end();
    };
    TEST("its file part is in memory, its zero tail holds no bytes",
         has(0x140001000, true) && has(0x140001200, false));
    putU32(b, 0x150, 0x80);
    putU32(b, 0x158, 0xFFFFFFFF);        // SizeOfRawData
    held = mapPE(b);
    TEST("a 4 GiB SizeOfRawData holds no 4 GiB", held >= 0 && held <= limit);

    // 60 sections of 16 MiB each: only their sum is too large.
    b = good;
    b.resize(0x1000, 0);
    putU16(b, 0x46, 60);
    for (size_t i = 0; i < 60; ++i) {
        std::memcpy(b.data() + 0x148 + 40 * i, ".bss", 4);
        putU32(b, 0x150 + 40 * i, 16u << 20);
        putU32(b, 0x154 + 40 * i, 0x1000 + static_cast<uint32_t>(i) * (16u << 20));
    }
    held = mapPE(b);
    TEST("the sum of the sections is bounded", held >= 0 && held <= (256LL << 20) + 2 * 0x1000);

    // A .bss that leaves 256 bytes of the budget, then a section with file bytes.
    b = good;
    b.resize(0x1000, 0);
    putU16(b, 0x46, 2);
    std::memcpy(b.data() + 0x148, ".bss", 5);
    putU32(b, 0x150, (256u << 20) + 0x1000 - 0x100);
    putU32(b, 0x158, 0);
    std::memcpy(b.data() + 0x170, ".text", 5);
    putU32(b, 0x178, 0x800);
    putU32(b, 0x17C, 0x20000000);
    putU32(b, 0x180, 0x800);
    putU32(b, 0x184, 0x800);
    putU32(b, 0xC8, 0);
    blocks.clear();
    held = mapPE(b, &blocks);
    TEST("a large .bss does not take the memory of file bytes",
         has(0x160000000, true) && held <= (256LL << 20) + 2 * 0x1000);

    b = good;
    putStr(b, 0x240, "Normal Func");     // an export
    putStr(b, 0x250, "KER NEL32.dll");   // the library of the forwarder
    putStr(b, 0x270, "NT DLL.Rtl Heap"); // its target
    bool loads = false;
    try { loads = mapPE(b) > 0; } catch (const std::exception& e) { std::cout << e.what() << "\n"; }
    guardedSize = 0;
    TEST("whitespace in export names does not stop the load", loads);

    // 4000 import descriptors that share one array of 3000 thunks.
    b = good;
    b.resize(0x200 + 0x20000, 0);
    putU32(b, 0xC8, 0);                  // no exports
    putU32(b, 0xD0, 0x1000);             // import directory (opt+120)
    putU32(b, 0x150, 0x20000);
    putU32(b, 0x158, 0x20000);
    for (uint32_t i = 0; i < 4000; ++i) {
        putU32(b, 0x200 + 20 * i, 0x15000);       // ILT
        putU32(b, 0x200 + 20 * i + 12, 0x1D000);  // name
        putU32(b, 0x200 + 20 * i + 16, 0x15000);  // IAT
    }
    for (uint32_t i = 0; i < 3000; ++i) putU64(b, 0x14200 + 8 * i, 0x1D010);
    putStr(b, 0x1C200, "a.dll");
    putStr(b, 0x1C212, "f");
    std::ofstream("pe_bounds.tmp", std::ios::binary).write(reinterpret_cast<const char*>(b.data()),
                                                           static_cast<std::streamsize>(b.size()));
    auto loader = createLoader();
    const bool loaded = loader->load("pe_bounds.tmp");
    std::remove("pe_bounds.tmp");
    const size_t imports = loader->getImports().size();
    TEST("shared thunk arrays do not multiply the imports",
         loaded && imports >= 3000 && imports <= b.size() / 4);

    // One 40000-byte library name, copied into each of 3000 imports.
    auto nameBytes = [&](const std::vector<uint8_t>& image) {
        std::ofstream("pe_names.tmp", std::ios::binary).write(reinterpret_cast<const char*>(image.data()),
                                                              static_cast<std::streamsize>(image.size()));
        auto l = createLoader();
        size_t bytes = l->load("pe_names.tmp") ? 0 : SIZE_MAX;
        std::remove("pe_names.tmp");
        for (const auto& i : l->getImports()) bytes += i.libraryName.size() + i.functionName.size();
        for (const auto& e : l->getExports()) bytes += e.name.size() + e.dllName.size() + e.forwarderString.size();
        return bytes;
    };
    std::memset(b.data() + 0x200, 0, 0x14000);
    putU32(b, 0x200, 0x15000);
    putU32(b, 0x200 + 12, 0x2000);
    putU32(b, 0x200 + 16, 0x15000);
    std::memset(b.data() + 0x1200, 'L', 40000);
    const size_t nameLimit = 5 * b.size() + (1 << 20);
    size_t names = nameBytes(b);
    TEST("a long library name does not multiply the file", names >= 40000 && names <= nameLimit);

    // 3000 exports of one 40000-byte name.
    putU32(b, 0xD0, 0);
    putU32(b, 0xC8, 0x1000);
    std::memset(b.data() + 0x200, 0, 40);
    putU32(b, 0x20C, 0x2000);            // DLL name
    putU32(b, 0x218, 3000);              // NumberOfNames
    putU32(b, 0x21C, 0x15000);           // functions
    putU32(b, 0x220, 0xF000);            // names
    putU32(b, 0x224, 0x1D800);           // ordinals, all 0
    for (uint32_t i = 0; i < 3000; ++i) putU32(b, 0xE200 + 4 * i, 0x2000);
    names = nameBytes(b);
    TEST("a long export name does not multiply the file", names >= 40000 && names <= nameLimit);
}

int main() {
    testBounds();
    const std::string path = "test_pe_forwarder.bin";
    {
        std::ofstream out(path, std::ios::binary);
        std::vector<uint8_t> bytes = buildForwarderPE();
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }

    auto loader = createLoader();
    TEST("load synthetic PE", loader->load(path));
    TEST("format PE", loader->getFormatName() == "PE");
    TEST("arch x86-64", loader->getArchitecture() == "x86" && loader->getBitness() == 64);

    auto exports = loader->getExports();
    TEST("two exports parsed", exports.size() == 2);
    if (exports.size() == 2) {
        const ExportInfo& normal = exports[0];
        TEST("normal export name", normal.name == "NormalFunc");
        TEST("normal export address", normal.address == 0x140001100ULL);
        TEST("normal export not forwarder", !normal.isForwarder);
        const ExportInfo& fwd = exports[1];
        TEST("forwarder export name", fwd.name == "ForwardedFunc");
        TEST("forwarder flag set", fwd.isForwarder);
        TEST("forwarder string", fwd.forwarderString == "NTDLL.RtlAllocateHeap");
        TEST("forwarder dll name", fwd.dllName == "KERNEL32.dll");
        TEST("forwarder has no image address", fwd.address == 0);
    }

    TestProgram tprog;
    TEST("populateProgram", loader->populateProgram(&tprog.prog));

    FunctionManager* fm = tprog.prog.getFunctionManager();
    ExternalManager* externals = tprog.prog.getExternalManager();
    SymbolTable* symTable = tprog.prog.getSymbolTable();

    // No bogus image-space artifacts at the forwarder RVA.
    Address bogusImage = tprog.ram(0x140001070ULL);
    TEST("no image function at forwarder RVA", fm->getFunctionAt(bogusImage) == nullptr);
    TEST("no image label at forwarder RVA", !symTable->hasSymbol(bogusImage));

    // Normal export keeps its image-space label.
    Address normalAddr = tprog.ram(0x140001100ULL);
    TEST("normal export label", symTable->hasSymbol(normalAddr));
    TEST("normal export function", fm->getFunctionAt(normalAddr) != nullptr);

    // EXTERNAL space + external locations.
    AddressSpace* extSpace = const_cast<AddressSpace*>(
        tprog.prog.getAddressFactory()->getAddressSpace("EXTERNAL"));
    TEST("EXTERNAL space exists", extSpace != nullptr);
    TEST("EXTERNAL space typed external",
         extSpace && extSpace->isExternalSpace());

    ExternalLocation* targetLoc = externals ? externals->getExternalLocation("NTDLL", "RtlAllocateHeap") : nullptr;
    TEST("target external location", targetLoc != nullptr);
    if (targetLoc) {
        TEST("target location label", targetLoc->getLabel() == "RtlAllocateHeap");
        TEST("target location library", targetLoc->getLibraryName() == "NTDLL");
        TEST("target location is function", targetLoc->isExternalFunction());
    }

    ExternalLocation* thunkLoc = externals ? externals->getExternalLocation("KERNEL32.dll", "ForwardedFunc") : nullptr;
    TEST("thunk external location", thunkLoc != nullptr);
    if (thunkLoc) {
        TEST("thunk location original import name", thunkLoc->getOriginalImportedName() == "NTDLL.RtlAllocateHeap");
    }

    // The forwarder thunk function -> external target function.
    Function* thunk = nullptr;
    FunctionIterator it = fm->getFunctions(true);
    while (it.hasNext()) {
        Function* f = it.next();
        if (f && f->isThunk()) thunk = f;
    }
    TEST("thunk function exists", thunk != nullptr);
    if (thunk) {
        TEST("thunk name", thunk->getName() == "ForwardedFunc");
        TEST("thunk is external", thunk->isExternal());
        TEST("thunk in EXTERNAL space",
             thunk->getEntryPoint().isExternalAddress());
        Function* target = thunk->getThunkedFunction();
        TEST("thunked function exists", target != nullptr);
        if (target) {
            TEST("thunked function external", target->isExternal());
            TEST("thunked function name", target->getName() == "RtlAllocateHeap");
            TEST("thunked function not a thunk", !target->isThunk());
        }
    }

    std::remove(path.c_str());
    std::cout << "PE Loader Forwarder Tests: " << passed << "/" << total << " passed.\n" << std::flush;
    return (passed == total) ? 0 : 1;
}