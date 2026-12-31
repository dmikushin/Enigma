/**
 * Enigma Engine - ELF image base and dynamic relocation test
 *   - the image base is the page of the lowest PT_LOAD segment: 0 for a PIE,
 *     the link address for a fixed-address ELF, never the first section;
 *   - RELATIVE / 64 / GLOB_DAT / JUMP_SLOT / RELR relocations are visible in
 *     getBytes() and in program memory, while the raw file stays unmodified;
 *   - rebase() moves sections, symbols, entry point and relocated pointers.
 * The fixtures keep zeros in the RELA slots (as lld does), so the pointers can
 * only come from the relocation tables.
 */
#include <algorithm>
#include <chrono>
#include <iostream>
#include <string>
#include <vector>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <memory>

#include "ghidra/BinaryLoader.h"
#include "ghidra/ProgramDB.h"
#include "ghidra/AddressSpace.h"
#include "ghidra/ProgramAddressFactory.h"
#include "ghidra/Memory.h"
#include "ghidra/SymbolTable.h"
#include "ghidra/FunctionManager.h"
#include "ghidra/Function.h"
#include "ghidra/ElfAnalyzer.h"
#include "ghidra/TaskMonitor.h"
#include "ghidra/MessageLog.h"
#include "ghidra/AddressSet.h"

int passed = 0, total = 0;
#define TEST(n, x) do { total++; if(x){std::cout<<"[PASS] "<<n<<"\n"<<std::flush;passed++;}else{std::cout<<"[FAIL] "<<n<<"\n"<<std::flush;} } while(0)

using namespace ghidra;

static void put(std::vector<uint8_t>& b, size_t off, uint64_t v, int n) {
    for (int i = 0; i < n; ++i) b[off + i] = static_cast<uint8_t>(v >> (8 * i));
}

// x86-64 ELF: headers and .text in one R+X segment, .data (file offset 0x1000,
// address 0x2000) in an RW one. The first section is .text at base + 0x388.
//   0x388 func:  c3                 0x2000 .dynamic
//   0x2100 dynsym: null, func (defined), ext (undefined), abs (SHN_ABS)
//   0x2180 dynstr  0x21A0 rela.dyn  0x2220 rela.plt  0x2240 relr.dyn
//   0x2300 slots
static std::vector<uint8_t> buildELF(uint64_t base, uint16_t type, uint64_t entry) {
    std::vector<uint8_t> b(0x1600, 0);
    std::memcpy(b.data(), "\x7f" "ELF\x02\x01\x01", 7);
    put(b, 0x10, type, 2);
    put(b, 0x12, 0x3E, 2);
    put(b, 0x14, 1, 4);
    put(b, 0x18, entry, 8);
    put(b, 0x20, 64, 8);         // e_phoff
    put(b, 0x28, 0x1400, 8);     // e_shoff
    put(b, 0x34, 64, 2);
    put(b, 0x36, 56, 2);
    put(b, 0x38, 3, 2);
    put(b, 0x3A, 64, 2);
    put(b, 0x3C, 4, 2);          // e_shnum
    put(b, 0x3E, 3, 2);          // e_shstrndx

    auto phdr = [&](int i, uint32_t t, uint32_t flags, uint64_t off, uint64_t va, uint64_t size) {
        size_t o = 64 + static_cast<size_t>(i) * 56;
        put(b, o, t, 4);
        put(b, o + 4, flags, 4);
        put(b, o + 8, off, 8);
        put(b, o + 16, va, 8);
        put(b, o + 32, size, 8);
        put(b, o + 40, size, 8);
        put(b, o + 48, 0x1000, 8);
    };
    phdr(0, 1, 5, 0, base, 0x400);
    phdr(1, 1, 6, 0x1000, base + 0x2000, 0x400);
    phdr(2, 2, 6, 0x1000, base + 0x2000, 0x100);

    b[0x388] = 0xC3;

    const uint64_t dyn[][2] = {
        {5, base + 0x2180}, {6, base + 0x2100}, {11, 24},       // STRTAB SYMTAB SYMENT
        {7, base + 0x21A0}, {8, 0x60}, {9, 24},                 // RELA RELASZ RELAENT
        {23, base + 0x2220}, {2, 24}, {20, 7},                  // JMPREL PLTRELSZ PLTREL
        {36, base + 0x2240}, {35, 16}, {37, 8}, {0, 0}};        // RELR RELRSZ RELRENT
    size_t at = 0x1000;
    for (const auto& d : dyn) { put(b, at, d[0], 8); put(b, at + 8, d[1], 8); at += 16; }

    std::memcpy(b.data() + 0x1180, "\0func\0ext\0abs", 13);
    auto sym = [&](int i, uint32_t name, uint8_t info, uint16_t shndx, uint64_t value) {
        size_t o = 0x1100 + static_cast<size_t>(i) * 24;
        put(b, o, name, 4); b[o + 4] = info; put(b, o + 6, shndx, 2); put(b, o + 8, value, 8);
    };
    sym(1, 1, 0x12, 1, base + 0x388);
    sym(2, 6, 0x12, 0, 0);
    sym(3, 10, 0x11, 0xFFF1, 0x1234);

    auto rela = [&](size_t o, uint64_t where, uint64_t s, uint32_t t, uint64_t addend) {
        put(b, o, where, 8); put(b, o + 8, (s << 32) | t, 8); put(b, o + 16, addend, 8);
    };
    rela(0x11A0, base + 0x2300, 0, 8, base + 0x388);   // RELATIVE -> func
    rela(0x11B8, base + 0x2308, 1, 1, 4);              // 64: func + 4
    rela(0x11D0, base + 0x2310, 2, 6, 0);              // GLOB_DAT ext (undefined)
    rela(0x11E8, base + 0x2318, 3, 1, 0);              // 64: abs
    rela(0x1220, base + 0x2320, 1, 7, 0);              // JUMP_SLOT func
    put(b, 0x1310, 0x7777, 8);                         // contents of the undefined slot
    put(b, 0x1240, base + 0x2328, 8);                  // RELR: 0x2328 ...
    put(b, 0x1248, (1u << 1 | 1u << 3) | 1, 8);        // ... then 0x2330 and 0x2340
    put(b, 0x1328, base + 0x2300, 8);
    put(b, 0x1330, base + 0x2308, 8);
    put(b, 0x1338, 0x55, 8);                           // not in the bitmap
    put(b, 0x1340, base + 0x2310, 8);

    std::memcpy(b.data() + 0x13C0, "\0.text\0.data\0.shstrtab", 23);
    auto shdr = [&](int i, uint32_t name, uint32_t t, uint64_t flags, uint64_t va, uint64_t off, uint64_t size) {
        size_t o = 0x1400 + static_cast<size_t>(i) * 64;
        put(b, o, name, 4); put(b, o + 4, t, 4); put(b, o + 8, flags, 8);
        put(b, o + 16, va, 8); put(b, o + 24, off, 8); put(b, o + 32, size, 8);
    };
    shdr(1, 1, 1, 6, base + 0x388, 0x388, 0x10);
    shdr(2, 7, 1, 3, base + 0x2000, 0x1000, 0x380);
    shdr(3, 13, 3, 0, 0, 0x13C0, 23);
    return b;
}

static uint64_t u64(const std::vector<uint8_t>& v) {
    uint64_t r = 0;
    if (v.size() < 8) return ~r;
    for (int i = 0; i < 8; ++i) r |= static_cast<uint64_t>(v[i]) << (8 * i);
    return r;
}

static std::unique_ptr<BinaryLoader> load(const std::vector<uint8_t>& image, const char* path) {
    std::ofstream(path, std::ios::binary).write(reinterpret_cast<const char*>(image.data()),
                                                static_cast<std::streamsize>(image.size()));
    auto l = createLoader();
    TEST(std::string("loads ") + path, l->load(path));
    std::remove(path);
    return l;
}

// The image as it must look when it is loaded at `base`.
static void checkImage(const std::string& n, BinaryLoader& l, uint64_t base) {
    auto word = [&](uint64_t rva) { return u64(l.getBytes(base + rva, 8)); };
    TEST(n + " image base", l.getImageBase() == base);
    TEST(n + " ELF header at the image base", (l.getBytes(base, 4) == std::vector<uint8_t>{0x7F, 'E', 'L', 'F'}));
    TEST(n + " code at base + 0x388", l.getBytes(base + 0x388, 1) == std::vector<uint8_t>{0xC3});
    TEST(n + " RELATIVE", word(0x2300) == base + 0x388);
    TEST(n + " 64 with addend", word(0x2308) == base + 0x38C);
    // No section is a symbol table here, so the loader does not know the undefined symbol.
    TEST(n + " unknown undefined GLOB_DAT keeps the file contents", word(0x2310) == 0x7777);
    TEST(n + " SHN_ABS does not move", word(0x2318) == 0x1234);
    TEST(n + " JUMP_SLOT of a defined symbol", word(0x2320) == base + 0x388);
    TEST(n + " RELR address", word(0x2328) == base + 0x2300);
    TEST(n + " RELR bitmap", word(0x2330) == base + 0x2308 && word(0x2340) == base + 0x2310);
    TEST(n + " RELR skips clear bits", word(0x2338) == 0x55);
    // A read that starts and ends inside pointers.
    auto whole = l.getBytes(base + 0x2300, 16);
    TEST(n + " partial read", l.getBytes(base + 0x2303, 9) ==
         std::vector<uint8_t>(whole.begin() + 3, whole.begin() + 12));
    bool func = false;
    for (const auto& s : l.getSections())
        if (s.name == ".text") func = s.virtualAddress == base + 0x388;
    TEST(n + " .text address", func);
}

// The program memory of `image`, or null when the loader refuses it.
static std::unique_ptr<ProgramDB> populate(const std::vector<uint8_t>& image, const char* path,
                                           AddressSpace*& ram) {
    auto l = load(image, path);
    auto prog = std::make_unique<ProgramDB>("elfsize", nullptr, nullptr);
    ram = new GenericAddressSpace("ram", 64, AddressSpace::TYPE_RAM, 1);
    auto* factory = dynamic_cast<ProgramAddressFactory*>(prog->getAddressFactory());
    factory->addAddressSpace(ram);
    factory->setDefaultSpace(ram);
    return l->populateProgram(prog.get()) ? std::move(prog) : nullptr;
}

// Sizes in the headers must not size an allocation. Without the bounds each of
// these images asks for 32 TiB.
static void testSizes(const std::vector<uint8_t>& good) {
    const uint64_t huge = uint64_t{1} << 45;
    const size_t textHeader = 0x1400 + 64, dataHeader = textHeader + 64;
    AddressSpace* ram = nullptr;
    auto blockAt = [&](ProgramDB& p, uint64_t va) { return p.getMemory()->getBlock(Address(ram, va)); };

    auto b = good;
    put(b, dataHeader + 32, huge, 8);
    auto p = populate(b, "elf_size_progbits.tmp", ram);
    TEST("oversized PROGBITS ends with the file",
         p && blockAt(*p, 0x2000) && blockAt(*p, 0x2000)->getSize() == 0x600);

    b = good;
    put(b, textHeader + 24, UINT64_MAX - 4, 8);
    p = populate(b, "elf_size_offset.tmp", ram);
    TEST("section with an offset outside the file is empty", p && !p->getMemory()->getBlock(".text"));

    b = good;
    put(b, dataHeader + 4, 8, 4); // SHT_NOBITS
    p = populate(b, "elf_size_bss.tmp", ram);
    // The relocations of this file write into the section, which gives it bytes.
    std::vector<uint8_t> zeros(8, 0xFF);
    if (p) p->getMemory()->getBytes(Address(ram, 0x2000), zeros.data(), 8);
    TEST("relocated NOBITS reads as zeros, not as the file bytes at its offset",
         u64(zeros) == 0 && u64(load(b, "elf_size_bss.tmp")->getBytes(0x2000, 8)) == 0);

    auto debug = b;                      // 2000 .debug_ sections that are the whole file
    const size_t table = debug.size();
    debug.resize(table + 2000 * 64 + 2000 * 16, 0);
    for (size_t i = 1; i < 2000; ++i) {
        const size_t o = table + 64 * i, name = table + 2000 * 64 + 16 * i;
        std::snprintf(reinterpret_cast<char*>(debug.data() + name), 16, ".debug_%zu", i);
        put(debug, o, 16 * i, 4);
        put(debug, o + 4, i == 1999 ? 3 : 1, 4);
        put(debug, o + 24, i == 1999 ? table + 2000 * 64 : 0, 8);
        put(debug, o + 32, i == 1999 ? 2000 * 16 : debug.size(), 8);
    }
    put(debug, 0x28, table, 8);
    put(debug, 0x3C, 2000, 2);
    put(debug, 0x3E, 1999, 2);
    p = populate(debug, "elf_size_debug.tmp", ram);
    size_t held = 0;
    for (size_t i = 1; p && i < 2000; ++i) held += p->getDebugSection(".debug_" + std::to_string(i)).size();
    TEST("sections that only look like debug sections are not copied", p && held == 0);

    // .tbss is only a template size: the section after it has the same address.
    auto tls = b;
    put(tls, dataHeader + 4, 1, 4);      // SHT_PROGBITS again
    put(tls, textHeader + 4, 8, 4);      // .text becomes .tbss
    put(tls, textHeader + 8, 0x403, 8);  // SHF_WRITE | SHF_ALLOC | SHF_TLS
    put(tls, textHeader + 16, 0x2000, 8);
    TEST(".tbss does not cover the section at its address",
         load(tls, "elf_size_tbss.tmp")->getBytes(0x2000, 1) == std::vector<uint8_t>{5});

    put(b, dataHeader + 32, huge, 8);
    p = populate(b, "elf_size_hugebss.tmp", ram);
    put(b, dataHeader + 32, UINT64_MAX, 8);
    TEST("NOBITS of 2^64 - 1 bytes loads", populate(b, "elf_size_maxbss.tmp", ram) != nullptr);
    TEST("huge NOBITS holds no bytes", p && blockAt(*p, 0x2000) && !blockAt(*p, 0x2000)->isInitialized());

    b = good;
    put(b, 0x28, 0, 8);  // no section headers: PT_LOAD segments are the sections
    put(b, 0x3C, 0, 2);
    put(b, 64 + 56 + 40, huge, 8);
    p = populate(b, "elf_size_memsz.tmp", ram);
    TEST("huge p_memsz keeps the file part and holds no zeros",
         p && blockAt(*p, 0x2000) && blockAt(*p, 0x2000)->isInitialized() &&
         blockAt(*p, 0x2400) && !blockAt(*p, 0x2400)->isInitialized());
}

// A symbol table whose sh_offset is one entry below the top of the offset
// type: "offset + entry size" wraps to 0 and passes a check against the file
// size. The 64-bit image is the fuzzing reproducer hand_elf_symtab_wrap.
static void testSymtabWrap() {
    std::vector<uint8_t> b(512, 0);
    std::memcpy(b.data(), "\x7f" "ELF\x02\x01\x01", 7);
    put(b, 0x10, 2, 2);
    put(b, 0x12, 0x3E, 2);
    put(b, 0x14, 1, 4);
    put(b, 0x18, 0x1000, 8);
    put(b, 0x28, 0x40, 8);               // e_shoff
    put(b, 0x34, 64, 2);
    put(b, 0x36, 56, 2);
    put(b, 0x3A, 64, 2);
    put(b, 0x3C, 2, 2);                  // e_shnum
    put(b, 0x84, 2, 4);                  // section 1: SHT_SYMTAB
    put(b, 0x98, uint64_t{0} - 0x18, 8); // sh_offset
    put(b, 0xA0, 0x18, 8);               // sh_size
    put(b, 0xB0, 1, 8);
    put(b, 0xB8, 0x18, 8);
    TEST("ELF64 symtab at 2^64 - 24 has no symbols",
         load(b, "elf_symtab_wrap64.tmp")->getSymbols().empty());

    b.assign(512, 0);
    std::memcpy(b.data(), "\x7f" "ELF\x01\x01\x01", 7);
    put(b, 0x10, 2, 2);
    put(b, 0x12, 3, 2);
    put(b, 0x14, 1, 4);
    put(b, 0x20, 0x40, 4);               // e_shoff
    put(b, 0x2E, 40, 2);
    put(b, 0x30, 2, 2);                  // e_shnum
    put(b, 0x6C, 2, 4);                  // section 1: SHT_SYMTAB
    put(b, 0x78, uint32_t{0} - 0x10, 4); // sh_offset
    put(b, 0x7C, 0x10, 4);               // sh_size
    put(b, 0x8C, 0x10, 4);
    TEST("ELF32 symtab at 2^32 - 16 has no symbols",
         load(b, "elf_symtab_wrap32.tmp")->getSymbols().empty());
}

// The ELF header is where a PT_LOAD segment maps file offset 0, up to the
// first section, and nowhere else.
static void testHeaderBlock() {
    AddressSpace* ram = nullptr;
    auto block = [&](ProgramDB& p, uint64_t va) { return p.getMemory()->getBlock(Address(ram, va)); };
    auto isHeader = [&](ProgramDB& p, uint64_t va) {
        auto* b = block(p, va);
        uint8_t magic[4] = {0};
        return b && b->getStart() == Address(ram, va) && b->getSize() == 0x388 &&
               p.getMemory()->getBytes(Address(ram, va), magic, 4) == 4 &&
               std::memcmp(magic, "\x7f" "ELF", 4) == 0;
    };
    ElfAnalyzer analyzer;
    StubTaskMonitor monitor;
    MessageLog log;

    auto p = populate(buildELF(0, 3, 0x388), "elf_header_pie.tmp", ram);
    TEST("base 0: header at 0", p && isHeader(*p, 0));

    p = populate(buildELF(0x2305000, 2, 0), "elf_header_exec.tmp", ram);
    TEST("base 0x2305000: header at the image base", p && isHeader(*p, 0x2305000));
    TEST("base 0x2305000: nothing at address 0", p && !block(*p, 0) && !block(*p, 0x100));
    TEST("ElfAnalyzer marks up the header at the image base",
         p && analyzer.added(p.get(), AddressSet(), &monitor, log) &&
         p->getSymbolTable()->hasSymbol(Address(ram, 0x2305000)) &&
         p->getSymbolTable()->hasSymbol(Address(ram, 0x2305040)) &&
         !p->getSymbolTable()->hasSymbol(Address(ram, 0)));

    auto b = buildELF(0x2305000, 2, 0);
    put(b, 64 + 8, 0x380, 8);            // the first segment starts after the headers
    put(b, 64 + 16, 0x2305380, 8);
    put(b, 64 + 32, 0x80, 8);
    put(b, 64 + 40, 0x80, 8);
    p = populate(b, "elf_header_unmapped.tmp", ram);
    TEST("header outside every segment is not in memory",
         p && !block(*p, 0) && !block(*p, 0x2305000) && block(*p, 0x2305388));
    // -1: the analyzer threw.
    auto analyze = [&](ProgramDB& prog) -> int {
        try { return analyzer.added(&prog, AddressSet(), &monitor, log); }
        catch (const std::exception&) { return -1; }
    };
    TEST("ElfAnalyzer returns false without a mapped header", p && analyze(*p) == 0);

    // A block at address 0 that starts like an ELF but ends inside its header.
    for (int size : {16, 40, 63}) {
        ProgramDB prog("elfcut", nullptr, nullptr);
        ram = new GenericAddressSpace("ram", 64, AddressSpace::TYPE_RAM, 1);
        auto* factory = dynamic_cast<ProgramAddressFactory*>(prog.getAddressFactory());
        factory->addAddressSpace(ram);
        factory->setDefaultSpace(ram);
        dynamic_cast<DefaultMemory*>(prog.getMemory())->createInitializedBlock("cut", Address(ram, 0), size, false);
        prog.getMemory()->setBytes(Address(ram, 0), buildELF(0, 3, 0x388).data(), size);
        TEST("ElfAnalyzer returns false for a header of " + std::to_string(size) + " bytes", analyze(prog) == 0);
    }

    // Section header table: 4 entries of 64 bytes at 0x1400 by default.
    b = buildELF(0x2305000, 2, 0);
    std::memmove(b.data() + 0x300, b.data() + 0x1400, 4 * 64);
    put(b, 0x28, 0x300, 8);              // starts in the header block, ends after it
    p = populate(b, "elf_header_shdrs_cut.tmp", ram);
    TEST("ElfAnalyzer skips a partly mapped section header table",
         p && analyze(*p) == 1 && !p->getSymbolTable()->hasSymbol(Address(ram, 0x2305300)));

    b = buildELF(0x2305000, 2, 0);
    std::memmove(b.data() + 0x100, b.data() + 0x1400, 4 * 64);
    put(b, 0x28, 0x100, 8);              // mapped, but the name table is at 0x13C0
    p = populate(b, "elf_header_names.tmp", ram);
    TEST("ElfAnalyzer accepts section headers without mapped names",
         p && analyze(*p) == 1 && p->getSymbolTable()->hasSymbol(Address(ram, 0x2305100)));
}

// A section table can hold 65535 entries, and the loader writes each block as
// soon as it has created it.
static void testManyBlocks() {
    GenericAddressSpace ram("ram", 64, AddressSpace::TYPE_RAM, 1);
    DefaultMemory mem(false);
    const int n = 32768;
    auto at = [&](int i) { return Address(&ram, 0x1000 + int64_t{16} * i); };
    const auto start = std::chrono::steady_clock::now();
    int created = 0;
    for (; created < n; ++created) {
        if (std::chrono::steady_clock::now() - start > std::chrono::seconds(20)) break;
        const int i = (created * 7919) % n;       // every index once, out of order
        const uint8_t value = static_cast<uint8_t>(i);
        mem.createInitializedBlock("b", at(i), 16, false);
        mem.setBytes(at(i), &value, 1);
    }
    TEST("32768 blocks are created and written in 20 seconds", created == n);
    bool found = created == n;
    for (int i = 0; found && i < n; ++i)
        found = mem.getByte(at(i)) == static_cast<uint8_t>(i) && mem.getBlock(at(i))->getStart() == at(i);
    TEST("each block is found at its address", found);
    const auto blocks = mem.getBlocks();
    TEST("blocks are in address order", std::is_sorted(blocks.begin(), blocks.end(),
         [](MemoryBlock* a, MemoryBlock* b) { return a->getStart() < b->getStart(); }));
    TEST("a removed block is not found",
         created == n && mem.removeBlock(mem.getBlock(at(5))) && !mem.getBlock(at(5)) && mem.getBlock(at(6)));
}

// 4000 symbols of one 100000-byte name in a 200 KB file.
static void testLongNames() {
    const size_t count = 4000, length = 100000;
    const size_t strings = 64, symbols = strings + length, headers = symbols + 24 * count;
    std::vector<uint8_t> b(headers + 3 * 64, 0);
    std::memcpy(b.data(), "\x7f" "ELF\x02\x01\x01", 7);
    put(b, 0x10, 2, 2);
    put(b, 0x12, 0x3E, 2);
    put(b, 0x28, headers, 8);
    put(b, 0x3A, 64, 2);
    put(b, 0x3C, 3, 2);
    std::fill_n(b.begin() + strings + 1, length - 2, 'A');
    for (size_t i = 0; i < count; ++i) {
        put(b, symbols + 24 * i, 1, 4);
        b[symbols + 24 * i + 4] = 0x12;
        put(b, symbols + 24 * i + 6, 1, 2);
        put(b, symbols + 24 * i + 8, 0x1000 + i, 8);
    }
    auto shdr = [&](int i, uint32_t type, size_t off, size_t size, uint32_t link) {
        const size_t o = headers + 64 * static_cast<size_t>(i);
        put(b, o + 4, type, 4); put(b, o + 24, off, 8); put(b, o + 32, size, 8);
        put(b, o + 40, link, 4);
    };
    shdr(1, 2, symbols, 24 * count, 2);
    shdr(2, 3, strings, length, 0);
    auto bytes = [](const BinaryLoader& l) {
        size_t total = 0;
        for (const auto& s : l.getSymbols()) total += s.name.size();
        return total;
    };
    auto l = load(b, "elf_long_names.tmp");
    TEST("shared long names do not multiply the file", bytes(*l) >= length - 2 && bytes(*l) <= 5 * b.size() + (1 << 20));

    std::fill_n(b.begin() + strings + 1, length - 2, 0);
    b[strings + 1] = 'f';
    TEST("shared short names are all kept", load(b, "elf_short_names.tmp")->getSymbols().size() == count);
}

// Names and function extents that the program cannot hold must not stop the load.
static void testBadSymbols() {
    auto b = buildELF(0, 3, 0x388);      // plus a symbol table and its names
    b.resize(0x1800, 0);
    const size_t sym = 0x1600, str = 0x1700, table = 0x1400;
    put(b, 0x3C, 6, 2);
    std::memcpy(b.data() + str, "\0a b\0outer\0inner\0next\0o\tbject\0huge\0alias", 41);
    auto add = [&](int i, uint32_t name, uint8_t info, uint64_t value, uint64_t size) {
        const size_t o = sym + 24 * static_cast<size_t>(i);
        put(b, o, name, 4); b[o + 4] = info; put(b, o + 6, 1, 2); put(b, o + 8, value, 8); put(b, o + 16, size, 8);
    };
    add(1, 1, 0x12, 0x388, 2);            // "a b"
    add(2, 5, 0x12, 0x38A, 4);            // outer
    add(3, 11, 0x12, 0x38C, 1);           // inner, inside outer
    add(4, 17, 0x12, 0x390, 0x100);       // next, larger than .text
    add(5, 22, 0x11, 0x2000, 8);          // object with a tab
    add(6, 30, 0x12, 0x391, uint64_t{1} << 63);  // huge
    add(7, 35, 0x12, 0x38A, 4);           // alias of outer
    put(b, table + 4 * 64 + 4, 2, 4);     // SHT_SYMTAB
    put(b, table + 4 * 64 + 24, sym, 8);
    put(b, table + 4 * 64 + 32, 8 * 24, 8);
    put(b, table + 4 * 64 + 40, 5, 4);
    put(b, table + 5 * 64 + 4, 3, 4);     // SHT_STRTAB
    put(b, table + 5 * 64 + 24, str, 8);
    put(b, table + 5 * 64 + 32, 41, 8);
    put(b, 64 + 2 * 56, 1, 4);            // a third PT_LOAD maps the header at 2^64 - 1
    put(b, 64 + 2 * 56 + 8, 0, 8);
    put(b, 64 + 2 * 56 + 16, UINT64_MAX, 8);
    put(b, 64 + 8, 0x388, 8);             // and the first one no longer does
    put(b, 64 + 16, 0x388, 8);
    AddressSpace* ram = nullptr;
    std::unique_ptr<ProgramDB> p;
    try { p = populate(b, "elf_bad_symbols.tmp", ram); } catch (const std::exception& e) { std::cout << e.what() << "\n"; }
    TEST("bad symbols do not stop the load", p != nullptr);
    auto name = [&](uint64_t va) {
        auto* f = p ? p->getFunctionManager()->getFunctionAt(Address(ram, va)) : nullptr;
        return f ? f->getName() : std::string();
    };
    TEST("whitespace in a function name is replaced", name(0x388) == "a_b");
    TEST("whitespace in a label is replaced", p && p->getSymbolTable()->hasSymbol(Address(ram, 0x2000)));
    auto labelled = [&](uint64_t va, const std::string& label) {
        if (!p) return false;
        for (auto* s : p->getSymbolTable()->getSymbols(Address(ram, va)))
            if (s->getName() == label) return true;
        return false;
    };
    // Ghidra's evaluateElfSymbol picks the last function symbol at an address as the function's
    // name; the other names stay as labels, including the one inside the body.
    TEST("a function inside another one is a label",
         name(0x38A) == "alias" && name(0x38C).empty() && labelled(0x38A, "outer") && labelled(0x38C, "inner"));
    TEST("a second name of a function is a label", labelled(0x38A, "outer") && !labelled(0x38A, "alias"));
    TEST("a size beyond the section is not taken for the extent",
         name(0x390) == "next" && name(0x391) == "huge");
}

// The first PLT entry has no symbol and no relocation; the lazy stubs jump to it.
static void testPltHeader() {
    const std::string src = ENIGMA_SOURCE_DIR;
    for (const char* file : {"/tests/corpus/x64_dyn.elf", "/test_binaries/x64_dyn_stripped.elf"}) {
        for (uint64_t base : {0, 0x100000}) {
            auto l = createLoader();
            ProgramDB prog("elfplt", nullptr, nullptr);
            auto* ram = new GenericAddressSpace("ram", 64, AddressSpace::TYPE_RAM, 1);
            auto* factory = dynamic_cast<ProgramAddressFactory*>(prog.getAddressFactory());
            factory->addAddressSpace(ram);
            factory->setDefaultSpace(ram);
            const bool ok = l->load(src + file) && l->rebase(base) && l->populateProgram(&prog);
            TEST(std::string("PLT0 is a function: ") + file + (base ? " rebased" : ""),
                 ok && prog.getFunctionManager()->getFunctionAt(Address(ram, base + 0x1550)));
        }
    }

    // Linker output of tests/data/plt.c; also without section headers. GNU ld puts
    // the stub of `second` first, lld that of `first`.
    struct { const char* file; uint64_t plt0, first, second; } samples[] = {
        {"/tests/data/plt_riscv64.elf", 0x1330, 0x1350, 0x1360},
        {"/tests/data/plt_riscv64_gnu.elf", 0x2A0, 0x2D0, 0x2C0},
        {"/tests/data/plt_riscv32.elf", 0x1200, 0x1220, 0x1230},
        {"/tests/data/plt_i386.elf", 0x1C0, 0x1E0, 0x1D0}};
    for (const auto& s : samples) {
        std::ifstream in(src + s.file, std::ios::binary);
        std::vector<uint8_t> image((std::istreambuf_iterator<char>(in)), {});
        TEST(std::string("reads ") + s.file, image.size() > 64);
        if (image.size() <= 64) continue;
        AddressSpace* ram = nullptr;
        auto function = [&](ProgramDB& p, uint64_t va) { return p.getFunctionManager()->getFunctionAt(Address(ram, va)); };
        auto p = populate(image, "elf_plt.tmp", ram);
        TEST(std::string("PLT0 is a function: ") + s.file, p && function(*p, s.plt0));
        auto named = [&](uint64_t va, const char* name) {
            for (auto* label : p->getSymbolTable()->getSymbols(Address(ram, va)))
                if (label->getName() == name) return true;
            return false;
        };
        TEST(std::string("PLT stubs have their names: ") + s.file,
             p && named(s.first, "first") && named(s.second, "second"));
        const bool is64 = image[4] == 2;
        put(image, is64 ? 0x28 : 0x20, 0, is64 ? 8 : 4);  // e_shoff
        put(image, is64 ? 0x3C : 0x30, 0, 4);             // e_shnum, e_shstrndx
        p = populate(image, "elf_plt.tmp", ram);
        TEST(std::string("PLT0 is a function without section headers: ") + s.file, p && function(*p, s.plt0));
        TEST(std::string("PLT stubs have their names without section headers: ") + s.file,
             p && named(s.first, "first") && named(s.second, "second"));
    }

    // One JUMP_SLOT whose lazy stub is `stub`, with `plt0` at 0x388.
    auto header = [](std::vector<uint8_t> stub, std::vector<uint8_t> plt0) {
        auto b = buildELF(0, 3, 0);
        std::copy(plt0.begin(), plt0.end(), b.begin() + 0x388);
        std::copy(stub.begin(), stub.end(), b.begin() + 0x3A0);
        put(b, 0x1400 + 64 + 32, 0x40, 8);         // .text covers both
        put(b, 0x1100 + 24 + 8, 0x3B8, 8);         // func is elsewhere
        put(b, 0x1220 + 8, (uint64_t{2} << 32) | 7, 8);  // the slot belongs to ext
        put(b, 0x1320, 0x3A0, 8);
        AddressSpace* ram = nullptr;
        auto p = populate(b, "elf_plt.tmp", ram);
        return p && p->getFunctionManager()->getFunctionAt(Address(ram, 0x388));
    };
    const std::vector<uint8_t> plt0 = {0xFF, 0x35, 0, 0, 0, 0, 0xFF, 0x25, 0, 0, 0, 0};
    TEST("PLT0 behind a plain stub", header({0x68, 0, 0, 0, 0, 0xE9, 0xDE, 0xFF, 0xFF, 0xFF}, plt0));
    TEST("PLT0 behind an IBT stub",
         header({0xF3, 0x0F, 0x1E, 0xFA, 0x68, 0, 0, 0, 0, 0xE9, 0xDA, 0xFF, 0xFF, 0xFF}, plt0));
    TEST("an equal value in both slots that is not code is not PLT0", [&] {
        auto b = buildELF(0, 3, 0);
        put(b, 0x1220 + 8, (uint64_t{2} << 32) | 7, 8);
        put(b, 0x11E8 + 8, (uint64_t{2} << 32) | 7, 8);   // a second JUMP_SLOT, at 0x2318
        put(b, 0x1318, 0x2100, 8);
        put(b, 0x1320, 0x2100, 8);
        AddressSpace* ram = nullptr;
        auto p = populate(b, "elf_plt.tmp", ram);
        return p && !p->getFunctionManager()->getFunctionAt(Address(ram, 0x2100));
    }());
    TEST("a jump to other code is not PLT0",
         !header({0x68, 0, 0, 0, 0, 0xE9, 0xDE, 0xFF, 0xFF, 0xFF}, {0x90, 0xC3}));
}

// 2000 sections that all map the whole 300 KB file, then one with 16 bytes of it.
static void testSharedFileParts() {
    auto b = buildELF(0, 3, 0x388);
    const size_t table = b.size(), count = 2004;
    b.resize(table + count * 64 + 0x28000, 0);
    b[0x500] = 0xA5;
    auto shdr = [&](size_t i, uint64_t flags, uint64_t va, uint64_t off, uint64_t size) {
        const size_t o = table + 64 * i;
        put(b, o + 4, 1, 4); put(b, o + 8, flags, 8);
        put(b, o + 16, va, 8); put(b, o + 24, off, 8); put(b, o + 32, size, 8);
    };
    // The last 1700 are beyond the copy limit. Two of them are writable, and a
    // RELATIVE relocation points into each.
    const uint64_t other = uint64_t{1999} << 24, shared = uint64_t{2000} << 24;
    for (size_t i = 1; i <= 2000; ++i) shdr(i, i >= 1999 ? 3 : 2, i << 24, 0, b.size());
    put(b, 0x11A0, shared + 0x600, 8);
    put(b, 0x11B8, other + 0x600, 8);
    put(b, 0x11B8 + 8, 8, 8);
    put(b, 0x11B8 + 16, 0x1234, 8);
    const uint64_t last = uint64_t{1} << 40;
    shdr(2001, 7, last, 0x500, 16);
    // Behind them all, .debug_info, which is the whole file too, and the names.
    const char names[] = "\0.debug_info";
    std::memcpy(b.data() + 0x520, names, sizeof(names));
    shdr(2002, 0, 0, 0, b.size());
    put(b, table + 2002 * 64, 1, 4);
    shdr(2003, 0, 0, 0x520, sizeof(names));
    put(b, 0x28, table, 8);
    put(b, 0x3C, count, 2);
    put(b, 0x3E, 2003, 2);

    AddressSpace* ram = nullptr;
    auto p = populate(b, "elf_shared_parts.tmp", ram);
    auto read = [&](uint64_t va) -> int {
        try { return p->getMemory()->getByte(Address(ram, va)); } catch (const std::exception&) { return -1; }
    };
    TEST("a section behind 600 MB of repeated file bytes keeps its bytes", p && read(last) == 0xA5 && read(last + 1) == 0);
    TEST("so does each of the repeated sections", p && read((uint64_t{2000} << 24) + 0x500) == 0xA5 &&
         read((uint64_t{2000} << 24) + 1) == 'E');
    const auto info = p ? p->getDebugSection(".debug_info") : std::vector<uint8_t>();
    TEST(".debug_info behind them keeps its bytes", info == b);
    long pages = 0, resident = 0;
    std::ifstream("/proc/self/statm") >> pages >> resident;
    TEST("without a copy for each", resident > 0 && resident * 4 < 300 * 1024);
    auto word = [&](uint64_t va) {
        std::vector<uint8_t> v(8, 0xFF);
        try { if (p) p->getMemory()->getBytes(Address(ram, va), v.data(), 8); } catch (const std::exception&) {}
        return u64(v);
    };
    TEST("a shared section has its relocated pointers", word(shared + 0x600) == 0x388 && word(other + 0x600) == 0x1234);
    TEST("also in a read that starts inside the pointer", word(shared + 0x601) == 0x3);

    const std::vector<uint8_t> value = {0x5A, 0x5B};
    try { if (p) p->getMemory()->setBytes(Address(ram, shared + 0x500), value.data(), 2); } catch (const std::exception&) {}
    TEST("a write to a shared section is kept", read(shared + 0x500) == 0x5A && read(shared + 0x501) == 0x5B);
    TEST("the rest of that section stays", read(shared + 1) == 'E' && word(shared + 0x600) == 0x388 &&
         read(shared + b.size() - 1) == 0);
    TEST("the other shared section does not change",
         read(other + 0x500) == 0xA5 && read(other + 0x501) == 0 && word(other + 0x600) == 0x1234);
}

int main() {
    std::cout << "=== ELF Image Base Tests ===\n";
    const auto pieImage = buildELF(0, 3, 0x388);

    auto pie = load(pieImage, "elf_base_pie.tmp");
    checkImage("PIE", *pie, 0);

    TEST("PIE rebase", pie->rebase(0x100000));
    checkImage("PIE at 0x100000", *pie, 0x100000);
    TEST("rebase moves the entry point", pie->getEntryPoint() == 0x100388);
    TEST("rebase leaves the file alone", pie->getRawDataCopy() == pieImage);
    TEST("rebase back to 0", pie->rebase(0));
    checkImage("PIE back at 0", *pie, 0);

    testSizes(pieImage);
    testSymtabWrap();
    testHeaderBlock();
    testManyBlocks();
    testLongNames();
    testBadSymbols();
    testPltHeader();
    testSharedFileParts();

    auto exec = load(buildELF(0x400000, 2, 0x400388), "elf_base_exec.tmp");
    checkImage("EXEC", *exec, 0x400000);
    TEST("unmapped address has no bytes", exec->getBytes(0x100, 4).empty());

    // onefunc.link_one leaves e_entry == 0; the image still loads.
    auto noEntry = load(buildELF(0x2305000, 2, 0), "elf_base_noentry.tmp");
    {
        ProgramDB prog("elfbase", nullptr, nullptr);
        auto* ram = new GenericAddressSpace("ram", 64, AddressSpace::TYPE_RAM, 1);
        auto* factory = dynamic_cast<ProgramAddressFactory*>(prog.getAddressFactory());
        factory->addAddressSpace(ram);
        factory->setDefaultSpace(ram);
        TEST("populateProgram", noEntry->populateProgram(&prog));
        std::vector<uint8_t> slot(8);
        prog.getMemory()->getBytes(Address(ram, 0x2307300), slot.data(), 8);
        TEST("program memory is relocated", u64(slot) == 0x2305388);
    }

    std::cout << "ELF Image Base Tests: " << passed << "/" << total << " passed.\n";
    return passed == total ? 0 : 1;
}
