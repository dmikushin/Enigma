// Malformed Mach-O, COFF and firmware files: every read stays inside the file, and memory and time
// stay in proportion to its size.
//
// Each check runs in its own process, so a crash fails that check alone. The loader is compiled with
// traps on undefined behaviour, and the loaded file lies between two unreadable pages.
#include "ghidra/AddressSet.h"
#include "ghidra/AddressSpace.h"
#include "ghidra/BinaryLoader.h"
#include "ghidra/MachoFunctionStartsAnalyzer.h"
#include "ghidra/Memory.h"
#include "ghidra/MessageLog.h"
#include "ghidra/ProgramAddressFactory.h"
#include "ghidra/ProgramDB.h"
#include "ghidra/TaskMonitor.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <iostream>
#include <malloc.h>
#include <new>
#include <string>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

using namespace ghidra;

static const size_t PAGE = 4096;
static size_t guardedSize = 0; // the next allocation of this size gets the unreadable pages
static void* guardedBlock = nullptr;
static size_t held = 0, mostHeld = 0; // bytes allocated now, and at most

void* operator new(size_t size) {
    if (size == guardedSize && !guardedBlock) {
        const size_t body = (size + PAGE - 1) / PAGE * PAGE;
        void* map = mmap(nullptr, body + 2 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (map == MAP_FAILED) throw std::bad_alloc();
        char* start = static_cast<char*>(map) + PAGE;
        mprotect(start, body, PROT_READ | PROT_WRITE);
        return guardedBlock = start + body - size;
    }
    void* p = std::malloc(size ? size : 1);
    if (!p) throw std::bad_alloc();
    held += malloc_usable_size(p);
    mostHeld = std::max(mostHeld, held);
    return p;
}
void operator delete(void* p) noexcept {
    if (!p) return;
    if (p == guardedBlock) { // stays mapped: this process ends soon
        guardedBlock = nullptr;
        guardedSize = 0;
        return;
    }
    held -= malloc_usable_size(p);
    std::free(p);
}
void operator delete(void* p, size_t) noexcept { operator delete(p); }

static int failures = 0;

static void check(const std::string& name, const std::function<bool()>& body) {
    std::cout << std::flush;
    const pid_t child = fork();
    if (child == 0) {
        const rlimit cpu{30, 30}, core{0, 0}; // seconds
        setrlimit(RLIMIT_CPU, &cpu);
        setrlimit(RLIMIT_CORE, &core);
        int status = 1;
        try {
            status = body() ? 0 : 1;
        } catch (const std::exception& e) {
            std::cout << "  exception: " << e.what() << std::endl;
        }
        std::cout << std::flush;
        _exit(status);
    }
    int status = 0;
    waitpid(child, &status, 0);
    if (WIFSIGNALED(status)) std::cout << "  signal: " << strsignal(WTERMSIG(status)) << std::endl;
    std::cout << (status == 0 ? "[PASS] " : "[FAIL] ") << name << std::endl;
    failures += status != 0;
}

// ---- building files ----
struct Bytes : std::string {
    Bytes& add(uint64_t value, int size) {
        for (int i = 0; i < size; ++i) *this += static_cast<char>(value >> (8 * i));
        return *this;
    }
    Bytes& text(const std::string& s, size_t width) {
        *this += s;
        append(width - s.size(), '\0');
        return *this;
    }
    Bytes& at(size_t offset, uint64_t value, int size) { // overwrite
        if (this->size() < offset + size) resize(offset + size);
        for (int i = 0; i < size; ++i) (*this)[offset + i] = static_cast<char>(value >> (8 * i));
        return *this;
    }
};

struct Section { std::string name; uint64_t address, size; uint32_t offset, fileSize, reserved1; };

static Bytes segment(const std::string& name, uint64_t address, uint64_t offset, const std::vector<Section>& sections) {
    Bytes b;
    b.add(0x19, 4).add(72 + 80 * sections.size(), 4).text(name, 16).add(address, 8).add(0x1000, 8);
    b.add(offset, 8).add(0x1000, 8).add(7, 4).add(5, 4).add(sections.size(), 4).add(0, 4);
    for (const auto& s : sections) {
        b.text(s.name, 16).text(name, 16).add(s.address, 8).add(s.size, 8).add(s.offset, 4).add(0, 4);
        b.add(s.fileSize, 4).add(0, 4).add(0x80000000, 4).add(s.reserved1, 4).add(0, 8);
    }
    return b;
}
static Bytes symtab(uint32_t symbols, uint32_t count, uint32_t strings) {
    Bytes b;
    b.add(2, 4).add(24, 4).add(symbols, 4).add(count, 4).add(strings, 4).add(0, 4);
    return b;
}
static Bytes dysymtab(uint32_t offset, uint32_t count) {
    Bytes b;
    b.add(0x0B, 4).add(80, 4).at(56, offset, 4).add(count, 4).at(76, 0, 4);
    return b;
}
static Bytes fixups(uint32_t offset) {
    Bytes b;
    b.add(0x34, 4).add(24, 4).add(offset, 4).add(64, 4).add(64, 4).add(0, 4);
    return b;
}
static Bytes machO(const std::vector<Bytes>& commands, size_t size) {
    Bytes all, b;
    for (const auto& c : commands) all += c;
    b.add(0xCFFAEDFE, 4).add(0x01000007, 4).add(3, 4).add(2, 4).add(commands.size(), 4).add(all.size(), 4).add(0, 8);
    b += all;
    if (b.size() < size) b.resize(size);
    return b;
}
// 32-bit Mach-O of `count` LC_SEGMENT commands, each with `sections` section headers according to its nsects.
static Bytes machO32(uint32_t count, uint32_t sections, size_t size) {
    Bytes b;
    b.add(0xCEFAEDFE, 4).add(7, 4).add(3, 4).add(2, 4).add(count, 4).add(56 * count, 4).add(0, 4);
    for (uint32_t i = 0; i < count; ++i)
        b.add(1, 4).add(56, 4).text("__TEXT", 16).add(0x1000, 4).add(0x1000, 4).add(0, 8).add(7, 8).add(sections, 4).add(0, 4);
    if (b.size() < size) b.resize(size);
    return b;
}
// The blob of LC_DYLD_CHAINED_FIXUPS at `at`: one import, every segment uses the same page starts.
static void chains(Bytes& b, size_t at, uint32_t segments, uint16_t pageSize, uint16_t format,
                   const std::vector<uint16_t>& pages, const std::string& name) {
    const uint32_t info = 32 + 4 * segments, imports = (info + 27 + 2 * static_cast<uint32_t>(pages.size())) / 4 * 4;
    b.at(at + 4, 28, 4).at(at + 8, imports, 4).at(at + 12, imports + 4, 4).at(at + 16, 1, 4).at(at + 20, 1, 4);
    b.at(at + 28, segments, 4);
    for (uint32_t i = 0; i < segments; ++i) b.at(at + 32 + 4 * i, info, 4);
    b.at(at + info + 4, pageSize, 2).at(at + info + 6, format, 2).at(at + info + 20, pages.size(), 2);
    for (size_t i = 0; i < pages.size(); ++i) b.at(at + info + 24 + 2 * i, pages[i], 2);
    b.at(at + imports, 1, 4); // library 1, name 0
    b.replace(at + imports + 4, name.size() + 1, name + '\0');
    b.resize((b.size() + 7) / 8 * 8); // the guarded copy is then aligned
}

struct CoffSection { std::string name; uint32_t size, offset, relocations, count; };

static Bytes coff(const std::vector<CoffSection>& sections, uint32_t symbols, uint32_t count, size_t size) {
    Bytes b;
    b.add(0x8664, 2).add(sections.size(), 2).add(0, 4).add(symbols, 4).add(count, 4).add(0, 4);
    for (const auto& s : sections) {
        b.text(s.name, 8).add(0, 8).add(s.size, 4).add(s.offset, 4).add(s.relocations, 4).add(0, 4);
        b.add(s.count, 2).add(0, 2).add(0x60000020, 4);
    }
    if (b.size() < size) b.resize(size);
    return b;
}
static Bytes archive(const std::string& memberSize, const std::string& member, size_t members = 1) {
    Bytes b;
    std::string header = "a.obj/";
    header.resize(48, ' ');
    header += memberSize;
    header.resize(58, ' ');
    header += "`\n" + member;
    b.reserve(8 + members * header.size());
    b += "!<arch>\n";
    for (size_t i = 0; i < members; ++i) b += header;
    return b;
}

// ---- loading them ----
static std::string path;

static std::unique_ptr<BinaryLoader> load(const std::string& file) {
    std::ofstream(path, std::ios::binary) << file;
    auto loader = createLoader();
    guardedSize = file.size();
    mostHeld = held;
    const bool ok = loader->load(path);
    std::remove(path.c_str());
    if (!ok) loader.reset();
    return loader;
}

struct Mapped {
    GenericAddressSpace ram{"ram", 64, AddressSpace::TYPE_RAM, 1};
    ProgramDB program{"bounds", nullptr, nullptr};
    explicit Mapped(BinaryLoader* loader) {
        auto* spaces = dynamic_cast<ProgramAddressFactory*>(program.getAddressFactory());
        spaces->addAddressSpace(&ram);
        spaces->setDefaultSpace(&ram);
        if (loader) loader->populateProgram(&program);
    }
    Address at(uint64_t offset) { return Address(&ram, static_cast<int64_t>(offset)); }
    bool holds(uint64_t offset, uint8_t value) {
        uint8_t byte = 0;
        MemoryBlock* block = program.getMemory()->getBlock(at(offset));
        return block && block->isInitialized() && program.getMemory()->getBytes(at(offset), &byte, 1) == 1 &&
               byte == value;
    }
};

// Loads and maps `file`, which must not take more than 32 times its size, plus 8 MiB.
static bool staysSmall(const std::string& file) {
    const size_t before = held;
    auto loader = load(file);
    if (!loader) return false;
    Mapped mapped(loader.get());
    const size_t took = mostHeld - before;
    std::cout << "  file " << file.size() << " bytes, memory " << took << " bytes" << std::endl;
    return took <= 32 * file.size() + (8 << 20);
}

static const uint64_t BASE = 0x100000000;

static void machOChecks() {
    check("Mach-O: a load command at the end of 32 bits", [] {
        Bytes b = machO({}, PAGE);
        b.at(20, 0xFFFFFFFF - 32, 4).at(32, 1, 4).at(36, 0xFFFFFFFC - 32, 4);
        return load(b) != nullptr;
    });
    check("Mach-O: load commands at odd offsets", [] {
        Bytes odd;
        odd.add(0x7F, 4).add(9, 4).add(0, 1);
        auto l = load(machO({odd, segment("__TEXT", BASE, 0, {{"__text", BASE + 0x800, 16, 0x800, 16, 0}})}, PAGE));
        return l && l->getSections().size() == 1 && l->getSections()[0].virtualAddress == BASE + 0x800;
    });
    check("Mach-O: a section that starts behind the indirect symbols", [] {
        Bytes b = machO({segment("__DATA", BASE, 0, {{"__got", BASE, 64, 0x800, 64, 5}}), symtab(0x900, 1, 0x920),
                         dysymtab(0xF00, 1)}, PAGE);
        b.at(0x904, 1, 1).at(0x920, 'f', 1).at(0xF14, 2, 4); // entry 5 names f, but the table has one entry
        auto l = load(b);
        return l && l->getImports().size() == 1 && l->getImports()[0].address == 0;
    });
    check("Mach-O: a chained pointer at the end of 64 bits", [] {
        Bytes b = machO({segment("__DATA", BASE, UINT64_MAX - 7, {}), fixups(0x800)}, PAGE);
        chains(b, 0x800, 1, 0x1000, 1, {0}, "f");
        return load(b) != nullptr;
    });
    check("Mach-O: segments own only the section headers inside them", [] {
        std::vector<Bytes> commands(100, segment("__TEXT", BASE, 0, {}));
        for (auto& c : commands) c.at(64, 0xFFFFFFFF, 4);
        const Bytes b = machO(commands, 400000);
        auto l = load(b);
        return l && l->getSections().empty();
    });
    check("Mach-O, 32-bit: a load command at the end of 32 bits", [] {
        Bytes b = machO32(0, 0, PAGE);
        b.at(20, 0xFFFFFFFF - 28, 4).at(28, 0x7F, 4).at(32, 0xFFFFFFFC - 28, 4);
        return load(b) != nullptr;
    });
    check("Mach-O, 32-bit: segments own only the section headers inside them", [] {
        auto l = load(machO32(100, 0xFFFFFFFF, 400000));
        return l && l->getSections().empty();
    });
    check("Mach-O, 32-bit: a section that leaves the file and the address space", [] {
        Bytes b = machO32(1, 1, PAGE);
        b.at(20, 124, 4).at(32, 124, 4).at(28 + 56, 0x74786574, 4); // "text"
        b.at(28 + 56 + 32, 0xFFFFFF00, 4).at(28 + 56 + 36, 0xFFFFFFFF, 4).at(28 + 56 + 40, 0xF00, 4);
        b.at(28 + 56 + 44, 0xFFFFFFFF, 4);
        auto l = load(b);
        return l && l->getSections().size() == 1 && l->getSections()[0].fileSize == 0x100 &&
               l->getSections()[0].virtualSize == 0xFF;
    });
    check("Mach-O: a section of 2^64 - 1 bytes", [] {
        auto l = load(machO({segment("__TEXT", BASE, 0, {{"__text", BASE, UINT64_MAX, 0, 0, 0}})}, PAGE));
        return l && Mapped(l.get()).program.getMemory()->getBlock("__text");
    });
    check("Mach-O: a file part of 4 GiB keeps the bytes that exist", [] {
        Bytes b = machO({segment("__TEXT", BASE, 0, {{"__text", BASE, 0xFFFFFFFF, 0x800, 0xFFFFFFFF, 0}})}, PAGE);
        b.at(0x800, 0xC3, 1);
        auto l = load(b);
        return l && Mapped(l.get()).holds(BASE, 0xC3);
    });
    check("Mach-O: 4000 symbols of one 100000-byte name", [] {
        Bytes b = machO({symtab(0x100, 4000, 0x10000)}, 0x10000);
        for (int i = 0; i < 4000; ++i) b.at(0x104 + 16 * i, 0x0F, 1).at(0x108 + 16 * i, BASE + i, 8);
        b.append(100000, 'n');
        return staysSmall(b);
    });
    check("Mach-O: 200 sections share the indirect symbols", [] {
        std::vector<Section> sections;
        for (uint64_t i = 0; i < 200; ++i) sections.push_back({"__got", BASE + 0x100000 * i, 8 * 4000, 0, 0, 0});
        Bytes b = machO({segment("__DATA", BASE, 0, sections), symtab(0x8000, 1, 0x9000), dysymtab(0xA000, 4000)}, 0xA000);
        b.at(0x8004, 1, 1).replace(0x9000, 1000, 1000, 'n');
        for (int i = 0; i < 4000; ++i) b.add(2, 4);
        return staysSmall(b);
    });
    check("Mach-O: 4000 binds to one 100000-byte library name", [] {
        Bytes dylib;
        dylib.add(0x0C, 4).add(100032, 4).add(24, 4).add(0, 8).add(0, 4).append(100000, 'l').append(8, '\0');
        Bytes b = machO({segment("__DATA", BASE, 0x20000, {}), dylib, fixups(0x30000)}, 0x30000);
        std::vector<uint16_t> pages;
        for (int i = 0; i < 4000; ++i) {
            pages.push_back(0);
            b.at(0x20000 + 8 * i, 1ULL << 63, 8);
        }
        chains(b, 0x30000, 1, 8, 1, pages, "f");
        return staysSmall(b);
    });
    check("Mach-O: 64 segments of 60000 pages share one chain", [] {
        std::vector<Bytes> commands(64, segment("__TEXT", BASE, 0x2000, {}));
        commands.push_back(fixups(0x40000));
        Bytes b = machO(commands, 0x40000);
        for (size_t i = 0x2000; i + 8 <= 0x40000; i += 8) b.at(i, (1ULL << 63) | (1ULL << 51), 8); // authenticated
        chains(b, 0x40000, 64, 8, 7, std::vector<uint16_t>(60000, 0), "f");
        return load(b) != nullptr;
    });
    check("Mach-O: 40000 symbol table commands share one table", [] {
        const size_t table = 0x100000;
        Bytes b = machO(std::vector<Bytes>(40000, symtab(table, 0xFFFFFF, 0)), table);
        b.append(1000000, '\0');
        return load(b) != nullptr;
    });
    check("Mach-O: 100000 binds, each a new import", [] {
        Bytes b = machO({segment("__DATA", BASE, 0x1000, {}), segment("__MORE", BASE, 0x81000, {}), fixups(0x110000)}, 0x110000);
        for (size_t i = 0x1000; i + 8 <= 0x101000; i += 8) b.at(i, (1ULL << 63) | (2ULL << 51), 8);
        chains(b, 0x110000, 2, 0x1000, 1, {0}, "f");
        auto l = load(b);
        return l && l->getImports().size() >= 100000;
    });
    check("Mach-O: 100000 stubs, each a new import", [] {
        Bytes b = machO({segment("__DATA", BASE, 0, {{"__got", BASE, 8 * 100000, 0, 0, 0}}), symtab(0x800, 1, 0x900),
                         dysymtab(0x1000, 100000)}, 0x1000);
        b.at(0x804, 1, 1).at(0x900, 'f', 1);
        for (int i = 0; i < 100000; ++i) b.add(2, 4);
        auto l = load(b);
        return l && l->getImports().size() == 100001;
    });
}

static Bytes dyldCache(uint32_t mappings, uint64_t size, uint64_t offset, uint64_t image) {
    Bytes b;
    b.add(0x646C7964, 4).add(mappings, 4).add(1, 4).add(0x100, 4).add(1, 4).at(0x18, BASE, 8);
    b.at(mappings, BASE, 8).at(mappings + 8, size, 8).at(mappings + 16, offset, 8).at(mappings + 28, 5, 4);
    b.at(0x100, image, 8).at(0x118, 0x140, 4).at(0x140, 'i', 1).resize(PAGE);
    return b;
}

static void dyldChecks() {
    check("dyld cache: a mapping at an odd offset", [] {
        auto l = load(dyldCache(0x41, 0x800, 0x200, BASE));
        return l && l->getSections().size() == 1 && l->getSections()[0].virtualAddress == BASE;
    });
    check("dyld cache: an image at the end of 64 bits", [] {
        auto l = load(dyldCache(0x40, 0x800, UINT64_MAX - 7, BASE));
        return l && l->getDyldCacheImageBytes("i").empty() && !l->loadDyldCacheImage("i");
    });
    check("dyld cache: a mapping of 2^64 - 1 bytes", [] {
        auto l = load(dyldCache(0x40, UINT64_MAX, 0x200, BASE));
        Mapped mapped(l.get());
        return l && !mapped.program.getMemory()->getBlocks().empty();
    });
    check("dyld cache: an image whose section leaves the file, loaded twice", [] {
        Bytes b = dyldCache(0x40, 0x800, 0x200, BASE);
        b.replace(0x200, 0x800, machO({segment("__TEXT", BASE, 0, {{"__text", BASE, 16, 0, 0xFFFFFFFF, 0}})}, 0x800));
        auto l = load(b);
        return l && l->loadDyldCacheImage("i") && l->loadDyldCacheImage("i");
    });
}

static void coffChecks() {
    check("COFF: a symbol table that leaves the file", [] {
        return load(coff({{".text", 16, 0x100, 0, 0}}, PAGE - 10, 1, PAGE)) != nullptr;
    });
    check("COFF: 2^32 - 1 symbols", [] { return staysSmall(coff({{".text", 16, 0x100, 0, 0}}, 0x200, 0xFFFFFFFF, PAGE)); });
    check("COFF: a section of 4 GiB keeps the bytes that exist", [] {
        Bytes b = coff({{".text", 0xFFFFFFFF, 0x800, 0, 0}}, 0, 0, PAGE);
        b.at(0x800, 0xC3, 1);
        auto l = load(b);
        return l && Mapped(l.get()).holds(0, 0xC3);
    });
    check("COFF: 4000 symbols of one 100000-byte name", [] {
        Bytes b = coff({{".text", 16, 0x100, 0, 0}}, 0x200, 4000, 0x12000);
        for (int i = 0; i < 4000; ++i)
            b.at(0x204 + 18 * i, 0x12000, 4).at(0x208 + 18 * i, i, 4).at(0x20C + 18 * i, 1, 2).at(0x210 + 18 * i, 2, 1);
        b.append(100000, 'n');
        return staysSmall(b);
    });
    check("COFF: 200 sections of one 1000000-byte name", [] {
        Bytes b = coff(std::vector<CoffSection>(200, {"/32768", 16, 0x100, 0, 0}), 0, 0, 0x8000);
        b.append(1000000, 'n');
        return staysSmall(b);
    });
    for (const char* size : {"-60", "-1"})
        check(std::string("COFF archive: a member of ") + size + " bytes", [size] {
            Bytes member = coff({{".text", 16, 0x100, 0, 0}}, 0xF000, 1, PAGE);
            load(archive(size, member));
            return true;
        });
    check("COFF archive: 60000 sections share 65535 relocations", [] {
        Bytes member = coff(std::vector<CoffSection>(60000, {".text", 16, 0x100, 3000000, 65535}), 0, 0, 3655356);
        return load(archive(std::to_string(member.size()), member)) != nullptr;
    });
    check("COFF archive: 100000 members", [] {
        auto l = load(archive("60", coff({{".text", 16, 20, 0, 0}}, 0, 0, 60), 100000));
        return l && l->getSections().size() == 100000 && l->getSections().back().virtualAddress == 99999 * 0x1000;
    });
}

static std::string hexRecord(int type, uint16_t address, const std::vector<uint8_t>& data) {
    std::vector<uint8_t> bytes{static_cast<uint8_t>(data.size()), static_cast<uint8_t>(address >> 8),
                               static_cast<uint8_t>(address), static_cast<uint8_t>(type)};
    bytes.insert(bytes.end(), data.begin(), data.end());
    uint8_t sum = 0;
    for (uint8_t b : bytes) sum = static_cast<uint8_t>(sum + b);
    bytes.push_back(static_cast<uint8_t>(-sum));
    std::string record = ":";
    for (uint8_t b : bytes) record += {"0123456789ABCDEF"[b >> 4], "0123456789ABCDEF"[b & 15]};
    return record + "\n";
}

static void firmwareChecks() {
    check("Intel HEX: an image of 256 MiB is allocated once", [] {
        std::string b = hexRecord(4, 0, {0x0F, 0xFF});
        for (int i = 0; i < 16; ++i) b += hexRecord(0, static_cast<uint16_t>(0xFF00 + 16 * i), std::vector<uint8_t>(16, 0xC3));
        const size_t before = held;
        auto l = load(b);
        const size_t took = mostHeld - before;
        std::cout << "  memory " << took << " bytes" << std::endl;
        const auto bytes = l ? l->getBytes(0x0FFFFF00, 256) : std::vector<uint8_t>();
        return bytes == std::vector<uint8_t>(256, 0xC3) && took <= (256u << 20) + (1u << 20);
    });
}

// Runs the function starts analyzer over `image`, mapped at BASE.
static bool functionStarts(const std::string& image) {
    Mapped m(nullptr);
    auto* memory = dynamic_cast<DefaultMemory*>(m.program.getMemory());
    memory->createInitializedBlock("IMAGE", m.at(BASE), static_cast<long long>(image.size()), false);
    memory->setBytes(m.at(BASE), reinterpret_cast<const uint8_t*>(image.data()), static_cast<int>(image.size()));
    m.program.setImageBase(m.at(BASE));
    StubTaskMonitor monitor;
    MessageLog log;
    const size_t before = mostHeld = held;
    const bool ok = MachoFunctionStartsAnalyzer().added(&m.program, AddressSet(), &monitor, log);
    std::cout << "  memory " << mostHeld - before << " bytes" << std::endl;
    return ok && mostHeld - before < (8u << 20);
}
static Bytes starts(uint32_t offset, uint32_t size) {
    Bytes b;
    b.add(0x26, 4).add(16, 4).add(offset, 4).add(size, 4);
    return b;
}

static void functionStartsChecks() {
    check("function starts: 2 GiB of them in a file of 4 KiB",
          [] { return functionStarts(machO({starts(0x800, 0x7FFFFFFF)}, PAGE)); });
    check("function starts: 4 GiB of them in a file of 4 KiB",
          [] { return functionStarts(machO({starts(0x800, 0xFFFFFFFF)}, PAGE)); });
    check("function starts: an offset of more than 64 bits", [] {
        Bytes b = machO({starts(0x800, 16)}, PAGE);
        return functionStarts(b.replace(0x800, 16, 16, '\x81'));
    });
    check("function starts: 2^31 - 1 load commands of no size", [] {
        Bytes empty;
        empty.add(1, 4).add(0, 4);
        return functionStarts(machO({empty}, PAGE).at(16, 0x7FFFFFFF, 4));
    });
}

int main() {
    path = "enigma_test_loader_bounds." + std::to_string(getpid()) + ".tmp";
    machOChecks();
    dyldChecks();
    coffChecks();
    firmwareChecks();
    functionStartsChecks();
    std::remove(path.c_str());
    std::cout << failures << " failed" << std::endl;
    return failures != 0;
}
