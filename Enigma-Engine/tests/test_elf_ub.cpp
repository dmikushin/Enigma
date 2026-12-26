// Source files in which UBSan found undefined behaviour on the way from an ELF file to C text, compiled
// with traps (the list is in CMakeLists.txt): a misaligned load, an overflow, a shift of a negative value,
// an enumeration without a value or a reference to null kills this test.
//
//     enigma_test_elf_ub [ELF...] [--decompile ELF ADDRESS]...
#include "ghidra/Address.h"
#include "ghidra/AddressSet.h"
#include "ghidra/AddressSpace.h"
#include "ghidra/AutoAnalysisManager.h"
#include "ghidra/BinaryLoader.h"
#include "ghidra/DecompInterface.h"
#include "ghidra/Memory.h"
#include "ghidra/ProgramAddressFactory.h"
#include "ghidra/ProgramDB.h"
#include "ghidra/TaskMonitor.h"

#include <cstdint>
#include <cstdio>
#include <exception>
#include <fstream>
#include <iostream>
#include <limits>
#include <string>

static int failures = 0;

static void check(const std::string& name, bool ok) {
    std::cout << (ok ? "[PASS] " : "[FAIL] ") << name << std::endl; // flushed: the next step may trap
    failures += !ok;
}

// x86-64 ELF whose section headers, symbols and strings all start at odd offsets.
static std::string misalignedElf() {
    std::string file("\177ELF\2\1\1", 7);
    const auto add = [&](uint64_t value, int size) {
        for (int i = 0; i < size; ++i) file += static_cast<char>(value >> (8 * i));
    };
    const auto section = [&](uint64_t name, uint64_t type, uint64_t flags, uint64_t address, uint64_t offset,
                             uint64_t size, uint64_t link, uint64_t entry) {
        add(name, 4); add(type, 4); add(flags, 8); add(address, 8); add(offset, 8);
        add(size, 8); add(link, 4); add(1, 4); add(1, 8); add(entry, 8);
    };
    const uint64_t code = 0x401000, symbols = 65, strings = symbols + 48, headers = strings + 24;
    file.resize(16);
    add(2, 2); add(62, 2); add(1, 4); add(code, 8); add(0, 8); add(headers, 8);
    add(0, 4); add(64, 2); add(56, 2); add(0, 2); add(64, 2); add(4, 2); add(3, 2);
    file += '\xc3';                                             // 64: the code
    file.append(24, '\0');                                      // 65: the null symbol
    add(1, 4); add(0x12, 1); add(0, 1); add(1, 2); add(code, 8); add(1, 8);
    file += std::string("\0odd\0.text\0.sym\0.str\0\0\0", 24);
    file.append(64, '\0');
    section(5, 1, 6, code, 64, 1, 0, 0);
    section(11, 2, 0, 0, symbols, 48, 3, 24);
    section(16, 3, 0, 0, strings, 24, 0, 0);
    return file;
}

int main(int argc, char** argv) {
    constexpr int64_t most = std::numeric_limits<int64_t>::max(), least = std::numeric_limits<int64_t>::min();
    ghidra::GenericAddressSpace ram("ram", 64, ghidra::AddressSpace::TYPE_RAM, 1);
    const ghidra::Address high(&ram, most), higher(&ram, least);
    check("addWrap", high.addWrap(1) == higher && ghidra::Address(&ram, 159).addWrap(most).getOffset() == least + 158);
    check("subtractWrap", higher.subtractWrap(1) == high && high.subtractWrap(least).getOffset() == -1);
    check("subtract", higher.subtract(high) == 1 && high.subtract(higher) == -1);
    check("next and previous", high.next() == higher && higher.previous() == high && high.isSuccessor(higher));
    bool thrown = false;
    try { high.addNoWrap(1); } catch (const std::overflow_error&) { thrown = true; }
    check("addNoWrap", thrown);

    ghidra::GenericAddressSpace stack("stack", 64, ghidra::AddressSpace::TYPE_STACK, 5);
    check("stack address", ghidra::Address(&stack, least).toString() == "Stack[-0x8000000000000000]" &&
                               ghidra::Address(&stack, -16).toString() == "Stack[-0x10]");

    // Two ranges and two blocks that together span more than 2^63 bytes, as a damaged header can declare.
    ghidra::AddressSet set(ghidra::Address(&ram, 0), ghidra::Address(&ram, most));
    set.add(higher, ghidra::Address(&ram, -16));
    check("address count wraps", set.getNumAddresses() == -15);
    ghidra::DefaultMemory memory(false);
    memory.createUninitializedBlock("a", ghidra::Address(&ram, 0), most - 1, false);
    memory.createUninitializedBlock("b", higher, 4096, false);
    check("memory size stops at the largest value", memory.getSize() == most);

    const std::string path = "enigma_test_elf_ub.elf";
    std::ofstream(path, std::ios::binary) << misalignedElf();
    auto loader = ghidra::createLoader();
    check("ELF with odd offsets loads", loader->load(path));
    std::remove(path.c_str());
    bool found = false;
    for (const auto& s : loader->getSymbols()) found = found || (s.name == "odd" && s.address == 0x401000);
    check("its symbol is read", found);

    int split = argc;
    for (int i = 1; i < argc; ++i)
        if (std::string(argv[i]) == "--decompile") { split = i; break; }
    for (int i = 1; i < split; ++i) {
        std::cout << argv[i] << std::endl;
        check("the file is there", static_cast<bool>(std::ifstream(argv[i])));
        try {
            auto fuzzed = ghidra::createLoader();
            if (!fuzzed->load(argv[i])) continue;
            ghidra::GenericAddressSpace space("ram", 64, ghidra::AddressSpace::TYPE_RAM, 1);
            ghidra::ProgramDB program("fuzzed", nullptr, nullptr);
            auto* spaces = dynamic_cast<ghidra::ProgramAddressFactory*>(program.getAddressFactory());
            spaces->addAddressSpace(&space);
            spaces->setDefaultSpace(&space);
            fuzzed->populateProgram(&program);
        } catch (const std::exception& e) {
            std::cout << "  " << e.what() << std::endl;
        }
    }
    for (int i = split + 1; i + 1 < argc; i += 2) {
        std::cout << argv[i] << " @ " << argv[i + 1] << std::endl;
        try {
            auto fuzzed = ghidra::createLoader();
            if (!fuzzed->load(argv[i])) { check("loaded", false); continue; }
            ghidra::GenericAddressSpace space("ram", 64, ghidra::AddressSpace::TYPE_RAM, 1);
            ghidra::ProgramDB program("fuzzed", nullptr, nullptr);
            auto* spaces = dynamic_cast<ghidra::ProgramAddressFactory*>(program.getAddressFactory());
            spaces->addAddressSpace(&space);
            spaces->setDefaultSpace(&space);
            fuzzed->populateProgram(&program);
            ghidra::StubTaskMonitor monitor;
            ghidra::AutoAnalysisManager analysis(&program);
            analysis.initializeDefaultAnalyzers();
            analysis.startAnalysis(&monitor);
            analysis.waitForAnalysis(0, &monitor);
            ghidra::DecompInterface decompiler;
            decompiler.openProgram(&program);
            const ghidra::Address entry(&space, static_cast<int64_t>(std::stoull(argv[i + 1], nullptr, 16)));
            check("decompiled", decompiler.decompileFunction(entry, &monitor).decompiled);
        } catch (const std::exception& e) {
            std::cout << "  " << e.what() << std::endl;
        }
    }
    return failures != 0;
}
