// Two analyzers read memory they had freed. This test overwrites what operator delete and Capstone
// free, so that such a read gives a wrong result in every run.
#include "ghidra/Address.h"
#include "ghidra/AddressSet.h"
#include "ghidra/AddressSpace.h"
#include "ghidra/ApplyDataArchiveAnalyzer.h"
#include "ghidra/FNV1a64.h"
#include "ghidra/BinaryLoader.h"
#include "ghidra/Function.h"
#include "ghidra/FunctionFingerprint.h"
#include "ghidra/FunctionManager.h"
#include "ghidra/Memory.h"
#include "ghidra/MessageLog.h"
#include "ghidra/ProgramAddressFactory.h"
#include "ghidra/ProgramDB.h"
#include "ghidra/TaskMonitor.h"

#include <capstone/capstone.h>
#include <malloc.h>

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <sstream>

static void overwriteAndFree(void* p) {
    // volatile: the compiler drops a memset() of memory that is freed next
    for (size_t i = 0, n = p ? malloc_usable_size(p) : 0; i < n; ++i) static_cast<volatile char*>(p)[i] = 0x55;
    std::free(p);
}
void operator delete(void* p) noexcept { overwriteAndFree(p); }
void operator delete(void* p, std::size_t) noexcept { overwriteAndFree(p); }

static int failures = 0;

static void check(const char* name, bool ok) {
    std::cout << (ok ? "[PASS] " : "[FAIL] ") << name << std::endl;
    failures += !ok;
}

int main(int argc, char** argv) {
    if (argc < 2) return 2; // tests/data/onefunc.elf
    cs_opt_mem allocator{std::malloc, std::calloc, std::realloc, overwriteAndFree, std::vsnprintf};
    if (cs_option(0, CS_OPT_MEM, reinterpret_cast<size_t>(&allocator)) != CS_ERR_OK) return 2;
    auto loader = ghidra::createLoader();
    if (!loader->load(argv[1])) return 2;
    ghidra::GenericAddressSpace ram("ram", 64, ghidra::AddressSpace::TYPE_RAM, 1);
    ghidra::ProgramDB program("test", nullptr, nullptr);
    auto* spaces = dynamic_cast<ghidra::ProgramAddressFactory*>(program.getAddressFactory());
    spaces->addAddressSpace(&ram);
    spaces->setDefaultSpace(&ram);
    if (!loader->populateProgram(&program)) return 2;

    // mov eax,0x2a; ret. The call hash covers up to four bytes of each instruction.
    const ghidra::Address code(&ram, 0x10000000);
    const uint8_t bytes[] = {0xb8, 0x2a, 0, 0, 0, 0xc3}, prefixes[] = {0xb8, 0x2a, 0, 0, 0xc3};
    dynamic_cast<ghidra::DefaultMemory*>(program.getMemory())->createInitializedBlock("code", code, sizeof(bytes), uint8_t(0), false);
    program.getMemory()->setBytes(code, bytes, sizeof(bytes));
    auto* function = program.getFunctionManager()->createFunction(
        "answer", code, ghidra::AddressSet(code, code.add(sizeof(bytes) - 1)), ghidra::SourceType::USER_DEFINED);
    check("FunctionFingerprinter hashes the bytes of the instructions",
          ghidra::FunctionFingerprinter().compute(function, &program).v2.callHash ==
              ghidra::FNV1a64::hash(prefixes, sizeof(prefixes)));

    ghidra::StubTaskMonitor monitor;
    ghidra::MessageLog log;
    std::ostringstream messages;
    std::streambuf* const errors = std::cerr.rdbuf(messages.rdbuf());
    ghidra::ApplyDataArchiveAnalyzer().added(&program, ghidra::AddressSet(code, code), &monitor, log);
    std::cerr.rdbuf(errors);
    check("ApplyDataArchiveAnalyzer reads the pointer size of x86:LE:64",
          messages.str().find("pointer size=8") != std::string::npos);
    return failures != 0;
}
