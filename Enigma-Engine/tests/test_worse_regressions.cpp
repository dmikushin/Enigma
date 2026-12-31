// The three functions whose Enigma text was worse than Ghidra's in the semantic validation
// of 300 one-function ELFs (SEMANTICS.md). Each check asserts the property the machine code
// supports, not the spelling of the whole function:
//
//   vcs1fe-4c8c870  __assert_fail's function-name argument is the pointer data_1e289e0; the
//                   one-function ELF holds only the first 16 bytes of its string and no NUL,
//                   so Enigma must not print them as a string literal.
//   vcsnew-566c9a0  The tail jump at 0x566d215 to 0x680b760 is a jump to another function.
//                   Enigma must create that function and not decode the ud2 there as
//                   invalidInstructionException followed by an invented indirect call.
//   vcsnew-6c36c30  _setjmp receives the TLS buffer [0x7b87380] + fs:0 + 0x4468. The C library
//                   prototype's __env parameter is an array in C, hence a pointer in the ABI;
//                   Enigma must keep the TLS computation and not pass a stack buffer.
#include "ghidra/Address.h"
#include "ghidra/AddressSet.h"
#include "ghidra/AddressSpace.h"
#include "ghidra/AutoAnalysisManager.h"
#include "ghidra/BinaryLoader.h"
#include "ghidra/DecompInterface.h"
#include "ghidra/Function.h"
#include "ghidra/FunctionDiscoveryAnalyzer.h"
#include "ghidra/FunctionManager.h"
#include "ghidra/ProgramAddressFactory.h"
#include "ghidra/ProgramDB.h"
#include "ghidra/TaskMonitor.h"

#include <cstdint>
#include <iostream>
#include <set>
#include <string>

namespace {

int failures = 0;

void check(const std::string& name, bool ok, const std::string& detail) {
    std::cout << (ok ? "[PASS] " : "[FAIL] ") << name << "\n";
    if (!ok) std::cout << detail << "\n";
    failures += !ok;
}

std::string decompile(const std::string& path, uint64_t address,
                      const std::set<uint64_t>& members) {
    auto loader = ghidra::createLoader();
    if (!loader || !loader->load(path)) return "the loader cannot read " + path;

    ghidra::GenericAddressSpace ram("ram", 64, ghidra::AddressSpace::TYPE_RAM, 1);
    ghidra::ProgramDB program(path, nullptr, nullptr);
    auto* spaces = dynamic_cast<ghidra::ProgramAddressFactory*>(program.getAddressFactory());
    if (!spaces) return "the program has no address factory";
    spaces->addAddressSpace(&ram);
    spaces->setDefaultSpace(&ram);
    if (!loader->populateProgram(&program)) return "the loader cannot build a program";

    ghidra::Address entry(&ram, static_cast<int64_t>(address));
    ghidra::FunctionManager* functions = program.getFunctionManager();
    ghidra::FunctionDiscoveryOptions options;
    options.includeExternalInFunctionManager = true;
    ghidra::FunctionDiscoveryAnalyzer discovery(options);
    discovery.analyzeLoader(*loader);
    discovery.applyTo(*functions, &ram);
    if (!functions->getFunctionAt(entry))
        functions->createFunction(ghidra::FunctionDiscoveryAnalyzer::defaultFunctionName(address),
                                  entry, ghidra::AddressSet(entry, entry),
                                  ghidra::SourceType::USER_DEFINED);

    ghidra::StubTaskMonitor monitor;
    ghidra::AutoAnalysisManager analysis(&program);
    analysis.initializeDefaultAnalyzers();
    analysis.startAnalysis(&monitor);
    analysis.waitForAnalysis(0, &monitor);

    ghidra::DecompInterface decompiler;
    decompiler.setMemberFunctions(members);
    if (!decompiler.openProgram(&program)) return "the decompiler cannot open the program";
    const auto result = decompiler.decompileFunction(entry, &monitor);
    return result.decompiled ? result.cCode : monitor.getMessage();
}

bool has(const std::string& text, const std::string& part) {
    return text.find(part) != std::string::npos;
}

} // namespace

int main() {
    const std::string corpus = ENIGMA_CORPUS_DIR "/worse/";

    // 1. The truncated shell section must not become a string literal argument.
    {
        const std::string text = decompile(corpus + "vcs1fe-4c8c870.elf", 0x4c8c870,
                                           {0x4c7ccf0, 0x50ae710});
        check("vcs1fe-4c8c870: __assert_fail keeps the pointer, not the 16-byte literal",
              !has(text, "\"snps_boost_1_79_\"") && has(text, "data_1e289e0"), text);
    }

    // 2. The tail jump to the cold block is a call to a function, with no invented indirect call.
    {
        const std::string text = decompile(corpus + "vcsnew-566c9a0.elf", 0x566c9a0,
                                           {0x56aab00, 0x56aab90, 0x7191620, 0x71919b0,
                                            0x7192120, 0x7192c30});
        check("vcsnew-566c9a0: the tail jump calls 0x680b760, no invalidInstructionException",
              !has(text, "invalidInstructionException") && !has(text, "(*pcVar2)()") &&
                  has(text, "680b760"), text);
    }

    // 3. _setjmp gets the TLS-derived buffer, not a synthesized stack array.
    {
        const std::string text = decompile(corpus + "vcsnew-6c36c30.elf", 0x6c36c30, {});
        check("vcsnew-6c36c30: _setjmp keeps the TLS computation (fs:0 + 0x4468)",
              !has(text, "__env") && has(text, "data_7b87380") && has(text, "0x4468") &&
                  has(text, "in_FS_OFFSET"), text);
    }

    return failures != 0;
}
