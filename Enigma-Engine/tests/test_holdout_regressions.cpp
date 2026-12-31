// The three functions whose Enigma text was worse than Ghidra's in the 500-function holdout
// (HOLDOUT-WORSE.md). Each check asserts the property the machine code supports, not the
// spelling of the whole function:
//
//   vcs1-52abc30   The indirect call through the vtable slot at +0x10 (0x52abce4) runs with
//                  rdi=self, rsi=a1 and rdx=a2, all unchanged since entry. Enigma must pass
//                  the three arguments; the callee makeVcsTypeFromNodeTypeSign's demangled
//                  signature (enum NodeType by value) must not make them look consumed.
//   vcs1-cda77e0   DWARF declares DW_TAG_unspecified_parameters (C: cci_set_opt_range(a, b, ...)).
//                  Enigma must keep the variadic signature and the xmm/r-spill save area.
//   vcs1fe-7243f40 DWARF and the mangled name are variadic; the registers rcx/r8/r9 and
//                  xmm0-7 are spilled into the va_list save area and vsnprintf consumes them.
//                  Enigma must keep the variadic signature and those stores.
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
    const std::string corpus = ENIGMA_CORPUS_DIR "/holdout/";

    // 1. The indirect call through vtable+0x10 passes self, a1 and a2.
    {
        const std::string text = decompile(corpus + "vcs1-52abc30.elf", 0x52abc30,
                                           {0x569f120});
        const std::string bare = ")(*(long *)self + 0x10))()";
        const std::string called = ")(*(long *)self + 0x10))(self,";
        check("vcs1-52abc30: the vtable+0x10 call passes self, a1 and a2",
              !has(text, bare) && has(text, called) && has(text, "CONCAT71("), text);
    }

    // 2. The C function declared variadic with DW_TAG_unspecified_parameters keeps its "..."
    //    and the saved xmm register.
    {
        const std::string text = decompile(corpus + "vcs1-cda77e0.elf", 0xcda77e0, {});
        check("vcs1-cda77e0: the variadic signature and the xmm save are kept",
              has(text, "cci_option_s *param_2,...)") && has(text, "local_88 = in_XMM1_Qa"), text);
    }

    // 3. The variadic method keeps its "..." and spills rcx/r8/r9 and xmm0-7 into the save area.
    {
        const std::string text = decompile(corpus + "vcs1fe-7243f40.elf", 0x7243f40,
                                           {0x7242da0, 0x7243dd0});
        check("vcs1fe-7243f40: the variadic signature and the va_list save area are kept",
              has(text, "char *param_3,...)") && has(text, "local_b0 = in_RCX") &&
                  has(text, "local_98 = in_XMM0_Qa") && has(text, "local_28 = in_XMM7_Qa"), text);
    }

    return failures != 0;
}
