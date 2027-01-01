// The five functions whose Enigma text was worse than Ghidra's in the 500-function holdout
// (HOLDOUT-WORSE.md and HOLDOUT-WORSE2.md), plus a synthetic member-pointer probe. Each check
// asserts the property the machine code or Ghidra model supports, not the spelling of the
// whole function:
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
//   vcs1fe-599dcd0 At the indirect call 0x599e00d through vtable+0xe90 the machine pushes a
//                  7th stack argument 0 (0x599e006). The later call's active rcx trial was
//                  accepted only because the XOR rule ignores a self-XOR; it must not make
//                  this stack argument look like a double use.
//   vcsnew-6175c80 The direct call 0x6175e49 to _M_emplace_hint_unique passes r8=&local_59
//                  (lea rsp+0x27 at 0x6175e31) as its 5th argument. A by-value class template
//                  parameter contains "(*)" inside its template arguments; it is not a
//                  function pointer, so the callee must not get a locked 4-parameter signature.
//   memberptr       A pointer-to-member-function parameter "void (A::*)( )" has its "::*"
//                  inside the parameter's own parentheses; it must keep one parameter of
//                  Ghidra's anonymous function-pointer type, not lose the parameter.
#include "ghidra/Address.h"
#include "ghidra/AddressSet.h"
#include "ghidra/AddressSpace.h"
#include "ghidra/AutoAnalysisManager.h"
#include "ghidra/BinaryLoader.h"
#include "ghidra/DataType.h"
#include "ghidra/DecompInterface.h"
#include "ghidra/Function.h"
#include "ghidra/FunctionDiscoveryAnalyzer.h"
#include "ghidra/FunctionManager.h"
#include "ghidra/ProgramAddressFactory.h"
#include "ghidra/ProgramDB.h"
#include "ghidra/SignatureSource.h"
#include "ghidra/TaskMonitor.h"
#include "ghidra/Variable.h"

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

struct ModelInfo {
    size_t nparams = 0;
    std::string param0;
    std::string source;
};

std::string decompile(const std::string& path, uint64_t address,
                      const std::set<uint64_t>& members, ModelInfo* model = nullptr) {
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

    if (model) {
        const ghidra::Function* function = functions->getFunctionAt(entry);
        if (function) {
            model->nparams = function->getParameters().size();
            if (!function->getParameters().empty() && function->getParameters()[0]->getDataType())
                model->param0 = function->getParameters()[0]->getDataType()->getDisplayName();
            model->source = ghidra::ghidraSourceTypeName(function->getSignatureSource());
        }
    }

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

    // 4. The indirect call vtable+0xe90 at 0x599e00d keeps its 7th stack argument 0.
    {
        const std::string text = decompile(corpus + "vcs1fe-599dcd0.elf", 0x599dcd0,
                                           {0x66a0b40, 0x66a0fd0});
        check("vcs1fe-599dcd0: the vtable+0xe90 call keeps its 7th stack argument",
              has(text, "0xe90))(plVar12,plVar11,lVar13,0,0,0,0)"), text);
    }

    // 5. The _M_emplace_hint_unique call passes the r8 empty-tuple argument &local_59.
    {
        const std::string text = decompile(corpus + "vcsnew-6175c80.elf", 0x6175c80,
                                           {0x753eec0});
        check("vcsnew-6175c80: _M_emplace_hint_unique keeps its r8 argument",
              has(text, "_M_emplace_hint_unique") &&
                  has(text, "&std::piecewise_construct,&local_58,&local_59)"), text);
    }

    // 6. A pointer-to-member-function parameter keeps its one Ghidra-named parameter.
    {
        ModelInfo model;
        const std::string text = decompile(corpus + "memberptr.elf", 0x1000, {}, &model);
        check("memberptr: pointer-to-member-function keeps its Ghidra type and source",
              model.nparams == 1 && model.param0 == "_func_void *" && model.source == "ANALYSIS",
              "nparams=" + std::to_string(model.nparams) + " param0=" + model.param0 +
                  " source=" + model.source + "\n" + text);
    }

    // 7. A loop-edge call must not claim the two outgoing stack arguments popped into registers.
    {
        const std::string text = decompile(corpus + "vcs1-443ea70.elf", 0x443ea70, {});
        const size_t start = text.find("ExCyjQB2Js81FXT(");
        const size_t end = text.find(';', start);
        const std::string call = start != std::string::npos && end != std::string::npos
            ? text.substr(start, end - start) : std::string();
        check("vcs1-443ea70: the direct call keeps its seventh and eighth arguments",
              has(call, " + 0x23),0)"), text);
    }

    return failures != 0;
}
