// The C text of DecompInterface must be spelled and laid out as Ghidra's: two-space indent,
// type names of the compiler spec's data organization, Ghidra's variable names, and no markup escapes.
#include "ghidra/Address.h"
#include "ghidra/AddressSpace.h"
#include "ghidra/BinaryLoader.h"
#include "ghidra/CallSpacing.h"
#include "ghidra/DecompInterface.h"
#include "ghidra/ProgramAddressFactory.h"
#include "ghidra/ProgramDB.h"

#include <iostream>
#include <string>

static int failures = 0;

static void check(const std::string& name, bool ok) {
    std::cout << (ok ? "[PASS] " : "[FAIL] ") << name << "\n";
    failures += !ok;
}

int main() {
    check("call space removed", ghidra::removeCallSpace("x = f (a,g (b));") == "x = f(a,g(b));");
    check("keyword space kept", ghidra::removeCallSpace("if (a) return (b);") == "if (a) return (b);");
    check("literals and comments kept",
          ghidra::removeCallSpace("f (\"a (b\\\" (c\"); /* d (e) */") == "f(\"a (b\\\" (c\"); /* d (e) */");

    auto loader = ghidra::createLoader();
    if (!loader || !loader->load(ENIGMA_SOURCE_DIR "/tests/corpus/x64_dyn.elf")) {
        std::cout << "[FAIL] x64_dyn.elf loads\n";
        return 1;
    }
    ghidra::GenericAddressSpace ram("ram", 64, ghidra::AddressSpace::TYPE_RAM, 1);
    ghidra::ProgramDB program("x64_dyn", nullptr, nullptr);
    auto* factory = dynamic_cast<ghidra::ProgramAddressFactory*>(program.getAddressFactory());
    factory->addAddressSpace(&ram);
    factory->setDefaultSpace(&ram);
    check("program populated", loader->populateProgram(&program));

    uint64_t fib = 0;
    for (const auto& symbol : loader->getSymbols())
        if (symbol.name == "fib" && symbol.isFunction && symbol.address != 0) fib = symbol.address;
    ghidra::DecompInterface decompiler;
    check("decompiler opened", decompiler.openProgram(&program));
    const ghidra::Address entry(&ram, static_cast<int64_t>(fib));
    const ghidra::DecompileResults results = decompiler.decompileFunction(entry, nullptr);
    const std::string& text = results.cCode;
    std::cout << text << "\n";
    auto has = [&text](const char* part) { return text.find(part) != std::string::npos; };
    check("comparison is not escaped", has(" < ") && !has("&lt;"));
    check("variables have Ghidra's names", has("iVar1") && !has("v_1"));
    check("int is spelled int", has("\n  int iVar1;") && !has("int32_t"));
    check("function brace on its own line, body indented by two", has(")\n\n{\n  int"));

    // The GUI and the driver parse markupXml as XML; the decompiler's default encoding is binary.
    auto isXml = [](const std::string& markup) {
        const size_t first = markup.find_first_not_of(" \n"), last = markup.find_last_not_of(" \n");
        const std::string open = "<function", close = "</function>";
        return first != std::string::npos && markup.compare(first, open.size(), open) == 0 &&
               last + 1 >= close.size() && markup.compare(last + 1 - close.size(), close.size(), close) == 0;
    };
    check("markup is XML", isXml(results.markupXml));
    check("markup is XML when a function is decompiled again",
          isXml(decompiler.decompileFunction(entry, nullptr).markupXml));
    return failures != 0;
}
