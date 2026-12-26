// DecompilerView must read the markup DecompInterface produces: every function of
// tests/data/onefunc.elf goes loader -> analysis -> DecompInterface -> DecompilerView
// (offscreen platform), and the view must show the function's C text.
// showDecompiled() silently falls back to its first argument when it cannot read the
// markup, so the test passes a marker there.
#include "DecompilerView.h"

#include <ghidra/BinaryLoader.h>
#include <ghidra/DecompInterface.h>
#include <ghidra/CallSpacing.h>
#include <ghidra/ProgramAddressFactory.h>
#include <ghidra/ProgramDB.h>

#include <QApplication>

#include <iostream>
#include <set>
#include <string>

using namespace ghidra;

static int passed = 0, total = 0;
static void check(const std::string& name, bool ok) {
    ++total;
    passed += ok;
    std::cout << (ok ? "[PASS] " : "[FAIL] ") << name << "\n";
}

// The text without trailing white space at line ends and trailing empty lines.
static std::string normalized(const std::string& text) {
    std::string out;
    for (char c : text + "\n") {
        if (c == '\n')
            while (!out.empty() && out.back() == ' ') out.pop_back();
        out += c;
    }
    while (!out.empty() && out.back() == '\n') out.pop_back();
    return out.substr(std::min(out.find_first_not_of('\n'), out.size()));
}

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);

    GenericAddressSpace ram("ram", 64, AddressSpace::TYPE_RAM, 1);
    ProgramDB program("onefunc", nullptr, nullptr);
    auto* spaces = dynamic_cast<ProgramAddressFactory*>(program.getAddressFactory());
    spaces->addAddressSpace(&ram);
    spaces->setDefaultSpace(&ram);
    auto loader = createLoader();
    DecompInterface decompiler;
    if (!loader->load(std::string(ENIGMA_TEST_DATA_DIR) + "/onefunc.elf") ||
        !loader->populateProgram(&program) || !decompiler.openProgram(&program)) {
        std::cout << "[FAIL] onefunc.elf cannot be opened\n";
        return 1;
    }

    DecompilerView view;
    int functions = 0;
    std::string all;
    size_t addresses = 0;
    for (const auto& function : decompiler.getFunctions()) {
        const auto result = decompiler.decompileFunction(function.entryAddress, nullptr);
        if (!result.decompiled) continue;
        ++functions;
        view.showDecompiled("NOT FROM MARKUP", function.entryAddress.getOffset(),
                            QString::fromStdString(result.markupXml), result.opAddresses);
        std::string shown;
        std::set<uint64_t> lines;
        for (int i = 0; i < view.document()->lineCount(); ++i) {
            shown += view.document()->line(i).text.toStdString() + "\n";
            lines.insert(view.document()->addressForLine(i));
        }
        addresses = std::max(addresses, lines.size());
        const bool same = normalized(removeCallSpace(shown)) == normalized(result.cCode);
        check(function.name + ": the view shows the C text", same);
        if (!same) std::cout << "--- view\n" << shown << "--- C text\n" << result.cCode << "---\n";
        all += shown;
    }
    check("all 12 functions of onefunc.elf were decompiled", functions == 12);
    check("escaped characters are decoded", all.find(" < ") != std::string::npos &&
          all.find('"') != std::string::npos && all.find("&lt;") == std::string::npos);
    check("lines carry the addresses of their instructions", addresses > 1);

    std::cout << passed << "/" << total << " tests passed\n";
    return passed == total ? 0 : 1;
}
