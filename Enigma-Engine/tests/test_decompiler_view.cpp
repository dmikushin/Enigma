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
#include <QXmlStreamReader>

#include <iostream>
#include <map>
#include <string>
#include <vector>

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

// The address each line of the C text belongs to, read from the markup independently
// of the view: that of the first element on the line whose p-code operation has an
// address (the statement, if one starts there); 0 for a line without any.
static std::vector<uint64_t> lineAddresses(const DecompileResults& result) {
    const std::map<uint64_t, uint64_t> operations(result.opAddresses.begin(), result.opAddresses.end());
    std::vector<uint64_t> lines(1, 0);
    QXmlStreamReader xml(QString::fromStdString(result.markupXml));
    while (!xml.atEnd()) {
        if (xml.readNext() != QXmlStreamReader::StartElement) continue;
        if (xml.name() == QLatin1String("break")) lines.push_back(0);
        bool present = false;
        const auto operation = operations.find(xml.attributes().value("opref").toULongLong(&present, 0));
        if (present && operation != operations.end() && lines.back() == 0) lines.back() = operation->second;
    }
    return lines;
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
    std::map<std::string, uint64_t> greet;
    for (const auto& function : decompiler.getFunctions()) {
        const auto result = decompiler.decompileFunction(function.entryAddress, nullptr);
        if (!result.decompiled) continue;
        ++functions;
        view.showDecompiled("NOT FROM MARKUP", function.entryAddress.getOffset(),
                            QString::fromStdString(result.markupXml), result.opAddresses);
        std::string shown;
        for (int i = 0; i < view.document()->lineCount(); ++i) {
            shown += view.document()->line(i).text.toStdString() + "\n";
            if (function.name == "greet")
                greet[view.document()->line(i).text.trimmed().toStdString()] = view.document()->addressForLine(i);
        }
        const bool same = normalized(removeCallSpace(shown)) == normalized(result.cCode);
        check(function.name + ": the view shows the C text", same);
        if (!same) std::cout << "--- view\n" << shown << "--- C text\n" << result.cCode << "---\n";
        all += shown;

        // The view leaves out the empty line after the last line break.
        auto expected = lineAddresses(result);
        if (expected.back() == 0) expected.pop_back();
        bool mapped = static_cast<int>(expected.size()) == view.document()->lineCount();
        for (size_t i = 0; mapped && i < expected.size(); ++i) {
            const uint64_t address = view.document()->addressForLine(static_cast<int>(i));
            if (expected[i] == 0 || address == expected[i]) continue;
            mapped = false;
            std::cout << std::hex << "line \"" << view.document()->line(static_cast<int>(i)).text.toStdString()
                      << "\" is at " << address << ", its operation at " << expected[i] << std::dec << "\n";
        }
        check(function.name + ": lines carry the addresses of their operations", mapped);
    }
    check("all 12 functions of onefunc.elf were decompiled", functions == 12);
    check("escaped characters are decoded", all.find(" < ") != std::string::npos &&
          all.find('"') != std::string::npos && all.find("&lt;") == std::string::npos);
    // Against the disassembly: greet() calls strlen at 403001 and report at 403010.
    check("greet() has the addresses of its two calls",
          greet["uVar1 = strlen (who);"] == 0x403001 &&
          greet["report (\"hello from greet\",uVar1 & 0xffffffff);"] == 0x403010);

    std::cout << passed << "/" << total << " tests passed\n";
    return passed == total ? 0 : 1;
}
