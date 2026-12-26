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

#include <algorithm>
#include <iostream>
#include <map>
#include <string>
#include <utility>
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

// The addresses of the p-code operations on each line of the C text, in the order of
// the text, read from the markup independently of the view. The first one is the
// address of the line (its statement, if one starts there). Comments and labels name
// the address they stand at directly.
static std::vector<std::vector<uint64_t>> lineOperations(const DecompileResults& result) {
    const std::map<uint64_t, uint64_t> operations(result.opAddresses.begin(), result.opAddresses.end());
    std::vector<std::vector<uint64_t>> lines(1);
    QXmlStreamReader xml(QString::fromStdString(result.markupXml));
    while (!xml.atEnd()) {
        if (xml.readNext() != QXmlStreamReader::StartElement) continue;
        if (xml.name() == QLatin1String("break")) lines.emplace_back();
        bool present = false;
        const auto operation = operations.find(xml.attributes().value("opref").toULongLong(&present, 0));
        if (present && operation != operations.end()) lines.back().push_back(operation->second);
        if (xml.name() == QLatin1String("comment") || xml.name() == QLatin1String("label"))
            lines.back().push_back(xml.attributes().value("off").toULongLong(nullptr, 0));
    }
    return lines;
}

// Where a jump to `address` must land, found by looking at every line: the closest
// address not above it wins; for equal addresses the line that has it as its own
// address wins over one that only mentions it, then the first line. The first line
// of the text stands for the entry of the function.
static int lineOf(uint64_t address, uint64_t entry, const std::vector<std::vector<uint64_t>>& lines) {
    uint64_t best = entry;
    int line = 0;
    for (bool own : {true, false})
        for (size_t i = 0; i < lines.size(); ++i)
            for (size_t k = 0; k < (own ? std::min<size_t>(1, lines[i].size()) : lines[i].size()); ++k)
                if (lines[i][k] <= address && lines[i][k] > best) {
                    best = lines[i][k];
                    line = static_cast<int>(i);
                }
    return line;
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
        auto expected = lineOperations(result);
        if (expected.back().empty()) expected.pop_back();
        bool mapped = static_cast<int>(expected.size()) == view.document()->lineCount();
        for (size_t i = 0; mapped && i < expected.size(); ++i) {
            const uint64_t address = view.document()->addressForLine(static_cast<int>(i));
            if (expected[i].empty() || address == expected[i][0]) continue;
            mapped = false;
            std::cout << std::hex << "line \"" << view.document()->line(static_cast<int>(i)).text.toStdString()
                      << "\" is at " << address << ", its operation at " << expected[i][0] << std::dec << "\n";
        }
        check(function.name + ": lines carry the addresses of their operations", mapped);

        int wrongJumps = 0;
        for (const auto& operation : result.opAddresses)
            wrongJumps += view.document()->lineForAddress(operation.second) !=
                          lineOf(operation.second, function.entryAddress.getOffset(), expected);
        check(function.name + ": every operation's address leads to its line", wrongJumps == 0);
        if (wrongJumps)
            std::cout << wrongJumps << " of " << result.opAddresses.size() << " addresses lead elsewhere\n";

        if (function.name == "_ZN4Node4findEPS_jPKc") {
            // Against the disassembly: mov 0x8(%rdi),%rdi; test %rdi,%rdi; cmp %esi,(%rdi); cmp (%rdx),%al
            const std::pair<uint64_t, const char*> jumps[] = {
                {0x405010, "head = head->next;"},
                {0x405014, "if (head == (Node *)0x0) {"},
                {0x405019, "if (head->id == key) {"},
                {0x405021, "if (head->name[0] == *text) {"}};
            for (const auto& jump : jumps) {
                const int line = view.document()->lineForAddress(jump.first);
                check(std::string("Node::find: jump to ") + jump.second,
                      view.document()->line(line).text.trimmed().toStdString() == jump.second);
            }
        }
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
