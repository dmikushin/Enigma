#include "libdecomp.hh"
#include "xml_arch.hh"

#include <iostream>
#include <string>

using namespace ghidra_decompiler;

namespace {
constexpr uint8 normalId = 0xdfb7e45fb81c196bULL;
constexpr uint8 largeId = 0xffffffffffffffffULL;

struct State {
    DocumentStorage store;
    XmlArchitecture arch;
    std::string error;

    explicit State(const std::string &path) : arch(path, "", &std::cerr) {}

    int decode(const std::string &path) {
        try {
            store.registerTag(store.openDocument(path)->getRoot());
            arch.restoreXml(store);
            return 0;
        } catch (const LowlevelError &e) {
            error = e.explain;
            return 2;
        } catch (const DecoderError &e) {
            error = "DecoderError: " + e.explain;
            return 2;
        }
    }
};

std::string pathFor(const std::string &dir, const std::string &test) {
    return dir + "/typeref_" + test + ".xml";
}

bool accepts(const std::string &dir, const std::string &fixture, uint8 expectedId) {
    const auto path = pathFor(dir, fixture);
    State state(path);
    const int rc = state.decode(path);
    std::cout << fixture << ": decode rc=" << rc << ' ' << state.error << '\n';
    if (rc != 0)
        return false;

    const auto *marker = state.arch.types->findByName("_IO_marker");
    const auto *file = state.arch.types->findByName("_IO_FILE");
    if (!marker || !file || marker->getSize() != 8 || file->getSize() != 16 ||
        file->getId() != expectedId || marker->isIncomplete() || file->isIncomplete() ||
        marker->numDepend() != 1 || file->numDepend() != 1 ||
        marker->getDepend(0)->getMetatype() != TYPE_PTR ||
        file->getDepend(0)->getMetatype() != TYPE_PTR ||
        marker->getDepend(0)->getDepend(0) != file || file->getDepend(0)->getDepend(0) != marker) {
        std::cerr << fixture << ": XmlArchitecture did not restore the exact recursive type graph\n";
        return false;
    }
    std::cout << fixture << ": recursive graph matches, _IO_FILE id=0x" << std::hex << expectedId << std::dec << '\n';
    return true;
}

bool rejects(const std::string &dir, const std::string &fixture, const std::string &name) {
    const auto path = pathFor(dir, fixture);
    State state(path);
    const int rc = state.decode(path);
    auto *type = state.arch.types ? state.arch.types->findByName(name) : nullptr;
    std::cout << fixture << ": decode rc=" << rc << ' ' << state.error << "; named type "
              << (type ? "present" : "absent") << '\n';
    if (rc != 2 || state.error != "Unable to resolve type: " + name || type != nullptr) {
        std::cerr << fixture << ": XmlArchitecture must reject the unresolved type before inserting it\n";
        return false;
    }
    return true;
}
} // namespace

int main(int argc, char **argv) {
    if (argc != 4) {
        std::cerr << "test_typeref requires CASE FIXTURE_DIR SLEIGH_DIR\n";
        return 1;
    }
    const std::string test = argv[1], fixtures = argv[2];
    startDecompilerLibrary(nullptr, {argv[3]});
    if (test == "forward")
        return accepts(fixtures, test, normalId) ? 0 : 1;
    if (test == "explicit_id")
        return accepts(fixtures, test, largeId) ? 0 : 1;
    if (test == "split_id" || test == "unfinished" || test == "nonstruct" || test == "after_typegrp") {
        const bool rejected = test == "after_typegrp"
            ? (rejects(fixtures, "late_missing", "Missing") & rejects(fixtures, "missing", "_IO_FILE"))
            : rejects(fixtures, test, "_IO_FILE");
        // Ensure rejection is selective: disabling forward references altogether is not a fix.
        const bool control = test == "split_id"
            ? accepts(fixtures, "explicit_id", largeId)
            : accepts(fixtures, "forward", normalId);
        return rejected && control ? 0 : 1;
    }
    std::cerr << "test_typeref does not recognize case " << test << '\n';
    return 1;
}
