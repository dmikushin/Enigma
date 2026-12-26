// A .sla file with a valid checksum and wrong contents must not crash the driver.
//
//     enigma_test_damaged_sla DRIVER ELF ADDRESS SLEIGH_DIR WORK_DIRECTORY
//
// Changes the decompressed contents of x86-64.sla in 60 ways (seeded, so always the same), compresses them
// again and runs the driver with each file: it has to print the function or exit 1. Then loads every .sla file
// of SLEIGH_DIR, because the checks of the decoder must not refuse a good one.
#include <globalcontext.hh>
#include <sleigh.hh>

#include <sys/wait.h>
#include <zlib.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <sstream>
#include <string>

namespace dec = ghidra_decompiler;
namespace fs = std::filesystem;

static int failures = 0;

static std::string contents(const fs::path& path) {
    std::ostringstream text;
    text << std::ifstream(path, std::ios::binary).rdbuf();
    return text.str();
}

static void check(const std::string& name, bool ok, const std::string& detail) {
    if (!ok) std::cout << "[FAIL] " << name << ": " << detail << "\n";
    failures += !ok;
}

// The kinds of damage: any byte; a digit of a number, whose marker bit stays; a stretch copied elsewhere; one lost.
static std::string damage(std::string text, unsigned seed) {
    std::mt19937_64 next(seed); // its sequence is the same everywhere, unlike that of the distributions
    for (uint64_t changes = 1 + next() % 3; changes > 0; --changes) {
        size_t at = next() % (text.size() - 128);
        const size_t length = 1 + next() % 40;
        switch (seed % 4) {
        case 0: text[at] = static_cast<char>(next()); break;
        case 1:
            while (at + 1 < text.size() && !(text[at] & 0x80)) ++at;
            text[at] = static_cast<char>(0x80 | next() % 128);
            break;
        case 2: text.replace(next() % (text.size() - 128), length, text.substr(at, length)); break;
        default: text.erase(at, length);
        }
    }
    return text;
}

static void runDriver(const std::string& driver, const std::string& elf, const std::string& address,
                      const fs::path& specs, const fs::path& work) {
    fs::remove_all(work);
    fs::create_directories(work / "x86");
    for (const auto& file : fs::directory_iterator(specs / "x86"))
        if (file.path().extension() != ".sinc") fs::copy(file.path(), work / "x86");
    const fs::path sla = work / "x86" / "x86-64.sla";
    const std::string packed = contents(sla), header = packed.substr(0, 4);

    std::string text(size_t(1) << 26, '\0');
    uLongf size = text.size();
    if (uncompress(reinterpret_cast<Bytef*>(&text[0]), &size, reinterpret_cast<const Bytef*>(packed.data()) + 4,
                   packed.size() - 4) != Z_OK) {
        check("x86-64.sla", false, "cannot be decompressed");
        return;
    }
    text.resize(size);
    int printed = 0, refused = 0;
    for (unsigned seed = 0; seed <= 60; ++seed) {
        const std::string changed = seed ? damage(text, seed) : text; // 0: only compressed again
        uLongf length = compressBound(changed.size());
        std::string out(length, '\0');
        compress2(reinterpret_cast<Bytef*>(&out[0]), &length, reinterpret_cast<const Bytef*>(changed.data()),
                  changed.size(), 1);
        std::ofstream(sla, std::ios::binary) << header << out.substr(0, length);
        const std::string log = (work / "driver.err").string();
        const int status = std::system(("ENIGMA_SLEIGH_DIR=\"" + work.string() + "\" \"" + driver + "\" \"" + elf + "\" " +
                                        address + " > \"" + (work / "driver.out").string() + "\" 2> \"" + log + "\"").c_str());
        const int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        printed += code == 0;
        refused += code == 1;
        check("damage " + std::to_string(seed), code == 0 || (seed && code == 1), "status " + std::to_string(code));
    }
    std::cout << "driver: " << printed << " printed the function, " << refused << " refused the file\n";
}

static void loadAll(const fs::path& specs) {
    dec::AttributeId::initialize();
    dec::ElementId::initialize();
    int count = 0;
    for (const auto& file : fs::recursive_directory_iterator(specs)) {
        if (file.path().extension() != ".sla") continue;
        ++count;
        std::string error;
        try {
            dec::ContextInternal context;
            dec::Sleigh sleigh(nullptr, &context);
            dec::DocumentStorage store;
            std::istringstream tag("<sleigh>" + file.path().string() + "</sleigh>");
            store.registerTag(store.parseDocument(tag)->getRoot());
            sleigh.initialize(store);
        } catch (const dec::LowlevelError& e) {
            error = e.explain;
        } catch (const dec::DecoderError& e) {
            error = e.explain;
        }
        check(file.path().filename().string(), error.empty(), error);
    }
    std::cout << count << " .sla files loaded\n";
    check("specifications", count > 0, "none found");
}

int main(int argc, char** argv) {
    if (argc != 6) return 2;
    runDriver(argv[1], argv[2], argv[3], argv[4], argv[5]);
    loadAll(argv[4]);
    return failures != 0;
}
