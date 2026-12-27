// Print the decompiled C of one function of an ELF file.
//
//     enigma-decompile-one ELF ADDRESS [MEMBERS]
//
// ADDRESS is hexadecimal, in the address space Enigma loads the file at (for a
// file linked at fixed addresses: the address nm prints). A function is created
// at ADDRESS if the analysis did not find one. Standard output receives the C
// text and nothing else; the engine's messages go to standard error.
//
// MEMBERS is the file DecompileOne.java reads: one hexadecimal address per line, of the
// functions that take `this`, which a mangled name does not tell. Lines that are not an
// address are an error; addresses without a function are ignored.
//
// The analyzers run over the whole file, so the cost follows the size of the
// file: give the driver a small ELF that holds the function and what it refers to.
//
// Exit status: 0 the function was printed, 1 it was not, 2 wrong usage.

#include <ghidra/AddressSet.h>
#include <ghidra/AddressSpace.h>
#include <ghidra/AutoAnalysisManager.h>
#include <ghidra/BinaryLoader.h>
#include <ghidra/DecompInterface.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionDiscoveryAnalyzer.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/Memory.h>
#include <ghidra/MemoryBlock.h>
#include <ghidra/ProgramAddressFactory.h>
#include <ghidra/ProgramDB.h>
#include <ghidra/TaskMonitor.h>

#include <error.hh>
#include <marshal.hh>

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>

namespace {

// An installed driver finds the processor specifications relative to itself, so
// the installation can be moved. ENIGMA_SLEIGH_DIR in the environment wins; in
// the build tree the engine falls back to the path compiled into it.
void useInstalledSpecifications() {
#ifdef __linux__
    std::error_code ec;
    const auto self = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (ec) return;
    const auto specs = self.parent_path() / ENIGMA_DRIVER_SPECS_FROM_BIN;
    if (std::filesystem::is_directory(specs, ec))
        setenv("ENIGMA_SLEIGH_DIR", specs.lexically_normal().c_str(), 0);
#endif
}

// Refuse an ELF file whose headers describe more than the file holds. The
// loader allocates whatever a section or segment header asks for, so a damaged
// size field would otherwise turn into an allocation of that size.
void checkElfSizes(const std::string& path) {
    constexpr uint64_t maximumMemoryImage = uint64_t(1) << 30;
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) throw std::runtime_error("cannot open " + path);
    const auto fileSize = static_cast<uint64_t>(file.tellg());
    const auto damaged = [&](const std::string& what) {
        return std::runtime_error(path + " is a damaged ELF file: " + what);
    };
    const auto read = [&](uint64_t offset, uint64_t size) {
        if (offset > fileSize || size > fileSize - offset) throw damaged("its headers lie outside the file");
        std::string bytes(size, '\0');
        if (!file.seekg(static_cast<std::streamoff>(offset)).read(&bytes[0], static_cast<std::streamsize>(size)))
            throw std::runtime_error("cannot read " + path);
        return bytes;
    };
    if (fileSize < 52 || read(0, 4) != "\177ELF") throw std::runtime_error(path + " is not an ELF file");
    const std::string ident = read(0, 16);
    const bool wide = ident[4] == 2, bigEndian = ident[5] == 2;
    const std::string header = read(0, wide ? 64 : 52);
    const auto number = [&](const std::string& bytes, size_t at, size_t width) {
        uint64_t value = 0;
        for (size_t i = 0; i < width; ++i)
            value = value << 8 | static_cast<unsigned char>(bytes[bigEndian ? at + i : at + width - 1 - i]);
        return value;
    };
    // The field at `at64` (8 bytes) of a 64-bit structure, at `at32` (4 bytes) of a 32-bit one.
    const auto word = [&](const std::string& bytes, size_t at64, size_t at32) {
        return wide ? number(bytes, at64, 8) : number(bytes, at32, 4);
    };

    uint64_t memoryImage = 0;
    const auto check = [&](const char* kind, uint64_t index, uint64_t offset, uint64_t inFile,
                           uint64_t address, uint64_t inMemory) {
        const std::string name = kind + (" " + std::to_string(index));
        if (inFile && (offset > fileSize || inFile > fileSize - offset))
            throw damaged(name + " extends past the end of the file");
        if (address + inMemory < address) throw damaged(name + " wraps around the address space");
        if (inMemory > maximumMemoryImage - memoryImage)
            throw std::runtime_error(path + ": " + name + " brings the memory image above 1 GiB");
        memoryImage += inMemory;
    };
    const auto table = [&](uint64_t offset, uint64_t entry, uint64_t count, uint64_t expected) {
        if (count && entry != expected) throw damaged("a header table has entries of the wrong size");
        return count ? read(offset, entry * count) : std::string();
    };

    const uint64_t segment = wide ? 56 : 32, segments = number(header, wide ? 56 : 44, 2);
    const std::string programHeaders =
        table(word(header, 32, 28), number(header, wide ? 54 : 42, 2), segments, segment);
    for (uint64_t i = 0; i < segments; ++i) {
        const std::string h = programHeaders.substr(i * segment, segment);
        if (number(h, 0, 4) == 1) // PT_LOAD
            check("segment", i, word(h, 8, 4), word(h, 32, 16), word(h, 16, 8), word(h, 40, 20));
    }
    memoryImage = 0; // sections describe the same memory again
    const uint64_t section = wide ? 64 : 40, sections = number(header, wide ? 60 : 48, 2);
    const std::string sectionHeaders =
        table(word(header, 40, 32), number(header, wide ? 58 : 46, 2), sections, section);
    for (uint64_t i = 1; i < sections; ++i) {
        const std::string h = sectionHeaders.substr(i * section, section);
        const uint64_t size = word(h, 32, 20);
        const bool noBits = number(h, 4, 4) == 8, allocated = word(h, 8, 8) & 2;
        check("section", i, word(h, 24, 16), noBits ? 0 : size, word(h, 16, 12), allocated ? size : 0);
    }
}

std::string unescape(std::string text) {
    static const struct { const char* entity; const char* character; } entities[] = {
        {"&lt;", "<"}, {"&gt;", ">"}, {"&quot;", "\""}, {"&apos;", "'"}, {"&amp;", "&"}};
    for (const auto& e : entities)
        for (size_t at = 0; (at = text.find(e.entity, at)) != std::string::npos; ++at)
            text.replace(at, std::strlen(e.entity), e.character);
    return text;
}

// The C text of the decompiler's markup, laid out as Ghidra's PrettyPrinter does.
// DecompileResults::cCode does not serve: it keeps the XML's own line breaks and
// drops those of the C text, which are <break indent="N"/> elements. The text is
// the content of the leaf elements; white space between elements is formatting.
std::string plainText(const std::string& markup) {
    static const std::string lineBreak = "<break indent=\"";
    std::string text;
    bool started = false;
    size_t at = 0;
    while ((at = markup.find('<', at)) != std::string::npos) {
        const size_t end = markup.find('>', at);
        if (end == std::string::npos) throw std::runtime_error("the decompiler's markup is cut off");
        if (markup.compare(at, lineBreak.size(), lineBreak) == 0) {
            // A break that starts the document only sets the indent of the first line.
            if (started) text += '\n';
            started = true;
            text.append(std::strtoul(markup.c_str() + at + lineBreak.size(), nullptr, 0), ' ');
        } else if (markup[at + 1] != '/' && markup[end - 1] != '/') {
            const size_t next = markup.find('<', end);
            if (next != std::string::npos && markup.compare(next, 2, "</") == 0) {
                text += unescape(markup.substr(end + 1, next - end - 1));
                started = true;
            }
        }
        at = end + 1;
    }
    return text + '\n';
}

bool parseAddress(const std::string& text, uint64_t& address) {
    char* end = nullptr;
    errno = 0;
    address = std::strtoull(text.c_str(), &end, 16);
    return end != text.c_str() && !*end && !errno && text[0] != '-';
}

std::set<uint64_t> readMembers(const std::string& path) {
    std::ifstream file(path);
    std::set<uint64_t> members;
    uint64_t address = 0;
    for (std::string line; std::getline(file, line); members.insert(address))
        if (!parseAddress(line, address))
            throw std::runtime_error(path + ": \"" + line + "\" is not a hexadecimal address");
    if (!file.eof()) throw std::runtime_error("cannot read " + path);
    return members;
}

std::string decompileOne(const std::string& path, uint64_t offset, const std::set<uint64_t>& members) {
    checkElfSizes(path);
    auto loader = ghidra::createLoader();
    if (!loader || !loader->load(path))
        throw std::runtime_error("the loader cannot read " + path);

    // The program refers to the space without owning it: declared first, destroyed last.
    ghidra::GenericAddressSpace ram("ram", 64, ghidra::AddressSpace::TYPE_RAM, 1);
    ghidra::ProgramDB program(path, nullptr, nullptr);
    auto* spaces = dynamic_cast<ghidra::ProgramAddressFactory*>(program.getAddressFactory());
    if (!spaces) throw std::runtime_error("the program has no address factory");
    spaces->addAddressSpace(&ram);
    spaces->setDefaultSpace(&ram);
    if (!loader->populateProgram(&program))
        throw std::runtime_error("the loader cannot build a program from " + path);

    const ghidra::Address entry(&ram, static_cast<int64_t>(offset));
    const auto* block = program.getMemory()->getBlock(entry);
    if (!block || !block->isExecute())
        throw std::runtime_error("the address is not in executable memory of " + path);

    // Named functions first, so that the analyzers extend them instead of inventing names.
    auto* functions = program.getFunctionManager();
    ghidra::FunctionDiscoveryOptions options;
    options.includeExternalInFunctionManager = true;
    ghidra::FunctionDiscoveryAnalyzer discovery(options);
    discovery.analyzeLoader(*loader);
    discovery.applyTo(*functions, &ram);
    if (!functions->getFunctionAt(entry))
        functions->createFunction(ghidra::FunctionDiscoveryAnalyzer::defaultFunctionName(offset), entry,
                                  ghidra::AddressSet(entry, entry), ghidra::SourceType::USER_DEFINED);

    ghidra::StubTaskMonitor monitor;
    ghidra::AutoAnalysisManager analysis(&program);
    analysis.initializeDefaultAnalyzers();
    analysis.startAnalysis(&monitor);
    analysis.waitForAnalysis(0, &monitor);

    ghidra::DecompInterface decompiler;
    decompiler.setMemberFunctions(members);
    if (!decompiler.openProgram(&program))
        throw std::runtime_error("the decompiler cannot open the program");
    monitor.setMessage("");
    const auto result = decompiler.decompileFunction(entry, &monitor);
    if (!result.decompiled)
        throw std::runtime_error("the decompiler produced no code: " + monitor.getMessage());
    return plainText(result.markupXml);
}

} // namespace

int main(int argc, char** argv) {
    uint64_t offset = 0;
    if ((argc != 3 && argc != 4) || !parseAddress(argv[2], offset)) {
        std::cerr << "usage: enigma-decompile-one ELF ADDRESS(hex) [MEMBERS]\n";
        return 2;
    }
    // Several analyzers report on std::cout; only the C text may appear there.
    std::streambuf* const output = std::cout.rdbuf(std::cerr.rdbuf());
    int status = 1;
    const auto fail = [&](const std::string& reason) {
        std::cerr << "enigma-decompile-one: " << argv[1] << " at " << argv[2] << ": " << reason << "\n";
    };
    try {
        useInstalledSpecifications();
        const std::string text = decompileOne(argv[1], offset, argc == 4 ? readMembers(argv[3]) : std::set<uint64_t>());
        std::cout.rdbuf(output);
        std::cout << text << std::flush;
        status = std::cout ? 0 : 1;
        if (status) std::cerr << "enigma-decompile-one: cannot write to standard output\n";
    } catch (const std::exception& e) {
        fail(e.what());
    } catch (const ghidra_decompiler::LowlevelError& e) { // the decompiler's errors are not std::exceptions
        fail("decompiler error: " + e.explain);
    } catch (const ghidra_decompiler::DecoderError& e) {
        fail("the decompiler cannot read its specification files: " + e.explain);
    } catch (...) {
        fail("unknown exception");
    }
    std::cout.rdbuf(output);
    return status;
}
