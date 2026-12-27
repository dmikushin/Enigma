// Loader, analyzers and decompiler of the engine behind the interface of enigma/Decompiler.h.

#include <enigma/Decompiler.h>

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
#include <ghidra/storage/FksRepository.h>

#include <error.hh>
#include <marshal.hh>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <mutex>
#include <string>

#ifdef __linux__
#include <dlfcn.h>
#endif
#ifndef _WIN32
#include <unistd.h>
#endif

namespace enigma {

Error::~Error() = default;

namespace {

// The engine's analyzers have static state, so one mutex guards all calls into it.
std::mutex engineMutex;
std::atomic<long> owner{0}; // the process that uses the engine
std::filesystem::path specificationsInUse; // empty until the engine has read them

// Before the mutex is touched: a thread of the parent may have held it during fork(), and
// then nobody in the child would ever release it.
void refuseForkedChild() {
#ifndef _WIN32
    const long self = getpid();
    long user = 0;
    if (!owner.compare_exchange_strong(user, self) && user != self)
        throw Error(ErrorCode::Failed, "a forked child must exec() before it uses the library; process " +
                                           std::to_string(user) + " has used it before the fork");
#endif
}

Error invalidFile(const std::string& message) { return Error(ErrorCode::InvalidFile, message); }

// Whether a readable .ldefs file in the directory or one level below, where the engine
// looks, defines a language. The engine itself would accept a directory without any for
// the rest of the process.
bool holdsSpecifications(const std::filesystem::path& directory) {
    std::error_code ec;
    const std::filesystem::recursive_directory_iterator end;
    for (std::filesystem::recursive_directory_iterator it(directory, ec); !ec && it != end; it.increment(ec)) {
        if (it.depth() == 1) it.disable_recursion_pending();
        if (it->path().extension() != ".ldefs") continue;
        std::ifstream file(it->path());
        ghidra_decompiler::DocumentStorage storage;
        try {
            const auto* root = storage.parseDocument(file)->getRoot();
            if (root->getName() != "language_definitions") continue;
            for (const auto* child : root->getChildren())
                if (child->getName() == "language") return true;
        } catch (const ghidra_decompiler::DecoderError&) { // the engine skips such a file as well
        }
    }
    return false;
}

std::filesystem::path findSpecifications() {
    if (const char* directory = std::getenv("ENIGMA_SLEIGH_DIR"))
        if (*directory) return directory;
#ifdef __linux__
    // Relative to the library, so that an installation can be moved.
    Dl_info library;
    if (dladdr(&engineMutex, &library) && library.dli_fname) {
        const auto installed = std::filesystem::absolute(library.dli_fname).parent_path() / ENIGMA_API_SPECS_FROM_LIB;
        if (holdsSpecifications(installed)) return installed;
    }
#endif
    return ENIGMA_SLEIGH_DIR;
}

// Refuse an ELF file whose headers describe more than the file holds. The
// loader allocates whatever a section or segment header asks for, so a damaged
// size field would otherwise turn into an allocation of that size.
void checkElfSizes(const std::string& path) {
    constexpr uint64_t maximumMemoryImage = uint64_t(1) << 30;
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) throw invalidFile("cannot open " + path);
    const auto fileSize = static_cast<uint64_t>(file.tellg());
    const auto damaged = [&](const std::string& what) {
        return invalidFile(path + " is a damaged ELF file: " + what);
    };
    const auto read = [&](uint64_t offset, uint64_t size) {
        if (offset > fileSize || size > fileSize - offset) throw damaged("its headers lie outside the file");
        std::string bytes(size, '\0');
        if (!file.seekg(static_cast<std::streamoff>(offset)).read(&bytes[0], static_cast<std::streamsize>(size)))
            throw invalidFile("cannot read " + path);
        return bytes;
    };
    if (fileSize < 52 || read(0, 4) != "\177ELF") throw invalidFile(path + " is not an ELF file");
    const std::string ident = read(0, 16);
    if (ident[4] != 1 && ident[4] != 2) throw damaged("its class is neither 32-bit nor 64-bit");
    if (ident[5] != 1 && ident[5] != 2) throw damaged("its byte order is neither little nor big endian");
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
            throw invalidFile(path + ": " + name + " brings the memory image above 1 GiB");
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
    bool hasMemory = memoryImage != 0;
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
    hasMemory = hasMemory || memoryImage != 0;
    if (!hasMemory) throw damaged("neither a segment nor a section describes memory");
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

// The comments that begin with "WARNING". The markup has a <comment> element for each
// delimiter and each word, and may break the line between any two.
void addWarnings(const std::string& markup, std::vector<Diagnostic>& diagnostics) {
    std::string comment;
    for (size_t at = 0; (at = markup.find("<comment ", at)) != std::string::npos;) {
        const size_t begin = markup.find('>', at), end = markup.find('<', begin);
        if (end == std::string::npos) return;
        at = end;
        std::istringstream words(unescape(markup.substr(begin + 1, end - begin - 1)));
        for (std::string word; words >> word;) {
            if (word == "/*") {
                comment.clear();
            } else if (word != "*/") {
                comment += (comment.empty() ? "" : " ") + word;
            } else if (comment.compare(0, 7, "WARNING") == 0) {
                diagnostics.push_back({Diagnostic::Source::Decompiler, comment});
            }
        }
    }
}

Result decompileOne(const std::string& path, uint64_t offset, const std::vector<uint64_t>& members) {
    checkElfSizes(path);
    auto loader = ghidra::createLoader();
    if (!loader || !loader->load(path))
        throw invalidFile("the loader cannot read " + path);
    // The decompiler would take an unknown processor for x86-64.
    if (ghidra::BinaryLoader::guessLanguageFromArch(loader->getArchitecture(), loader->getBitness(),
                                                    loader->isBigEndian()) == "unknown")
        throw invalidFile(path + " is for a processor the engine does not support");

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
        throw Error(ErrorCode::InvalidAddress, "the address is not in executable memory of " + path);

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
    decompiler.setMemberFunctions({members.begin(), members.end()});
    if (!decompiler.openProgram(&program)) {
        // Opening reads the specifications of the processor; that is what it can fail on.
        try {
            if (const auto failure = decompiler.openFailure()) std::rethrow_exception(failure);
        } catch (const ghidra_decompiler::LowlevelError& e) {
            throw Error(ErrorCode::Specifications, path + ": the SLEIGH specifications do not serve it: " + e.explain);
        }
        throw std::runtime_error("the decompiler cannot open the program");
    }
    monitor.setMessage("");
    const auto result = decompiler.decompileFunction(entry, &monitor);
    if (!result.decompiled)
        throw std::runtime_error("the decompiler produced no code: " + monitor.getMessage());

    Result made;
    made.c = plainText(result.markupXml);
    made.markup = result.markupXml;
    std::istringstream log(analysis.getMessageLog().toString());
    for (std::string line; std::getline(log, line);)
        made.diagnostics.push_back({Diagnostic::Source::Analysis, line});
    addWarnings(result.markupXml, made.diagnostics);
    return made;
}

} // namespace

Decompiler::Decompiler(const Options& options) {
    refuseForkedChild();
    const std::lock_guard<std::mutex> lock(engineMutex);
    if (!specificationsInUse.empty() && options.specifications.empty()) return;
    const std::filesystem::path wanted = options.specifications.empty()
        ? findSpecifications() : std::filesystem::path(options.specifications);
    std::error_code ec;
    const auto directory = std::filesystem::canonical(wanted, ec);
    if (ec || !holdsSpecifications(directory))
        throw Error(ErrorCode::Specifications, "no SLEIGH specifications (*.ldefs that define a language) in " + wanted.string());
    if (directory == specificationsInUse) return;
    if (!specificationsInUse.empty())
        throw Error(ErrorCode::Specifications, "this process already uses the SLEIGH specifications in " +
                                                   specificationsInUse.string() + ", not " + wanted.string());
    ghidra::storage::FksRepository::disableIndex();
    ghidra::DecompInterface::setSpecificationDirectory(directory.string());
    if (!ghidra::DecompInterface::initializeLibrary())
        throw Error(ErrorCode::Specifications, "the engine cannot use the SLEIGH specifications in " + wanted.string());
    specificationsInUse = directory;
}

Result Decompiler::decompile(const std::string& elfPath, std::uint64_t address) const {
    return decompile(elfPath, address, {});
}

Result Decompiler::decompile(const std::string& elfPath, std::uint64_t address,
                             const std::vector<std::uint64_t>& members) const {
    refuseForkedChild();
    const std::lock_guard<std::mutex> lock(engineMutex);
    std::string reason;
    try {
        return decompileOne(elfPath, address, members);
    } catch (const Error&) {
        throw;
    } catch (const std::exception& e) {
        reason = e.what();
    } catch (const ghidra_decompiler::LowlevelError& e) { // the decompiler's errors are not std::exceptions
        reason = "decompiler error: " + e.explain;
    } catch (const ghidra_decompiler::DecoderError& e) {
        throw Error(ErrorCode::Specifications,
                    elfPath + ": the decompiler cannot read its specification files: " + e.explain);
    } catch (...) {
        reason = "unknown exception";
    }
    throw Error(ErrorCode::Failed, elfPath + ": " + reason);
}

} // namespace enigma
