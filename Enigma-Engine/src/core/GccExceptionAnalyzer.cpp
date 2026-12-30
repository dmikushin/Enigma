#include <ghidra/GccExceptionAnalyzer.h>
#include <ghidra/Program.h>
#include <ghidra/Memory.h>
#include <ghidra/MemoryBlock.h>
#include <ghidra/SymbolTable.h>
#include <ghidra/ReferenceManager.h>
#include <ghidra/RefType.h>
#include <ghidra/SourceType.h>
#include <ghidra/Options.h>
#include <ghidra/Msg.h>
#include <ghidra/AddressSetView.h>
#include <ghidra/TaskMonitor.h>
#include <ghidra/MessageLog.h>

#include <cstdint>
#include <map>
#include <string>
#include <vector>
#include <algorithm>

namespace ghidra {

static const char* OPTION_NAME_CREATE_TRY_CATCHS = "Create Try Catch Comments";
static const char* OPTION_DESCRIPTION_CREATE_TRY_CATCHS =
    "Selecting this check box causes the analyzer to create comments in the "
    "disassembly listing for the try and catch code.";

// The bytes of the section, read in the byte order of the program. Reading past the end gives 0.
namespace {
struct Section {
    std::vector<uint8_t> bytes;
    bool bigEndian;

    uint64_t number(size_t at, size_t size) const {
        uint64_t value = 0;
        for (size_t i = 0; i < size && at + size <= bytes.size(); ++i)
            value |= static_cast<uint64_t>(bytes[at + i]) << (8 * (bigEndian ? size - 1 - i : i));
        return value;
    }
    void skipLeb128(size_t& at) const {
        while (at < bytes.size() && (bytes[at++] & 0x80)) {}
    }
};
} // namespace

// The size of a pointer in one of the encodings DW_EH_PE_*; 0 for LEB128, which no FDE uses
static size_t encodedSize(uint8_t encoding, int pointerSize) {
    switch (encoding & 0x07) {
    case 0: return static_cast<size_t>(pointerSize);
    case 2: return 2;
    case 3: return 4;
    case 4: return 8;
    default: return 0;
    }
}

// How the FDEs of the CIE at `at` encode the addresses of their functions: "R" in its
// augmentation. Without one they are plain pointers.
static uint8_t functionEncoding(const Section& section, size_t at, int pointerSize) {
    size_t next = at + 8; // behind the length and the ID
    if (next >= section.bytes.size()) return 0;
    const uint8_t version = section.bytes[next++];
    std::string augmentation;
    while (next < section.bytes.size() && section.bytes[next]) augmentation += static_cast<char>(section.bytes[next++]);
    ++next;
    if (augmentation.empty() || augmentation[0] != 'z') return 0;
    section.skipLeb128(next); // code alignment
    section.skipLeb128(next); // data alignment
    if (version == 1) ++next; // return address register
    else section.skipLeb128(next);
    section.skipLeb128(next); // length of the augmentation data
    for (size_t i = 1; i < augmentation.size() && next < section.bytes.size(); ++i) {
        const uint8_t encoding = section.bytes[next];
        if (augmentation[i] == 'R') return encoding;
        if (augmentation[i] == 'L') ++next;
        else if (augmentation[i] == 'P') next += 1 + encodedSize(encoding, pointerSize);
    }
    return 0;
}

GccExceptionAnalyzer::GccExceptionAnalyzer()
    : AbstractAnalyzer("GCC Exception Handlers",
                       "Locates and annotates exception-handling infrastructure installed by the GCC compiler",
                       AnalyzerType::BYTE_ANALYZER) {
    setDefaultEnablement(true);
    setPriority(AnalysisPriority::FORMAT_ANALYSIS.after().after());
}

bool GccExceptionAnalyzer::canAnalyze(Program* program) const {
    if (!program) return false;

    CompilerSpec* compilerSpec = program->getCompilerSpec();
    if (!compilerSpec) return false;

    std::string id = compilerSpec->getCompilerSpecID().getIdAsString();
    std::transform(id.begin(), id.end(), id.begin(), ::tolower);

    if (id != "gcc" && id != "default") {
        return false;
    }

    Memory* memory = program->getMemory();
    if (!memory) return false;

    bool hasEHFrameHeader = memory->getBlock(".eh_frame_hdr") != nullptr;
    bool hasEHFrame = memory->getBlock(".eh_frame") != nullptr;
    bool hasDebugFrame = false;
    for (auto* block : memory->getBlocks()) {
        std::string name = block->getName();
        if (name.find(".debug_frame") == 0) {
            hasDebugFrame = true;
            break;
        }
    }

    return hasEHFrame || hasEHFrameHeader || hasDebugFrame;
}

void GccExceptionAnalyzer::registerOptions(Options& options, Program* program) {
    options.registerBool(OPTION_NAME_CREATE_TRY_CATCHS, createTryCatchCommentsEnabled_,
                         OPTION_DESCRIPTION_CREATE_TRY_CATCHS);
}

void GccExceptionAnalyzer::optionsChanged(Options& options, Program* program) {
    if (options.hasOption(OPTION_NAME_CREATE_TRY_CATCHS)) {
        createTryCatchCommentsEnabled_ = options.getBool(OPTION_NAME_CREATE_TRY_CATCHS);
    }
}

bool GccExceptionAnalyzer::added(Program* program, const AddressSetView& set,
                                  TaskMonitor* monitor, MessageLog& log) {
    if (!program) return false;

    if (visitedPrograms_.find(program) != visitedPrograms_.end()) {
        return true;
    }
    visitedPrograms_.insert(program);

    Memory* memory = program->getMemory();
    SymbolTable* symTable = program->getSymbolTable();
    ReferenceManager* refMgr = program->getReferenceManager();
    if (!memory || !symTable) return true;

    MemoryBlock* ehFrameBlock = memory->getBlock(".eh_frame");
    if (!ehFrameBlock) return true;

    Address ehFrameStart = ehFrameBlock->getStart();
    Address ehFrameEnd = ehFrameBlock->getEnd();
    int64_t ehFrameSize = ehFrameEnd.getOffset() - ehFrameStart.getOffset() + 1;

    if (ehFrameSize < 8) return true;

    if (monitor) {
        monitor->setMessage(getName() + ": Parsing .eh_frame (" +
                            std::to_string(ehFrameSize) + " bytes)");
        monitor->initialize(static_cast<int>(ehFrameSize));
    }

    Section section{std::vector<uint8_t>(static_cast<size_t>(ehFrameSize)), memory->isBigEndian()};
    std::vector<uint8_t>& ehData = section.bytes;
    const int pointerSize = program->getDefaultPointerSize();
    std::map<int, uint8_t> encodings; // of the CIEs, by offset
    if (memory->getBytes(ehFrameStart, ehData.data(), static_cast<int>(ehFrameSize))
        != static_cast<int>(ehFrameSize)) {
        return true;
    }

    int offset = 0;
    int cieCount = 0;
    int fdeCount = 0;

    while (offset + 8 <= static_cast<int>(ehFrameSize)) {
        if (monitor && monitor->isCancelled()) break;
        if (monitor) monitor->setProgress(offset);

        uint32_t length = static_cast<uint32_t>(section.number(static_cast<size_t>(offset), 4));
        int entrySize;

        if (length == 0) {
            // Zero terminator
            break;
        }

        if (length == 0xFFFFFFFF) {
            if (offset + 12 > static_cast<int>(ehFrameSize)) break;
            const uint64_t length64 = section.number(static_cast<size_t>(offset) + 4, 8);
            if (length64 > static_cast<uint64_t>(ehFrameSize)) break;
            entrySize = static_cast<int>(length64 + 12);
        } else {
            entrySize = static_cast<int>(length + 4);
        }

        if (entrySize <= 0 || offset + entrySize > static_cast<int>(ehFrameSize)) break;

        int idOffset = offset + 4;
        uint32_t id = static_cast<uint32_t>(section.number(static_cast<size_t>(idOffset), 4));
        bool isCIE = (id == 0);

        Address entryAddr = ehFrameStart.add(offset);

        if (isCIE) {
            std::string label = "CIE_" + std::to_string(cieCount);
            symTable->createLabel(entryAddr, label, SourceType::ANALYSIS);
            encodings[offset] = functionEncoding(section, static_cast<size_t>(offset), pointerSize);
            ++cieCount;
        } else {
            const int field = offset + 8;
            symTable->createLabel(entryAddr, "FDE_" + std::to_string(fdeCount), SourceType::ANALYSIS);
            const auto cie = encodings.find(idOffset - static_cast<int>(id));
            const uint8_t encoding = cie == encodings.end() ? 0xff : cie->second;
            const size_t size = encoding == 0xff ? 0 : encodedSize(encoding, pointerSize);
            const uint8_t relative = encoding & 0x70; // 0: an address, 0x10: counts from the field itself
            if (size && (relative == 0 || relative == 0x10) && refMgr) {
                int64_t value = static_cast<int64_t>(section.number(static_cast<size_t>(field), size));
                if ((encoding & 0x08) || relative) value = static_cast<int64_t>(static_cast<uint64_t>(value) << (64 - 8 * size)) >> (64 - 8 * size);
                const Address fieldAddr = ehFrameStart.add(field);
                const Address funcAddr = relative ? fieldAddr.add(value) : Address(fieldAddr.getAddressSpace(), value);
                if (memory->getBlock(funcAddr))
                    refMgr->addMemoryReference(fieldAddr, funcAddr, &RefTypes::DATA, SourceType::ANALYSIS, 0);
            }
            ++fdeCount;
        }

        offset += entrySize;
    }

    if (monitor) {
        monitor->setMessage(getName() + ": Found " + std::to_string(cieCount) +
                            " CIEs, " + std::to_string(fdeCount) + " FDEs");
    }

    return true;
}

} // namespace ghidra
