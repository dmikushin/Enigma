#include <ghidra/StringsAnalyzer.h>
#include <ghidra/Memory.h>
#include <ghidra/Program.h>
#include <ghidra/Listing.h>
#include <ghidra/StringDataType.h>
#include <ghidra/Data.h>
#include <ghidra/MemoryBlock.h>
#include <ghidra/SymbolTable.h>
#include <ghidra/Symbol.h>
#include <ghidra/SymbolIterator.h>
#include <ghidra/ReferenceManager.h>
#include <ghidra/Reference.h>
#include <ghidra/Address.h>
#include <ghidra/SourceType.h>
#include <ghidra/Msg.h>
#include <vector>
#include <string>
#include <algorithm>
#include <cstdint>
#include <memory>
#include <utility>

namespace ghidra {

StringsAnalyzer::StringsAnalyzer()
    : AbstractAnalyzer("ASCII Strings",
                       "Searches for valid strings in undefined memory.",
                       AnalyzerType::BYTE_ANALYZER) {
    setPriority(AnalysisPriority::DATA_ANALYSIS);
    setDefaultEnablement(true);
    setSupportsOneTimeAnalysis(true);
}

bool StringsAnalyzer::canAnalyze(Program* program) const {
    return program != nullptr;
}

bool StringsAnalyzer::added(Program* program, const AddressSetView& set, TaskMonitor* monitor, MessageLog& log) {
    if (!program) return false;
    
    auto* memory = program->getMemory();
    auto* listing = program->getListing();
    auto* symTable = program->getSymbolTable();
    auto* refManager = program->getReferenceManager();
    if (!memory || !listing) return false;

    // Phase 1: find strings as Ghidra's MinLengthCharSequenceMatcher does, in one pass over the
    // bytes. A run of characters starts behind the last byte that is not one, and is a string only
    // if a NUL ends it. A run that ends otherwise holds no string at any later start either.
    constexpr uint64_t minStringLength = 5; // without the NUL
    std::vector<std::pair<Address, int>> found; // start, length with the NUL
    std::vector<uint8_t> buffer(1 << 16);
    for (auto* block : memory->getBlocks()) {
        if (!block || !block->isInitialized()) continue;

        const Address start = block->getStart();
        const uint64_t size = static_cast<uint64_t>(block->getSize());
        uint64_t runStart = 0;
        for (uint64_t offset = 0; offset < size;) {
            if (monitor && monitor->isCancelled()) return true;
            const int wanted = static_cast<int>(std::min<uint64_t>(buffer.size(), size - offset));
            const int count = memory->getBytes(start.add(static_cast<int64_t>(offset)), buffer.data(), wanted);
            if (count <= 0) break;
            for (int i = 0; i < count; ++i) {
                const uint8_t c = buffer[i];
                // Ghidra's ASCIICharSetRecognizer: printable, tab, line feed, carriage return
                if ((c >= 0x20 && c <= 0x7E) || c == '\t' || c == '\n' || c == '\r') continue;
                const uint64_t end = offset + i;
                if (c == 0 && end - runStart >= minStringLength)
                    found.emplace_back(start.add(static_cast<int64_t>(runStart)), static_cast<int>(end - runStart + 1));
                runStart = end + 1;
            }
            offset += static_cast<uint64_t>(count);
        }
    }

    // Like Ghidra, define a string only where all of its bytes are undefined. The strings do not
    // overlap, so they are all checked before the first is added: the listing sorts its units
    // again for the first getCodeUnitContaining() after a change.
    const auto isDefined = [&](const std::pair<Address, int>& s) {
        if (listing->getCodeUnitContaining(s.first)) return true;
        for (int i = 1; i < s.second; ++i)
            if (!listing->isUndefined(s.first.add(i))) return true;
        return false;
    };
    found.erase(std::remove_if(found.begin(), found.end(), isDefined), found.end());
    for (const auto& s : found)
        listing->addData(std::make_unique<Data>(program, s.first, &StringDataType::dataType(), s.second));

    // Phase 2: Find offcut string references
    // Look for references that point into the middle of defined strings
    if (symTable && refManager) {
        int offcutCount = 0;
        auto symIt = symTable->getAllProgramSymbols(false);
        while (symIt.hasNext()) {
            if (monitor && monitor->isCancelled()) break;
            Symbol* sym = symIt.next();
            if (!sym) continue;

            // Check if this symbol has references pointing into its middle
            Address symAddr = sym->getAddress();
            Data* symData = listing->getDataAt(symAddr);
            if (!symData) continue;

            DataType* dt = symData->getDataType();
            if (!dt) continue;

            // Get the string length from the data
            int symLen = symData->getLength();
            if (symLen <= 1) continue;

            // Get the string name for creating offcut labels
            std::string baseName = sym->getName();

            // Check all addresses within this string for references
            for (int offset = 1; offset < symLen; ++offset) {
                Address offcutAddr = symAddr.add(offset);
                if (!refManager->hasReferencesTo(offcutAddr)) continue;

                // This address has references pointing into the string
                int remaining = symLen - offset;

                // Create a label for the offcut reference
                std::string offcutLabel = baseName + "_+" + std::to_string(offset);
                auto existingSyms = symTable->getSymbols(offcutAddr);
                if (existingSyms.empty()) {
                    symTable->createLabel(offcutAddr, offcutLabel, SourceType::ANALYSIS);
                    ++offcutCount;
                }
            }
        }

        if (offcutCount > 0) {
            Msg::info(getName(), "Found " + std::to_string(offcutCount) + " offcut string references");
        }
    }
    
    return true;
}

} // namespace ghidra
