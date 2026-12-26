/* ###
 * IP: GHIDRA (translated to C++ for Enigma Engine)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 */
/// \file BinaryLoader.cpp
/// \brief Binary loader adapter implementation - PE/ELF parsing
#include "ghidra/BinaryLoader.h"
#include "ghidra/ProgramDB.h"
#include "ghidra/Memory.h"
#include "ghidra/SymbolTable.h"
#include "ghidra/SymbolUtilities.h"
#include "ghidra/FunctionManager.h"
#include "ghidra/AddressFactory.h"
#include "ghidra/AddressSpace.h"
#include "ghidra/ExternalManager.h"
#include "ghidra/Library.h"
#include "ghidra/Namespace.h"
#include "ghidra/Msg.h"
#include "ghidra/AutoNaming.h"
#include "ghidra/ProgramAddressFactory.h"
#include "ghidra/RelocationTableImpl.h"
#include "ghidra/LanguageID.h"
#include "ghidra/CompilerSpecID.h"

#include <algorithm>
#include <cxxabi.h>
#include <cstdlib>
#include <unordered_map>
#include <unordered_set>
#include <fstream>
#include <cstring>
#include <limits>
#include <map>
#include <set>
#include <sstream>

namespace ghidra {

MemoryBlockType BinaryLoader::sectionToMemoryBlockType(const SectionInfo& section) {
    if (section.isExecutable) return MemoryBlockType::DEFAULT;
    return MemoryBlockType::DEFAULT;
}

std::string BinaryLoader::guessLanguageFromArch(const std::string& arch, int bitness, bool bigEndian) {
    if (arch.find("x86") != std::string::npos || arch.find("i386") != std::string::npos ||
        arch.find("i686") != std::string::npos) {
        return bitness == 64 ? "x86:LE:64:default" : "x86:LE:32:default";
    }
    if (arch.find("AARCH64") != std::string::npos || arch.find("aarch64") != std::string::npos) {
        return bitness == 64 ? "AARCH64:LE:64:v8A" : "ARM:LE:32:v8";
    }
    if (arch.find("ARM") != std::string::npos || arch.find("arm") != std::string::npos) {
        if (bigEndian) return bitness == 64 ? "AARCH64:LE:64:v8A" : "ARM:BE:32:v8";
        return bitness == 64 ? "AARCH64:LE:64:v8A" : "ARM:LE:32:v8";
    }
    if (arch.find("MIPS") != std::string::npos || arch.find("mips") != std::string::npos) {
        return bitness == 64
            ? (bigEndian ? "MIPS:BE:64:default" : "MIPS:LE:64:default")
            : (bigEndian ? "MIPS:BE:32:default" : "MIPS:LE:32:default");
    }
    if (arch.find("PowerPC") != std::string::npos || arch.find("ppc") != std::string::npos) {
        return bitness == 64
            ? (bigEndian ? "PowerPC:BE:64:default" : "PowerPC:LE:64:64-32addr")
            : (bigEndian ? "PowerPC:BE:32:default" : "PowerPC:LE:32:default");
    }
    if (arch.find("RISCV") != std::string::npos || arch.find("riscv") != std::string::npos) {
        return bitness == 64 ? "RISCV:LE:64:default" : "RISCV:LE:32:default";
    }
    return "unknown";
}

std::string BinaryLoader::guessCompilerSpecFromArch(const std::string& arch, int bitness) {
    if (arch.find("x86") != std::string::npos || arch.find("i386") != std::string::npos) {
        return bitness == 64 ? "windows" : "windows";
    }
    return "default";
}

// Merge firmware data-record ranges [start, end) into one SectionInfo per
// contiguous run (G4: Memory Map shows sparse ROM blocks instead of one
// zero-filled span). The image stays dense (index == address), so each
// run's fileOffset is its start address. A single run keeps the legacy
// ".text" name; multiple runs become ".rom0", ".rom1", ...
static void emitFirmwareSections(std::vector<SectionInfo>& sections,
                                 std::vector<std::pair<uint32_t, uint32_t>> runs) {
    std::sort(runs.begin(), runs.end());
    std::vector<std::pair<uint32_t, uint32_t>> merged;
    for (const auto& r : runs) {
        if (!merged.empty() &&
            static_cast<uint64_t>(r.first) <= static_cast<uint64_t>(merged.back().second) + 1)
            merged.back().second = std::max(merged.back().second, r.second);
        else
            merged.push_back(r);
    }
    for (size_t i = 0; i < merged.size(); i++) {
        SectionInfo sec{};
        sec.name = (merged.size() == 1) ? ".text" : ".rom" + std::to_string(i);
        sec.virtualAddress = merged[i].first;
        sec.virtualSize = static_cast<uint64_t>(merged[i].second) - merged[i].first;
        sec.fileOffset = merged[i].first;
        sec.fileSize = sec.virtualSize;
        sec.isReadable = true;
        sec.isExecutable = true;
        sections.push_back(sec);
    }
}

class SimplePELoader : public BinaryLoader {
public:
    bool load(const std::string& filePath) override {
        reset();

        std::ifstream file(filePath, std::ios::binary);
        if (!file.is_open()) return false;

        file.seekg(0, std::ios::end);
        fileSize_ = static_cast<size_t>(file.tellg());
        file.seekg(0, std::ios::beg);

        rawData_.resize(fileSize_);
        file.read(reinterpret_cast<char*>(rawData_.data()), fileSize_);
        file.close();
        resetNameBudget();

        if (rawData_.size() < 64) return false;
        if (rawData_[0] == 'M' && rawData_[1] == 'Z') {
            return parsePE();
        } else if (rawData_.size() >= 52 && rawData_[0] == 0x7F && rawData_[1] == 'E' &&
                   rawData_[2] == 'L' && rawData_[3] == 'F') {
            return parseELF();
        } else if (rawData_.size() >= 8) {
            uint32_t magic = coff32(0);
            // MachO 32-bit: FEEDFACE (0xCEFAEDFE), 64-bit: FEEDFACF (0xCFFAEDFE)
            if (magic == 0xCEFAEDFE || magic == 0xCFFAEDFE) {
                return parseMachO();
            }
            // Fat/universal Mach-O: 0xBEBAFECA
            if (magic == 0xBEBAFECA) {
                return parseFatMachO();
            }
            // dyld shared cache: 0x646C7964 ('dyld') classic header,
            // 0x6A1A64A9 arm64e ("new") header
            if (magic == 0x646C7964 || magic == 0x6A1A64A9) {
                return parseDyldCache();
            }
        }
        if (rawData_.size() >= 8 && std::memcmp(rawData_.data(), "!<arch>\n", 8) == 0) {
            return parseCOFFArchive();
        }
        if (rawData_.size() >= 20 + 40) {
            uint16_t machine = coff16(0);
            uint16_t numSecs = coff16(2);
            uint16_t optSize = coff16(16);
            if (isCoffMachine(machine) && numSecs > 0 && numSecs < 0x100 && optSize == 0 &&
                rawData_.size() >= 20 + static_cast<uint16_t>(numSecs) * 40) {
                return parseCOFF();
            }
        }
        // Intel HEX detection: first character is ':'
        if (!rawData_.empty() && rawData_[0] == ':') {
            return parseIntelHex();
        }
        // Motorola S-Record detection: first line starts with 'S'
        if (!rawData_.empty() && rawData_[0] == 'S') {
            return parseSRecord();
        }
        return false;
    }

    std::string getFormatName() const override { return formatName_; }
    std::string getArchitecture() const override { return arch_; }
    int getBitness() const override { return bitness_; }
    bool isBigEndian() const override {
        // PPC Mach-O (cpu type 18) is big-endian; everything else is little
        if (formatName_ == "Mac OS X Mach-O") {
            // Check cpu_type from the raw data
            uint32_t cputype = 0;
            if (rawData_.size() >= 8) {
                if (rawData_.size() >= 4) {
                    uint32_t magic = coff32(0);
                    if (magic == 0xCEFAEDFE)
                        cputype = coff32(4);
                    else if (magic == 0xCFFAEDFE)
                        cputype = coff32(4);
                }
            }
            // CPU_TYPE_POWERPC = 18, CPU_TYPE_POWERPC64 = 0x01000012
            return (cputype == 0x01000012 || cputype == 18);
        }
        if (formatName_ == "ELF" && rawData_.size() >= 6) {
            // EI_DATA byte: 1 = little-endian, 2 = big-endian
            return rawData_[5] == 2;
        }
        return false;
    }
    uint64_t getEntryPoint() const override { return entryPoint_; }
    uint64_t getImageBase() const override { return imageBase_; }

    bool rebase(uint64_t newBase) override {
        if (newBase == imageBase_) return true;
        // Only an ELF with PT_LOAD segments has an address layout to move.
        if (formatName_ != "ELF" || elfImageEnd_ == 0) return false;
        if (elf16(16) != 3) { // not ET_DYN
            Msg::warn("BinaryLoader",
                "ELF is linked at a fixed address; absolute references inside "
                "its code keep pointing to the original image base");
        }
        const uint64_t delta = newBase - imageBase_;
        auto move = [&](uint64_t& va) {
            if (va >= imageBase_ && va <= elfImageEnd_) va += delta;
        };
        for (auto& p : phdrs_) p.vaddr += delta;
        for (auto& s : sections_)
            if (s.isAllocated) move(s.virtualAddress);
        for (auto& s : symbols_)
            if (s.elfSymbolType != 6) move(s.address); // STT_TLS is an offset
        std::unordered_map<uint64_t, std::string> names;
        for (auto& n : elfPrimaryNames_) {
            uint64_t at = n.first;
            move(at);
            names.emplace(at, std::move(n.second));
        }
        elfPrimaryNames_.swap(names);
        for (auto& i : imports_)
            if (i.address != 0) move(i.address);
        for (auto& r : relocations_) move(r.address);
        for (auto& e : elfEntries_) move(e);
        if (entryPoint_ != 0) move(entryPoint_);
        imageBase_ = newBase;
        elfImageEnd_ += delta;
        elfLoadBias_ += delta;
        placeELFExternals();
        applyELFRelocations();
        return true;
    }

    std::vector<SectionInfo> getSections() const override { return sections_; }
    std::vector<SymbolInfo> getSymbols() const override { return symbols_; }
    std::vector<ImportInfo> getImports() const override { return imports_; }
    std::vector<ExportInfo> getExports() const override { return exports_; }
    std::vector<RelocationInfo> getRelocations() const override { return relocations_; }
    std::vector<DelayLoadInfo> getDelayLoads() const override { return {}; }

    bool isDyldCache() const override { return isDyldCache_; }
    std::vector<DyldCacheImageInfo> getDyldCacheImages() const override { return dyldCacheImages_; }
    std::vector<uint8_t> getDyldCacheImageBytes(const std::string& name) const override {
        if (!isDyldCache_) return {};
        for (const auto& img : dyldCacheImages_) {
            if (img.name != name) continue;
            uint64_t end = img.fileOffset + img.size;
            if (img.size == 0 || end > rawData_.size())
                end = rawData_.size();
            if (end <= img.fileOffset || img.fileOffset >= rawData_.size()) return {};
            return std::vector<uint8_t>(
                rawData_.begin() + static_cast<ptrdiff_t>(img.fileOffset),
                rawData_.begin() + static_cast<ptrdiff_t>(end));
        }
        return {};
    }

    std::vector<uint8_t> getBytes(uint64_t address, size_t size) const override {
        std::vector<uint8_t> result;
        result.reserve(std::min(size, rawData_.size())); // size may come from a header

        uint64_t current = address;
        while (result.size() < size) {
            size_t remaining = size - result.size();

            if (const SectionInfo* section = findSectionContaining(current)) {
                uint64_t withinSection = current - section->virtualAddress;
                uint64_t span = getSectionSpan(*section);
                size_t chunk = static_cast<size_t>(std::min<uint64_t>(remaining, span - withinSection));
                size_t copied = 0;

                if (withinSection < section->fileSize) {
                    uint64_t fileAvailable = section->fileSize - withinSection;
                    uint64_t fileOffset = section->fileOffset + withinSection;
                    size_t fileChunk = static_cast<size_t>(std::min<uint64_t>(chunk, fileAvailable));

                    if (fileOffset < rawData_.size() && fileChunk > 0) {
                        fileChunk = std::min(fileChunk, rawData_.size() - static_cast<size_t>(fileOffset));
                        result.insert(result.end(),
                                      rawData_.begin() + static_cast<size_t>(fileOffset),
                                      rawData_.begin() + static_cast<size_t>(fileOffset) + fileChunk);
                        copied = fileChunk;
                    }
                }

                if (copied < chunk) {
                    result.insert(result.end(), chunk - copied, 0);
                }

                current += chunk;
                continue;
            }

            uint64_t fileOffset = 0;
            if (!addressToFileOffset(current, fileOffset) || fileOffset >= rawData_.size()) {
                break;
            }

            size_t chunk = std::min(remaining, rawData_.size() - static_cast<size_t>(fileOffset));
            result.insert(result.end(),
                          rawData_.begin() + static_cast<size_t>(fileOffset),
                          rawData_.begin() + static_cast<size_t>(fileOffset) + chunk);
            current += chunk;
        }

        applyELFPointers(address, result.data(), result.size());
        return result;
    }

    std::vector<uint8_t> getRawDataCopy() const override {
        return rawData_;
    }

    uint64_t virtualAddressToFileOffset(uint64_t vaddr) const override {
        for (const auto& section : sections_) {
            if (section.isAllocated && vaddr >= section.virtualAddress &&
                vaddr < section.virtualAddress + section.virtualSize) {
                uint64_t offset = vaddr - section.virtualAddress;
                if (offset < section.fileSize) {
                    return section.fileOffset + offset;
                }
                return UINT64_MAX;
            }
        }
        uint64_t fileOffset = 0;
        if (addressToFileOffset(vaddr, fileOffset)) {
            return fileOffset;
        }
        return UINT64_MAX;
    }

    bool populateProgram(ProgramDB* program) override {
        if (!program) return false;

        auto* mem = dynamic_cast<DefaultMemory*>(program->getMemory());
        if (!mem) return false;

        SymbolTable* symTable = program->getSymbolTable();
        FunctionManager* funcMgr = program->getFunctionManager();
        auto* addrFactory = dynamic_cast<ProgramAddressFactory*>(program->getAddressFactory());
        if (!addrFactory) return false;

        if (!formatName_.empty())
            program->setExecutableFormat(formatName_);

        std::string languageId = guessLanguageFromArch(arch_, bitness_, isBigEndian());
        if (!languageId.empty() && languageId != "unknown") {
            program->setLanguageID(LanguageID(languageId));
        }
        std::string compilerSpecId = guessCompilerSpecFromArch(arch_, bitness_);
        // Ghidra pairs Linux ELF with the GCC compiler spec. The processor-only
        // guess above is the Windows spec for x86, which would make downstream
        // analysis/decompilation treat RCX/RDX as the first arguments instead
        // of RDI/RSI/RDX. Non-x86 ELF keeps the existing "default" choice; ELF
        // Swift/Go binaries override this below.
        if (formatName_ == "ELF" && compilerSpecId == "windows") {
            compilerSpecId = "gcc";
        }
        program->setCompilerSpecID(CompilerSpecID(compilerSpecId));

        // GP-3960: Recognize Swift and golang ELF binaries from section names
        // (mirrors ElfLoader.detectCompilerName: SwiftUtils.isSwift, GoRttiMapper.hasGolangSections)
        if (formatName_ == "ELF") {
            auto hasSwiftSections = [&]() {
                for (const auto& section : sections_) {
                    if (section.name.rfind("__swift", 0) == 0 || section.name.rfind("swift", 0) == 0 ||
                        section.name.rfind(".sw5", 0) == 0) {
                        return true;
                    }
                }
                return false;
            };
            auto hasGolangSections = [&]() {
                for (const auto& section : sections_) {
                    if (section.name.find("gopclntab") != std::string::npos ||
                        section.name.find("go.buildinfo") != std::string::npos ||
                        section.name.find("go_buildinfo") != std::string::npos) {
                        return true;
                    }
                }
                return false;
            };
            std::string compilerName;
            if (hasSwiftSections()) {
                compilerName = "swift";
            } else if (hasGolangSections()) {
                compilerName = "golang";
            }
            if (!compilerName.empty()) {
                program->setCompiler(compilerName);
                program->setCompilerSpecID(CompilerSpecID(compilerName));
            }
        }

        AddressSpace* ramSpace = nullptr;
        for (const auto* space : addrFactory->getAddressSpaces()) {
            if (space->isMemorySpace()) {
                ramSpace = const_cast<AddressSpace*>(space);
                break;
            }
        }
        if (!ramSpace) return false;

        // Map the ELF header and the header tables where the image has them: at
        // the segment that maps file offset 0, i.e. the image base. Bytes that no
        // segment maps stay out of memory, as in Ghidra: at address 0 of an image
        // with another base they would be read as the target of null pointers.
        // Without program headers there is no layout; then use file offsets.
        if (formatName_ == "ELF" && rawData_.size() >= 64) {
            bool is64 = (rawData_[4] == 2);
            auto rdU16 = [&](size_t off) -> uint16_t {
                return static_cast<uint16_t>(rawData_[off]) |
                       (static_cast<uint16_t>(rawData_[off + 1]) << 8);
            };
            auto rdU32 = [&](size_t off) -> uint32_t {
                uint32_t v = 0;
                for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(rawData_[off + i]) << (8 * i);
                return v;
            };
            auto rdU64 = [&](size_t off) -> uint64_t {
                uint64_t v = 0;
                for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(rawData_[off + i]) << (8 * i);
                return v;
            };
            uint64_t e_phoff = is64 ? rdU64(32) : rdU32(28);
            uint16_t e_phentsize = rdU16(is64 ? 54 : 42);
            uint16_t e_phnum = rdU16(is64 ? 56 : 44);
            uint64_t e_shoff = is64 ? rdU64(40) : rdU32(32);
            uint16_t e_shentsize = rdU16(is64 ? 58 : 46);
            uint16_t e_shnum = rdU16(is64 ? 60 : 48);
            uint64_t hdrEnd = 64;
            if (e_phoff > 0 && e_phnum > 0 && e_phentsize > 0) {
                hdrEnd = std::max(hdrEnd, e_phoff + static_cast<uint64_t>(e_phnum) * e_phentsize);
            }
            if (e_shoff > 0 && e_shnum > 0 && e_shentsize > 0) {
                hdrEnd = std::max(hdrEnd, e_shoff + static_cast<uint64_t>(e_shnum) * e_shentsize);
            }
            if (hdrEnd > rawData_.size()) hdrEnd = rawData_.size();
            // Clip to the first allocated section: DYN binaries map sections
            // at low addresses that overlap the header tables, and overlapping
            // blocks make getBlock() return the read-only header block for
            // section writes ("Writing is not allowed"). Mirrors the PE path,
            // which already clips to the first section (hdrSize above).
            uint64_t hdrVa = 0;
            uint64_t hdrSize = phdrs_.empty() ? hdrEnd : 0;
            uint32_t hdrFlags = 4; // PF_R
            for (const auto& p : phdrs_) {
                if (p.type != 1 || p.offset != 0 || p.filesz == 0) continue; // PT_LOAD
                hdrVa = p.vaddr;
                hdrFlags = p.flags;
                // A segment at the end of the address space must not wrap around.
                hdrSize = std::min({hdrEnd, p.filesz, UINT64_MAX - hdrVa});
                break;
            }
            for (const auto& section : sections_) {
                if (section.virtualSize == 0 || !section.isAllocated) continue;
                if (section.virtualAddress + section.virtualSize <= hdrVa) continue;
                hdrSize = std::min(hdrSize, section.virtualAddress > hdrVa
                                                ? section.virtualAddress - hdrVa : 0);
            }
            if (hdrSize > 0) {
                std::vector<uint8_t> hdrBytes(rawData_.begin(),
                                              rawData_.begin() + static_cast<std::ptrdiff_t>(hdrSize));
                Address hdrAddr(ramSpace, static_cast<int64_t>(hdrVa));
                auto* hdrBlock = mem->createInitializedBlock(
                    "ELF_HEADER", hdrAddr, static_cast<long long>(hdrBytes.size()), false);
                if (hdrBlock) {
                    mem->setBytes(hdrAddr, hdrBytes.data(), static_cast<int>(hdrBytes.size()));
                    // Not executable, as the rest of a segment outside every section.
                    hdrBlock->setPermissions((hdrFlags & 4) != 0, (hdrFlags & 2) != 0, false);
                }
            }
        }

        // Map PE header (image base to first section) so hex view shows full range
        if (formatName_ != "ELF" && imageBase_ > 0 && !sections_.empty()) {
            uint64_t firstSectionAddr = UINT64_MAX;
            for (const auto& section : sections_) {
                if (section.virtualAddress > imageBase_ && section.virtualAddress < firstSectionAddr)
                    firstSectionAddr = section.virtualAddress;
            }
            if (firstSectionAddr != UINT64_MAX) {
                uint64_t hdrSize = firstSectionAddr - imageBase_;
                if (hdrSize > 0 && hdrSize <= rawData_.size()) {
                    std::vector<uint8_t> hdrBytes = getBytes(imageBase_, hdrSize);
                    if (!hdrBytes.empty()) {
                        Address hdrAddr(ramSpace, static_cast<int64_t>(imageBase_));
                        auto* hdrBlock = mem->createInitializedBlock(
                            "IMAGE_HEADER", hdrAddr,
                            static_cast<long long>(hdrBytes.size()), false);
                        if (hdrBlock) {
                            mem->setBytes(hdrAddr, hdrBytes.data(),
                                          static_cast<int>(hdrBytes.size()));
                            hdrBlock->setRead(true);
                            hdrBlock->setWrite(false);
                            hdrBlock->setExecute(false);
                        }
                    }
                }
            }
        }

        findELFReadOnly();
        elfRelocated_.clear();
        for (const auto& r : relocations_) elfRelocated_.push_back(r.address);
        std::sort(elfRelocated_.begin(), elfRelocated_.end());

        // Memory a program may take. Zeros (.bss) and file bytes are counted apart,
        // so that a huge .bss cannot take the place of code. In a sound file no byte
        // is mapped much more than once; the 64 MiB allow for some overlap. Zeros
        // beyond the limit become an uninitialized block. File bytes beyond it are
        // read from one copy of the loader (`shared`) instead of being copied again.
        uint64_t zeroBudget = uint64_t{256} << 20;
        uint64_t fileBudget = rawData_.size() + (uint64_t{64} << 20);
        std::shared_ptr<const SimplePELoader> shared;
        int unnamedCounter = 0;
        for (const auto& section : sections_) {
            if (section.virtualSize == 0) continue;
            if (formatName_ == "ELF" && !section.isAllocated && isDwarfSection(section.name) &&
                section.fileOffset <= rawData_.size() &&
                section.fileSize <= rawData_.size() - section.fileOffset) {
                auto first = rawData_.begin() + static_cast<std::ptrdiff_t>(section.fileOffset);
                program->setDebugSection(section.name,
                    std::vector<uint8_t>(first, first + static_cast<std::ptrdiff_t>(section.fileSize)));
            }
            // Non-allocated ELF sections (.symtab, .pdr, .comment...) live at
            // file offsets that collide with the memory image; mapping them
            // creates overlapping blocks that shadow real sections in
            // getBlock() and break writes. Ghidra only maps SHF_ALLOC.
            if (formatName_ == "ELF" && !section.isAllocated) continue;
            // Sanitize section name: empty names and control characters are rejected
            // by the memory block name validation.  Log and fix them here so the
            // caller gets a clear error message and the load proceeds.
            auto addrHex = [](uint64_t v) {
                std::ostringstream oss;
                oss << std::hex << v;
                return oss.str();
            };
            std::string blockName = section.name;
            if (blockName.empty()) {
                blockName = "unnamed_" + std::to_string(unnamedCounter++);
                Msg::warn("BinaryLoader",
                    "Section with empty name at VA 0x" +
                    addrHex(section.virtualAddress) +
                    "; using '" + blockName + "'");
            } else if (!Memory::isValidMemoryBlockName(blockName)) {
                std::string sanitized;
                for (char c : blockName) {
                    sanitized += (c < 0x20) ? '_' : c;
                }
                Msg::warn("BinaryLoader",
                    "Section name with invalid characters: '" + blockName +
                    "' at VA 0x" + addrHex(section.virtualAddress) +
                    "; sanitized to '" + sanitized + "'");
                blockName = sanitized;
            }

            Address startAddr(ramSpace, static_cast<int64_t>(section.virtualAddress));
            const uint64_t inFile = section.fileOffset < rawData_.size() ? rawData_.size() - section.fileOffset : 0;
            const uint64_t filePart = std::min({section.fileSize, section.virtualSize, inFile});
            const uint64_t zeroPart = section.virtualSize - filePart;
            uint64_t held = filePart;
            // .bss has no bytes, as in Ghidra, unless a relocation writes into it. Without section headers
            // the part of a segment beyond its file bytes is not known to be .bss; there it holds zeros.
            const bool noBytes = formatName_ == "ELF" && section.type == 8 && !elfFromSegments_ &&
                !isELFRelocated(section.virtualAddress, section.virtualSize);
            if (zeroPart <= zeroBudget && !noBytes) {
                held += zeroPart;
                zeroBudget -= zeroPart;
            }
            const bool share = filePart > fileBudget;
            if (!share) fileBudget -= filePart;
            std::vector<uint8_t> bytes;
            if (!share) bytes = getBytes(section.virtualAddress, held);
            if (!share && held > 0 && bytes.empty() && section.fileSize > 0 && section.fileOffset + section.fileSize <= rawData_.size()) {
                bytes.assign(rawData_.begin() + static_cast<size_t>(section.fileOffset),
                             rawData_.begin() + static_cast<size_t>(section.fileOffset + section.fileSize));
            }

            DefaultMemoryBlock* block = nullptr;
            if (share) {
                if (!shared) shared = std::make_shared<const SimplePELoader>(*this);
                block = mem->createSourcedBlock(blockName, startAddr, static_cast<long long>(held),
                    [shared, filePart, file = section.fileOffset, va = section.virtualAddress]
                    (uint64_t offset, uint8_t* dest, size_t len) {
                        std::memset(dest, 0, len);
                        if (offset < filePart)
                            std::memcpy(dest, shared->rawData_.data() + file + offset,
                                        static_cast<size_t>(std::min<uint64_t>(len, filePart - offset)));
                        shared->applyELFPointers(va + offset, dest, len);
                    });
            } else if (!bytes.empty() && formatName_ == "ELF") {
                createELFBlock(mem, blockName, startAddr, bytes, section.type != 8, // SHT_NOBITS
                               section.isReadable, section.isWritable, section.isExecutable);
            } else if (!bytes.empty()) {
                block = mem->createInitializedBlock(blockName, startAddr,
                    static_cast<long long>(bytes.size()), false);
                if (block) {
                    block->putBytes(startAddr, bytes.data(), static_cast<int>(bytes.size()));
                }
            } else {
                block = mem->createUninitializedBlock(blockName, startAddr,
                    static_cast<long long>(section.virtualSize), false);
            }

            auto setAccess = [&](DefaultMemoryBlock* b) {
                b->setRead(section.isReadable);
                b->setWrite(section.isWritable);
                b->setExecute(section.isExecutable);
            };
            if (block) setAccess(block);
            if (held > 0 && held < section.virtualSize) {
                setAccess(mem->createUninitializedBlock(blockName + ".bss",
                    Address(ramSpace, static_cast<int64_t>(section.virtualAddress + held)),
                    static_cast<long long>(section.virtualSize - held), false));
            }
        }
        if (formatName_ == "ELF") populateELFSegmentRest(mem, ramSpace, fileBudget);

        // The functions first: a label may be another name of one.
        for (const auto& sym : symbols_)
            if (sym.isFunction && sym.address > 0) populateFunction(program, mem, ramSpace, sym);

        // Defined non-function symbols become labels at their mapped address.
        if (formatName_ == "ELF") populateELFLabels(program, ramSpace);
        for (const auto& sym : symbols_) {
            if (formatName_ != "COFF" || sym.isFunction || sym.address == 0) continue;
            Address symAddr(ramSpace, static_cast<int64_t>(sym.address));
            if (mem->getBlock(symAddr)) symTable->createLabel(symAddr, symbolName(sym.name), SourceType::IMPORTED);
        }

        for (const auto& imp : imports_) {
            if (imp.address > 0) {
                Address impAddr(ramSpace, static_cast<int64_t>(imp.address));
                if (formatName_ == "ELF") {
                    // The name belongs to the PLT entry. The GOT slot beside it is a pointer to the import.
                    const MemoryBlock* block = mem->getBlock(impAddr);
                    if (!block || !block->isExecute() || isELFRelocated(imp.address, 1)) continue;
                }
                symTable->createLabel(impAddr, symbolName(imp.functionName), SourceType::IMPORTED);
            }
        }

        if (formatName_ == "ELF") {
            populateELFExternals(program, mem, ramSpace);
            populateELFRelocations(program, ramSpace);
        }

        // GP-5900: normal exports become labels at their image address;
        // forwarded exports (RVA inside the export directory) become an
        // external target function plus a thunk function in EXTERNAL space.
        AddressSpace* externalSpace = nullptr;
        long nextExternalSymbolId = 0;
        uint64_t nextExternalOffset = 0;
        for (const auto& exp : exports_) {
            if (exp.address > 0) {
                Address expAddr(ramSpace, static_cast<int64_t>(exp.address));
                symTable->createLabel(expAddr, symbolName(exp.name), SourceType::IMPORTED);
                continue;
            }
            if (!exp.isForwarder || exp.forwarderString.empty()) continue;

            std::string libName, symName;
            size_t dot = exp.forwarderString.find('.');
            if (dot != std::string::npos) {
                libName = exp.forwarderString.substr(0, dot);
                symName = exp.forwarderString.substr(dot + 1);
            } else {
                libName = exp.forwarderString;
                symName = exp.forwarderString;
            }
            if (libName.empty() || symName.empty()) continue;
            libName = symbolName(libName);
            symName = symbolName(symName);
            const std::string exportName = symbolName(exp.name);

            if (!externalSpace) {
                externalSpace =
                    const_cast<AddressSpace*>(addrFactory->getAddressSpace("EXTERNAL"));
                if (!externalSpace) {
                    auto space = std::make_unique<GenericAddressSpace>(
                        "EXTERNAL", 64, AddressSpace::TYPE_EXTERNAL, 0, 0, 0x7FFFFFFFLL);
                    externalSpace = space.get();
                    addrFactory->addAddressSpace(std::move(space));
                }
            }

            ExternalManager* externals = program->getExternalManager();
            auto ensureLibrary = [&](const std::string& lib) -> Namespace* {
                Namespace* global = symTable->getGlobalNamespace();
                if (Namespace* ns = symTable->getNamespace(lib, global)) return ns;
                if (externals) externals->addExternalLibrary(lib, "");
                return symTable->createNameSpace(global, lib, SourceType::IMPORTED);
            };

            // Target: external function in the forwarded library.
            Function* target = nullptr;
            if (externals) {
                if (ExternalLocation* el = externals->getExternalLocation(libName, symName)) {
                    target = funcMgr->getFunctionAt(el->getAddress());
                }
            }
            if (!target) {
                Address targetAddr(externalSpace, static_cast<int64_t>(nextExternalOffset++));
                Namespace* libNs = ensureLibrary(libName);
                long targetSymId = nextExternalSymbolId++;
                symTable->createExternalSymbol(targetSymId, symName, targetAddr, libNs,
                                               SourceType::IMPORTED, true);
                if (externals) {
                    externals->addExternalLocation(libName, symName, targetAddr, targetSymId,
                                                   "", true);
                }
                AddressSet body(targetAddr, targetAddr);
                target = funcMgr->createFunction(symName, targetAddr, body, SourceType::IMPORTED);
                if (target) target->setExternal(true);
            }
            if (!target) continue;

            // Thunk: the forwarded export itself, in the exporting DLL's library.
            std::string thunkLib = exp.dllName.empty() ? "UNKNOWN" : symbolName(exp.dllName);
            if (externals) {
                if (ExternalLocation* el = externals->getExternalLocation(thunkLib, exportName)) {
                    if (funcMgr->getFunctionAt(el->getAddress())) continue;
                }
            }
            Address thunkAddr(externalSpace, static_cast<int64_t>(nextExternalOffset++));
            Namespace* thunkNs = ensureLibrary(thunkLib);
            long thunkSymId = nextExternalSymbolId++;
            symTable->createExternalSymbol(thunkSymId, exportName, thunkAddr, thunkNs,
                                           SourceType::IMPORTED, true);
            if (externals) {
                externals->addExternalLocation(thunkLib, exportName, thunkAddr, thunkSymId,
                                               exp.forwarderString, true);
            }
            AddressSet body(thunkAddr, thunkAddr);
            Function* thunk = funcMgr->createFunction(exportName, thunkAddr, body,
                                                      SourceType::IMPORTED);
            if (thunk) {
                thunk->setExternal(true);
                thunk->setThunk(true);
                thunk->setThunkedFunction(target);
            }
        }

        if (elfPltHeader_ != 0) {
            Address header(ramSpace, static_cast<int64_t>(elfPltHeader_));
            funcMgr->createFunction(AutoNaming::name("func", header), nullptr, header,
                                    AddressSet(header, header), SourceType::ANALYSIS);
        }

        if (entryPoint_ > 0) {
            Address entryAddr(ramSpace, static_cast<int64_t>(entryPoint_));
            // The program keeps base 0 for an ELF: analyzers add the program's
            // base to 32-bit words as PE RVAs (DataSectionFunctionScanner), and
            // an ELF has no such words, so its real base would invent functions.
            Address baseAddr(ramSpace,
                formatName_ == "ELF" ? 0 : static_cast<int64_t>(imageBase_));
            program->setImageBase(baseAddr);

            if (funcMgr && !funcMgr->getFunctionAt(entryAddr)) {
                // Initial body is a single byte: real extents are assigned by
                // discovery + FunctionBodyFinalizer. A wider guess (e.g. +64)
                // permanently suppresses nearby functions — getFunctionContaining
                // and the pattern scan both treat the range as taken
                // (aarch64_pie: entry+64 swallowed the real function at +20).
                AddressSet body(entryAddr, entryAddr);
                try {
                    funcMgr->createFunction("entry", entryAddr, body, SourceType::ANALYSIS);
                } catch (const std::exception&) {
                    // Existing analyzed/imported functions may overlap the entry range.
                }
            }
        }

        return true;
    }

private:
    // A record has the values {symbol index, addend} and, if the loader wrote the word, what the file has there.
    void populateELFRelocations(ProgramDB* program, AddressSpace* ramSpace) const {
        auto* table = dynamic_cast<RelocationTableImpl*>(program->getRelocationTable());
        if (!table) return;
        const size_t ptr = static_cast<size_t>(bitness_ / 8);
        for (const auto& r : relocations_) {
            const auto written = std::lower_bound(elfPointers_.begin(), elfPointers_.end(), r.address,
                [](const std::pair<uint64_t, uint64_t>& p, uint64_t va) { return p.first < va; });
            const uint64_t off = phdrVaToFileOffset(r.address);
            std::vector<uint8_t> bytes;
            if (written != elfPointers_.end() && written->first == r.address && off < rawData_.size() &&
                ptr <= rawData_.size() - off)
                bytes.assign(rawData_.begin() + static_cast<std::ptrdiff_t>(off),
                             rawData_.begin() + static_cast<std::ptrdiff_t>(off + ptr));
            table->addRelocation(Address(ramSpace, static_cast<int64_t>(r.address)),
                                 bytes.empty() ? Relocation::Status::UNSUPPORTED : Relocation::Status::APPLIED,
                                 static_cast<int>(r.type), {static_cast<int64_t>(r.symbolIndex), r.addend}, bytes,
                                 symbolName(r.symbolName));
        }
        for (const uint64_t at : elfGotHeads_) {
            const auto first = rawData_.begin() + static_cast<std::ptrdiff_t>(phdrVaToFileOffset(at));
            table->addRelocation(Address(ramSpace, static_cast<int64_t>(at)), Relocation::Status::APPLIED_OTHER, 0, {},
                                 std::vector<uint8_t>(first, first + static_cast<std::ptrdiff_t>(ptr)), "");
        }
    }

    void populateFunction(ProgramDB* program, DefaultMemory* mem, AddressSpace* ramSpace, const SymbolInfo& sym) {
        FunctionManager* funcMgr = program->getFunctionManager();
        Address entryAddr(ramSpace, static_cast<int64_t>(sym.address));
        uint64_t bodyEnd = sym.size > 0 ? sym.address + sym.size - 1 : sym.address;
        Address endAddr(ramSpace, static_cast<int64_t>(bodyEnd));
        // st_size is untrusted: an extent that leaves the block, or runs
        // into another function, is replaced by the entry alone. An entry
        // inside another function (also an alias of it) gets no function.
        MemoryBlock* block = mem->getBlock(entryAddr);
        if (!block || endAddr < entryAddr || !block->contains(endAddr)) endAddr = entryAddr;
        const auto primary = elfPrimaryNames_.find(sym.address);
        const std::string name = symbolName(primary == elfPrimaryNames_.end() ? sym.name : primary->second);
        if (!funcMgr->createFunction(name, nullptr, entryAddr, AddressSet(entryAddr, endAddr),
                                     SourceType::IMPORTED))
            funcMgr->createFunction(name, nullptr, entryAddr, AddressSet(entryAddr, entryAddr),
                                    SourceType::IMPORTED);
        // GP-6766: STO_MIPS16 functions decode with 16-bit tables
        // (SLEIGH MIPS16e via ISA_MODE context; native Capstone
        // decodes them as microMIPS - lengths plausible, names differ).
        // st_size may be 0 (hand-written asm); still record a minimal
        // 2-byte range so at least the entry decodes correctly.
        if (sym.isMips16) {
            uint64_t rangeEnd = sym.size > 0 ? sym.address + sym.size
                                             : sym.address + 2;
            program->addMips16Range(sym.address, rangeEnd);
        }
    }

    // Every symbol that does not name its function is a label. The one that Ghidra prefers comes first,
    // which makes it the primary symbol of the address.
    void populateELFLabels(ProgramDB* program, AddressSpace* ramSpace) {
        SymbolTable* symbols = program->getSymbolTable();
        for (const uint64_t address : elfEntries_)
            symbols->addExternalEntryPoint(Address(ramSpace, static_cast<int64_t>(address)));
        // ARM and AArch64 toolchains mark the kind of what follows with $a, $t, $x and $d.
        const bool marks = arch_ == "ARM" || arch_ == "AARCH64" || arch_ == "RISCV";
        for (const bool primary : {true, false})
            for (const auto& sym : symbols_) {
                const auto preferred = elfPrimaryNames_.find(sym.address);
                if (preferred == elfPrimaryNames_.end() || (preferred->second == sym.name) != primary) continue;
                if (sym.elfSymbolType == 3 || sym.elfSymbolType == 4 || sym.elfSymbolType == 6) continue; // section, file, TLS
                if (sym.elfSymbolType == 0 && marks && sym.name[0] == '$') continue;
                // A symbol of data that is not loaded has an address in its section only.
                if (sym.sectionIndex < sections_.size() && !sections_[sym.sectionIndex].isAllocated &&
                    sym.sectionIndex != 0 && !elfFromSegments_) continue;
                // An address need not be in memory: _end is the first one behind it.
                const Address at(ramSpace, static_cast<int64_t>(sym.address));
                const Function* function = program->getFunctionManager()->getFunctionAt(at);
                // Another file may refer to it: STB_GLOBAL, STB_WEAK, STB_GNU_UNIQUE.
                if (sym.binding == 1 || sym.binding == 2 || sym.binding == 10) symbols->addExternalEntryPoint(at);
                if (primary && function) continue;
                Symbol* label = symbols->createLabel(at, symbolName(sym.name), SourceType::IMPORTED);
                if (sym.elfSymbolType == 1) label->setSymbolType(SymbolType::GLOBAL_VARIABLE); // STT_OBJECT
                if (function) label->setPrimary(false);
            }
    }

    // Which symbol names an address, as ElfProgramBuilder of Ghidra 12.1.2 decides (evaluateElfSymbol,
    // checkPrimary): the last function, variable or sized symbol of the tables, except that a name with a
    // version or a leading $ displaces none, and one that begins with no letter none that begins with one.
    // Then .symtab and .dynsym may both have a symbol; keep one.
    void chooseELFSymbols() {
        auto letter = [](const std::string& name) {
            const auto c = static_cast<unsigned char>(name[0]);
            return std::isalpha(c) || c >= 0x80;
        };
        std::unordered_set<std::string> seen;
        std::vector<SymbolInfo> kept;
        for (auto& sym : symbols_) {
            if (sym.elfSymbolType != 3 && sym.elfSymbolType != 4 && sym.elfSymbolType != 6) { // section, file, TLS
                const auto at = elfPrimaryNames_.emplace(sym.address, sym.name);
                std::string& present = at.first->second;
                if (!at.second && (sym.elfSymbolType == 1 || sym.elfSymbolType == 2 || sym.size != 0) &&
                    sym.name.find('@') == std::string::npos && sym.name[0] != '$' &&
                    (letter(sym.name) || !letter(present)))
                    present = sym.name;
            }
            if (seen.insert(sym.name + "@" + std::to_string(sym.address)).second) kept.push_back(std::move(sym));
        }
        symbols_.swap(kept);
        // Ghidra's demangler analysis then gives a function the name that its mangled symbol states. Enigma
        // takes the declared types of the parameters from that name, too, and looks at the function only.
        auto mangled = [](const std::string& name) { return name.compare(0, 2, "_Z") == 0; };
        for (const auto& sym : symbols_) {
            if (!sym.isFunction || !mangled(sym.name) || sym.name.find('@') != std::string::npos) continue;
            std::string& present = elfPrimaryNames_[sym.address];
            if (!mangled(present)) present = sym.name;
        }
    }

    // Create a block. What PT_GNU_RELRO covers is read-only once the relocations are applied, so a writable
    // block that it covers in part becomes several. Ghidra leaves zeros without file bytes writable.
    void createELFBlock(DefaultMemory* mem, const std::string& name, const Address& start,
                        const std::vector<uint8_t>& bytes, bool fromFile, bool read, bool write, bool execute) const {
        const uint64_t first = start.getUnsignedOffset(), end = first + bytes.size();
        for (uint64_t at = first; at < end;) {
            uint64_t stop = end;
            bool writable = write;
            if (write && fromFile) {
                auto next = std::upper_bound(elfReadOnly_.begin(), elfReadOnly_.end(), at,
                                             [](uint64_t a, const auto& range) { return a < range.first; });
                if (next != elfReadOnly_.end()) stop = std::min(stop, next->first);
                if (next != elfReadOnly_.begin() && at < std::prev(next)->second) {
                    stop = std::min(stop, std::prev(next)->second);
                    writable = false;
                }
            }
            const Address from = start.add(static_cast<int64_t>(at - first));
            auto* block = mem->createInitializedBlock(at == first ? name : name + ".split", from,
                                                      static_cast<long long>(stop - at), false);
            block->putBytes(from, bytes.data() + (at - first), static_cast<int>(stop - at));
            block->setPermissions(read, writable, execute);
            at = stop;
        }
    }

    bool isELFRelocated(uint64_t start, uint64_t size) const {
        const auto at = std::lower_bound(elfRelocated_.begin(), elfRelocated_.end(), start);
        return at != elfRelocated_.end() && *at - start < size;
    }

    // The ranges of PT_GNU_RELRO, sorted and without overlaps.
    void findELFReadOnly() {
        elfReadOnly_.clear();
        for (const auto& p : phdrs_)
            if (p.type == 0x6474E552 && p.memsz != 0)
                elfReadOnly_.emplace_back(p.vaddr, p.vaddr + std::min(p.memsz, UINT64_MAX - p.vaddr));
        std::sort(elfReadOnly_.begin(), elfReadOnly_.end());
        size_t kept = 0;
        for (const auto& range : elfReadOnly_) {
            if (kept != 0 && range.first <= elfReadOnly_[kept - 1].second)
                elfReadOnly_[kept - 1].second = std::max(elfReadOnly_[kept - 1].second, range.second);
            else
                elfReadOnly_[kept++] = range;
        }
        elfReadOnly_.resize(kept);
    }

    // Map the file bytes of PT_LOAD segments that no section describes, as the process has them. As in
    // Ghidra, such a block is not executable, so that no analyzer takes it for code, and up to 255 zeros
    // are padding between sections.
    void populateELFSegmentRest(DefaultMemory* mem, AddressSpace* ramSpace, uint64_t& fileBudget) const {
        std::map<uint64_t, uint64_t> mapped; // start -> end of the memory there is, without overlaps
        auto add = [&](uint64_t start, uint64_t end) {
            auto it = mapped.upper_bound(start);
            if (it != mapped.begin() && std::prev(it)->second >= start) --it;
            while (it != mapped.end() && it->first <= end) {
                start = std::min(start, it->first);
                end = std::max(end, it->second);
                it = mapped.erase(it);
            }
            mapped.emplace(start, end);
        };
        for (const MemoryBlock* b : mem->getBlocks())
            add(b->getStart().getUnsignedOffset(), b->getStart().getUnsignedOffset() + static_cast<uint64_t>(b->getSize()));

        for (size_t i = 0; i < phdrs_.size(); ++i) {
            const auto& p = phdrs_[i];
            if (p.type != 1 || p.offset >= rawData_.size()) continue; // PT_LOAD
            const uint64_t end = p.vaddr + std::min({p.filesz, p.memsz, uint64_t{rawData_.size()} - p.offset,
                                                     UINT64_MAX - p.vaddr});
            int part = 0;
            for (uint64_t at = p.vaddr; at < end;) {
                auto next = mapped.upper_bound(at);
                if (next != mapped.begin() && std::prev(next)->second > at) {
                    at = std::prev(next)->second;
                    continue;
                }
                const uint64_t stop = next == mapped.end() ? end : std::min(end, next->first), size = stop - at;
                const auto first = rawData_.begin() + static_cast<std::ptrdiff_t>(p.offset + (at - p.vaddr));
                if (size <= fileBudget && (size > 255 || std::any_of(first, first + static_cast<std::ptrdiff_t>(size),
                                                                     [](uint8_t b) { return b != 0; }))) {
                    fileBudget -= size;
                    std::vector<uint8_t> bytes(first, first + static_cast<std::ptrdiff_t>(size));
                    applyELFPointers(at, bytes.data(), bytes.size());
                    createELFBlock(mem, "segment_" + std::to_string(i) + "." + std::to_string(++part),
                                   Address(ramSpace, static_cast<int64_t>(at)), bytes, true,
                                   (p.flags & 4) != 0, (p.flags & 2) != 0, false);
                }
                at = stop;
            }
            if (p.vaddr < end) add(p.vaddr, end);
        }
    }

    // The undefined symbols as Ghidra has them: a function or a variable of an unknown library, with an
    // address in the artificial block EXTERNAL that the words of its relocations hold.
    void populateELFExternals(ProgramDB* program, DefaultMemory* mem, AddressSpace* ramSpace) {
        ExternalManager* externals = program->getExternalManager();
        SymbolTable* symbols = program->getSymbolTable();
        for (const auto& imp : imports_)
            if (imp.functionName == "(dynamic)" && !imp.libraryName.empty())
                externals->addExternalLibrary(symbolName(imp.libraryName), "");
        if (elfExternalBase_ == 0) return;

        if (elfExternalSize_ != 0) {
            auto* block = mem->createUninitializedBlock(MemoryBlock::EXTERNAL_BLOCK_NAME,
                Address(ramSpace, static_cast<int64_t>(elfExternalBase_)), static_cast<long long>(elfExternalSize_), false);
            block->setPermissions(true, true, false);
            block->setArtificial(true);
            block->setComment("NOTE: This block is artificial and allows ELF Relocations to work correctly");
        }

        auto& spaces = dynamic_cast<ProgramAddressFactory&>(*program->getAddressFactory());
        auto* space = const_cast<AddressSpace*>(spaces.getAddressSpace("EXTERNAL"));
        if (!space) {
            auto made = std::make_unique<GenericAddressSpace>("EXTERNAL", 64, AddressSpace::TYPE_EXTERNAL, 0);
            space = made.get();
            spaces.addAddressSpace(std::move(made));
        }
        const std::string library = Library::UNKNOWN;
        externals->addExternalLibrary(library, "");
        Namespace* ns = symbols->getNamespace(library, symbols->getGlobalNamespace());
        if (!ns) ns = symbols->createNameSpace(symbols->getGlobalNamespace(), library, SourceType::IMPORTED);
        for (const auto& e : elfExternals_) {
            const std::string name = symbolName(e.name);
            const Address at(space, static_cast<int64_t>(e.address));
            // STT_FUNC, STT_GNU_IFUNC, and a function-like mangled STT_NOTYPE symbol: Ghidra's Demangler
            // GNU gives the last one an external and an EXTERNAL-block function too (119 on vcs1, the
            // _Z NOTYPE symbols), while a data mangled name (vtable, typeinfo, static data) stays a variable.
            const bool isFunction = e.type == 2 || e.type == 10 || (e.type == 0 && mangledFunction(e.name));
            Symbol* symbol = symbols->createLabel(at, name, ns, SourceType::IMPORTED);
            symbol->setExternal(true);
            symbol->setSymbolType(isFunction ? SymbolType::FUNCTION : SymbolType::GLOBAL_VARIABLE);
            externals->addExternalLocation(library, name, at, symbol->getID(), name, isFunction);
            if (isFunction) {
                // As in Ghidra, an external function has no body: min and max are none, size and ranges 0.
                // The address in the EXTERNAL space is its identity only.
                Function* f = program->getFunctionManager()->createFunction(name, nullptr, at, AddressSet(),
                                                                            SourceType::IMPORTED);
                if (f) f->setExternal(true);
                // As in Ghidra, the function at the PLT entry is a thunk of the one in the library.
                Function* entry = e.entry == 0 ? nullptr : program->getFunctionManager()->getFunctionAt(
                    Address(ramSpace, static_cast<int64_t>(e.entry + elfLoadBias_)));
                if (f && entry && entry != f) {
                    entry->setThunk(true);
                    entry->setThunkedFunction(f);
                }
                // Ghidra also has a function at the symbol's address in the memory block EXTERNAL: a
                // one-byte thunk of the external function (min=max=address, size=1, ranges=1, thunked
                // "external NAME", library <EXTERNAL>). An undefined symbol with a value has no place in
                // the block, and its PLT entry is a thunk of the external function itself.
                if (f && e.entry == 0 && e.address >= elfExternalBase_ &&
                    e.address < elfExternalBase_ + elfExternalSize_) {
                    const Address blockAddr(ramSpace, static_cast<int64_t>(e.address));
                    Function* thunk = program->getFunctionManager()->createFunction(
                        name, nullptr, blockAddr, AddressSet(blockAddr, blockAddr), SourceType::IMPORTED);
                    if (thunk) {
                        thunk->setThunk(true);
                        thunk->setThunkedFunction(f);
                        // The PLT stub of the import thunks to this block function (Ghidra's PLT stub
                        // thunked value is the block address). The import records carry the target to the
                        // function discovery, whose candidates create the stub functions.
                        for (auto& imp : imports_)
                            if ((imp.functionName == e.name || symbolName(imp.functionName) == name) &&
                                imp.thunkTarget == 0)
                                imp.thunkTarget = e.address;
                    }
                }
            } else if (e.entry == 0) {
                Symbol* label = symbols->createLabel(Address(ramSpace, static_cast<int64_t>(e.address)), name,
                                                     SourceType::IMPORTED);
                label->setSymbolType(SymbolType::GLOBAL_VARIABLE);
            }
        }
    }

    // A mangled STT_NOTYPE symbol is the function Ghidra's Demangler GNU makes of it only when what it
    // demangles to is a function (a parameter list), not a vtable, typeinfo or static data object.
    static bool mangledFunction(const std::string& name) {
        if (name.compare(0, 2, "_Z") != 0) return false;
        int status = 0;
        char* raw = abi::__cxa_demangle(name.c_str(), nullptr, nullptr, &status);
        if (status != 0 || !raw) return false;
        const std::string text(raw);
        std::free(raw);
        if (text.find('(') == std::string::npos) return false;
        for (const char* data : {"vtable for ", "construction vtable for ", "typeinfo for ",
                                 "typeinfo name for ", "VTT for ", "guard variable for "})
            if (text.compare(0, std::char_traits<char>::length(data), data) == 0) return false;
        return true;
    }

    // A name as the symbol table accepts it; Ghidra's replacement for the rest.
    static std::string symbolName(const std::string& name) {
        return SymbolUtilities::replaceInvalidChars(name, true);
    }

    static constexpr uint64_t INVALID_FILE_OFFSET = std::numeric_limits<uint64_t>::max();

    void reset() {
        formatName_.clear();
        arch_.clear();
        bitness_ = 32;
        entryPoint_ = 0;
        imageBase_ = 0;
        phdrs_.clear();
        elfImageEnd_ = 0;
        elfLoadBias_ = 0;
        elfPointers_.clear();
        elfPltHeader_ = 0;
        elfReadOnly_.clear();
        elfEntries_.clear();
        elfGotHeads_.clear();
        elfRelocated_.clear();
        elfFromSegments_ = false;
        elfPrimaryNames_.clear();
        elfExternals_.clear();
        elfExternalIndex_.clear();
        elfExternalBase_ = elfExternalSize_ = 0;
        fileSize_ = 0;
        rawData_.clear();
        sections_.clear();
        symbols_.clear();
        imports_.clear();
        exports_.clear();
        relocations_.clear();
        cpusubtype_ = 0;
        dysymtabIndirectSymOffset_ = 0;
        dysymtabIndirectSymCount_ = 0;
        machONlistNames_.clear();
        machoDylibNames_.clear();
        machoSegments_.clear();
        machoTextAddr_ = 0;
        chainedFixupsOff_ = 0;
        chainedFixupsSize_ = 0;
        dyldCacheImages_.clear();
        isDyldCache_ = false;
    }

    static uint64_t getSectionSpan(const SectionInfo& section) {
        return std::max(section.virtualSize, section.fileSize);
    }

    const SectionInfo* findSectionContaining(uint64_t address) const {
        for (const auto& section : sections_) {
            uint64_t span = getSectionSpan(section);
            // .symtab, .debug_*... have sh_addr 0 but are not in the image.
            if (!section.isAllocated) continue;
            if (span == 0 || address < section.virtualAddress) {
                continue;
            }
            if (address - section.virtualAddress < span) {
                return &section;
            }
        }
        return nullptr;
    }

    bool addressToFileOffset(uint64_t address, uint64_t& fileOffset) const {
        if (const SectionInfo* section = findSectionContaining(address)) {
            uint64_t withinSection = address - section->virtualAddress;
            if (withinSection >= section->fileSize) {
                return false;
            }
            fileOffset = section->fileOffset + withinSection;
            return fileOffset < rawData_.size();
        }

        if (formatName_ == "PE" && imageBase_ != 0 && address >= imageBase_) {
            uint64_t headerOffset = address - imageBase_;
            if (headerOffset < rawData_.size()) {
                fileOffset = headerOffset;
                return true;
            }
        }

        if (formatName_ == "ELF" && !phdrs_.empty()) {
            // Outside every section only a PT_LOAD segment maps file bytes.
            fileOffset = phdrVaToFileOffset(address);
            return fileOffset < rawData_.size();
        }

        if (address < rawData_.size()) {
            fileOffset = address;
            return true;
        }

        return false;
    }

    bool isValidFileOffset(uint64_t offset) const {
        return offset != INVALID_FILE_OFFSET && offset < rawData_.size();
    }

    bool parsePE() {
        formatName_ = "PE";

        uint32_t e_lfanew = coff32(0x3C);
        if (uint64_t{e_lfanew} + 24 > rawData_.size()) return false;

        uint32_t peSig = coff32(e_lfanew);
        if (peSig != 0x00004550) return false;

        uint16_t machine = coff16(e_lfanew + 4);
        uint16_t numSections = coff16(e_lfanew + 6);
        uint16_t optHeaderSize = coff16(e_lfanew + 20);

        switch (machine) {
            case 0x14c: arch_ = "x86"; bitness_ = 32; break;
            case 0x8664: arch_ = "x86"; bitness_ = 64; break;
            case 0x1c0: arch_ = "ARM"; bitness_ = 32; break;
            case 0xAA64: arch_ = "AARCH64"; bitness_ = 64; break;
            default: arch_ = "unknown"; bitness_ = 32; break;
        }

        uint64_t optHeaderOffset = uint64_t{e_lfanew} + 24;
        if (optHeaderOffset + optHeaderSize > rawData_.size()) return false;

        uint16_t magic = coff16(optHeaderOffset);
        if (magic == 0x10b) {
            if (optHeaderSize < 32) return false;
            imageBase_ = coff32(optHeaderOffset + 28);
            entryPoint_ = imageBase_ + coff32(optHeaderOffset + 16);
        } else if (magic == 0x20b) {
            if (optHeaderSize < 32) return false;
            imageBase_ = coff64(optHeaderOffset + 24);
            entryPoint_ = imageBase_ + coff32(optHeaderOffset + 16);
        }

        uint64_t sectionOffset = optHeaderOffset + optHeaderSize;
        for (uint16_t i = 0; i < numSections; ++i) {
            if (sectionOffset + 40 > rawData_.size()) break;

            SectionInfo section{};
            char nameBuf[9] = {0};
            std::memcpy(nameBuf, rawData_.data() + sectionOffset, 8);
            section.name = nameBuf;

            section.virtualSize = coff32(sectionOffset + 8);
            section.virtualAddress = imageBase_ + coff32(sectionOffset + 12);
            section.fileSize = coff32(sectionOffset + 16);
            section.fileOffset = coff32(sectionOffset + 20);

            uint32_t chars = coff32(sectionOffset + 36);
            section.isReadable = (chars & 0x40000000) != 0;
            section.isWritable = (chars & 0x80000000) != 0;
            section.isExecutable = (chars & 0x20000000) != 0;

            boundSection(section);
            sections_.push_back(section);
            sectionOffset += 40;
        }

        parseImports();
        parseExports();
        parseRelocations();

        return true;
    }

    uint16_t elf16(size_t off) const {
        if (off > rawData_.size() || rawData_.size() - off < 2) return 0;
        uint16_t v;
        std::memcpy(&v, rawData_.data() + off, sizeof(v)); // off need not be aligned
        if (elfBigEndian_) return static_cast<uint16_t>((v >> 8) | (v << 8));
        return v;
    }

    uint32_t elf32(size_t off) const {
        if (off > rawData_.size() || rawData_.size() - off < 4) return 0;
        uint32_t v;
        std::memcpy(&v, rawData_.data() + off, sizeof(v)); // off need not be aligned
        if (elfBigEndian_)
            return ((v & 0xFF) << 24) | ((v & 0xFF00) << 8) | ((v >> 8) & 0xFF00) | (v >> 24);
        return v;
    }

    int32_t elfs32(size_t off) const { return static_cast<int32_t>(elf32(off)); }

    uint64_t elf64(size_t off) const {
        if (off > rawData_.size() || rawData_.size() - off < 8) return 0;
        uint64_t v;
        std::memcpy(&v, rawData_.data() + off, sizeof(v)); // off need not be aligned
        if (elfBigEndian_)
            return ((v & 0xFFULL) << 56) | ((v & 0xFF00ULL) << 40) | ((v & 0xFF0000ULL) << 24) |
                   ((v & 0xFF000000ULL) << 8) | ((v >> 8) & 0xFF000000ULL) |
                   ((v >> 24) & 0xFF0000ULL) | ((v >> 40) & 0xFF00ULL) | (v >> 56);
        return v;
    }

    int64_t elfs64(size_t off) const { return static_cast<int64_t>(elf64(off)); }

    // The offset of header `index` of a table. All three numbers come from the file: one that they put beyond
    // any file becomes an offset that no reader accepts, also when it adds the offset of a field.
    static uint64_t elfHeaderAt(uint64_t table, uint32_t index, uint16_t size) {
        const uint64_t limit = UINT64_MAX / 2, at = uint64_t{index} * size; // less than 2^48
        return table > limit ? limit : table + at;
    }

    // Bounded little-endian readers for PE, COFF and Mach-O.
    uint16_t coff16(uint64_t off) const {
        if (off > rawData_.size() || rawData_.size() - off < 2) return 0;
        return static_cast<uint16_t>(rawData_[off]) |
               (static_cast<uint16_t>(rawData_[off + 1]) << 8);
    }

    uint32_t coff32(uint64_t off) const {
        if (off > rawData_.size() || rawData_.size() - off < 4) return 0;
        return static_cast<uint32_t>(rawData_[off]) |
               (static_cast<uint32_t>(rawData_[off + 1]) << 8) |
               (static_cast<uint32_t>(rawData_[off + 2]) << 16) |
               (static_cast<uint32_t>(rawData_[off + 3]) << 24);
    }

    uint64_t coff64(uint64_t off) const {
        if (off > rawData_.size() || rawData_.size() - off < 8) return 0;
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(rawData_[off + i]) << (8 * i);
        return v;
    }

    bool isCoffMachine(uint16_t machine) const {
        switch (machine) {
            case 0x8664:  // AMD64
            case 0xAA64:  // ARM64
            case 0x14C:   // I386
            case 0x1C0:   // ARM
            case 0x1C4:   // ARMNT
            case 0x1C2:   // THUMB
                return true;
            default:
                return false;
        }
    }

    bool parseELF() {
        formatName_ = "ELF";
        bitness_ = (rawData_[4] == 2) ? 64 : 32;
        elfBigEndian_ = (rawData_.size() >= 6 && rawData_[5] == 2);

        uint16_t machine = elf16(18);
        switch (machine) {
            case 0x03: arch_ = "x86"; break;
            case 0x3E: arch_ = "x86"; break;
            case 0x28: arch_ = "ARM"; break;
            case 0xB7: arch_ = "AARCH64"; break;
            case 0x08: arch_ = "MIPS"; break;
            case 0x14: arch_ = "PowerPC"; break;
            case 0x15: arch_ = "PowerPC"; break;
            case 0xF3: arch_ = "RISCV"; break;
            default: arch_ = "unknown"; break;
        }

        if (bitness_ == 32) {
            entryPoint_ = elf32(24);
        } else {
            entryPoint_ = elf64(24);
        }

        parseELFProgramHeaders();
        findELFImageRange();

        if (bitness_ == 32) {
            parseELF32();
        } else {
            parseELF64();
        }

        parseELFSymbols();
        parseELFImports();
        parseELFRelocations();

        // GP-7056: with section headers stripped (e_shoff == 0) the passes
        // above find nothing; recover segments + dynamic imports from the
        // PT_DYNAMIC program header instead.
        if (sections_.empty()) parseELFStripped();
        chooseELFSymbols();

        placeELFExternals();
        applyELFRelocations();
        recordELFRelocations();
        addELFEntryFunctions();

        return true;
    }

    // The image base is the page of the lowest PT_LOAD segment, as the kernel
    // and ld.so compute it: 0 for a PIE or shared object, the link address
    // (e.g. 0x400000) otherwise. The first section is not the base: the ELF
    // and program headers precede it.
    void findELFImageRange() {
        uint64_t low = UINT64_MAX;
        for (const auto& p : phdrs_) {
            if (p.type != 1 || p.memsz == 0) continue; // PT_LOAD
            low = std::min(low, p.vaddr);
            elfImageEnd_ = std::max(elfImageEnd_, p.vaddr + std::min(p.memsz, UINT64_MAX - p.vaddr));
        }
        if (low != UINT64_MAX) imageBase_ = low & ~uint64_t{0xFFF};
    }

    // Dynamic relocation numbers that write one pointer, per e_machine.
    // MIPS and PowerPC are not covered: their slots keep the file contents.
    struct ElfPointerRelocs {
        uint32_t absolute, globDat, jumpSlot, relative, irelative;
    };

    bool elfPointerRelocs(ElfPointerRelocs& r) const {
        switch (elf16(18)) {
            case 0x03: r = {1, 6, 7, 8, 42}; return bitness_ == 32;
            case 0x3E: r = {1, 6, 7, 8, 37}; return bitness_ == 64;
            case 0x28: r = {2, 21, 22, 23, 160}; return bitness_ == 32;
            case 0xB7: r = {257, 1025, 1026, 1027, 1032}; return bitness_ == 64;
            case 0xF3: r = {bitness_ == 64 ? 2u : 1u, UINT32_MAX, 5, 3, 58}; return true;
            default: return false;
        }
    }

    // The entries of PT_DYNAMIC, by tag.
    std::map<uint64_t, uint64_t> readELFDynamic() const {
        const uint64_t ptr = bitness_ / 8;
        auto word = [&](uint64_t off) -> uint64_t { return ptr == 8 ? elf64(off) : elf32(off); };
        std::map<uint64_t, uint64_t> dyn;
        for (const auto& p : phdrs_) {
            if (p.type != 2) continue; // PT_DYNAMIC
            for (uint64_t i = 0; i + 2 * ptr <= p.filesz; i += 2 * ptr) {
                if (p.offset + i + 2 * ptr > rawData_.size()) break;
                uint64_t tag = word(p.offset + i);
                if (tag == 0) break;
                dyn[tag] = word(p.offset + i + ptr);
            }
        }
        return dyn;
    }

    // Every entry of the relocation tables: those that have a section, else those of PT_DYNAMIC.
    void recordELFRelocations() {
        const bool is64 = bitness_ == 64;
        const uint64_t ptr = is64 ? 8 : 4;
        auto word = [&](uint64_t off) -> uint64_t { return is64 ? elf64(off) : elf32(off); };
        // Each entry of a sound file is read once; tables that share their bytes must not multiply it.
        uint64_t left = rawData_.size() / ptr;
        ElfPointerRelocs kinds{};
        const uint32_t relative = elfPointerRelocs(kinds) ? kinds.relative : 0;
        auto add = [&](uint64_t address, uint32_t type, uint64_t symbol, const std::string& name, bool hasAddend,
                       uint64_t addend) {
            if (!hasAddend) { // a REL table: it is at the address
                const uint64_t at = phdrVaToFileOffset(address);
                addend = at == INVALID_FILE_OFFSET ? 0 : word(at);
            }
            RelocationInfo r{};
            r.address = address;
            r.type = type;
            r.symbolName = name;
            r.symbolIndex = symbol;
            r.addend = is64 ? static_cast<int64_t>(addend) : static_cast<int32_t>(addend);
            relocations_.push_back(r);
        };
        // `base` is what the addresses of the table are relative to.
        auto table = [&](uint64_t off, uint64_t size, bool rela, uint64_t base, uint64_t symtab, uint64_t strtab) {
            const uint64_t ent = (rela ? 3 : 2) * ptr;
            if (off >= rawData_.size()) return;
            for (uint64_t i = 0; i + ent <= size && off + i + ent <= rawData_.size() && left != 0; i += ent) {
                --left;
                const uint64_t info = word(off + i + ptr);
                const uint32_t type = static_cast<uint32_t>(is64 ? info & 0xFFFFFFFF : info & 0xFF);
                const uint64_t symbol = is64 ? info >> 32 : info >> 8;
                if (type == 0) continue; // R_*_NONE
                std::string name;
                if (symbol != 0 && symtab < rawData_.size())
                    if (const uint32_t at = elf32(symtab + symbol * (is64 ? 24 : 16))) name = readStringAtOffset(strtab + at);
                add(base + word(off + i), type, symbol, name, rela, rela ? word(off + i + 2 * ptr) : 0);
            }
        };
        auto packed = [&](uint64_t off, uint64_t size) { // DT_RELR
            if (off < rawData_.size() && relative != 0)
                forEachELFRelr(off, size, [&](uint64_t va) {
                    if (left == 0) return;
                    --left;
                    add(va, relative, 0, "", false, 0);
                });
        };

        const uint64_t shoff = is64 ? elf64(40) : elf32(32);
        const uint16_t shentsize = elf16(is64 ? 58 : 46), shnum = elf16(is64 ? 60 : 48);
        // The fields of section header i at the offsets for ELF64 and ELF32.
        auto header = [&](uint64_t i, uint64_t at64, uint64_t at32) { return word(elfHeaderAt(shoff, i, shentsize) + (is64 ? at64 : at32)); };
        bool found = false;
        for (uint64_t i = 0; shoff != 0 && i < shnum; ++i) {
            const uint32_t type = elf32(elfHeaderAt(shoff, i, shentsize) + 4);
            if (type != 4 && type != 9 && type != 19) continue; // SHT_RELA, SHT_REL, SHT_RELR
            found = true;
            const uint64_t off = header(i, 24, 16), size = header(i, 32, 20);
            if (type == 19) {
                packed(off, size);
                continue;
            }
            const uint32_t symbols = elf32(elfHeaderAt(shoff, i, shentsize) + (is64 ? 40 : 24)); // sh_link
            const uint32_t strings = elf32(elfHeaderAt(shoff, symbols, shentsize) + (is64 ? 40 : 24));
            // In an object file an address is an offset into the section sh_info.
            const uint64_t base = elf16(16) == 1 ? header(elf32(elfHeaderAt(shoff, i, shentsize) + (is64 ? 44 : 28)), 16, 12) : 0;
            table(off, size, type == 4, base, symbols != 0 ? header(symbols, 24, 16) : INVALID_FILE_OFFSET,
                  header(strings, 24, 16));
        }
        if (found) return;
        auto dyn = readELFDynamic();
        const uint64_t symtab = dyn.count(6) ? phdrVaToFileOffset(dyn[6]) : INVALID_FILE_OFFSET;
        const uint64_t strtab = dyn.count(5) ? phdrVaToFileOffset(dyn[5]) : INVALID_FILE_OFFSET;
        if (dyn.count(7)) table(phdrVaToFileOffset(dyn[7]), dyn[8], true, 0, symtab, strtab);
        if (dyn.count(17)) table(phdrVaToFileOffset(dyn[17]), dyn[18], false, 0, symtab, strtab);
        if (dyn.count(23)) table(phdrVaToFileOffset(dyn[23]), dyn[2], dyn[20] == 7, 0, symtab, strtab);
        if (dyn.count(36)) packed(phdrVaToFileOffset(dyn[36]), dyn[35]);
    }

    // Call `visit` with the link-time address of every pointer of a DT_RELR table: an even word is an
    // address to relocate; an odd word is a bitmap over the pointers that follow the last one.
    template <class Visit>
    void forEachELFRelr(uint64_t off, uint64_t size, Visit visit) const {
        const uint64_t ptr = bitness_ / 8;
        uint64_t next = 0;
        for (uint64_t i = 0; i + ptr <= size && off + i + ptr <= rawData_.size(); i += ptr) {
            uint64_t e = ptr == 8 ? elf64(off + i) : elf32(off + i);
            if ((e & 1) == 0) {
                visit(e);
                next = e + ptr;
                continue;
            }
            for (uint64_t k = 0; (e >>= 1) != 0; ++k)
                if (e & 1) visit(next + k * ptr);
            next += (8 * ptr - 1) * ptr;
        }
    }

    // The addresses at which the system enters the program. A function that only the dynamic table names
    // gets the name Ghidra gives it. The addresses
    // are in the arrays once the relocations are applied, or from the start if the file is linked at a
    // fixed address.
    void addELFEntryFunctions() {
        auto dyn = readELFDynamic();
        std::unordered_set<uint64_t> functions{entryPoint_}; // that one is named "entry"
        for (const auto& s : symbols_)
            if (s.isFunction) functions.insert(s.address);
        std::map<uint64_t, uint64_t> code; // start -> end
        for (const auto& s : sections_)
            if (s.isAllocated && s.isExecutable && s.virtualSize != 0) {
                uint64_t& end = code[s.virtualAddress];
                end = std::max(end, s.virtualAddress + s.virtualSize);
            }
        auto add = [&](const std::string& name, uint64_t address) {
            auto section = code.upper_bound(address);
            if (section == code.begin() || address >= std::prev(section)->second) return;
            elfEntries_.push_back(address);
            if (!functions.insert(address).second) return;
            SymbolInfo sym{};
            sym.name = name;
            sym.address = address;
            sym.isFunction = true;
            sym.elfSymbolType = 2;
            symbols_.push_back(sym);
            elfPrimaryNames_[address] = name;
        };
        auto addArray = [&](const std::string& name, uint64_t tag, uint64_t sizeTag) {
            if (!dyn.count(tag) || !dyn.count(sizeTag)) return;
            const size_t ptr = static_cast<size_t>(bitness_ / 8);
            const auto bytes = getBytes(dyn[tag], static_cast<size_t>(std::min<uint64_t>(dyn[sizeTag], rawData_.size())));
            for (size_t i = 0; (i + 1) * ptr <= bytes.size(); ++i) {
                uint64_t address = 0;
                for (size_t k = 0; k < ptr; ++k)
                    address = address << 8 | bytes[i * ptr + (elfBigEndian_ ? k : ptr - 1 - k)];
                add(name + std::to_string(i), address);
            }
        };
        add("entry", entryPoint_);
        if (dyn.count(12)) add("_DT_INIT", dyn[12]);
        if (dyn.count(13)) add("_DT_FINI", dyn[13]);
        addArray("_INIT_", 25, 27);
        addArray("_PREINIT_", 32, 33);
        addArray("_FINI_", 26, 28);
    }

    // The first word of a global offset table holds the link-time address of _DYNAMIC, and no relocation says
    // so. As Ghidra does (ElfDefaultGotPltMarkup.processGOT), move it with the image. ld.so leaves it alone.
    void moveELFGotHeads() {
        elfGotHeads_.clear();
        if (elfLoadBias_ == 0) return;
        uint64_t dynamic = 0;
        for (const auto& p : phdrs_)
            if (p.type == 2 && dynamic == 0) dynamic = p.vaddr; // PT_DYNAMIC
        if (dynamic == 0) return;
        std::set<uint64_t> tables;
        if (elfFromSegments_) {
            auto dyn = readELFDynamic();
            if (dyn.count(3) && dyn.count(23)) tables.insert(dyn[3] + elfLoadBias_); // DT_PLTGOT, DT_JMPREL
        } else {
            for (const auto& s : sections_)
                if (s.isAllocated && s.type != 8 && s.virtualSize != 0 && s.name.compare(0, 4, ".got") == 0)
                    tables.insert(s.virtualAddress);
        }
        for (const uint64_t table : tables) {
            const uint64_t at = phdrVaToFileOffset(table);
            if (at == INVALID_FILE_OFFSET || rawData_.size() - at < static_cast<uint64_t>(bitness_ / 8) ||
                (bitness_ == 64 ? elf64(at) : elf32(at)) != dynamic - elfLoadBias_) continue;
            elfPointers_.emplace_back(table, dynamic);
            elfGotHeads_.push_back(table);
        }
    }

    // Compute the pointers that ld.so would write for this load address from
    // the PT_DYNAMIC tables (DT_RELA, DT_REL, DT_RELR, DT_JMPREL). They are
    // kept beside rawData_, which stays the unmodified file, and getBytes()
    // lays them over it. The word of an undefined symbol holds the address
    // that stands for it in the EXTERNAL block: what the file has there, zero
    // or the link-time address of a PLT entry, is not what the program sees.
    void applyELFRelocations() {
        elfPointers_.clear();
        elfPltHeader_ = 0;
        moveELFGotHeads();
        ElfPointerRelocs kinds{};
        if (!elfPointerRelocs(kinds)) return;

        const bool is64 = bitness_ == 64;
        const uint64_t ptr = is64 ? 8 : 4;
        auto word = [&](uint64_t off) -> uint64_t { return is64 ? elf64(off) : elf32(off); };
        // Every address inside the file is a link-time address.
        auto fileOffsetOf = [&](uint64_t linkVa) {
            return phdrVaToFileOffset(linkVa + elfLoadBias_);
        };
        auto put = [&](uint64_t linkVa, uint64_t value) {
            elfPointers_.emplace_back(linkVa + elfLoadBias_, value);
        };

        auto dyn = readELFDynamic();
        std::vector<uint64_t> jumpSlots;
        const uint64_t symtab = dyn.count(6) ? fileOffsetOf(dyn[6]) : INVALID_FILE_OFFSET;
        const uint64_t strtab = dyn.count(5) ? fileOffsetOf(dyn[5]) : INVALID_FILE_OFFSET;

        // The address of an undefined symbol, 0 if it has none.
        std::unordered_map<uint64_t, uint64_t> known;
        auto externalOf = [&](uint64_t sym, uint64_t entry) -> uint64_t {
            const auto at = known.emplace(sym, 0);
            if (at.second && strtab != INVALID_FILE_OFFSET) {
                const auto found = elfExternalIndex_.find(readStringAtOffset(strtab + elf32(entry)));
                if (found != elfExternalIndex_.end()) at.first->second = elfExternals_[found->second].address;
            }
            return at.first->second;
        };

        auto table = [&](uint64_t va, uint64_t size, bool rela) {
            const uint64_t off = fileOffsetOf(va);
            const uint64_t ent = (rela ? 3 : 2) * ptr;
            if (off == INVALID_FILE_OFFSET) return;
            for (uint64_t i = 0; i + ent <= size && off + i + ent <= rawData_.size(); i += ent) {
                const uint64_t where = word(off + i);
                const uint64_t info = word(off + i + ptr);
                const uint32_t type = static_cast<uint32_t>(is64 ? info & 0xFFFFFFFF : info & 0xFF);
                const uint64_t sym = is64 ? info >> 32 : info >> 8;
                uint64_t addend = 0;
                if (rela) {
                    addend = word(off + i + 2 * ptr);
                } else {
                    uint64_t at = fileOffsetOf(where);
                    if (at != INVALID_FILE_OFFSET) addend = word(at);
                }

                if (type == kinds.relative || type == kinds.irelative) {
                    put(where, elfLoadBias_ + addend);
                    continue;
                }
                const bool slot = type == kinds.globDat || type == kinds.jumpSlot;
                if (type == kinds.jumpSlot) jumpSlots.push_back(where);
                if ((!slot && type != kinds.absolute) || symtab == INVALID_FILE_OFFSET) continue;
                const uint64_t entry = symtab + sym * (is64 ? 24 : 16);
                if (entry + (is64 ? 24 : 16) > rawData_.size()) continue;
                const uint16_t shndx = elf16(entry + (is64 ? 6 : 14));
                uint64_t value = word(entry + (is64 ? 8 : 4));
                // SHN_UNDEF: another module provides it. If it has a value all the same, that is its PLT entry in
                // this file, and the address of the function here.
                if (shndx == 0 && value <= 1) {
                    if (const uint64_t external = externalOf(sym, entry)) {
                        elfPointers_.emplace_back(where + elfLoadBias_, external + (slot ? 0 : addend));
                    }
                    continue;
                }
                if (shndx != 0xFFF1) value += elfLoadBias_; // SHN_ABS does not move
                // A slot holds S; in REL form its contents are the lazy-binding
                // address, not an addend.
                put(where, slot ? value : value + addend);
            }
        };
        if (dyn.count(7)) table(dyn[7], dyn[8], true);           // DT_RELA, DT_RELASZ
        if (dyn.count(17)) table(dyn[17], dyn[18], false);       // DT_REL, DT_RELSZ
        if (dyn.count(23)) table(dyn[23], dyn[2], dyn[20] == 7); // DT_JMPREL, DT_PLTRELSZ, DT_PLTREL

        if (const uint64_t header = findPltHeader(std::move(jumpSlots)))
            elfPltHeader_ = header + elfLoadBias_;

        if (dyn.count(36) && fileOffsetOf(dyn[36]) != INVALID_FILE_OFFSET)
            forEachELFRelr(fileOffsetOf(dyn[36]), dyn[35], [&](uint64_t linkVa) {
                uint64_t at = fileOffsetOf(linkVa);
                if (at != INVALID_FILE_OFFSET) put(linkVa, elfLoadBias_ + word(at));
            });
        std::stable_sort(elfPointers_.begin(), elfPointers_.end(),
                         [](const auto& a, const auto& b) { return a.first < b.first; });
    }

    // The link-time address of PLT0, the first PLT entry, which calls the dynamic
    // linker; 0 if it is not found. No symbol or relocation names it.
    // On RISC-V, ARM and AArch64 every JUMP_SLOT holds the address of PLT0 until
    // the first call. Ghidra's test for this (ElfDefaultGotPltMarkup, "PLT head")
    // is that the first two slots have the same contents.
    uint64_t findPltHeader(std::vector<uint64_t> jumpSlots) const {
        std::sort(jumpSlots.begin(), jumpSlots.end());
        if (jumpSlots.size() >= 2) {
            const uint64_t first = slotContents(jumpSlots[0]);
            if (first != 0 && first == slotContents(jumpSlots[1])) {
                for (const auto& p : phdrs_) {
                    const uint64_t va = first + elfLoadBias_;
                    if (p.type == 1 && (p.flags & 1) && va >= p.vaddr && va - p.vaddr < p.filesz) return first;
                }
            }
        }
        for (uint64_t slot : jumpSlots)
            if (const uint64_t header = findX86PltHeader(slot)) return header;
        return 0;
    }

    // The pointer that the file has at a link-time address; 0 if it has none.
    uint64_t slotContents(uint64_t slot) const {
        const uint64_t off = phdrVaToFileOffset(slot + elfLoadBias_);
        if (off == INVALID_FILE_OFFSET) return 0;
        return bitness_ == 64 ? elf64(off) : elf32(off);
    }

    // x86: before its first call a JUMP_SLOT holds the address of the lazy stub
    // `push index; jmp PLT0`, after an endbr if the program is built for IBT.
    uint64_t findX86PltHeader(uint64_t slot) const {
        const uint16_t machine = elf16(18);
        if (machine != 0x3E && machine != 0x03) return 0;
        auto at = [&](uint64_t linkVa) { return phdrVaToFileOffset(linkVa + elfLoadBias_); };
        auto byte = [&](uint64_t off) -> int { return off < rawData_.size() ? rawData_[off] : -1; };

        const uint64_t stub = slotContents(slot);
        const uint64_t start = at(stub);
        if (start == INVALID_FILE_OFFSET) return 0;
        uint64_t off = start;
        if (byte(off) == 0xF3 && byte(off + 1) == 0x0F && byte(off + 2) == 0x1E) off += 4;
        if (byte(off) != 0x68) return 0;                  // push imm32
        off += 5;
        if (byte(off) == 0xF2) ++off;                     // bnd
        if (byte(off) != 0xE9) return 0;                  // jmp rel32
        uint64_t target = stub + (off + 5 - start) +
            static_cast<uint64_t>(static_cast<int64_t>(elfs32(off + 1)));
        if (bitness_ == 32) target &= UINT32_MAX;
        // PLT0 pushes the link map from the GOT: absolute, rip- or ebx-relative.
        const uint64_t header = at(target);
        if (header == INVALID_FILE_OFFSET || byte(header) != 0xFF ||
            (byte(header + 1) != 0x35 && byte(header + 1) != 0xB3)) return 0;
        return target;
    }

    // Overwrite the parts of `bytes` (read at `address`) that relocations set.
    void applyELFPointers(uint64_t address, uint8_t* bytes, size_t size) const {
        if (elfPointers_.empty() || size == 0) return;
        const uint64_t ptr = bitness_ == 64 ? 8 : 4;
        const uint64_t first = address >= ptr ? address - (ptr - 1) : 0;
        auto it = std::lower_bound(elfPointers_.begin(), elfPointers_.end(), first,
            [](const std::pair<uint64_t, uint64_t>& p, uint64_t va) { return p.first < va; });
        for (; it != elfPointers_.end(); ++it) {
            if (it->first >= address && it->first - address >= size) break;
            for (uint64_t i = 0; i < ptr; ++i) {
                const uint64_t at = it->first + i - address;
                if (it->first + i < address || at >= size) continue;
                const uint64_t shift = 8 * (elfBigEndian_ ? ptr - 1 - i : i);
                bytes[static_cast<size_t>(at)] = static_cast<uint8_t>(it->second >> shift);
            }
        }
    }

    void parseImports() {
        if (bitness_ == 32) {
            parsePE32Imports();
        } else {
            parsePE64Imports();
        }
    }

    void parsePE32Imports() {
        uint32_t e_lfanew = coff32(0x3C);
        uint64_t optHeaderOffset = uint64_t{e_lfanew} + 24;
        if (optHeaderOffset + 128 > rawData_.size()) return;

        uint32_t importRVA = coff32(optHeaderOffset + 104);
        if (importRVA == 0) return;

        uint64_t importOffset = rvaToFileOffset(importRVA);
        if (!isValidFileOffset(importOffset)) return;

        uint64_t descOffset = importOffset;
        // Each thunk of a sound file is read once; descriptors that share a
        // thunk array must not multiply it.
        uint64_t thunksLeft = rawData_.size() / 4;
        while (descOffset + 20 <= rawData_.size()) {
            uint32_t nameRVA = coff32(descOffset + 12);
            uint32_t iltRVA = coff32(descOffset);
            uint32_t iatRVA = coff32(descOffset + 16);

            if (nameRVA == 0 && iltRVA == 0 && iatRVA == 0) break;

            std::string libName = readStringAtRVA(nameRVA);
            if (libName.empty()) break;

            uint64_t thunkOffset = rvaToFileOffset(iltRVA != 0 ? iltRVA : iatRVA);
            if (!isValidFileOffset(thunkOffset)) { descOffset += 20; continue; }

            uint64_t iltFileOffset = rvaToFileOffset(iltRVA != 0 ? iltRVA : iatRVA);
            while (thunkOffset + 4 <= rawData_.size() && thunksLeft > 0) {
                --thunksLeft;
                uint32_t thunk = coff32(thunkOffset);
                if (thunk == 0) break;

                if (!(thunk & 0x80000000)) {
                    uint32_t hintNameRVA = thunk;
                    uint64_t hintNameOffset = rvaToFileOffset(hintNameRVA);
                    if (isValidFileOffset(hintNameOffset) && hintNameOffset + 2 < rawData_.size()) {
                        std::string funcName = readStringAtRVA(hintNameRVA + 2);
                        if (!funcName.empty() && spendNameBytes(libName.size())) {
                            ImportInfo imp{};
                            imp.libraryName = libName;
                            imp.functionName = funcName;
                            imp.address = imageBase_ + iatRVA + (thunkOffset - iltFileOffset);
                            imports_.push_back(imp);
                        }
                    }
                }
                thunkOffset += 4;
            }
            descOffset += 20;
        }
    }

    void parsePE64Imports() {
        uint32_t e_lfanew = coff32(0x3C);
        uint64_t optHeaderOffset = uint64_t{e_lfanew} + 24;
        if (optHeaderOffset + 144 > rawData_.size()) return;

        uint32_t importRVA = coff32(optHeaderOffset + 120);
        if (importRVA == 0) return;

        uint64_t importOffset = rvaToFileOffset(importRVA);
        if (!isValidFileOffset(importOffset)) return;

        uint64_t descOffset = importOffset;
        // Each thunk of a sound file is read once; descriptors that share a
        // thunk array must not multiply it.
        uint64_t thunksLeft = rawData_.size() / 4;
        while (descOffset + 20 <= rawData_.size()) {
            uint32_t nameRVA = coff32(descOffset + 12);
            uint32_t iltRVA = coff32(descOffset);
            uint32_t iatRVA = coff32(descOffset + 16);

            if (nameRVA == 0 && iltRVA == 0 && iatRVA == 0) break;

            std::string libName = readStringAtRVA(nameRVA);
            if (libName.empty()) break;

            uint64_t thunkOffset = rvaToFileOffset(iltRVA != 0 ? iltRVA : iatRVA);
            if (!isValidFileOffset(thunkOffset)) { descOffset += 20; continue; }

            uint64_t iltFileOffset = rvaToFileOffset(iltRVA != 0 ? iltRVA : iatRVA);
            while (thunkOffset + 8 <= rawData_.size() && thunksLeft > 0) {
                --thunksLeft;
                uint64_t thunk = coff64(thunkOffset);
                if (thunk == 0) break;

                if (!(thunk & 0x8000000000000000ULL)) {
                    uint32_t hintNameRVA = static_cast<uint32_t>(thunk);
                    uint64_t hintNameOffset = rvaToFileOffset(hintNameRVA);
                    if (isValidFileOffset(hintNameOffset) && hintNameOffset + 2 < rawData_.size()) {
                        std::string funcName = readStringAtRVA(hintNameRVA + 2);
                        if (!funcName.empty() && spendNameBytes(libName.size())) {
                            ImportInfo imp{};
                            imp.libraryName = libName;
                            imp.functionName = funcName;
                            imp.address = imageBase_ + iatRVA + (thunkOffset - iltFileOffset);
                            imports_.push_back(imp);
                        }
                    }
                }
                thunkOffset += 8;
            }
            descOffset += 20;
        }
    }

    void parseExports() {
        uint32_t e_lfanew = coff32(0x3C);
        uint64_t optHeaderOffset = uint64_t{e_lfanew} + 24;

        uint32_t exportDirRVA = 0;
        uint32_t exportDirSize = 0;
        if (bitness_ == 32) {
            if (optHeaderOffset + 104 > rawData_.size()) return;
            exportDirRVA = coff32(optHeaderOffset + 96);
            exportDirSize = coff32(optHeaderOffset + 100);
        } else {
            if (optHeaderOffset + 120 > rawData_.size()) return;
            exportDirRVA = coff32(optHeaderOffset + 112);
            exportDirSize = coff32(optHeaderOffset + 116);
        }

        if (exportDirRVA == 0) return;
        if (exportDirSize == 0) exportDirSize = 40; // fall back to the struct itself

        uint64_t exportOffset = rvaToFileOffset(exportDirRVA);
        if (!isValidFileOffset(exportOffset) || exportOffset + 40 > rawData_.size()) return;

        uint32_t dllNameRVA = coff32(exportOffset + 12);
        uint32_t numNames = coff32(exportOffset + 24);
        uint32_t namesRVA = coff32(exportOffset + 32);
        uint32_t ordinalsRVA = coff32(exportOffset + 36);
        uint32_t functionsRVA = coff32(exportOffset + 28);

        uint64_t namesOffset = rvaToFileOffset(namesRVA);
        uint64_t ordinalsOffset = rvaToFileOffset(ordinalsRVA);
        uint64_t functionsOffset = rvaToFileOffset(functionsRVA);
        if (!isValidFileOffset(namesOffset) || !isValidFileOffset(ordinalsOffset) ||
            !isValidFileOffset(functionsOffset)) {
            return;
        }

        for (uint32_t i = 0; i < numNames; i++) {
            if ((uint64_t)namesOffset + (uint64_t)i * 4 + 4 > rawData_.size()) break;
            if ((uint64_t)ordinalsOffset + (uint64_t)i * 2 + 2 > rawData_.size()) break;
            if ((uint64_t)functionsOffset + (uint64_t)i * 4 + 4 > rawData_.size()) break;

            uint32_t nameRVA = coff32(namesOffset + (uint64_t)i * 4);
            uint16_t ordinal = coff16(ordinalsOffset + (uint64_t)i * 2);
            if (functionsOffset + (uint64_t)ordinal * 4 + 4 > rawData_.size()) continue;
            uint32_t funcRVA = coff32(functionsOffset + (uint64_t)ordinal * 4);

            std::string name = readStringAtRVA(nameRVA);
            if (name.empty()) continue;

            ExportInfo exp{};
            exp.name = name;
            exp.dllName = readStringAtRVA(dllNameRVA);
            // GP-5900: a function RVA that falls inside the export directory is
            // a forwarder: the bytes there are "DLL.SymbolName", not code.
            if (funcRVA >= exportDirRVA && funcRVA - exportDirRVA < exportDirSize) {
                exp.isForwarder = true;
                exp.forwarderString = readStringAtRVA(funcRVA);
                exp.address = 0;
                exports_.push_back(exp);
                continue;
            }
            exp.address = imageBase_ + funcRVA;
            exports_.push_back(exp);

            SymbolInfo sym{};
            sym.name = name;
            sym.address = exp.address;
            sym.size = 0;
            sym.isFunction = true;
            sym.isExternal = false;
            symbols_.push_back(sym);
        }
    }

    void parseRelocations() {
        uint32_t e_lfanew = coff32(0x3C);
        uint64_t optHeaderOffset = uint64_t{e_lfanew} + 24;

        uint32_t baseRelocRVA = 0, baseRelocSize = 0;
        if (bitness_ == 32) {
            if (optHeaderOffset + 168 > rawData_.size()) return;
            baseRelocRVA = coff32(optHeaderOffset + 152);
            baseRelocSize = coff32(optHeaderOffset + 156);
        } else {
            if (optHeaderOffset + 168 > rawData_.size()) return;
            baseRelocRVA = coff32(optHeaderOffset + 160);
            baseRelocSize = coff32(optHeaderOffset + 164);
        }

        if (baseRelocRVA == 0 || baseRelocSize == 0) return;

        uint64_t relocOffset = rvaToFileOffset(baseRelocRVA);
        if (!isValidFileOffset(relocOffset)) return;
        uint64_t relocEnd = std::min<uint64_t>(relocOffset + baseRelocSize, rawData_.size());

        while (relocOffset + 8 <= relocEnd && relocOffset + 8 <= rawData_.size()) {
            uint32_t pageRVA = coff32(relocOffset);
            uint32_t blockSize = coff32(relocOffset + 4);

            if (pageRVA == 0 && blockSize == 0) break;
            if (blockSize < 8) break;

            uint32_t numEntries = (blockSize - 8) / 2;
            uint64_t entriesOffset = relocOffset + 8;

            for (uint32_t i = 0; i < numEntries; i++) {
                if (entriesOffset + i * 2 + 2 > rawData_.size()) break;
                uint16_t entry = coff16(entriesOffset + i * 2);
                uint16_t type = (entry >> 12) & 0xF;
                uint16_t offset = entry & 0xFFF;

                if (type == 0) continue;

                RelocationInfo reloc{};
                reloc.address = imageBase_ + pageRVA + offset;
                reloc.type = type;
                relocations_.push_back(reloc);
            }

            relocOffset += blockSize;
        }
    }

    // Header sizes are untrusted and later size allocations: keep the file part
    // inside the file and the section inside the address space.
    void boundSection(SectionInfo& s, uint64_t top = UINT64_MAX) const {
        s.fileSize = s.fileOffset < rawData_.size()
            ? std::min<uint64_t>(s.fileSize, rawData_.size() - s.fileOffset) : 0;
        s.virtualSize = std::min(s.virtualSize, top - std::min(s.virtualAddress, top));
        // Memory blocks count bytes in a signed 64-bit integer.
        s.virtualSize = std::min<uint64_t>(s.virtualSize, INT64_MAX);
    }

    // Only SHT_NOBITS (.bss) may be larger than its file part: it has none, and
    // sh_offset points at the bytes of another section.
    void boundELFSection(SectionInfo& s) const {
        if (s.type == 8) s.fileSize = 0;
        else s.virtualSize = std::min<uint64_t>(s.fileSize,
            s.fileOffset < rawData_.size() ? rawData_.size() - s.fileOffset : 0);
        boundSection(s, bitness_ == 32 ? UINT32_MAX : UINT64_MAX);
    }

    // The program keeps one section per name, so this list also limits the copies.
    static bool isDwarfSection(const std::string& name) {
        static const std::unordered_set<std::string> names = {
            ".debug_abbrev", ".debug_addr", ".debug_aranges", ".debug_frame", ".debug_info", ".debug_line",
            ".debug_line_str", ".debug_loc", ".debug_loclists", ".debug_macinfo", ".debug_macro",
            ".debug_names", ".debug_pubnames", ".debug_pubtypes", ".debug_ranges", ".debug_rnglists",
            ".debug_str", ".debug_str_offsets", ".debug_types"};
        return names.count(name) != 0;
    }

    // SHF_ALLOC, except .tbss (SHF_TLS and SHT_NOBITS): it takes no addresses,
    // and the sections after it start at the same sh_addr.
    static bool isELFSectionInImage(uint32_t type, uint64_t flags) {
        return (flags & 0x2) != 0 && !(type == 8 && (flags & 0x400) != 0);
    }

    void parseELF32() {
        uint32_t shoff = elf32(32);
        uint16_t shnum = elf16(48);
        uint16_t shentsize = elf16(46);
        uint16_t shstrndx = elf16(50);

        std::vector<uint32_t> sectionNames(shnum);

        for (uint16_t i = 0; i < shnum; ++i) {
            uint64_t secOffset = elfHeaderAt(shoff, i, shentsize);
            if (secOffset + 40 > rawData_.size()) break;

            SectionInfo section{};
            uint32_t nameIdx = elf32(secOffset);
            section.type = elf32(secOffset + 4);
            section.virtualAddress = elf32(secOffset + 12);
            section.fileOffset = elf32(secOffset + 16);
            section.fileSize = elf32(secOffset + 20);
            section.virtualSize = section.fileSize;
            boundELFSection(section);

            uint32_t flags = elf32(secOffset + 8);
            section.isReadable = (flags & 0x2) != 0;
            section.isWritable = (flags & 0x1) != 0;
            section.isExecutable = (flags & 0x4) != 0;
            section.isAllocated = isELFSectionInImage(section.type, flags);

            sectionNames[i] = nameIdx;
            sections_.push_back(section);
        }

        if (shstrndx < shnum) {
            uint64_t strSecOffset = elfHeaderAt(shoff, shstrndx, shentsize);
            uint32_t strOffset = elf32(strSecOffset + 16);

            for (size_t i = 0; i < sections_.size(); i++) {
                uint32_t nameOff = strOffset + sectionNames[i];
                if (nameOff < rawData_.size()) {
                    size_t maxLen = rawData_.size() - nameOff;
                    size_t len = 0;
                    while (len < maxLen && rawData_[nameOff + len] != 0) ++len;
                    sections_[i].name.assign(
                        reinterpret_cast<const char*>(rawData_.data() + nameOff), len);
                }
            }
        }
    }

    void parseELF64() {
        uint64_t shoff = elf64(40);
        uint16_t shnum = elf16(60);
        uint16_t shentsize = elf16(58);
        uint16_t shstrndx = elf16(62);

        std::vector<uint32_t> sectionNames(shnum);

        for (uint16_t i = 0; i < shnum; ++i) {
            uint64_t secOffset = elfHeaderAt(shoff, i, shentsize);
            if (secOffset + 64 > rawData_.size()) break;

            SectionInfo section{};
            uint32_t nameIdx = elf32(secOffset);
            section.type = elf32(secOffset + 4);
            section.virtualAddress = elf64(secOffset + 16);
            section.fileOffset = elf64(secOffset + 24);
            section.fileSize = elf64(secOffset + 32);
            section.virtualSize = section.fileSize;
            boundELFSection(section);

            uint64_t flags = elf64(secOffset + 8);
            section.isReadable = (flags & 0x2) != 0;
            section.isWritable = (flags & 0x1) != 0;
            section.isExecutable = (flags & 0x4) != 0;
            section.isAllocated = isELFSectionInImage(section.type, flags);

            sectionNames[i] = nameIdx;
            sections_.push_back(section);
        }

        if (shstrndx < shnum) {
            uint64_t strSecOffset = elfHeaderAt(shoff, shstrndx, shentsize);
            uint64_t strOffset = elf64(strSecOffset + 24);

            for (size_t i = 0; i < sections_.size(); i++) {
                uint64_t nameOff = strOffset + sectionNames[i];
                std::string name = readStringAtOffset(nameOff);
                if (!name.empty()) sections_[i].name = name;
            }
        }
    }

    void parseELFSymbols() {
        if (bitness_ == 32) {
            parseELF32Symbols();
        } else {
            parseELF64Symbols();
        }
    }

    // A symbol of any symbol table. A defined symbol has an address and goes to
    // symbols_; an undefined one has none and goes to elfExternals_.
    void addELFSymbol(const std::string& name, uint64_t value, uint64_t size, uint8_t info, uint8_t other,
                      uint16_t shndx) {
        if (name.empty()) return;
        const uint8_t bind = info >> 4, type = info & 0xF;
        // Neither a section, a file nor a thread-local variable is anything a linker resolves to an address.
        if ((shndx == 0 || shndx == 0xFFF2) && type != 3 && type != 4 && type != 6) { // SHN_UNDEF, SHN_COMMON
            // An undefined function with a value: the value is its PLT entry in this file, and the
            // address of the function for comparisons. The function itself is elsewhere all the same.
            const uint64_t entry = shndx == 0 && value > 1 ? value : 0;
            addELFExternal(name, type == 1 ? size : 0, type, entry);
            if (entry == 0) return;
        }
        if (value == 0) return;
        SymbolInfo sym{};
        sym.name = name;
        sym.address = value;
        sym.size = size;
        sym.isFunction = type == 2;
        // GP-7057: external iff GLOBAL or WEAK binding and SHN_UNDEF section index
        // (ElfSymbol.isExternal disregards symbol type, value and size)
        sym.isExternal = (bind == 1 || bind == 2) && shndx == 0;
        sym.elfSymbolType = type;
        sym.sectionIndex = shndx;
        sym.binding = bind;
        // GP-6766: MIPS16e functions carry STO_MIPS16 (0xF0) in st_other.
        // Gate on MIPS: st_other high bits mean other things elsewhere.
        sym.isMips16 = arch_ == "MIPS" && type == 2 && shndx != 0 && (other & 0xF0) == 0xF0;
        symbols_.push_back(sym);
    }

    void addELFExternal(const std::string& name, uint64_t size, uint8_t type, uint64_t entry) {
        // .dynsym has the name, .symtab the name with its version. Ghidra takes them for one symbol too.
        const size_t version = name.find('@');
        if (version != 0 && version != std::string::npos && elfExternalIndex_.count(name.substr(0, version))) return;
        if (!elfExternalIndex_.emplace(name, elfExternals_.size()).second) return;
        elfExternals_.push_back({name, size, type, entry, 0});
    }

    // Linkers write many functions as STT_NOTYPE when they are undefined; a PLT entry shows that it is one.
    void markELFExternalCalled(const std::string& name) {
        const auto it = elfExternalIndex_.find(name);
        if (it != elfExternalIndex_.end() && elfExternals_[it->second].type == 0) elfExternals_[it->second].type = 2;
    }

    // Give the undefined symbols addresses behind the image, where Ghidra has its EXTERNAL block (in an image
    // of less than 64 KiB, further behind), in the order of the symbol tables. They have to differ from every address of the image: the analyzers and
    // the bridge to the decompiler look at the offset of an address and not at its space.
    void placeELFExternals() {
        elfExternalBase_ = elfExternalSize_ = 0;
        if (elfExternals_.empty()) return;
        const uint64_t top = bitness_ == 32 ? uint64_t{1} << 32 : UINT64_MAX, page = 0x1000, ptr = bitness_ / 8;
        // JumpTable::sanityCheck() of the decompiler takes an indirect jump with one target for a call only if
        // the target is more than 0xffff away. Without that distance `jmp *slot` in a small program, whose slot
        // is read-only and holds such an address, would go on into the block, and the call would be lost.
        const uint64_t distance = 0x10000;
        uint64_t low = UINT64_MAX, end = 0;
        auto cover = [&](uint64_t start, uint64_t size, bool code) {
            if (size == 0) return;
            low = std::min(low, start);
            const uint64_t room = UINT64_MAX - start;
            end = std::max(end, start + std::min(code && size < UINT64_MAX - distance ? size + distance : size, room));
        };
        for (const auto& p : phdrs_)
            if (p.type == 1) cover(p.vaddr, p.memsz, false);
        for (const auto& s : sections_)
            if (s.isAllocated) cover(s.virtualAddress, s.virtualSize, s.isExecutable);
        auto room = [&](const ElfExternal& e) {
            return e.size == 0 || e.size >= INT32_MAX ? ptr : (e.size + ptr - 1) / ptr * ptr;
        };
        uint64_t size = 0;
        for (const auto& e : elfExternals_) size += room(e);
        if (end <= top - page && size <= top - page - end) {
            elfExternalBase_ = std::max(page, (end + page - 1) / page * page);
        } else if (size <= low && (low - size) / page != 0) {
            elfExternalBase_ = (low - size) / page * page;
        } else {
            Msg::warn("BinaryLoader", "The address space has no room for the undefined symbols of this ELF; they are dropped");
            for (auto& e : elfExternals_) e.address = 0;
            return;
        }
        // Those with a PLT entry come last and are not in the block, because no word points to them; as
        // functions of the library they need an address all the same.
        uint64_t next = elfExternalBase_;
        for (const bool hasEntry : {false, true})
            for (auto& e : elfExternals_) {
                if ((e.entry != 0) != hasEntry) continue;
                e.address = next;
                next += room(e);
                if (!hasEntry) elfExternalSize_ += room(e);
            }
    }

    void parseELF32Symbols() {
        uint32_t shoff = elf32(32);
        uint16_t shnum = elf16(48);
        uint16_t shentsize = elf16(46);

        for (uint16_t i = 0; i < shnum; ++i) {
            uint64_t secOffset = elfHeaderAt(shoff, i, shentsize);
            if (secOffset + 40 > rawData_.size()) break;

            uint32_t type = elf32(secOffset + 4);
            if (type != 2 && type != 11) continue;

            uint32_t symOffset = elf32(secOffset + 16);
            uint32_t symSize = elf32(secOffset + 20);
            uint32_t linkIdx = elf32(secOffset + 24);
            uint32_t entSize = elf32(secOffset + 36);
            if (entSize == 0) entSize = 16;

            uint32_t strTabOffset = 0;
            if (linkIdx < shnum) {
                uint64_t linkOffset = elfHeaderAt(shoff, linkIdx, shentsize);
                strTabOffset = elf32(linkOffset + 16);
            }

            uint32_t numSymbols = symSize / entSize;
            for (uint32_t j = 0; j < numSymbols; j++) {
                uint32_t symOff = symOffset + j * entSize;
                if (symOff > rawData_.size() - 16) break; // load() needs 64 bytes

                uint32_t nameIdx = elf32(symOff);
                uint32_t value = elf32(symOff + 4);
                uint32_t size = elf32(symOff + 8);
                uint8_t info = rawData_[symOff + 12];
                uint8_t stOther = rawData_[symOff + 13];
                uint16_t shndx = elf16(symOff + 14);

                if (nameIdx == 0) continue;
                addELFSymbol(readStringAtOffset(strTabOffset + nameIdx), value, size, info, stOther, shndx);
            }
        }
    }

    void parseELF64Symbols() {
        uint64_t shoff = elf64(40);
        uint16_t shnum = elf16(60);
        uint16_t shentsize = elf16(58);

        for (uint16_t i = 0; i < shnum; ++i) {
            uint64_t secOffset = elfHeaderAt(shoff, i, shentsize);
            if (secOffset + 64 > rawData_.size()) break;

            uint32_t type = elf32(secOffset + 4);
            if (type != 2 && type != 11) continue;

            uint64_t symOffset = elf64(secOffset + 24);
            uint64_t symSize = elf64(secOffset + 32);
            uint32_t linkIdx = elf32(secOffset + 40);
            uint64_t entSize = elf64(secOffset + 56);
            if (entSize == 0) entSize = 24;

            uint64_t strTabOffset = 0;
            if (linkIdx < shnum) {
                uint64_t linkOffset = elfHeaderAt(shoff, linkIdx, shentsize);
                strTabOffset = elf64(linkOffset + 24);
            }

            uint64_t numSymbols = symSize / entSize;
            for (uint64_t j = 0; j < numSymbols; j++) {
                uint64_t symOff = symOffset + j * entSize;
                if (symOff > rawData_.size() - 24) break; // load() needs 64 bytes

                uint32_t nameIdx = elf32(symOff);
                uint8_t info = rawData_[symOff + 4];
                uint8_t stOther = rawData_[symOff + 5];
                uint16_t shndx = elf16(symOff + 6);
                uint64_t value = elf64(symOff + 8);
                uint64_t size = elf64(symOff + 16);

                if (nameIdx == 0) continue;
                addELFSymbol(readStringAtOffset(strTabOffset + nameIdx), value, size, info, stOther, shndx);
            }
        }
    }

    void parseELFImports() {
        if (bitness_ == 32) {
            parseELF32Dynamic();
        } else {
            parseELF64Dynamic();
        }
    }

    void parseELF32Dynamic() {
        uint32_t shoff = elf32(32);
        uint16_t shnum = elf16(48);
        uint16_t shentsize = elf16(46);

        uint32_t dynOffset = 0, dynSize = 0, strTabOffset = 0;
        for (uint16_t i = 0; i < shnum; ++i) {
            uint64_t secOffset = elfHeaderAt(shoff, i, shentsize);
            if (secOffset + 40 > rawData_.size()) break;
            uint32_t type = elf32(secOffset + 4);
            if (type == 6) {
                dynOffset = elf32(secOffset + 16);
                dynSize = elf32(secOffset + 20);
                strTabOffset = elf32(elfHeaderAt(shoff, elf32(secOffset + 24), shentsize) + 16); // sh_link
            }
        }

        if (dynOffset == 0) return;

        uint32_t numEntries = dynSize / 8;
        for (uint32_t i = 0; i < numEntries; i++) {
            uint32_t entryOffset = dynOffset + i * 8;
            if (entryOffset + 8 > rawData_.size()) break;

            int32_t tag = elfs32(entryOffset);
            uint32_t val = elf32(entryOffset + 4);

            if (tag == 1) {
                std::string libName = readStringAtOffset(strTabOffset + val);
                if (!libName.empty()) {
                    ImportInfo imp{};
                    imp.libraryName = libName;
                    imp.functionName = "(dynamic)";
                    imp.address = 0;
                    imports_.push_back(imp);
                }
            }
            if (tag == 0) break;
        }
    }

    void parseELF64Dynamic() {
        uint64_t shoff = elf64(40);
        uint16_t shnum = elf16(60);
        uint16_t shentsize = elf16(58);

        uint64_t dynOffset = 0, dynSize = 0, strTabOffset = 0;
        for (uint16_t i = 0; i < shnum; ++i) {
            uint64_t secOffset = elfHeaderAt(shoff, i, shentsize);
            if (secOffset + 64 > rawData_.size()) break;
            uint32_t type = elf32(secOffset + 4);
            if (type == 6) {
                dynOffset = elf64(secOffset + 24);
                dynSize = elf64(secOffset + 32);
                strTabOffset = elf64(elfHeaderAt(shoff, elf32(secOffset + 40), shentsize) + 24); // sh_link
            }
        }

        if (dynOffset == 0) return;

        uint64_t numEntries = dynSize / 16;
        for (uint64_t i = 0; i < numEntries; i++) {
            uint64_t entryOffset = dynOffset + i * 16;
            if (entryOffset + 16 > rawData_.size()) break;

            int64_t tag = elfs64(entryOffset);
            uint64_t val = elf64(entryOffset + 8);

            if (tag == 1) {
                std::string libName = readStringAtOffset(strTabOffset + val);
                if (!libName.empty()) {
                    ImportInfo imp{};
                    imp.libraryName = libName;
                    imp.functionName = "(dynamic)";
                    imp.address = 0;
                    imports_.push_back(imp);
                }
            }
            if (tag == 0) break;
        }
    }

    // ELF dynamic relocations: resolve PLT/GOT import slots to symbol names.
    // The dynamic symbol table lists imports as UND symbols without an address;
    // the relocation sections (.rela.plt /
    // .rela.dyn) map each GOT slot (and its PLT stub) to the imported symbol.
    // This gives dynamically-linked ELFs named imports instead of bare
    // "(dynamic)" library records or unresolved GOT-relative indirect calls.
    void parseELFRelocations() {
        if (bitness_ == 32) {
            parseELF32Relocations();
        } else {
            parseELF64Relocations();
        }
        parseELFMipsGot();
    }

    // MIPS PSABI dynamic GOT layout: .dynamic carries DT_MIPS_LOCAL_GOTNO,
    // DT_MIPS_GOTSYM and DT_MIPS_SYMTABNO instead of per-slot relocation
    // entries. Global GOT slots start at PLTGOT + LOCAL_GOTNO*ptrSize and map
    // dynsym[GOTSYM..SYMTABNO) in order. Without this the GOT loads in PIC
    // _start have no symbol names (Ghidra labels them PTR_<name>_<addr>).
    void parseELFMipsGot() {
        if (arch_ != "MIPS") return;

        const bool is32 = (bitness_ == 32);
        uint64_t shoff = is32 ? elf32(32) : elf64(40);
        uint16_t shnum = is32 ? elf16(48) : elf16(60);
        uint16_t shentsize = is32 ? elf16(46) : elf16(58);
        if (shoff == 0 || shnum == 0 || shentsize == 0) return;

        uint64_t dynOff = 0, dynSize = 0;
        uint64_t dynsymOff = 0, dynsymSize = 0, dynsymEntSize = 0;
        uint32_t dynsymLink = 0;
        for (uint16_t i = 0; i < shnum; ++i) {
            uint64_t so = elfHeaderAt(shoff, i, shentsize);
            if (so + (is32 ? 40u : 64u) > rawData_.size()) break;
            uint32_t type = elf32(so + 4);
            if (type == 6) { // SHT_DYNAMIC
                dynOff = is32 ? elf32(so + 16) : elf64(so + 24);
                dynSize = is32 ? elf32(so + 20) : elf64(so + 32);
            } else if (type == 11) { // SHT_DYNSYM
                dynsymOff = is32 ? elf32(so + 16) : elf64(so + 24);
                dynsymSize = is32 ? elf32(so + 20) : elf64(so + 32);
                dynsymEntSize = is32 ? elf32(so + 36) : elf64(so + 56);
                dynsymLink = elf32(so + (is32 ? 24 : 40));
            }
        }
        if (dynOff == 0 || dynSize == 0 || dynsymOff == 0 || dynsymSize == 0)
            return;
        if (dynsymEntSize == 0) dynsymEntSize = is32 ? 16 : 24;

        uint64_t strOff = 0;
        if (dynsymLink < shnum) {
            uint64_t so = elfHeaderAt(shoff, dynsymLink, shentsize);
            if (so + (is32 ? 40u : 64u) <= rawData_.size())
                strOff = is32 ? elf32(so + 16) : elf64(so + 24);
        }
        if (strOff == 0) return;

        uint64_t gotBase = 0, localGotNo = 0, gotSym = 0, symtabNo = 0;
        uint64_t dynEntSize = is32 ? 8 : 16;
        for (uint64_t off = 0; off + dynEntSize <= dynSize; off += dynEntSize) {
            uint64_t eo = dynOff + off;
            if (eo + dynEntSize > rawData_.size()) break;
            int64_t tag = is32 ? static_cast<int64_t>(elfs32(eo)) : elfs64(eo);
            uint64_t val = is32 ? elf32(eo + 4) : elf64(eo + 8);
            if (tag == 0) break; // DT_NULL
            if (tag == 3) gotBase = val;                 // DT_PLTGOT
            else if (tag == 0x7000000a) localGotNo = val; // DT_MIPS_LOCAL_GOTNO
            else if (tag == 0x70000011) symtabNo = val;   // DT_MIPS_SYMTABNO
            else if (tag == 0x70000013) gotSym = val;     // DT_MIPS_GOTSYM
        }
        if (gotBase == 0 || symtabNo <= gotSym) return;

        uint64_t ptrSize = is32 ? 4 : 8;
        uint64_t maxSyms = dynsymSize / dynsymEntSize;
        for (uint64_t idx = gotSym; idx < symtabNo && idx < maxSyms; ++idx) {
            uint64_t symOff = dynsymOff + idx * dynsymEntSize;
            if (symOff + 4 > rawData_.size()) break;
            uint32_t nameIdx = elf32(symOff);
            if (nameIdx == 0) continue;
            std::string name = readStringAtOffset(strOff + nameIdx);
            if (name.empty() || name == "(dynamic)") continue;

            uint64_t slot = gotBase + (localGotNo + (idx - gotSym)) * ptrSize;
            bool exists = false;
            for (const auto& existing : imports_) {
                if (existing.address == slot && !existing.functionName.empty()) {
                    exists = true;
                    break;
                }
            }
            if (exists) continue;
            ImportInfo imp{};
            imp.functionName = name;
            imp.address = slot;
            imports_.push_back(imp);
        }
    }

    // PLT layout per arch: {header bytes, stub size}. Standard values used by
    // the system linkers: AArch64, RISC-V = 32-byte header + 16-byte stubs,
    // x86/x86-64 = 16-byte header + 16-byte stubs. ARM is detected from the
    // .plt bytes (see armPltStubLayout) because lld and binutils emit
    // different layouts. MIPS and PPC have no contiguous .plt stub region:
    // MIPS uses .MIPS.stubs and PPC's .plt is a GOT-style 4-byte slot table
    // whose values are stub addresses in .text (already named by the linker's
    // .plt_pic32.* symbols), so {0, 0} skips the phantom stub import.
    static std::pair<uint64_t, uint64_t> pltLayout(const std::string& arch) {
        if (arch == "AARCH64" || arch == "RISCV") return {32, 16};
        if (arch == "MIPS" || arch == "PowerPC") return {0, 0};
        return {16, 16}; // x86, default
    }

    // ARM PLT layouts differ per linker: lld emits a 32-byte header (16 bytes
    // of PLT0 code + 16 bytes of padding) with 16-byte stub slots, binutils a
    // 20-byte header with 12-byte stubs. Detect the real stub base and stride
    // from the .plt bytes instead of assuming: every ARM stub starts with
    // `add ip, pc, #imm` (0xe28fc600).
    std::pair<uint64_t, uint64_t> armPltStubLayout() {
        for (const auto& s : sections_) {
            if (s.name != ".plt" || s.fileSize < 16 ||
                s.fileOffset >= rawData_.size()) continue;
            std::vector<uint64_t> starts;
            const uint8_t* p = rawData_.data() + s.fileOffset;
            uint64_t n = std::min<uint64_t>(s.fileSize, rawData_.size() - s.fileOffset);
            for (uint64_t i = 4; i + 4 <= n; ++i) {
                bool match = elfBigEndian_
                    ? (p[i] == 0xe2 && p[i+1] == 0x8f && p[i+2] == 0xc6 && p[i+3] == 0x00)
                    : (p[i] == 0x00 && p[i+1] == 0xc6 && p[i+2] == 0x8f && p[i+3] == 0xe2);
                if (match) {
                    starts.push_back(s.virtualAddress + i);
                    if (starts.size() == 2) break;
                }
            }
            if (starts.size() >= 1)
                return {starts[0], starts.size() >= 2 ? starts[1] - starts[0] : 16};
        }
        return {0, 0};
    }

    static uint32_t jumpSlotRelocType(const std::string& arch) {
        // R_*_JUMP_SLOT: x86/x86-64 = 7, ARM32 = 22, AARCH64 = 0x402,
        // MIPS = 2, PPC = 21, RISCV = 5.
        if (arch == "ARM") return 22;
        if (arch == "AARCH64") return 0x402;
        if (arch == "MIPS") return 2;
        if (arch == "PowerPC") return 21;
        if (arch == "RISCV") return 5;
        return 7;
    }

    void parseELF64Relocations() {
        uint64_t shoff = elf64(40);
        uint16_t shnum = elf16(60);
        uint16_t shentsize = elf16(58);

        uint64_t pltVaddr = 0;
        for (const auto& s : sections_)
            if (s.name == ".plt") { pltVaddr = s.virtualAddress; break; }

        uint64_t pltStubBase = 0, pltStubSize = 0;
        if (arch_ == "ARM") {
            std::tie(pltStubBase, pltStubSize) = armPltStubLayout();
        } else {
            uint64_t pltHeader;
            std::tie(pltHeader, pltStubSize) = pltLayout(arch_);
            pltStubBase = pltVaddr + pltHeader;
        }
        uint32_t jsType = jumpSlotRelocType(arch_);
        uint64_t stubIdx = 0;

        for (uint16_t i = 0; i < shnum; ++i) {
            uint64_t secOffset = elfHeaderAt(shoff, i, shentsize);
            if (secOffset + 64 > rawData_.size()) break;
            uint32_t type = elf32(secOffset + 4);
            // SHT_RELA = 4, SHT_REL = 9
            if (type != 4 && type != 9) continue;

            uint64_t relOffset = elf64(secOffset + 24);
            uint64_t relSize = elf64(secOffset + 32);
            uint64_t entSize = elf64(secOffset + 56);
            if (entSize == 0) entSize = (type == 4) ? 24 : 16;
            uint32_t linkIdx = elf32(secOffset + 40); // symbol table section index

            // Symbol table's linked string table
            uint64_t strTabOffset = 0;
            if (linkIdx < shnum) {
                uint64_t lso = elfHeaderAt(shoff, linkIdx, shentsize);
                uint32_t strIdx = elf32(lso + 40);
                if (strIdx < shnum) {
                    uint64_t strso = elfHeaderAt(shoff, strIdx, shentsize);
                    strTabOffset = elf64(strso + 24);
                }
            }

            uint64_t numRels = relSize / entSize;
            for (uint64_t j = 0; j < numRels; ++j) {
                uint64_t rOffset = relOffset + j * entSize;
                if (rOffset + 16 > rawData_.size()) break;
                uint64_t rInfo = elf64(rOffset + 8);
                uint64_t symIdx = rInfo >> 32;
                uint32_t rType = static_cast<uint32_t>(rInfo & 0xFFFFFFFF);

                std::string symName;
                if (strTabOffset != 0 && linkIdx < shnum) {
                    uint64_t lso = elfHeaderAt(shoff, linkIdx, shentsize);
                    uint64_t symTabOff = elf64(lso + 24);
                    uint64_t symEnt = elf64(lso + 56);
                    if (symEnt == 0) symEnt = 24;
                    uint64_t symOff = symTabOff + symIdx * symEnt;
                    if (symOff + 8 <= rawData_.size()) {
                        uint32_t nameIdx = elf32(symOff);
                        if (nameIdx != 0) {
                            symName = readStringAtOffset(strTabOffset + nameIdx);
                        }
                    }
                }
                uint64_t gotSlot = elf64(rOffset); // r_offset = relocated VA
                if (symName.empty() || symName == "(dynamic)") continue;

                if (rType == jsType) {
                    // JUMP_SLOT: function import. Name both the GOT slot
                    // (the indirect target) and its PLT stub.
                    markELFExternalCalled(symName);
                    ImportInfo imp{};
                    imp.functionName = symName;
                    imp.address = gotSlot;
                    imports_.push_back(imp);

                    if (pltStubBase != 0 && pltStubSize > 0) {
                        ImportInfo stub{};
                        stub.functionName = symName;
                        stub.address = pltStubBase + stubIdx * pltStubSize;
                        imports_.push_back(stub);
                    }
                    stubIdx++;
                } else if (rType == 6 || rType == 0x401 || rType == 21 ||
                           rType == 1 || rType == 20) {
                    // GLOB_DAT / data import: name the GOT slot only.
                    ImportInfo imp{};
                    imp.functionName = symName;
                    imp.address = gotSlot;
                    imports_.push_back(imp);
                }
            }
        }
    }

    void parseELF32Relocations() {
        uint32_t shoff = elf32(32);
        uint16_t shnum = elf16(48);
        uint16_t shentsize = elf16(46);

        uint64_t pltVaddr = 0;
        for (const auto& s : sections_)
            if (s.name == ".plt") { pltVaddr = s.virtualAddress; break; }

        uint64_t pltStubBase = 0, pltStubSize = 0;
        if (arch_ == "ARM") {
            std::tie(pltStubBase, pltStubSize) = armPltStubLayout();
        } else {
            uint64_t pltHeader;
            std::tie(pltHeader, pltStubSize) = pltLayout(arch_);
            pltStubBase = pltVaddr + pltHeader;
        }
        uint32_t jsType = jumpSlotRelocType(arch_);
        uint64_t stubIdx = 0;

        for (uint16_t i = 0; i < shnum; ++i) {
            uint64_t secOffset = elfHeaderAt(shoff, i, shentsize);
            if (secOffset + 40 > rawData_.size()) break;
            uint32_t type = elf32(secOffset + 4);
            if (type != 4 && type != 9) continue;

            uint32_t relOffset = elf32(secOffset + 16);
            uint32_t relSize = elf32(secOffset + 20);
            uint32_t entSize = elf32(secOffset + 36);
            if (entSize == 0) entSize = (type == 4) ? 12 : 8;
            uint32_t linkIdx = elf32(secOffset + 24);

            uint32_t strTabOffset = 0;
            if (linkIdx < shnum) {
                uint64_t lso = elfHeaderAt(shoff, linkIdx, shentsize);
                uint32_t strIdx = elf32(lso + 24);
                if (strIdx < shnum) {
                    uint64_t strso = elfHeaderAt(shoff, strIdx, shentsize);
                    strTabOffset = elf32(strso + 16);
                }
            }

            uint32_t numRels = relSize / entSize;
            for (uint32_t j = 0; j < numRels; ++j) {
                uint32_t rOffset = relOffset + j * entSize;
                if (rOffset + 8 > rawData_.size()) break;
                uint32_t rInfo = elf32(rOffset + 4);
                uint32_t symIdx = rInfo >> 8;
                uint32_t rType = rInfo & 0xFF;

                std::string symName;
                if (strTabOffset != 0 && linkIdx < shnum) {
                    uint64_t lso = elfHeaderAt(shoff, linkIdx, shentsize);
                    uint32_t symTabOff = elf32(lso + 16);
                    uint32_t symEnt = elf32(lso + 36);
                    if (symEnt == 0) symEnt = 16;
                    uint32_t symOff = symTabOff + symIdx * symEnt;
                    if (symOff + 8 <= rawData_.size()) {
                        uint32_t nameIdx = elf32(symOff);
                        if (nameIdx != 0) {
                            symName = readStringAtOffset(strTabOffset + nameIdx);
                        }
                    }
                }
                if (symName.empty() || symName == "(dynamic)") continue;

                uint32_t gotSlot = elf32(rOffset);

                if (rType == jsType) {
                    markELFExternalCalled(symName);
                    ImportInfo imp{};
                    imp.functionName = symName;
                    imp.address = gotSlot;
                    imports_.push_back(imp);

                    if (pltStubBase != 0 && pltStubSize > 0) {
                        ImportInfo stub{};
                        stub.functionName = symName;
                        stub.address = pltStubBase + stubIdx * pltStubSize;
                        imports_.push_back(stub);
                    }
                    stubIdx++;
                } else if (rType == 6 || rType == 21 || rType == 1 || rType == 20) {
                    ImportInfo imp{};
                    imp.functionName = symName;
                    imp.address = gotSlot;
                    imports_.push_back(imp);
                }
            }
        }
    }

    // GP-7056: stripped ELF recovery. With section headers absent (e_shoff ==
    // 0) the section-based passes (parseELFSymbols / parseELFImports /
    // parseELFRelocations) find nothing, so recover the loadable segments and
    // the dynamic imports from the program headers instead: PT_LOAD segments
    // become memory sections, PT_DYNAMIC yields DT_JMPREL / DT_RELA / DT_REL
    // relocation tables, the dynamic symbol table (DT_SYMTAB + DT_STRTAB)
    // names each relocated GOT slot, and the PLT stubs are located by
    // scanning the executable segments for the per-arch stub instruction
    // patterns.
    struct ElfPhdr {
        uint32_t type = 0;
        uint64_t vaddr = 0;
        uint64_t offset = 0;
        uint64_t filesz = 0;
        uint64_t memsz = 0;
        uint32_t flags = 0;
    };

    void parseELFProgramHeaders() {
        phdrs_.clear();
        if (bitness_ == 32) {
            uint32_t phoff = elf32(28);
            uint16_t phnum = elf16(44);
            uint16_t phentsize = elf16(42);
            if (phentsize == 0) phentsize = 32;
            for (uint16_t i = 0; i < phnum; ++i) {
                uint64_t o = elfHeaderAt(phoff, i, phentsize);
                if (o + 32 > rawData_.size()) break;
                ElfPhdr p{};
                p.type = elf32(o);
                p.offset = elf32(o + 4);
                p.vaddr = elf32(o + 8);
                p.filesz = elf32(o + 16);
                p.memsz = elf32(o + 20);
                p.flags = elf32(o + 24);
                phdrs_.push_back(p);
            }
        } else {
            uint64_t phoff = elf64(32);
            uint16_t phnum = elf16(56);
            uint16_t phentsize = elf16(54);
            if (phentsize == 0) phentsize = 56;
            for (uint16_t i = 0; i < phnum; ++i) {
                uint64_t o = elfHeaderAt(phoff, i, phentsize);
                if (o + 56 > rawData_.size()) break;
                ElfPhdr p{};
                p.type = elf32(o);
                p.flags = elf32(o + 4);
                p.offset = elf64(o + 8);
                p.vaddr = elf64(o + 16);
                p.filesz = elf64(o + 32);
                p.memsz = elf64(o + 40);
                phdrs_.push_back(p);
            }
        }
    }

    uint64_t phdrVaToFileOffset(uint64_t va) const {
        for (const auto& p : phdrs_) {
            if (p.type != 1) continue; // PT_LOAD
            if (va >= p.vaddr && va - p.vaddr < p.filesz && p.offset < rawData_.size() &&
                va - p.vaddr < rawData_.size() - p.offset) {
                return p.offset + (va - p.vaddr);
            }
        }
        return INVALID_FILE_OFFSET;
    }

    // RISC-V: the PLT stub `auipc t3, hi; l[wd] t3, lo(t3)` that loads exactly
    // this GOT slot. lld and GNU ld write the same instructions.
    uint64_t findRiscvPltStub(uint64_t gotSlot) const {
        const uint32_t load = bitness_ == 64 ? 0x000E3E03 : 0x000E2E03;
        for (const auto& s : sections_) {
            if (!s.isExecutable) continue;
            for (uint64_t i = 0; i + 8 <= s.fileSize; i += 2) {
                const uint32_t auipc = elf32(s.fileOffset + i);
                if ((auipc & 0xFFF) != 0xE17) continue;
                const uint32_t ld = elf32(s.fileOffset + i + 4);
                if ((ld & 0xFFFFF) != load) continue;
                uint64_t target = s.virtualAddress + i +
                    static_cast<uint64_t>(int64_t{static_cast<int32_t>(auipc & 0xFFFFF000)}) +
                    static_cast<uint64_t>(int64_t{static_cast<int32_t>(ld) >> 20});
                if (bitness_ == 32) target &= UINT32_MAX;
                if (target == gotSlot) return s.virtualAddress + i;
            }
        }
        return 0;
    }

    // x86/x86-64: locate the PLT stub whose `jmp [rip+disp32]` (FF 25, x86-64),
    // `jmp [disp32]` (FF 25, x86) or `jmp [ebx+disp32]` (FF A3, x86 library, ebx
    // is DT_PLTGOT) targets exactly this GOT slot.
    uint64_t findX86PltStub(uint64_t gotSlot, uint64_t pltGot) const {
        for (const auto& s : sections_) {
            if (!s.isExecutable || s.fileSize == 0 || s.fileOffset >= rawData_.size()) continue;
            const uint8_t* p = rawData_.data() + s.fileOffset;
            uint64_t n = std::min<uint64_t>(s.fileSize, rawData_.size() - s.fileOffset);
            for (uint64_t i = 0; i + 6 <= n; ++i) {
                const bool ebx = bitness_ == 32 && pltGot != 0 && p[i + 1] == 0xA3;
                if (p[i] != 0xFF || (p[i + 1] != 0x25 && !ebx)) continue;
                uint32_t u = static_cast<uint32_t>(p[i + 2]) |
                             (static_cast<uint32_t>(p[i + 3]) << 8) |
                             (static_cast<uint32_t>(p[i + 4]) << 16) |
                             (static_cast<uint32_t>(p[i + 5]) << 24);
                if (bitness_ == 32) {
                    if (ebx) u += static_cast<uint32_t>(pltGot);
                    if (u == gotSlot) return s.virtualAddress + i;
                } else {
                    int64_t target = s.virtualAddress + i + 6 +
                                     static_cast<int64_t>(static_cast<int32_t>(u));
                    if (static_cast<uint64_t>(target) == gotSlot) return s.virtualAddress + i;
                }
            }
        }
        return 0;
    }

    // ARM: every PLT stub starts with `add ip, pc, #imm` (0xe28fc600); the
    // first two matches in the executable segments give base + stride.
    std::pair<uint64_t, uint64_t> scanArmPlt() const {
        for (const auto& s : sections_) {
            if (!s.isExecutable || s.fileSize < 16 || s.fileOffset >= rawData_.size()) continue;
            std::vector<uint64_t> starts;
            const uint8_t* p = rawData_.data() + s.fileOffset;
            uint64_t n = std::min<uint64_t>(s.fileSize, rawData_.size() - s.fileOffset);
            for (uint64_t i = 4; i + 4 <= n; ++i) {
                bool match = elfBigEndian_
                    ? (p[i] == 0xe2 && p[i + 1] == 0x8f && p[i + 2] == 0xc6 && p[i + 3] == 0x00)
                    : (p[i] == 0x00 && p[i + 1] == 0xc6 && p[i + 2] == 0x8f && p[i + 3] == 0xe2);
                if (match) {
                    starts.push_back(s.virtualAddress + i);
                    if (starts.size() == 2) break;
                }
            }
            if (starts.size() >= 1)
                return {starts[0], starts.size() >= 2 ? starts[1] - starts[0] : 12};
        }
        return {0, 0};
    }

    // AARCH64: PLT stubs are 16-byte `adrp x16; ldr x17,[x16,#imm]; add
    // x16,x16,#imm; br x17` sequences. PLT0 itself starts with stp then the
    // same adrp/ldr/add/br at +4, so accept a base only when the next two
    // matches follow at 16-byte strides.
    std::pair<uint64_t, uint64_t> scanAarch64Plt() const {
        for (const auto& s : sections_) {
            if (!s.isExecutable || s.fileSize < 16 || s.fileOffset >= rawData_.size()) continue;
            std::vector<uint64_t> starts;
            const uint8_t* p = rawData_.data() + s.fileOffset;
            uint64_t n = std::min<uint64_t>(s.fileSize, rawData_.size() - s.fileOffset);
            for (uint64_t i = 0; i + 16 <= n; ++i) {
                uint32_t adrp = static_cast<uint32_t>(p[i]) |
                                (static_cast<uint32_t>(p[i + 1]) << 8) |
                                (static_cast<uint32_t>(p[i + 2]) << 16) |
                                (static_cast<uint32_t>(p[i + 3]) << 24);
                uint32_t ldr = static_cast<uint32_t>(p[i + 4]) |
                               (static_cast<uint32_t>(p[i + 5]) << 8) |
                               (static_cast<uint32_t>(p[i + 6]) << 16) |
                               (static_cast<uint32_t>(p[i + 7]) << 24);
                uint32_t br = static_cast<uint32_t>(p[i + 12]) |
                              (static_cast<uint32_t>(p[i + 13]) << 8) |
                              (static_cast<uint32_t>(p[i + 14]) << 16) |
                              (static_cast<uint32_t>(p[i + 15]) << 24);
                if ((adrp & 0x9F000000) != 0x90000000) continue; // adrp
                if ((adrp & 0x1F) != 0x10) continue;             // x16
                if ((ldr & 0x3B000000) != 0x39000000) continue;  // ldr (immediate), unsigned offset
                if ((ldr & 0xC0000000) != 0xC0000000) continue;  // 64-bit (x17)
                if ((ldr & 0x1F) != 0x11) continue;              // x17
                if (((ldr >> 5) & 0x1F) != 0x10) continue;       // [x16]
                if (br != 0xD61F0220) continue;                  // br x17
                starts.push_back(s.virtualAddress + i);
                if (starts.size() > 64) break;
            }
            for (size_t k = 0; k + 2 < starts.size(); ++k) {
                if (starts[k + 1] - starts[k] == 16 && starts[k + 2] - starts[k + 1] == 16)
                    return {starts[k], 16};
            }
            if (starts.size() >= 2) return {starts[0], starts[1] - starts[0]};
            if (starts.size() == 1) return {starts[0], 16};
        }
        return {0, 0};
    }

    // Task 2.3 / GP-7061: the GNU hash table (DT_GNU_HASH) is the modern
    // linker default and carries no explicit symbol count. Its header is
    // nbuckets, symoffset, bloom_size, bloom_shift followed by the bloom
    // filter (word-sized), the bucket table and the symbol-index chains
    // (terminated by a chain word with the low bit set). The exact dynamic
    // symbol count is the highest reachable symbol index plus one.
    uint64_t parseGnuHashSymCount(uint64_t hashOff) const {
        if (hashOff + 16 > rawData_.size()) return 0;
        uint32_t nbuckets = elf32(hashOff);
        uint32_t symoffset = elf32(hashOff + 4);
        uint32_t bloomSize = elf32(hashOff + 8);
        if (nbuckets == 0 || nbuckets > (1u << 22)) return 0;
        if (symoffset == 0 || symoffset > (1u << 22)) return 0;
        if (bloomSize > (1u << 20)) return 0;
        uint64_t wordSize = bitness_ == 32 ? 4 : 8;
        uint64_t bucketsOff = hashOff + 16 + static_cast<uint64_t>(bloomSize) * wordSize;
        uint64_t chainsOff = bucketsOff + static_cast<uint64_t>(nbuckets) * 4;
        uint64_t maxPos = 0;
        bool any = false;
        for (uint32_t b = 0; b < nbuckets; ++b) {
            if (bucketsOff + (static_cast<uint64_t>(b) + 1) * 4 > rawData_.size()) break;
            uint32_t bucket = elf32(bucketsOff + static_cast<uint64_t>(b) * 4);
            if (bucket < symoffset) continue;
            uint64_t pos = bucket - symoffset;
            for (uint64_t guard = 0; guard < (1u << 20); ++guard) {
                uint64_t co = chainsOff + pos * 4;
                if (co + 4 > rawData_.size()) break;
                if (pos > maxPos) maxPos = pos;
                any = true;
                if (elf32(co) & 1) break;
                ++pos;
            }
        }
        if (!any) return 0;
        uint64_t count = static_cast<uint64_t>(symoffset) + maxPos + 1;
        return count <= (1u << 22) ? count : 0;
    }

    void parseELFStripped() {
        if (phdrs_.empty()) return;
        elfFromSegments_ = true;

        // PT_LOAD segments become memory sections so populateProgram maps the
        // stripped image (readable unless a real R flag is known).
        int segIdx = 0;
        for (const auto& p : phdrs_) {
            if (p.type != 1 || p.memsz == 0) continue;
            SectionInfo sec{};
            sec.name = "seg_" + std::to_string(segIdx++);
            sec.virtualAddress = p.vaddr;
            sec.fileOffset = p.offset;
            sec.fileSize = std::min(p.filesz, p.memsz);
            sec.isReadable = (p.flags & 0x4) != 0;
            sec.isWritable = (p.flags & 0x2) != 0;
            sec.isExecutable = (p.flags & 0x1) != 0;
            // The part beyond p_filesz has no file bytes: a section of its own,
            // like .bss, so that a huge p_memsz cannot size an allocation.
            SectionInfo zero = sec;
            boundELFSection(sec);
            if (sec.virtualSize != 0) sections_.push_back(sec);
            if (p.memsz > p.filesz) {
                zero.name += ".bss";
                zero.type = 8;
                zero.fileSize = 0;
                zero.virtualAddress += p.filesz;
                zero.virtualSize = p.memsz - p.filesz;
                boundELFSection(zero);
                sections_.push_back(zero);
            }
        }
        if (sections_.empty()) return;

        uint64_t dynVaddr = 0, dynSize = 0;
        for (const auto& p : phdrs_) {
            if (p.type == 2) { dynVaddr = p.vaddr; dynSize = p.filesz; break; }
        }
        if (dynVaddr == 0 || dynSize == 0) return;

        uint64_t dynOff = phdrVaToFileOffset(dynVaddr);
        if (dynOff == INVALID_FILE_OFFSET) return;

        struct DynTags {
            uint64_t strtab = 0, symtab = 0, syment = 0;
            uint64_t jmprel = 0, pltrelsz = 0, pltrel = 0, pltgot = 0;
            uint64_t rela = 0, relasz = 0, relaent = 0;
            uint64_t rel = 0, relsz = 0, relent = 0;
            uint64_t hash = 0, gnuhash = 0;   // DT_HASH / DT_GNU_HASH
            std::vector<uint64_t> needed;
        };
        DynTags tags;
        uint64_t ent = bitness_ == 32 ? 8 : 16;
        for (uint64_t i = 0; i + ent <= dynSize; i += ent) {
            uint64_t e = dynOff + i;
            if (e + ent > rawData_.size()) break;
            int64_t tag = bitness_ == 32 ? elfs32(e) : elfs64(e);
            uint64_t val = bitness_ == 32 ? elf32(e + 4) : elf64(e + 8);
            if (tag == 0) break;
            switch (tag) {
                case 1: tags.needed.push_back(val); break;   // DT_NEEDED
                case 2: tags.pltrelsz = val; break;          // DT_PLTRELSZ
                case 3: tags.pltgot = val; break;            // DT_PLTGOT
                case 4: tags.hash = val; break;              // DT_HASH
                case 5: tags.strtab = val; break;            // DT_STRTAB
                case 6: tags.symtab = val; break;            // DT_SYMTAB
                case 7: tags.rela = val; break;              // DT_RELA
                case 8: tags.relasz = val; break;            // DT_RELASZ
                case 9: tags.relaent = val; break;           // DT_RELAENT
                case 11: tags.syment = val; break;           // DT_SYMENT
                case 17: tags.rel = val; break;              // DT_REL
                case 18: tags.relsz = val; break;            // DT_RELSZ
                case 19: tags.relent = val; break;           // DT_RELENT
                case 20: tags.pltrel = val; break;           // DT_PLTREL (7=RELA,17=REL)
                case 23: tags.jmprel = val; break;           // DT_JMPREL
                case 0x6FFFFEF5: tags.gnuhash = val; break;  // DT_GNU_HASH
            }
        }
        if (tags.strtab == 0 || tags.symtab == 0) return;
        if (tags.syment == 0) tags.syment = bitness_ == 32 ? 16 : 24;
        if (tags.relaent == 0) tags.relaent = bitness_ == 32 ? 12 : 24;
        if (tags.relent == 0) tags.relent = bitness_ == 32 ? 8 : 16;

        uint64_t strOff = phdrVaToFileOffset(tags.strtab);
        uint64_t symOff = phdrVaToFileOffset(tags.symtab);
        if (strOff == INVALID_FILE_OFFSET || symOff == INVALID_FILE_OFFSET) return;

        // Dynamic libraries (DT_NEEDED), same shape as the section path.
        for (uint64_t nIdx : tags.needed) {
            std::string libName;
            if (nIdx != 0) {
                libName = readStringAtOffset(strOff + nIdx);
            }
            if (libName.empty()) continue;
            ImportInfo imp{};
            imp.libraryName = libName;
            imp.functionName = "(dynamic)";
            imp.address = 0;
            imports_.push_back(imp);
        }

        // Dynamic symbol table: size it from the largest relocation symbol
        // index (there is no DT_SYMSZ tag).
        uint64_t maxSymIdx = 0;
        auto scanForMaxSym = [&](uint64_t rva, uint64_t size, uint64_t rEnt) {
            uint64_t off = phdrVaToFileOffset(rva);
            if (off == INVALID_FILE_OFFSET || rEnt == 0) return;
            uint64_t cnt = size / rEnt;
            for (uint64_t j = 0; j < cnt; ++j) {
                uint64_t e = off + j * rEnt;
                if (e + (bitness_ == 32 ? 8 : 16) > rawData_.size()) break;
                if (bitness_ == 32) {
                    maxSymIdx = std::max<uint64_t>(maxSymIdx, elf32(e + 4) >> 8);
                } else {
                    maxSymIdx = std::max<uint64_t>(maxSymIdx, elf64(e + 8) >> 32);
                }
            }
        };
        if (tags.jmprel != 0 && tags.pltrelsz != 0) {
            scanForMaxSym(tags.jmprel, tags.pltrelsz,
                          tags.pltrel == 7 ? tags.relaent : tags.relent);
        }
        if (tags.rela != 0 && tags.relasz != 0) scanForMaxSym(tags.rela, tags.relasz, tags.relaent);
        if (tags.rel != 0 && tags.relsz != 0) scanForMaxSym(tags.rel, tags.relsz, tags.relent);

        // Task 2.3 / GP-7061: size the dynamic symbol table exactly from the
        // GNU hash table (DT_GNU_HASH, the default for modern Linux linkers)
        // or the SYSV hash table (DT_HASH, nchain at +4) when present, so
        // symbols not referenced by any relocation are included; otherwise
        // fall back to the largest relocation symbol index.
        uint64_t dynSymCount = 0;
        if (tags.gnuhash != 0) {
            uint64_t hashOff = phdrVaToFileOffset(tags.gnuhash);
            if (hashOff != INVALID_FILE_OFFSET) dynSymCount = parseGnuHashSymCount(hashOff);
        }
        if (dynSymCount == 0 && tags.hash != 0) {
            uint64_t hashOff = phdrVaToFileOffset(tags.hash);
            if (hashOff != INVALID_FILE_OFFSET && hashOff + 8 <= rawData_.size()) {
                uint32_t nchain = elf32(hashOff + 4);
                if (nchain > 0 && nchain <= (1u << 22)) dynSymCount = nchain;
            }
        }
        if (dynSymCount == 0) dynSymCount = maxSymIdx + 1;
        dynSymCount = std::min(dynSymCount, (rawData_.size() - symOff) / tags.syment);

        std::vector<std::string> symNames(dynSymCount);
        for (uint64_t j = 0; j < dynSymCount; ++j) {
            uint64_t e = symOff + j * tags.syment;
            if (e + (bitness_ == 32 ? 16 : 24) > rawData_.size()) break;
            uint32_t nameIdx = elf32(e);
            if (nameIdx != 0) {
                symNames[j] = readStringAtOffset(strOff + nameIdx);
            }
        }

        // Task 2.3 / GP-6887: the dynamic symbols.
        for (uint64_t j = 1; j < dynSymCount; ++j) {
            uint64_t e = symOff + j * tags.syment;
            if (e + (bitness_ == 32 ? 16 : 24) > rawData_.size()) break;
            uint32_t nameIdx = elf32(e);
            if (nameIdx == 0) continue;
            const std::string name = readStringAtOffset(strOff + nameIdx);
            if (bitness_ == 32)
                addELFSymbol(name, elf32(e + 4), elf32(e + 8), rawData_[e + 12], rawData_[e + 13], elf16(e + 14));
            else
                addELFSymbol(name, elf64(e + 8), elf64(e + 16), rawData_[e + 4], rawData_[e + 5], elf16(e + 6));
        }

        // Relocations: JUMP_SLOT names the GOT slot + PLT stub, GLOB_DAT and
        // friends name the GOT slot only (mirrors the section-based passes).
        uint32_t jsType = jumpSlotRelocType(arch_);
        uint64_t stubIdx = 0;
        bool pltScanned = false;
        uint64_t pltStubBase = 0, pltStubSize = 0;
        auto findPltStub = [&](uint64_t gotSlot, uint64_t idx) -> uint64_t {
            if (arch_ == "x86") return findX86PltStub(gotSlot, tags.pltgot);
            if (arch_ == "RISCV") return findRiscvPltStub(gotSlot);
            if (!pltScanned) {
                pltScanned = true;
                if (arch_ == "ARM") {
                    std::tie(pltStubBase, pltStubSize) = scanArmPlt();
                } else if (arch_ == "AARCH64") {
                    std::tie(pltStubBase, pltStubSize) = scanAarch64Plt();
                }
            }
            if (pltStubBase == 0 || pltStubSize == 0) return 0;
            return pltStubBase + idx * pltStubSize;
        };
        auto isGlobDat = [&](uint32_t t) {
            if (t == 6 || t == 1 || t == 20 || t == 21) return true; // GLOB_DAT / ABS / PPC / ARM
            return bitness_ == 64 && t == 0x401;                     // AARCH64 GLOB_DAT
        };
        auto emitRelocs = [&](uint64_t rva, uint64_t size, uint64_t rEnt, bool rela) {
            uint64_t off = phdrVaToFileOffset(rva);
            if (off == INVALID_FILE_OFFSET || rEnt == 0) return;
            uint64_t cnt = size / rEnt;
            for (uint64_t j = 0; j < cnt; ++j) {
                uint64_t e = off + j * rEnt;
                if (e + (bitness_ == 32 ? 8 : 16) > rawData_.size()) break;
                uint64_t rOffset;
                uint64_t symIdx;
                uint32_t rType;
                if (bitness_ == 32) {
                    rOffset = elf32(e);
                    uint32_t info = elf32(e + 4);
                    symIdx = info >> 8;
                    rType = info & 0xFF;
                } else {
                    rOffset = elf64(e);
                    uint64_t info = elf64(e + 8);
                    symIdx = info >> 32;
                    rType = static_cast<uint32_t>(info & 0xFFFFFFFF);
                }
                if (symIdx >= symNames.size()) continue;
                const std::string& symName = symNames[symIdx];
                if (symName.empty() || symName == "(dynamic)") continue;
                if (rType == jsType) {
                    markELFExternalCalled(symName);
                    ImportInfo imp{};
                    imp.functionName = symName;
                    imp.address = rOffset;
                    imports_.push_back(imp);
                    uint64_t stub = findPltStub(rOffset, stubIdx);
                    if (stub != 0) {
                        ImportInfo s{};
                        s.functionName = symName;
                        s.address = stub;
                        imports_.push_back(s);
                    }
                    stubIdx++;
                } else if (isGlobDat(rType)) {
                    ImportInfo imp{};
                    imp.functionName = symName;
                    imp.address = rOffset;
                    imports_.push_back(imp);
                }
            }
        };
        if (tags.jmprel != 0 && tags.pltrelsz != 0) {
            emitRelocs(tags.jmprel, tags.pltrelsz,
                       tags.pltrel == 7 ? tags.relaent : tags.relent,
                       tags.pltrel == 7);
        }
        if (tags.rela != 0 && tags.relasz != 0) emitRelocs(tags.rela, tags.relasz, tags.relaent, true);
        if (tags.rel != 0 && tags.relsz != 0) emitRelocs(tags.rel, tags.relsz, tags.relent, false);
    }

    bool parseFatMachO() {
        if (rawData_.size() < 12) return false;

        // fat_header / fat_arch are big-endian by spec, but accept
        // little-endian as a fallback (some producers write host order).
        // Endianness is decided once from nfat_arch, then applies to all
        // fields.
        auto swap32 = [](uint32_t v) {
            return ((v & 0xFFu) << 24) | ((v & 0xFF00u) << 8) |
                   ((v & 0xFF0000u) >> 8) | ((v & 0xFF000000u) >> 24);
        };
        bool bigEndian = true;
        uint32_t nfat_arch = swap32(coff32(4));
        if (nfat_arch == 0 || nfat_arch > 16) {
            nfat_arch = coff32(4);
            if (nfat_arch == 0 || nfat_arch > 16) return false;
            bigEndian = false;
        }
        auto fat32 = [&](size_t off) {
            uint32_t v = coff32(off);
            return bigEndian ? swap32(v) : v;
        };

        // Architecture preference order
        static const uint32_t PREFERRED_CPUS[] = {
            0x01000007, // x86_64
            7,          // x86 (32-bit)
            0x0100000C, // AARCH64 (arm64)
            12,         // ARM (32-bit)
            0x01000012, // PPC64
            18,         // PPC
        };

        uint32_t bestOffset = 0, bestSize = 0;
        bool found = false;

        // Start with the first arch as fallback (fat_arch fields are
        // entry-relative: offset at +8, size at +12)
        if (nfat_arch > 0) {
            if (8 + 20 > rawData_.size()) return false;
            bestOffset = fat32(16);
            bestSize = fat32(20);
            if (bestOffset == 0 || bestSize == 0 ||
                (uint64_t)bestOffset + bestSize > rawData_.size())
                return false;
            found = true;
        }

        // Iterate to find best match
        for (uint32_t i = 0; i < nfat_arch; i++) {
            uint32_t entryOffset = 8 + i * 20;
            if (entryOffset + 20 > rawData_.size()) break;

            uint32_t cputype = fat32(entryOffset);
            uint32_t offset = fat32(entryOffset + 8);
            uint32_t size = fat32(entryOffset + 12);

            if (offset == 0 || size == 0 ||
                (uint64_t)offset + size > rawData_.size())
                continue;

            // Check if this is our preferred architecture
            for (auto pref : PREFERRED_CPUS) {
                if (cputype == pref) {
                    bestOffset = offset;
                    bestSize = size;
                    found = true;
                    goto extracted;
                }
            }
        }
        extracted:
        if (!found || bestOffset == 0 || bestSize == 0) return false;

        // Extract the thin Mach-O into rawData_ and parse it
        std::vector<uint8_t> thinData(
            rawData_.begin() + static_cast<ptrdiff_t>(bestOffset),
            rawData_.begin() + static_cast<ptrdiff_t>(uint64_t{bestOffset} + bestSize));
        rawData_ = std::move(thinData);

        // Check thin Mach-O magic
        uint32_t thinMagic = coff32(0);
        if (thinMagic != 0xCEFAEDFE && thinMagic != 0xCFFAEDFE) return false;
        return parseMachO();
    }

    // Task 2.5 / GP-7079: dyld shared cache support.  The cache is parsed as
    // one section per mapping plus an image table (dyld_cache_image_info);
    // loadDyldCacheImage() then re-parses a single dylib's embedded Mach-O so
    // analysis can target individual images (GUI picker deferred to G2).
    bool parseDyldCache() {
        const size_t sz = rawData_.size();
        if (sz < 0x50) return false;
        const uint32_t magic = coff32(0);
        const bool isNewHeader = (magic == 0x6A1A64A9);
        const uint32_t mappingOffset = coff32(4);
        const uint32_t mappingCount = coff32(8);
        const uint32_t imagesOffset = isNewHeader
            ? coff32(0x40)
            : coff32(0x0C);
        const uint32_t imagesCount = isNewHeader
            ? coff32(0x44)
            : coff32(0x10);
        const uint64_t dyldBase = coff64(0x18);

        if (mappingOffset == 0 || mappingCount == 0 || mappingCount > 1024) return false;
        if (static_cast<uint64_t>(mappingOffset) + mappingCount * 32ULL > sz) return false;

        formatName_ = "Mach-O dyld Shared Cache";
        bitness_ = 64;
        isDyldCache_ = true;
        imageBase_ = dyldBase;
        arch_ = "AARCH64";

        for (uint32_t i = 0; i < mappingCount; i++) {
            const uint64_t m = mappingOffset + i * 32ULL;
            const uint64_t addr = coff64(m);
            const uint64_t size = coff64(m + 8);
            const uint64_t foff = coff64(m + 16);
            const uint32_t prot = coff32(m + 28);
            if (size == 0) continue;
            SectionInfo sec{};
            sec.name = "mapping_" + std::to_string(i);
            sec.virtualAddress = addr;
            sec.virtualSize = size;
            sec.fileOffset = foff;
            sec.fileSize = size;
            sec.isReadable = true;
            sec.isWritable = (prot & 0x02) != 0;
            sec.isExecutable = (prot & 0x04) != 0;
            boundSection(sec);
            sections_.push_back(sec);
        }
        if (sections_.empty()) return false;

        // Cache vm address -> file offset via the mapping table
        auto cacheAddrToFileOffset = [&](uint64_t addr) -> uint64_t {
            for (const auto& sec : sections_) {
                if (addr >= sec.virtualAddress && addr < sec.virtualAddress + sec.virtualSize)
                    return sec.fileOffset + (addr - sec.virtualAddress);
            }
            return 0;
        };

        if (imagesOffset != 0 && imagesCount != 0 && imagesCount < 0x10000) {
            for (uint32_t i = 0; i < imagesCount; i++) {
                if (static_cast<uint64_t>(imagesOffset) + (i + 1ULL) * 32 > sz) break;
                const uint64_t im = imagesOffset + i * 32ULL;
                const uint64_t addr = coff64(im);
                const uint32_t pathOff = coff32(im + 24);
                if (pathOff >= sz) continue;
                std::string name = readStringAtOffset(pathOff);
                if (name.empty()) continue;
                DyldCacheImageInfo img{};
                img.name = name;
                img.address = addr;
                img.fileOffset = cacheAddrToFileOffset(addr);
                dyldCacheImages_.push_back(img);
            }

            // Size each image: next image's file offset, clamped to the end
            // of the containing mapping (G2 dylib browser extract bounds).
            // Order-preserving: sort indices, not the images themselves.
            std::vector<size_t> order(dyldCacheImages_.size());
            for (size_t k = 0; k < order.size(); k++) order[k] = k;
            std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
                return dyldCacheImages_[a].fileOffset < dyldCacheImages_[b].fileOffset;
            });
            for (size_t k = 0; k < order.size(); k++) {
                DyldCacheImageInfo& img = dyldCacheImages_[order[k]];
                uint64_t end = sz;
                if (k + 1 < order.size() &&
                    dyldCacheImages_[order[k + 1]].fileOffset > img.fileOffset)
                    end = dyldCacheImages_[order[k + 1]].fileOffset;
                for (const auto& sec : sections_) {
                    if (img.fileOffset >= sec.fileOffset &&
                        img.fileOffset < sec.fileOffset + sec.fileSize)
                        end = std::min(end, sec.fileOffset + sec.fileSize);
                }
                img.size = (end > img.fileOffset) ? end - img.fileOffset : 0;
            }
        }

        // Refine the architecture from the first image's Mach-O header
        if (!dyldCacheImages_.empty() &&
            dyldCacheImages_[0].fileOffset + 8 <= sz) {
            const uint32_t cputype = coff32(dyldCacheImages_[0].fileOffset + 4);
            if (cputype == 0x01000007 || cputype == 7) arch_ = "x86";
            else if (cputype == 0x0100000C || cputype == 12) arch_ = "AARCH64";
        }

        return true;
    }

    bool loadDyldCacheImage(const std::string& name) override {
        if (!isDyldCache_) return false;
        const DyldCacheImageInfo* img = nullptr;
        for (const auto& i : dyldCacheImages_) {
            if (i.name == name) { img = &i; break; }
        }
        if (!img || img->fileOffset >= rawData_.size()) return false;

        // Size the carve-out to the end of the containing mapping
        uint64_t endOff = rawData_.size();
        for (const auto& sec : sections_) {
            if (img->fileOffset >= sec.fileOffset &&
                img->fileOffset < sec.fileOffset + sec.fileSize)
                endOff = sec.fileOffset + sec.fileSize;
        }
        if (endOff <= img->fileOffset) return false;

        std::vector<uint8_t> sub(rawData_.begin() + static_cast<size_t>(img->fileOffset),
                                 rawData_.begin() + static_cast<size_t>(endOff));
        std::vector<uint8_t> saved = std::move(rawData_);
        rawData_ = std::move(sub);
        resetNameBudget();

        sections_.clear();
        symbols_.clear();
        imports_.clear();
        exports_.clear();
        relocations_.clear();
        machoSegments_.clear();
        machoDylibNames_.clear();
        machONlistNames_.clear();
        entryPoint_ = 0;
        imageBase_ = 0;
        cpusubtype_ = 0;
        dysymtabIndirectSymOffset_ = 0;
        dysymtabIndirectSymCount_ = 0;
        chainedFixupsOff_ = 0;
        chainedFixupsSize_ = 0;
        machoTextAddr_ = 0;

        bool ok = parseMachO();
        rawData_ = std::move(saved);
        if (ok) {
            // parseMachO ran on the carved slice, so every file offset it
            // recorded is slice-relative. Rebase them to the full cache or
            // all later reads (sections, fixups, indirect symbols) land in
            // the wrong place.
            uint64_t base = img->fileOffset;
            for (auto& sec : sections_) sec.fileOffset += base;
            for (auto& seg : machoSegments_) seg.fileoff += base;
            if (chainedFixupsOff_ != 0) chainedFixupsOff_ += base;
            if (dysymtabIndirectSymOffset_ != 0)
                dysymtabIndirectSymOffset_ += base;
        }
        return ok;
    }

    bool parseMachO() {
        uint32_t magic = coff32(0);
        bool is64 = (magic == 0xCFFAEDFE);
        return is64 ? parseMachO64() : parseMachO32();
    }

    bool parseMachO32() {
        formatName_ = "Mac OS X Mach-O";
        if (rawData_.size() < 28) return false;

        uint32_t cputype = coff32(4);
        cpusubtype_ = coff32(8);
        uint32_t ncmds = coff32(16);
        uint32_t sizeofcmds = coff32(20);

        bitness_ = 32;
        switch (cputype) {
            case 7: arch_ = "x86"; break;
            case 12: arch_ = "ARM"; break;
            case 18: arch_ = "PowerPC"; break;
            default: arch_ = "unknown"; break;
        }

        // Default entry via LC_MAIN offset
        uint64_t entryOff = 0;

        uint64_t cmdOffset = 28; // after mach_header (28 bytes for 32-bit)
        uint64_t cmdEnd = cmdOffset + sizeofcmds;
        while (cmdOffset + 8 <= cmdEnd && cmdOffset + 8 <= rawData_.size()) {
            uint32_t cmd = coff32(cmdOffset);
            uint32_t cmdsize = coff32(cmdOffset + 4);
            if (cmdsize < 8 || cmdOffset + cmdsize > cmdEnd) break;

            switch (cmd) {
                case 0x01: { // LC_SEGMENT
                    if (cmdsize < 56 ||
                        cmdOffset + 56 > rawData_.size())
                        break;
                    uint32_t nsects = coff32(cmdOffset + 48);
                    uint32_t segFileOff = coff32(cmdOffset + 32);
                    uint32_t segFileSize = coff32(cmdOffset + 36);
                    uint32_t segVMAddr = coff32(cmdOffset + 24);
                    uint32_t segVMSize = coff32(cmdOffset + 28);

                    // First segment's vmaddr is usually the image base
                    if (imageBase_ == 0) imageBase_ = segVMAddr;

                    {
                        MachOSegInfo segInfo{};
                        char segNameBuf[17] = {};
                        std::memcpy(segNameBuf, rawData_.data() + cmdOffset + 8, 16);
                        segInfo.name = segNameBuf;
                        segInfo.vmaddr = segVMAddr;
                        segInfo.fileoff = segFileOff;
                        machoSegments_.push_back(segInfo);
                    }

                    uint64_t sectionOffset = cmdOffset + 56; // after segment_command (56 bytes)
                    for (uint32_t i = 0; i < nsects; i++) {
                        if (sectionOffset + 68 > cmdOffset + cmdsize ||
                            sectionOffset + 68 > rawData_.size())
                            break;
                        parseMachOSection32(sectionOffset, segVMAddr);
                        sectionOffset += 68;
                    }
                    break;
                }
                case 0x02: { // LC_SYMTAB
                    if (cmdOffset + 24 > rawData_.size()) break;
                    uint32_t symoff = coff32(cmdOffset + 8);
                    uint32_t nsyms = coff32(cmdOffset + 12);
                    uint32_t stroff = coff32(cmdOffset + 16);
                    uint32_t strsize = coff32(cmdOffset + 20);
                    parseMachONlist32(symoff, nsyms, stroff, strsize);
                    break;
                }
                case 0x0B: { // LC_DYSYMTAB (32-bit)
                    if (cmdsize >= 80 &&
                        cmdOffset + 80 <= rawData_.size()) {
                        dysymtabIndirectSymOffset_ = coff32(cmdOffset + 56);
                        dysymtabIndirectSymCount_ = coff32(cmdOffset + 60);
                    }
                    break;
                }
                case 0x0C: { // LC_LOAD_DYLIB
                    uint64_t nameOffset = cmdOffset + 24;
                    if (nameOffset < rawData_.size()) {
                        std::string libName = readStringAtOffset(nameOffset);
                        if (!libName.empty()) {
                            machoDylibNames_.push_back(libName);
                            ImportInfo imp{};
                            imp.libraryName = libName;
                            imp.functionName = "(dynamic)";
                            imp.address = 0;
                            imports_.push_back(imp);
                        }
                    }
                    break;
                }
                case 0x28: { // LC_MAIN
                    if (cmdOffset + 16 <= rawData_.size()) {
                        uint64_t entryoff = coff64(cmdOffset + 8);
                        entryOff = entryoff;
                    }
                    break;
                }
                case 0x34: { // LC_DYLD_CHAINED_FIXUPS
                    if (cmdOffset + 24 <= rawData_.size()) {
                        chainedFixupsOff_ = coff32(cmdOffset + 8);
                        chainedFixupsSize_ = coff32(cmdOffset + 16);
                    }
                    break;
                }
            }
            cmdOffset += cmdsize;
        }

        // Chained fixup rebases are relative to the image start (__TEXT).
        machoTextAddr_ = 0;
        for (const auto& mseg : machoSegments_) {
            if (mseg.name == "__TEXT") { machoTextAddr_ = mseg.vmaddr; break; }
        }

        if (chainedFixupsOff_ != 0 && chainedFixupsSize_ != 0)
            parseMachOChainedFixups(4);

        resolveMachOImports(bitness_ == 64 ? 8 : 4);

        if (entryOff != 0) {
            // entryOff is a file offset; convert to VM address
            for (const auto& sec : sections_) {
                uint64_t secFileOff = sec.fileOffset;
                uint64_t secFileEnd = secFileOff + sec.fileSize;
                if (entryOff >= secFileOff && entryOff < secFileEnd) {
                    entryPoint_ = sec.virtualAddress + (entryOff - secFileOff);
                    break;
                }
            }
            if (entryPoint_ == 0)
                entryPoint_ = imageBase_ + entryOff;
        }

        return true;
    }

    bool parseMachO64() {
        formatName_ = "Mac OS X Mach-O";
        if (rawData_.size() < 32) return false;

        uint32_t cputype = coff32(4);
        cpusubtype_ = coff32(8);
        uint32_t ncmds = coff32(16);
        uint32_t sizeofcmds = coff32(20);

        bitness_ = 64;
        switch (cputype) {
            case 0x01000007: arch_ = "x86"; break;
            case 0x0100000C: arch_ = "AARCH64"; break;
            case 0x01000012: arch_ = "PowerPC"; break;
            case 7: arch_ = "x86"; break;
            case 12: arch_ = "ARM"; break;
            default: arch_ = "unknown"; break;
        }

        uint64_t entryOff = 0;

        uint64_t cmdOffset = 32; // after mach_header_64
        uint64_t cmdEnd = cmdOffset + sizeofcmds;
        while (cmdOffset + 8 <= cmdEnd && cmdOffset + 8 <= rawData_.size()) {
            uint32_t cmd = coff32(cmdOffset);
            uint32_t cmdsize = coff32(cmdOffset + 4);
            if (cmdsize < 8 || cmdOffset + cmdsize > cmdEnd) break;

            switch (cmd) {
                case 0x19: { // LC_SEGMENT_64
                    if (cmdsize < 72 ||
                        cmdOffset + 72 > rawData_.size())
                        break;
                    uint32_t nsects = coff32(cmdOffset + 64);
                    uint64_t segFileOff = coff64(cmdOffset + 40);
                    uint64_t segFileSize = coff64(cmdOffset + 48);
                    uint64_t segVMAddr = coff64(cmdOffset + 24);
                    uint64_t segVMSize = coff64(cmdOffset + 32);

                    if (imageBase_ == 0) imageBase_ = segVMAddr;

                    {
                        MachOSegInfo segInfo{};
                        char segNameBuf[17] = {};
                        std::memcpy(segNameBuf, rawData_.data() + cmdOffset + 8, 16);
                        segInfo.name = segNameBuf;
                        segInfo.vmaddr = segVMAddr;
                        segInfo.fileoff = segFileOff;
                        machoSegments_.push_back(segInfo);
                    }

                    uint64_t sectionOffset = cmdOffset + 72; // after segment_command_64
                    for (uint32_t i = 0; i < nsects; i++) {
                        if (sectionOffset + 80 > cmdOffset + cmdsize ||
                            sectionOffset + 80 > rawData_.size())
                            break;
                        parseMachOSection64(sectionOffset, segVMAddr);
                        sectionOffset += 80;
                    }
                    break;
                }
                case 0x02: { // LC_SYMTAB
                    if (cmdOffset + 24 > rawData_.size()) break;
                    uint32_t symoff = coff32(cmdOffset + 8);
                    uint32_t nsyms = coff32(cmdOffset + 12);
                    uint32_t stroff = coff32(cmdOffset + 16);
                    uint32_t strsize = coff32(cmdOffset + 20);
                    parseMachONlist64(symoff, nsyms, stroff, strsize);
                    break;
                }
                case 0x0B: { // LC_DYSYMTAB (64-bit)
                    if (cmdsize >= 80 &&
                        cmdOffset + 80 <= rawData_.size()) {
                        dysymtabIndirectSymOffset_ = coff32(cmdOffset + 56);
                        dysymtabIndirectSymCount_ = coff32(cmdOffset + 60);
                    }
                    break;
                }
                case 0x0C: { // LC_LOAD_DYLIB (64-bit)
                    uint64_t nameOffset = cmdOffset + 24;
                    if (nameOffset < rawData_.size()) {
                        std::string libName = readStringAtOffset(nameOffset);
                        if (!libName.empty()) {
                            machoDylibNames_.push_back(libName);
                            ImportInfo imp{};
                            imp.libraryName = libName;
                            imp.functionName = "(dynamic)";
                            imp.address = 0;
                            imports_.push_back(imp);
                        }
                    }
                    break;
                }
                case 0x28: { // LC_MAIN
                    if (cmdOffset + 16 <= rawData_.size()) {
                        uint64_t entryoff = coff64(cmdOffset + 8);
                        entryOff = entryoff;
                    }
                    break;
                }
                case 0x34: { // LC_DYLD_CHAINED_FIXUPS
                    if (cmdOffset + 24 <= rawData_.size()) {
                        chainedFixupsOff_ = coff32(cmdOffset + 8);
                        chainedFixupsSize_ = coff32(cmdOffset + 16);
                    }
                    break;
                }
            }
            cmdOffset += cmdsize;
        }

        // Chained fixup rebases are relative to the image start (__TEXT).
        machoTextAddr_ = 0;
        for (const auto& mseg : machoSegments_) {
            if (mseg.name == "__TEXT") { machoTextAddr_ = mseg.vmaddr; break; }
        }

        if (chainedFixupsOff_ != 0 && chainedFixupsSize_ != 0)
            parseMachOChainedFixups(8);

        resolveMachOImports(bitness_ == 64 ? 8 : 4);

        if (entryOff != 0) {
            for (const auto& sec : sections_) {
                uint64_t secFileOff = sec.fileOffset;
                uint64_t secFileEnd = secFileOff + sec.fileSize;
                if (entryOff >= secFileOff && entryOff < secFileEnd) {
                    entryPoint_ = sec.virtualAddress + (entryOff - secFileOff);
                    break;
                }
            }
            if (entryPoint_ == 0)
                entryPoint_ = imageBase_ + entryOff;
        }

        return true;
    }

    static bool isIndirectSymbolSection(const std::string& name) {
        return name == "__la_symbol_ptr" || name == "__nl_symbol_ptr" ||
               name == "__got" || name == "__stubs" ||
               name == "__symbol_ptr" || name == "__lazy_symbol_ptr";
    }

    void resolveMachOImports(int ptrSize) {
        if (dysymtabIndirectSymCount_ == 0 || machONlistNames_.empty()) return;
        if (dysymtabIndirectSymOffset_ >= rawData_.size()) return;
        const uint64_t tableStart = dysymtabIndirectSymOffset_;

        // Indirect symbol table (clamped to the file, GP-7046)
        const uint64_t tableCount = std::min<uint64_t>(dysymtabIndirectSymCount_,
                                                       (rawData_.size() - tableStart) / 4);

        // Addresses that already have an import (from nlist parsing)
        std::unordered_set<uint64_t> known;
        for (const auto& imp : imports_) known.insert(imp.address);

        for (const auto& sec : sections_) {
            if (!isIndirectSymbolSection(sec.name)) continue;

            const uint64_t startIndex = sec.reserved1;
            if (startIndex >= tableCount) continue;
            const uint64_t count = std::min(sec.virtualSize / ptrSize, tableCount - startIndex);

            for (uint64_t i = 0; i < count; i++) {
                uint32_t symIndex = coff32(tableStart + (startIndex + i) * 4);
                // INDIRECT_SYMBOL_LOCAL=0 and INDIRECT_SYMBOL_ABS=1 are special;
                // adjust for the 2-special-value offset
                const bool named = symIndex >= 2 && symIndex - 2 < machONlistNames_.size();
                const std::string funcName = named ? machONlistNames_[symIndex - 2] : std::string();
                // Any number of sections may name the same part of the table.
                if (!spendNameBytes(funcName.size())) return;
                if (funcName.empty()) continue;

                uint64_t stubAddr = sec.virtualAddress + i * ptrSize;
                if (!known.insert(stubAddr).second) continue;

                ImportInfo imp{};
                imp.functionName = funcName;
                imp.address = stubAddr;
                imports_.push_back(imp);
            }
        }
    }

    // Task 2.5 / GP-7046: Apple chained fixups (LC_DYLD_CHAINED_FIXUPS, 0x34).
    // Decodes the dyld_chained_fixups_header blob and walks every chained
    // pointer chain in each segment's pages:
    //   - rebases resolve to the unslid vm address and are patched into the
    //     in-memory bytes (mirrors the COFF reloc-patch approach) so
    //     disassembly sees real pointer values;
    //   - binds resolve through dyld_chained_import entries to symbol names
    //     and surface as imports addressed at their chain location (the
    //     slot is nulled since the foreign symbol's address is unknown).
    // Pointer formats: DYLD_CHAINED_PTR_64 (1), _64_OFFSET (2),
    // _ARM64E (7), _ARM64E_USERLAND (8), _ARM64E_USERLAND24 (12).
    // Field layouts follow Apple's fixup-chains.h: bind = MSB, next is a
    // stride count (4-byte units for 64/64_OFFSET, 8-byte for ARM64E).
    void parseMachOChainedFixups(int ptrSize) {
        const size_t sz = rawData_.size();
        const uint64_t base = chainedFixupsOff_;
        if (base == 0 || base + 28 > sz) return;

        const uint32_t startsOff = coff32(base + 4);
        const uint32_t importsOff = coff32(base + 8);
        const uint32_t symbolsOff = coff32(base + 12);
        const uint32_t importsCount = coff32(base + 16);
        const uint32_t importsFormat = coff32(base + 20);
        if (startsOff == 0 || importsFormat == 0 || importsFormat > 3) return;

        // dyld_chained_import / _addend / _addend64 table
        struct ChainImport {
            uint32_t nameOffset; // into the fixups blob's symbol strings
            int32_t libraryOrdinal; // 1-based positive, -1 self, -2 flat
        };
        std::vector<ChainImport> chImports;
        {
            size_t entrySize = (importsFormat == 1) ? 4 : (importsFormat == 2) ? 8 : 16;
            uint64_t impBase = static_cast<uint64_t>(base) + importsOff;
            for (uint32_t i = 0; i < importsCount && importsCount < 0x10000; i++) {
                if (impBase + (i + 1ULL) * entrySize > sz) break;
                ChainImport ci{};
                if (importsFormat == 1 || importsFormat == 2) {
                    uint32_t v = importsFormat == 1 ? coff32(impBase + (uint64_t)i * 4)
                                                    : static_cast<uint32_t>(coff64(impBase + (uint64_t)i * 8));
                    ci.libraryOrdinal = static_cast<int8_t>(v & 0xFF);
                    ci.nameOffset = (v >> 9) & 0x7FFFFF;
                } else {
                    uint64_t v = coff64(impBase + (uint64_t)i * 16);
                    ci.libraryOrdinal = static_cast<int16_t>(v & 0xFFFF);
                    ci.nameOffset = coff32(impBase + (uint64_t)i * 16 + 4);
                }
                chImports.push_back(ci);
            }
        }

        // dyld_chained_starts_in_image: seg_count + per-segment offsets
        const uint64_t starts = static_cast<uint64_t>(base) + startsOff;
        if (starts + 4 > sz) return;
        const uint32_t segCount = coff32(starts);
        if (segCount == 0 || segCount > 64) return;
        if (static_cast<uint64_t>(starts) + 4 + segCount * 4ULL > sz) return;

        // vm address of the image start (__TEXT segment), used for rebasing
        uint64_t textAddr = machoTextAddr_;
        if (textAddr == 0) {
            if (!machoSegments_.empty()) textAddr = machoSegments_[0].vmaddr;
            else textAddr = imageBase_;
        }
        if (textAddr == 0) return;

        // Imports without an address by name, the first one last.
        std::unordered_map<std::string, std::vector<size_t>> unplaced;
        for (size_t i = imports_.size(); i-- > 0;)
            if (imports_[i].address == 0) unplaced[imports_[i].functionName].push_back(i);

        // Give the import of a bind the address of its slot.
        auto bindImport = [&](const ChainImport& ci, uint64_t chainVm) {
            if (symbolsOff == 0) return;
            const std::string symName = readStringAtOffset(base + symbolsOff + ci.nameOffset);
            if (symName.empty()) return;
            std::string libName;
            if (ci.libraryOrdinal > 0 &&
                ci.libraryOrdinal <= static_cast<int32_t>(machoDylibNames_.size()))
                libName = machoDylibNames_[ci.libraryOrdinal - 1];
            else if (ci.libraryOrdinal == -1) libName = "(self)";
            else if (ci.libraryOrdinal == -2) libName = "(flat)";
            if (!spendNameBytes(libName.size())) return;

            auto& waiting = unplaced[symName];
            if (waiting.empty()) {
                ImportInfo imp{};
                imp.libraryName = libName;
                imp.functionName = symName;
                imp.address = chainVm;
                imports_.push_back(imp);
                return;
            }
            ImportInfo& imp = imports_[waiting.back()];
            waiting.pop_back();
            imp.address = chainVm;
            if (imp.libraryName.empty()) imp.libraryName = libName;
        };

        uint64_t stepsLeft = sz / 4;
        auto processChainPointer = [&](uint64_t locOff, uint16_t pointerFormat,
                                       uint64_t segVmaddr, uint64_t segFileoff) -> uint64_t {
            // locOff: file offset of the encoded pointer; returns the file
            // offset of the next pointer in the chain (0 = chain ended)
            if (locOff > sz || sz - locOff < static_cast<uint64_t>(ptrSize)) return 0;
            // Each pointer is in one chain, so a sound file has at most sz / 4
            // steps; the page starts of a crafted one can share a chain.
            if (stepsLeft == 0) return 0;
            --stepsLeft;
            const uint64_t raw = coff64(locOff);
            uint64_t next = 0;

            if (pointerFormat == 1 || pointerFormat == 2) {
                const bool bind = (raw >> 63) & 1;
                next = (raw >> 51) & 0xFFF;
                if (bind) {
                    const uint32_t ordinal = raw & 0xFFFFFF;
                    if (ordinal < chImports.size()) bindImport(chImports[ordinal], segVmaddr + (locOff - segFileoff));
                    // foreign symbol address unknown: null the slot
                    std::memset(rawData_.data() + locOff, 0, static_cast<size_t>(ptrSize));
                } else {
                    // rebase: target:36 | high8:8 -> pointer value
                    uint64_t value = (raw & 0xFFFFFFFFFULL) | ((raw >> 36 & 0xFF) << 56);
                    if (pointerFormat == 2) value += textAddr; // runtimeOffset
                    std::memcpy(rawData_.data() + locOff, &value, ptrSize);
                }
                return next == 0 ? 0 : locOff + next * 4;
            }

            if (pointerFormat == 7 || pointerFormat == 8 || pointerFormat == 12) {
                const bool bind = (raw >> 62) & 1;
                const bool auth = (raw >> 63) & 1;
                next = (raw >> 51) & 0x7FF;
                if (bind) {
                    const uint32_t ordinal =
                        (pointerFormat == 12) ? (raw & 0xFFFFFF) : (raw & 0xFFFF);
                    if (ordinal < chImports.size()) bindImport(chImports[ordinal], segVmaddr + (locOff - segFileoff));
                    std::memset(rawData_.data() + locOff, 0, static_cast<size_t>(ptrSize));
                } else if (!auth) {
                    // rebase: 43-bit vm offset, sign extended, image-relative
                    uint64_t target = raw & 0x7FFFFFFFFFFFULL;
                    if (target & 0x40000000000ULL) target |= 0xFFFFF80000000000ULL;
                    const uint64_t value = textAddr + target;
                    std::memcpy(rawData_.data() + locOff, &value, ptrSize);
                }
                // authenticated pointers cannot be reconstructed; leave as-is
                return next == 0 ? 0 : locOff + next * 8;
            }

            return 0;
        };

        for (uint32_t s = 0; s < segCount; s++) {
            const uint32_t segInfoOff = coff32(starts + 4 + s * 4);
            if (segInfoOff == 0) continue;
            const uint64_t seg = base + segInfoOff;
            if (seg + 24 > sz) continue;
            const uint16_t pageSize = coff16(seg + 4);
            const uint16_t pointerFormat = coff16(seg + 6);
            const uint16_t pageCount = coff16(seg + 20);
            if (pageSize == 0 || pageCount == 0) continue;
            if (seg + 24 + pageCount * 2ULL > sz) continue;
            if (pointerFormat != 1 && pointerFormat != 2 &&
                pointerFormat != 7 && pointerFormat != 8 && pointerFormat != 12)
                continue;

            // starts_in_image segment i corresponds to the i-th segment load
            // command (LLVM matches them in command order)
            uint64_t segVmaddr = imageBase_;
            uint64_t segFileoff = 0;
            if (s < machoSegments_.size()) {
                segVmaddr = machoSegments_[s].vmaddr;
                segFileoff = machoSegments_[s].fileoff;
            }

            uint32_t overflowIndex = 0;
            for (uint32_t p = 0; p < pageCount && stepsLeft != 0; p++) {
                const uint16_t pageStart = coff16(seg + 24 + p * 2);
                const uint32_t overflowRecord = overflowIndex;
                if ((pageStart & 0x8000) != 0) overflowIndex++;
                if (pageStart == 0xFFFF) continue; // DYLD_CHAINED_PTR_START_NONE

                if ((pageStart & 0x8000) != 0) {
                    // DYLD_CHAINED_PTR_START_MULTI: dyld_chained_ptr_overflow
                    // records (start, count) placed after the page_start array,
                    // one record per MULTI page in page order (best-effort).
                    const uint64_t rec = seg + 24 + pageCount * 2 + 4ULL * overflowRecord;
                    if (rec + 4 > sz) continue;
                    const uint16_t chainStart = coff16(rec);
                    const uint16_t chainCount = coff16(rec + 2);
                    uint64_t locOff = segFileoff + static_cast<uint64_t>(p) * pageSize + chainStart;
                    for (uint16_t c = 0; c < chainCount; c++) {
                        locOff = processChainPointer(locOff, pointerFormat, segVmaddr, segFileoff);
                        if (locOff == 0) break;
                    }
                    continue;
                }

                // single chain starting at pageStart bytes into the page
                uint64_t locOff = segFileoff + static_cast<uint64_t>(p) * pageSize + pageStart;
                for (int guard = 0; guard < 65536; guard++) {
                    locOff = processChainPointer(locOff, pointerFormat, segVmaddr, segFileoff);
                    if (locOff == 0) break;
                }
            }
        }
    }

    void parseMachOSection32(uint64_t sectionOffset, uint32_t segVMAddr) {
        SectionInfo section{};
        char nameBuf[17] = {0};
        std::memcpy(nameBuf, rawData_.data() + sectionOffset, 16);
        section.name = nameBuf;

        section.virtualAddress = coff32(sectionOffset + 32);
        section.virtualSize = coff32(sectionOffset + 36);
        section.fileOffset = coff32(sectionOffset + 40);
        section.fileSize = coff32(sectionOffset + 44);

        uint32_t flags = coff32(sectionOffset + 56);
        section.isReadable = true;
        section.isWritable = (flags & 0x02000000) != 0;
        section.isExecutable = (flags & 0x80000000) != 0;
        section.reserved1 = coff32(sectionOffset + 60);
        section.reserved2 = coff32(sectionOffset + 64);

        boundSection(section, UINT32_MAX);
        sections_.push_back(section);
    }

    void parseMachOSection64(uint64_t sectionOffset, uint64_t segVMAddr) {
        SectionInfo section{};
        char nameBuf[17] = {0};
        std::memcpy(nameBuf, rawData_.data() + sectionOffset, 16);
        section.name = nameBuf;

        section.virtualAddress = coff64(sectionOffset + 32);
        section.virtualSize = coff64(sectionOffset + 40);
        section.fileOffset = coff32(sectionOffset + 48);
        section.fileSize = coff32(sectionOffset + 56);

        uint32_t flags = coff32(sectionOffset + 64);
        section.isReadable = true;
        section.isWritable = (flags & 0x02000000) != 0;
        section.isExecutable = (flags & 0x80000000) != 0;
        section.reserved1 = coff32(sectionOffset + 68);
        section.reserved2 = coff32(sectionOffset + 72);

        boundSection(section);
        sections_.push_back(section);
    }

    void parseMachONlist32(uint32_t symoff, uint32_t nsyms, uint32_t stroff, uint32_t strsize) {
        // GP-7046: a corrupt or truncated LC_SYMTAB must never allocate on
        // garbage nsyms nor read out of bounds; clamp to what the file holds.
        if (nsyms == 0 || nameBudget_ == 0) return;
        if (symoff >= rawData_.size() || rawData_.size() - symoff < 12) return;
        uint64_t tableBytes = static_cast<uint64_t>(nsyms) * 12;
        if (tableBytes > rawData_.size() - symoff)
            nsyms = static_cast<uint32_t>((rawData_.size() - symoff) / 12);
        if (nsyms == 0) return;
        machONlistNames_.resize(nsyms);
        for (uint32_t i = 0; i < nsyms; i++) {
            uint64_t entryOffset = uint64_t{symoff} + uint64_t{i} * 12;
            if (entryOffset + 12 > rawData_.size()) break;

            uint32_t n_strx = coff32(entryOffset);
            uint8_t n_type = rawData_[entryOffset + 4];
            uint8_t n_sect = rawData_[entryOffset + 5];
            uint16_t n_desc = coff16(entryOffset + 6);
            uint32_t n_value = coff32(entryOffset + 8);

            std::string name = readStringAtOffset(
                static_cast<uint64_t>(stroff) + n_strx);
            machONlistNames_[i] = name;
            if (name.empty()) continue;

            bool isExternal = (n_type & 0x01) != 0;
            bool isDefined = (n_type & 0x0E) != 0; // N_SECT (0x0E) or N_ABS (0x02)

            if (isDefined && n_value > 0) {
                SymbolInfo sym{};
                sym.name = name;
                sym.address = n_value;
                sym.size = 0;
                sym.isFunction = true;
                sym.isExternal = isExternal;
                symbols_.push_back(sym);

                if (isExternal && n_value > 0) {
                    ExportInfo exp{};
                    exp.name = name;
                    exp.address = n_value;
                    exports_.push_back(exp);
                }
            } else if (isExternal && n_value == 0) {
                // Undefined external symbol — import reference
                // The library name comes from LC_LOAD_DYLIB commands
                ImportInfo imp{};
                imp.functionName = name;
                imp.address = 0;
                imports_.push_back(imp);
            }
        }
    }

    void parseMachONlist64(uint32_t symoff, uint32_t nsyms, uint32_t stroff, uint32_t strsize) {
        // GP-7046: same corruption guards as parseMachONlist32.
        if (nsyms == 0 || nameBudget_ == 0) return;
        if (symoff >= rawData_.size() || rawData_.size() - symoff < 16) return;
        uint64_t tableBytes = static_cast<uint64_t>(nsyms) * 16;
        if (tableBytes > rawData_.size() - symoff)
            nsyms = static_cast<uint32_t>((rawData_.size() - symoff) / 16);
        if (nsyms == 0) return;
        machONlistNames_.resize(nsyms);
        for (uint32_t i = 0; i < nsyms; i++) {
            uint64_t entryOffset = uint64_t{symoff} + uint64_t{i} * 16;
            if (entryOffset + 16 > rawData_.size()) break;

            uint32_t n_strx = coff32(entryOffset);
            uint8_t n_type = rawData_[entryOffset + 4];
            uint8_t n_sect = rawData_[entryOffset + 5];
            uint16_t n_desc = coff16(entryOffset + 6);
            uint64_t n_value = coff64(entryOffset + 8);

            std::string name = readStringAtOffset(
                static_cast<uint64_t>(stroff) + n_strx);
            machONlistNames_[i] = name;
            if (name.empty()) continue;

            bool isExternal = (n_type & 0x01) != 0;
            bool isDefined = (n_type & 0x0E) != 0;

            if (isDefined && n_value > 0) {
                SymbolInfo sym{};
                sym.name = name;
                sym.address = n_value;
                sym.size = 0;
                sym.isFunction = true;
                sym.isExternal = isExternal;
                symbols_.push_back(sym);

                if (isExternal && n_value > 0) {
                    ExportInfo exp{};
                    exp.name = name;
                    exp.address = n_value;
                    exports_.push_back(exp);
                }
            } else if (isExternal && n_value == 0) {
                ImportInfo imp{};
                imp.functionName = name;
                imp.address = 0;
                imports_.push_back(imp);
            }
        }
    }

    // Task 2.4 / GP-7088: COFF object files (.obj) and COFF archives (.lib) are
    // unlinked: section VirtualAddress fields are 0, so sections are laid out
    // cumulatively at 0x1000 alignment from image base 0 (mirrors Ghidra's
    // CoffLoader), relocations are patched into the raw bytes so disassembly
    // sees resolved addresses, and undefined externals surface as imports.
    bool parseCOFF() {
        if (rawData_.size() < 20) return false;
        return parseCOFFBytes(0, rawData_.size(), 0, "");
    }

    bool parseCOFFArchive() {
        // ar archive: "!<arch>\n" then 60-byte member headers; members are
        // 2-byte aligned (odd sizes padded with '\n'). "/" (symbol table) and
        // "//" (long name table) members are skipped; each COFF member is
        // parsed into the same sections/symbols/imports with its own VA block.
        formatName_ = "COFF Archive";
        uint64_t pos = 8;
        uint64_t nextVa = 0;
        bool any = false;
        while (pos + 60 <= rawData_.size()) {
            char nameBuf[17] = {};
            std::memcpy(nameBuf, rawData_.data() + pos, 16);
            std::string name(nameBuf);
            size_t slash = name.find('/');
            if (slash != std::string::npos) name = name.substr(0, slash);
            while (!name.empty() && name.back() == ' ') name.pop_back();

            char sizeBuf[11] = {};
            std::memcpy(sizeBuf, rawData_.data() + pos + 48, 10);
            uint64_t memberSize = static_cast<uint64_t>(std::strtoul(sizeBuf, nullptr, 10));
            uint64_t dataOff = pos + 60;
            if (memberSize > rawData_.size() - dataOff) break; // "-60" reads as 2^64 - 60

            if (!name.empty() && name != "/" && name != "//" && memberSize >= 20 + 40 &&
                isCoffMachine(coff16(dataOff)) && coff16(dataOff + 2) > 0 &&
                coff16(dataOff + 16) == 0) {
                const size_t firstSection = sections_.size();
                any = parseCOFFBytes(dataOff, memberSize, nextVa, name) || any;
                for (size_t i = firstSection; i < sections_.size(); ++i) {
                    const uint64_t end = sections_[i].virtualAddress + getSectionSpan(sections_[i]);
                    nextVa = std::max(nextVa, (end + 0xFFF) & ~uint64_t{0xFFF});
                }
            }

            pos = dataOff + memberSize;
            if (pos & 1) ++pos;
        }
        return any;
    }

    // Intel HEX format parser
    // Records: :LLAAAATT[DD...]CC
    // LL=byte count, AAAA=address, TT=type, DD=data, CC=checksum
    bool parseIntelHex() {
        formatName_ = "Intel HEX";
        arch_ = "unknown";
        bitness_ = 32;

        std::string content(rawData_.begin(), rawData_.end());
        std::istringstream stream(content);
        std::string line;
        uint32_t baseAddr = 0;
        uint32_t minAddr = 0xFFFFFFFF;
        uint32_t maxAddr = 0;
        std::vector<uint8_t> data; // the bytes of all runs, one after another
        std::vector<std::pair<uint32_t, uint32_t>> runs;

        while (std::getline(stream, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n'))
                line.pop_back();
            if (line.empty() || line[0] != ':') continue;
            if (line.size() < 11) continue;

            auto hexVal = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            auto hexByte = [&](int pos, uint8_t& out) -> bool {
                if (pos < 0 || (size_t)pos + 1 >= line.size()) return false;
                int hi = hexVal(line[(size_t)pos]);
                int lo = hexVal(line[(size_t)pos + 1]);
                if (hi < 0 || lo < 0) return false;
                out = static_cast<uint8_t>((hi << 4) | lo);
                return true;
            };

            uint8_t byteCount = 0, b1 = 0, b2 = 0, recordType = 0;
            if (!hexByte(1, byteCount) || !hexByte(3, b1) || !hexByte(5, b2) ||
                !hexByte(7, recordType))
                continue;
            uint16_t address = static_cast<uint16_t>((b1 << 8) | b2);
            // Record must actually contain the claimed payload.
            if (line.size() < (size_t)9 + (size_t)byteCount * 2) continue;

            uint8_t checksum = 0;
            bool badHex = false;
            for (size_t i = 1; i + 1 < line.size(); i += 2) {
                uint8_t v = 0;
                if (!hexByte(static_cast<int>(i), v)) { badHex = true; break; }
                checksum += v;
            }
            if (badHex || checksum != 0) continue;

            switch (recordType) {
                case 0x00: {
                    uint32_t addr = baseAddr + address;
                    uint32_t last = addr;
                    for (uint8_t i = 0; i < byteCount; ++i) {
                        uint8_t val = 0;
                        if (!hexByte(9 + i * 2, val)) break;
                        uint32_t targetAddr = addr + i;
                        // Cap image at 256MB: crafted base addresses could
                        // otherwise demand a ~4GB allocation.
                        if (targetAddr >= 0x10000000u) return false;
                        data.push_back(val);
                        minAddr = std::min(minAddr, targetAddr);
                        maxAddr = std::max(maxAddr, targetAddr);
                        last = targetAddr + 1;
                    }
                    if (last > addr) runs.emplace_back(addr, last);
                    break;
                }
                case 0x01: break;
                case 0x02: {
                    uint8_t hi = 0, lo = 0;
                    if (!hexByte(9, hi) || !hexByte(11, lo)) break;
                    baseAddr = (static_cast<uint32_t>((hi << 8) | lo)) << 4;
                    break;
                }
                case 0x04: {
                    uint8_t hi = 0, lo = 0;
                    if (!hexByte(9, hi) || !hexByte(11, lo)) break;
                    baseAddr = (static_cast<uint32_t>((hi << 8) | lo)) << 16;
                    break;
                }
                default: break;
            }
        }

        if (data.empty() || minAddr > maxAddr) return false;

        // One section per contiguous ROM run (G4 sparse memory map).
        emitFirmwareSections(sections_, runs);

        buildFirmwareImage(data, runs, maxAddr);
        entryPoint_ = minAddr;
        return true;
    }

    // The dense image (index == address), allocated once: growing it record by
    // record would hold up to three times its size.
    void buildFirmwareImage(const std::vector<uint8_t>& data,
                            const std::vector<std::pair<uint32_t, uint32_t>>& runs, uint32_t maxAddr) {
        rawData_.assign(size_t{maxAddr} + 1, 0);
        auto next = data.begin();
        for (const auto& run : runs) {
            const auto end = next + (run.second - run.first);
            std::copy(next, end, rawData_.begin() + run.first);
            next = end;
        }
    }

    // Motorola S-Record format parser
    bool parseSRecord() {
        formatName_ = "Motorola S-Record";
        arch_ = "unknown";
        bitness_ = 32;

        std::string content(rawData_.begin(), rawData_.end());
        std::istringstream stream(content);
        std::string line;
        uint32_t minAddr = 0xFFFFFFFF;
        uint32_t maxAddr = 0;
        std::vector<uint8_t> data; // the bytes of all runs, one after another
        std::vector<std::pair<uint32_t, uint32_t>> runs;

        while (std::getline(stream, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n'))
                line.pop_back();
            if (line.empty() || line[0] != 'S') continue;
            if (line.size() < 4) continue;

            auto hexVal = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            auto hexByte = [&](int pos, uint8_t& out) -> bool {
                if (pos < 0 || (size_t)pos + 1 >= line.size()) return false;
                int hi = hexVal(line[(size_t)pos]);
                int lo = hexVal(line[(size_t)pos + 1]);
                if (hi < 0 || lo < 0) return false;
                out = static_cast<uint8_t>((hi << 4) | lo);
                return true;
            };

            char recordType = line[1];
            uint8_t byteCount = 0;
            if (!hexByte(2, byteCount)) continue;

            uint8_t checksum = 0;
            bool badHex = false;
            for (size_t i = 2; i + 1 < line.size(); i += 2) {
                uint8_t v = 0;
                if (!hexByte(static_cast<int>(i), v)) { badHex = true; break; }
                checksum += v;
            }
            if (badHex || (checksum & 0xFF) != 0xFF) continue;

            int addrSize = 0;
            switch (recordType) {
                case '0': case '5': case '9': addrSize = 2; break;
                case '1': case '8': addrSize = 2; break;
                case '2': case '6': addrSize = 3; break;
                case '3': case '7': addrSize = 4; break;
                default: continue;
            }
            // Record must contain its address field.
            if (line.size() < (size_t)(4 + addrSize * 2)) continue;

            uint32_t address = 0;
            bool badAddr = false;
            for (int i = 0; i < addrSize; ++i) {
                uint8_t b = 0;
                if (!hexByte(4 + i * 2, b)) { badAddr = true; break; }
                address = (address << 8) | b;
            }
            if (badAddr) continue;

            int dataStart = 4 + addrSize * 2;
            int dataBytes = byteCount - addrSize - 1;
            if (dataBytes < 0 || line.size() < (size_t)(dataStart + dataBytes * 2)) continue;

            if (recordType == '1' || recordType == '2' || recordType == '3') {
                uint32_t last = address;
                for (int i = 0; i < dataBytes; ++i) {
                    uint8_t val = 0;
                    if (!hexByte(dataStart + i * 2, val)) break;
                    uint32_t targetAddr = address + i;
                    // Cap image at 256MB (see parseIntelHex).
                    if (targetAddr >= 0x10000000u) return false;
                    data.push_back(val);
                    minAddr = std::min(minAddr, targetAddr);
                    maxAddr = std::max(maxAddr, targetAddr);
                    last = targetAddr + 1;
                }
                if (last > address) runs.emplace_back(address, last);
            } else if (recordType == '7' || recordType == '8' || recordType == '9') {
                entryPoint_ = address;
            }
        }

        if (data.empty() || minAddr > maxAddr) return false;

        // One section per contiguous ROM run (G4 sparse memory map).
        emitFirmwareSections(sections_, runs);

        buildFirmwareImage(data, runs, maxAddr);
        if (entryPoint_ == 0) entryPoint_ = minAddr;
        return true;
    }

    bool parseCOFFBytes(uint64_t base, uint64_t size, uint64_t baseVa,
                        const std::string& memberTag) {
        uint16_t machine = coff16(base);
        uint16_t numSecs = coff16(base + 2);
        uint32_t symTabOff = coff32(base + 8);
        uint32_t numSyms = coff32(base + 12);
        uint16_t optSize = coff16(base + 16);
        if (size < 20 + static_cast<uint64_t>(numSecs) * 40 || numSecs == 0 || optSize != 0) {
            return false;
        }
        if (formatName_.empty() || formatName_ == "COFF" || formatName_ == "COFF Archive") {
            switch (machine) {
                case 0x8664: arch_ = "x86"; bitness_ = 64; break;
                case 0xAA64: arch_ = "AARCH64"; bitness_ = 64; break;
                case 0x14C: arch_ = "x86"; bitness_ = 32; break;
                case 0x1C0: case 0x1C4: case 0x1C2: arch_ = "ARM"; bitness_ = 32; break;
                default: return false;
            }
            if (formatName_.empty()) formatName_ = "COFF";
        }

        const uint64_t strTabOff = static_cast<uint64_t>(symTabOff) + static_cast<uint64_t>(numSyms) * 18;
        auto strAt = [&](uint64_t off) -> std::string {
            return off < size ? readStringAtOffset(base + off, base + size) : std::string();
        };
        auto secName = [&](uint64_t so) -> std::string {
            // NOTE: callers pass an absolute file offset (secHdr = base + 20),
            // so do NOT re-add base here (was base + so double-count, GP-7046).
            if (so + 8 > rawData_.size()) return "";
            char buf[9] = {};
            std::memcpy(buf, rawData_.data() + so, 8);
            if (buf[0] == '/') {
                char* end = nullptr;
                long off = std::strtol(buf + 1, &end, 10);
                if (end != buf + 1 && off > 0) return strAt(static_cast<uint64_t>(off));
            }
            return std::string(buf);
        };
        auto symName = [&](uint64_t so) -> std::string {
            // NOTE: callers pass a member-relative offset (symTabOff + i*18),
            // so base must be added here.
            if (base + so + 8 > rawData_.size()) return "";
            uint32_t inlineOff = coff32(base + so + 4);
            if (coff32(base + so) == 0 && inlineOff != 0) return strAt(inlineOff);
            char buf[9] = {};
            std::memcpy(buf, rawData_.data() + base + so, 8);
            if (buf[0] == '/') {
                char* end = nullptr;
                long off = std::strtol(buf + 1, &end, 10);
                if (end != buf + 1 && off > 0) return strAt(static_cast<uint64_t>(off));
            }
            return std::string(buf);
        };

        // Sections: cumulative 0x1000-aligned layout from baseVa.
        struct CoffSection {
            std::string name;
            uint64_t va = 0;
            uint64_t rawOff = 0;
            uint64_t rawSize = 0;
            uint32_t relocOff = 0;
            uint32_t numRelocs = 0;
        };
        std::vector<CoffSection> coffSecs;
        coffSecs.reserve(numSecs);
        uint64_t nextVa = baseVa;
        uint64_t secHdr = base + 20 + optSize;
        for (uint16_t i = 0; i < numSecs; ++i) {
            uint64_t so = secHdr + static_cast<uint64_t>(i) * 40;
            CoffSection cs{};
            cs.name = secName(so);
            cs.rawOff = coff32(so + 20);
            cs.rawSize = coff32(so + 16);
            uint32_t virtSize = coff32(so + 8);
            cs.relocOff = coff32(so + 24);
            cs.numRelocs = coff16(so + 32);
            uint32_t chars = coff32(so + 36);
            cs.va = nextVa;

            SectionInfo sec{};
            sec.name = memberTag.empty() ? cs.name : memberTag + "_" + cs.name;
            sec.virtualAddress = cs.va;
            sec.fileOffset = base + cs.rawOff;
            sec.fileSize = cs.rawSize;
            sec.virtualSize = std::max<uint64_t>(virtSize, cs.rawSize);
            sec.isReadable = true;
            sec.isWritable = (chars & 0x80000000u) != 0;
            sec.isExecutable = (chars & 0x20u) != 0;
            boundSection(sec, bitness_ == 32 ? UINT32_MAX : UINT64_MAX);
            sections_.push_back(sec);

            uint64_t span = std::max<uint64_t>(sec.virtualSize, 1);
            nextVa = (cs.va + span + 0xFFF) & ~0xFFFULL;
            coffSecs.push_back(cs);
        }

        // Symbols (skip auxiliaries; section/file records have no real address).
        struct CoffSymbol {
            std::string name;
            uint64_t value = 0;
            int16_t secNum = 0;
            uint16_t type = 0;
            uint8_t storageClass = 0;
        };
        std::vector<CoffSymbol> syms;
        std::vector<int> symAtPos;
        for (uint32_t i = 0; i < numSyms;) {
            uint64_t so = symTabOff + static_cast<uint64_t>(i) * 18;
            if (so + 18 > size) break;
            uint8_t numAux = rawData_[base + so + 17];
            symAtPos.push_back(static_cast<int>(syms.size()));
            CoffSymbol s{};
            s.name = symName(so);
            s.value = coff32(base + so + 8);
            s.secNum = static_cast<int16_t>(coff16(base + so + 12));
            s.type = coff16(base + so + 14);
            s.storageClass = rawData_[base + so + 16];
            syms.push_back(s);
            i += 1 + numAux;
            for (uint8_t a = 0; a < numAux; ++a) symAtPos.push_back(-1);
        }

        for (const auto& s : syms) {
            if (s.name.empty() || s.storageClass == 3) continue;
            if (s.secNum > 0 && static_cast<size_t>(s.secNum) <= coffSecs.size()) {
                SymbolInfo sym{};
                sym.name = s.name;
                sym.address = coffSecs[s.secNum - 1].va + s.value;
                sym.isFunction = (s.type == 0x20);
                sym.isExternal = (s.storageClass == 2);
                symbols_.push_back(sym);
                if (sym.isFunction &&
                    (s.name == "main" || s.name == "_main" || s.name == "WinMain" ||
                     s.name == "wmain" || s.name == "_WinMain")) {
                    entryPoint_ = sym.address;
                }
            } else if (s.secNum == -1) {
                SymbolInfo sym{};
                sym.name = s.name;
                sym.address = s.value;
                sym.isFunction = (s.type == 0x20);
                sym.isExternal = (s.storageClass == 2);
                symbols_.push_back(sym);
            } else if (s.secNum == 0 && s.storageClass == 2) {
                ImportInfo imp{};
                imp.libraryName = "(coff)";
                imp.functionName = s.name;
                imp.address = 0;
                imports_.push_back(imp);
            }
        }

        // Relocations: patch the supported types into the raw bytes.
        auto put32 = [&](uint64_t off, uint32_t v) {
            for (int b = 0; b < 4; ++b) rawData_[off + b] = static_cast<uint8_t>((v >> (8 * b)) & 0xFF);
        };
        auto put64 = [&](uint64_t off, uint64_t v) {
            for (int b = 0; b < 8; ++b) rawData_[off + b] = static_cast<uint8_t>((v >> (8 * b)) & 0xFF);
        };
        uint64_t relocsLeft = size / 10; // sections of a crafted file can share a table
        for (const auto& cs : coffSecs) {
            if (cs.numRelocs == 0 || cs.relocOff == 0) continue;
            for (uint32_t j = 0; j < cs.numRelocs && relocsLeft != 0; ++j, --relocsLeft) {
                uint64_t r = cs.relocOff + static_cast<uint64_t>(j) * 10;
                if (r + 10 > size) break;
                uint32_t relVa = coff32(base + r);
                uint32_t symIdx = coff32(base + r + 4);
                uint16_t rtype = coff16(base + r + 8);
                if (symIdx >= symAtPos.size()) continue;
                int realIdx = symAtPos[symIdx];
                if (realIdx < 0 || static_cast<size_t>(realIdx) >= syms.size()) continue;
                const CoffSymbol& s = syms[realIdx];
                uint64_t target = 0;
                bool resolved = false;
                if (s.secNum > 0 && static_cast<size_t>(s.secNum) <= coffSecs.size()) {
                    target = coffSecs[s.secNum - 1].va + s.value;
                    resolved = true;
                } else if (s.secNum == -1) {
                    target = s.value;
                    resolved = true;
                }
                uint64_t patchOff = base + cs.rawOff + relVa;
                uint64_t insAddr = cs.va + relVa;
                switch (rtype) {
                    case 0x0001:  // AMD64 ADDR64
                    case 0x000E:  // ARM64 ADDR64
                        if (resolved && patchOff + 8 <= rawData_.size()) put64(patchOff, target);
                        break;
                    case 0x0002:  // ARM64 ADDR32
                        if (resolved && patchOff + 4 <= rawData_.size()) put32(patchOff, static_cast<uint32_t>(target));
                        break;
                    case 0x0003: {  // ARM64 BRANCH26
                        if (!resolved || patchOff + 4 > rawData_.size()) break;
                        uint32_t u = coff32(patchOff);
                        int32_t imm = static_cast<int32_t>(u & 0x03FFFFFFu);
                        if (imm & 0x02000000) imm |= static_cast<int32_t>(~0x03FFFFFF);
                        int64_t newImm = (static_cast<int64_t>(target) - static_cast<int64_t>(insAddr)) >> 2;
                        put32(patchOff, (u & ~0x03FFFFFFu) |
                                        (static_cast<uint32_t>(newImm) & 0x03FFFFFFu));
                        break;
                    }
                    case 0x0004: {  // AMD64 REL32
                        if (!resolved || patchOff + 4 > rawData_.size()) break;
                        int64_t newDisp = static_cast<int64_t>(target) - static_cast<int64_t>(insAddr + 4);
                        put32(patchOff, static_cast<uint32_t>(newDisp));
                        break;
                    }
                    default:
                        break;
                }
            }
        }

        return true;
    }

    uint64_t rvaToFileOffset(uint64_t rva) const {
        if (rva == 0) {
            return INVALID_FILE_OFFSET;
        }

        uint64_t normalizedRva = rva;
        if (formatName_ == "PE" && imageBase_ != 0 && rva >= imageBase_) {
            normalizedRva = rva - imageBase_;
        }

        for (const auto& section : sections_) {
            uint64_t sectionRva = section.virtualAddress;
            if (formatName_ == "PE" && imageBase_ != 0 && section.virtualAddress >= imageBase_) {
                sectionRva = section.virtualAddress - imageBase_;
            }

            uint64_t span = getSectionSpan(section);
            if (span == 0 || normalizedRva < sectionRva) {
                continue;
            }

            uint64_t withinSection = normalizedRva - sectionRva;
            if (withinSection < span) {
                if (withinSection >= section.fileSize) {
                    return INVALID_FILE_OFFSET;
                }
                return section.fileOffset + withinSection;
            }
        }

        if (normalizedRva < rawData_.size()) {
            return normalizedRva;
        }

        return INVALID_FILE_OFFSET;
    }

    std::string readStringAtRVA(uint64_t rva) const {
        uint64_t offset = rvaToFileOffset(rva);
        if (!isValidFileOffset(offset)) return "";

        return readStringAtOffset(offset);
    }

    // Any number of symbols, relocations and imports may share one name, and
    // each keeps a copy. Bound the copies by the file size: a table entry costs
    // about 24 bytes, so a sound file stays far below the limit. Beyond it names
    // read as empty, and their entries are dropped.
    void resetNameBudget() { nameBudget_ = 4 * uint64_t{rawData_.size()} + (1 << 20); }

    bool spendNameBytes(uint64_t length) const {
        const uint64_t cost = length + 24;
        if (cost > nameBudget_) {
            if (nameBudget_ != 0)
                Msg::warn("BinaryLoader", "Names exceed the limit for a file of this size; ignoring the rest");
            nameBudget_ = 0;
            return false;
        }
        nameBudget_ -= cost;
        return true;
    }

    // Bounded NUL-terminated string read from a raw file offset.
    // Returns "" when offset is out of range; never reads past `end` or rawData_.
    std::string readStringAtOffset(uint64_t offset, uint64_t end = UINT64_MAX) const {
        end = std::min<uint64_t>(end, rawData_.size());
        if (offset >= end) return "";
        const char* str = reinterpret_cast<const char*>(rawData_.data() + offset);
        size_t maxLen = std::min<uint64_t>(end - offset, nameBudget_);
        size_t len = 0;
        while (len < maxLen && str[len] != '\0') len++;
        return spendNameBytes(len) ? std::string(str, len) : std::string();
    }

    mutable uint64_t nameBudget_ = 0;
    std::string formatName_;
    std::string arch_;
    int bitness_ = 32;
    bool elfBigEndian_ = false;
    uint32_t cpusubtype_ = 0;
    uint64_t dysymtabIndirectSymOffset_ = 0;
    uint32_t dysymtabIndirectSymCount_ = 0;
    std::vector<std::string> machONlistNames_;
    std::vector<std::string> machoDylibNames_;
    struct MachOSegInfo {
        std::string name;
        uint64_t vmaddr;
        uint64_t fileoff;
    };
    std::vector<MachOSegInfo> machoSegments_;
    uint64_t machoTextAddr_ = 0;
    uint64_t chainedFixupsOff_ = 0;
    uint32_t chainedFixupsSize_ = 0;
    std::vector<DyldCacheImageInfo> dyldCacheImages_;
    bool isDyldCache_ = false;
    uint64_t entryPoint_ = 0;
    uint64_t imageBase_ = 0;
    size_t fileSize_ = 0;
    std::vector<uint8_t> rawData_;
    std::vector<SectionInfo> sections_;
    std::vector<ElfPhdr> phdrs_;
    uint64_t elfImageEnd_ = 0;  // end of the highest PT_LOAD segment
    uint64_t elfLoadBias_ = 0;  // current address minus link-time address
    // (address, value) of every pointer the relocations write, by address.
    std::vector<std::pair<uint64_t, uint64_t>> elfPointers_;
    uint64_t elfPltHeader_ = 0; // address of PLT0, 0 if unknown
    std::vector<std::pair<uint64_t, uint64_t>> elfReadOnly_; // see findELFReadOnly()
    std::unordered_map<uint64_t, std::string> elfPrimaryNames_; // by address, see chooseELFSymbols()
    std::vector<uint64_t> elfGotHeads_;  // see moveELFGotHeads()
    std::vector<uint64_t> elfEntries_;   // see addELFEntryFunctions()
    std::vector<uint64_t> elfRelocated_; // the addresses of relocations_, sorted
    bool elfFromSegments_ = false;       // sections_ are the segments of a file without section headers
    // An undefined symbol of an ELF.
    struct ElfExternal {
        std::string name;
        uint64_t size;     // of a variable, 0 if unknown
        uint8_t type;      // STT_*
        uint64_t entry;    // its PLT entry if the symbol states one, else 0; symbols_ has that, too
        uint64_t address;  // that stands for it, see placeELFExternals()
    };
    std::vector<ElfExternal> elfExternals_;
    std::unordered_map<std::string, size_t> elfExternalIndex_; // by name
    uint64_t elfExternalBase_ = 0, elfExternalSize_ = 0;
    std::vector<SymbolInfo> symbols_;
    std::vector<ImportInfo> imports_;
    std::vector<ExportInfo> exports_;
    std::vector<RelocationInfo> relocations_;
};

std::unique_ptr<BinaryLoader> createLoader() {
    return std::make_unique<SimplePELoader>();
}

} // namespace ghidra
