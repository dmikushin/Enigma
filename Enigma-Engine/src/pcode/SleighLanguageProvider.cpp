#include <ghidra/SleighLanguageProvider.h>
#include <ghidra/DecompInterface.h>
#include <ghidra/SleighLanguage.h>
#include <ghidra/SleighLanguageFile.h>
#include <ghidra/XmlPullParser.h>
#include <ghidra/LanguageNotFoundException.h>
#include <ghidra/TaskMonitor.h>
#include <globalcontext.hh>
#include <sleigh.hh>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <iostream>
#include <cstdlib>
#include <map>
#include <mutex>

#ifndef ENIGMA_SLEIGH_DIR
#define ENIGMA_SLEIGH_DIR ""
#endif

namespace ghidra {

SleighLanguageProvider& SleighLanguageProvider::getSleighLanguageProvider() {
    static SleighLanguageProvider instance;
    return instance;
}

SleighLanguageProvider::SleighLanguageProvider() {
    try {
        createLanguages();
    } catch (const std::exception& e) {
        std::cerr << "SleighLanguageProvider initialization failed: " << e.what() << "\n";
    }
}

SleighLanguageProvider::LanguageRec::~LanguageRec() {
    unloadLanguage();
    delete langDesc;
}

void SleighLanguageProvider::LanguageRec::loadLanguage(TaskMonitor* monitor) {
    if (failed) throw LanguageNotFoundException(langDesc->getLanguageID(), "Language previously failed to load");
    try {
        lang = new SleighLanguage(langDesc, monitor);
    } catch (const std::exception& e) {
        failed = true;
        throw LanguageNotFoundException(langDesc->getLanguageID(), e.what());
    }
}

void SleighLanguageProvider::LanguageRec::unloadLanguage() {
    delete lang;
    lang = nullptr;
}

Language* SleighLanguageProvider::getLanguage(const LanguageID& languageId, TaskMonitor* monitor) {
    auto it = languages_.find(languageId.toString());
    if (it == languages_.end()) {
        throw LanguageNotFoundException(languageId, "Language not found in definitions");
    }
    
    LanguageRec* langRec = it->second.get();
    if (!langRec->lang) {
        langRec->loadLanguage(monitor);
    }
    return langRec->lang;
}

std::vector<LanguageDescription*> SleighLanguageProvider::getLanguageDescriptions() {
    std::vector<LanguageDescription*> descs;
    for (const auto& pair : languages_) {
        descs.push_back(pair.second->langDesc);
    }
    return descs;
}

bool SleighLanguageProvider::hadLoadFailure() {
    return failureCount_ > 0;
}

bool SleighLanguageProvider::isLanguageLoaded(const LanguageID& languageId) {
    auto it = languages_.find(languageId.toString());
    if (it == languages_.end()) return false;
    return it->second->lang != nullptr;
}

/// The <pointer_size> of the <data_organization> in a .cspec file, 0 if it has none
static int readPointerSize(const std::string& specFile) {
    std::ifstream file(specFile);
    if (!file) throw std::runtime_error("Could not open file");
    std::stringstream buffer;
    buffer << file.rdbuf();
    XmlPullParser parser(buffer.str());
    bool inside = false;
    while (parser.hasNext()) {
        const XmlElement elem = parser.nextElement();
        if (elem.getName() == "data_organization") inside = !elem.isEnd();
        else if (inside && !elem.isEnd() && elem.getName() == "pointer_size")
            return std::stoi(elem.getAttribute("value"), nullptr, 0);
    }
    return 0;
}

/// The name of the default space and the bytes an address in it takes. Only the .sla file tells:
/// the size of the language in the .ldefs file differs from it for some 8-bit processors.
static std::pair<std::string, int> readDefaultSpace(const std::string& slaFile) {
    static std::mutex mutex;
    static std::map<std::string, std::pair<std::string, int>> known;
    std::lock_guard<std::mutex> lock(mutex);
    if (auto it = known.find(slaFile); it != known.end()) return it->second;
    if (!DecompInterface::initializeLibrary()) throw std::runtime_error("The decompiler library is not initialized");
    try {
        ghidra_decompiler::ContextInternal context;
        ghidra_decompiler::Sleigh sleigh(nullptr, &context);
        ghidra_decompiler::DocumentStorage store;
        std::istringstream tag("<sleigh>" + slaFile + "</sleigh>");
        store.registerTag(store.parseDocument(tag)->getRoot());
        sleigh.initialize(store);
        const auto* space = sleigh.getDefaultCodeSpace();
        return known[slaFile] = {space->getName(), static_cast<int>(space->getAddrSize())};
    } catch (const ghidra_decompiler::LowlevelError& e) {
        throw std::runtime_error(e.explain);
    }
}

std::optional<SleighLanguageProvider::Target> SleighLanguageProvider::getTarget(
        const LanguageID& languageId, const CompilerSpecID& compilerSpecId) const {
    auto it = languages_.find(languageId.toString());
    if (it == languages_.end()) return std::nullopt;
    const SleighLanguageDescription& language = *it->second->langDesc;

    // Reading may fail, but not fatally here: the decompiler refuses such specifications with
    // an error of its own.
    int pointerSize = 0;
    auto read = [&](const std::string& file, auto reader) {
        try {
            pointerSize = reader(file);
        } catch (const std::exception& e) {
            std::cerr << "Problem loading " << file << ": " << e.what() << "\n";
        }
    };
    const auto specs = language.getCompilerSpecDescriptions();
    if (!specs.empty()) {
        auto spec = std::find_if(specs.begin(), specs.end(), [&](const CompilerSpecDescription& s) {
            return s.getId() == compilerSpecId.getIdAsString();
        });
        read((spec == specs.end() ? specs.front() : *spec).getSource(), readPointerSize);
    }
    // As DataOrganizationImpl.getDefaultOrganization() in Ghidra
    if (pointerSize == 0 && language.getLanguageFile())
        read(language.getLanguageFile()->getSlaFile(), [&](const std::string& file) {
            const auto [name, size] = readDefaultSpace(file);
            return language.getTruncatedSpaceNames().count(name) ? language.getTruncatedSpaceSize(name) : size;
        });
    if (pointerSize == 0) pointerSize = (language.getSize() + 7) / 8;
    return Target{language.getEndian() == Endian::BIG, pointerSize};
}

static std::vector<std::filesystem::path> getSleighCandidates() {
    if (std::string directory = DecompInterface::specificationDirectory(); !directory.empty())
        return {directory};
    std::vector<std::filesystem::path> candidates;
    auto addUnique = [&](const std::filesystem::path& p) {
        std::error_code ec;
        if (!std::filesystem::is_directory(p, ec)) return;
        auto canonical = std::filesystem::weakly_canonical(p, ec);
        auto key = ec ? p.lexically_normal() : canonical;
        for (const auto& existing : candidates) {
            std::error_code ec2;
            auto existingKey = std::filesystem::weakly_canonical(existing, ec2);
            if (ec2) existingKey = existing.lexically_normal();
            if (existingKey == key) return;
        }
        candidates.push_back(key);
    };
    if (const char* envPath = std::getenv("ENIGMA_SLEIGH_DIR")) {
        if (*envPath != '\0') addUnique(envPath);
    }
    if (std::string compilePath = ENIGMA_SLEIGH_DIR; !compilePath.empty()) {
        addUnique(compilePath);
    }
    std::error_code ec;
    auto cwdSleigh = std::filesystem::current_path(ec) / "sleigh";
    if (!ec) addUnique(cwdSleigh);
    return candidates;
}

void SleighLanguageProvider::createLanguages() {
    for (const auto& root : getSleighCandidates()) {
        std::error_code ec;
        if (!std::filesystem::is_directory(root, ec)) continue;
        
        for (const auto& entry : std::filesystem::recursive_directory_iterator(root, ec)) {
            if (ec) break;
            if (entry.is_regular_file(ec) && entry.path().extension() == ".ldefs") {
                createLanguages(entry.path().string());
            }
        }
    }
}

void SleighLanguageProvider::createLanguages(const std::string& file) {
    try {
        createLanguageDescriptions(file);
    } catch (const std::exception& e) {
        failureCount_++;
        std::cerr << "Problem loading " << file << ": " << e.what() << "\n";
    }
}

void SleighLanguageProvider::createLanguageDescriptions(const std::string& specFile) {
    std::ifstream file(specFile);
    if (!file) throw std::runtime_error("Could not open file: " + specFile);
    
    std::stringstream buffer;
    buffer << file.rdbuf();
    
    XmlPullParser parser(buffer.str());
    std::filesystem::path p(specFile);
    read(&parser, p.parent_path().string(), p.filename().string());
}

void SleighLanguageProvider::read(XmlPullParser* parser, const std::string& parentDirectory, const std::string& ldefs) {
    while (parser->hasNext()) {
        XmlElement elem = parser->nextElement();
        if (elem.getName() == "language" && !elem.isEnd()) {
            std::string idStr = elem.getAttribute("id");
            std::string processorName = elem.getAttribute("processor");
            std::string endianStr = elem.getAttribute("endian");
            std::string instructionEndianStr = elem.getAttribute("instructionEndian");
            if (instructionEndianStr.empty()) instructionEndianStr = endianStr;
            
            Endian endian = (endianStr == "little" || endianStr == "LITTLE") ? Endian::LITTLE : Endian::BIG;
            Endian instrEndian = (instructionEndianStr == "little" || instructionEndianStr == "LITTLE") ? Endian::LITTLE : Endian::BIG;
            
            int size = 32;
            try { size = std::stoi(elem.getAttribute("size")); } catch (...) {}
            
            std::string variant = elem.getAttribute("variant");
            std::string versionStr = elem.getAttribute("version");
            int version = 1;
            int minorVersion = 0;
            size_t dotPos = versionStr.find('.');
            try {
                if (dotPos != std::string::npos) {
                    version = std::stoi(versionStr.substr(0, dotPos));
                    minorVersion = std::stoi(versionStr.substr(dotPos + 1));
                } else {
                    version = std::stoi(versionStr);
                }
            } catch (...) {}
            
            bool deprecated = (elem.getAttribute("deprecated") == "true");
            std::string slafile = elem.getAttribute("slafile");
            std::string manualindexfile = elem.getAttribute("manualindexfile");
            std::string pspec = elem.getAttribute("processorspec");
            
            std::string descriptionText;
            std::vector<CompilerSpecDescription> compilerSpecs;
            std::map<std::string, int> truncatedSpaces;
            
            // Look ahead for description and compiler
            while (parser->hasNext()) {
                XmlElement subElem = parser->peek();
                if (subElem.getName() == "language" && subElem.isEnd()) {
                    parser->nextElement();
                    break;
                }
                
                subElem = parser->nextElement();
                if (subElem.getName() == "description" && !subElem.isEnd()) {
                    descriptionText = subElem.getText();
                } else if (subElem.getName() == "truncate_space" && !subElem.isEnd()) {
                    truncatedSpaces[subElem.getAttribute("space")] = std::stoi(subElem.getAttribute("size"));
                } else if (subElem.getName() == "compiler" && !subElem.isEnd()) {
                    CompilerSpecID compId(subElem.getAttribute("id"));
                    std::string compName = subElem.getAttribute("name");
                    std::string compSpec = subElem.getAttribute("spec");
                    compilerSpecs.push_back(CompilerSpecDescription(compId, compName, parentDirectory + "/" + compSpec));
                }
            }
            
            LanguageID id(idStr);
            auto desc = new SleighLanguageDescription(id, descriptionText, Processor(processorName),
                                                      endian, instrEndian, size, variant, version, minorVersion);
            desc->setDeprecated(deprecated);
            for (const auto& [space, bytes] : truncatedSpaces) desc->setTruncatedSpace(space, bytes);
            desc->setCompilerSpecDescriptions(std::move(compilerSpecs));
            desc->setDefsFile(parentDirectory + "/" + ldefs);
            if (!pspec.empty()) desc->setSpecFile(parentDirectory + "/" + pspec);
            
            if (!slafile.empty()) {
                // Strip extension for SleighLanguageFile
                size_t extPos = slafile.find_last_of('.');
                std::string baseSla = (extPos != std::string::npos) ? slafile.substr(0, extPos) : slafile;
                desc->setLanguageFile(SleighLanguageFile(parentDirectory, baseSla));
            }
            if (!manualindexfile.empty()) desc->setManualIndexFile(parentDirectory + "/" + manualindexfile);
            
            if (languages_.find(idStr) != languages_.end()) {
                std::cerr << "Duplicate Sleigh Language ID: " << idStr << "\n";
                delete desc;
            } else {
                languages_[idStr] = std::make_unique<LanguageRec>(desc);
            }
        }
    }
}

} // namespace ghidra
