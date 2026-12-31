#include <ghidra/ApplyDataArchiveAnalyzer.h>
#include <ghidra/ClibArchive.h>
#include <ghidra/DataType.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionIterator.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/FunctionSignatureImpl.h>
#include <ghidra/ParameterImpl.h>
#include <ghidra/ParameterDefinitionImpl.h>
#include <ghidra/Program.h>
#include <ghidra/Language.h>
#include <ghidra/Memory.h>
#include <ghidra/Listing.h>
#include <ghidra/SymbolTable.h>
#include <ghidra/DataTypeManager.h>
#include <ghidra/DataTypeManagerImpl.h>
#include <ghidra/DataTypeArchiveImpl.h>
#include <ghidra/TypedefDataType.h>
#include <ghidra/StructureDataType.h>
#include <ghidra/PointerDataType.h>
#include <ghidra/CategoryPath.h>
#include <ghidra/CompilerSpec.h>
#include <ghidra/MessageLog.h>
#include <ghidra/PrototypeModel.h>
#include <ghidra/SignatureSource.h>
#include <ghidra/SourceType.h>
#include <ghidra/TaskMonitor.h>
#include <ghidra/VariableStorage.h>
#include <ghidra/AddressSetView.h>
#include <ghidra/Options.h>
#include <ghidra/Msg.h>

#include <algorithm>
#include <cctype>
#include <unordered_map>
#include <vector>
#include <string>
#include <cstdint>

namespace ghidra {

static const char* OPTION_NAME_CREATE_BOOKMARKS = "Create Analysis Bookmarks";
static const char* OPTION_DESCRIPTION_CREATE_BOOKMARKS =
    "If checked, an analysis bookmark will be created at each symbol address "
    "where multiple function definitions were found and not applied.";
static const char* OPTION_NAME_ARCHIVE_CHOOSER = "Archive Chooser";
static const char* OPTION_DESCRIPTION_ARCHIVE_CHOOSER =
    "Specifies the data type archive to apply";

struct TypeDefSpec {
    const char* name;
    const char* category;
    const char* baseType;  // name of an existing built-in type
};

struct StructSpec {
    const char* name;
    const char* category;
};

// --- Windows PE built-in type catalog ---
static const TypeDefSpec WINDOWS_TYPEDEFS[] = {
    {"DWORD",      "/Windows", "uint"},
    {"DWORD32",    "/Windows", "uint32"},
    {"DWORD64",    "/Windows", "uint64"},
    {"INT",        "/Windows", "int32"},
    {"INT32",      "/Windows", "int32"},
    {"INT64",      "/Windows", "int64"},
    {"UINT",       "/Windows", "uint32"},
    {"UINT32",     "/Windows", "uint32"},
    {"UINT64",     "/Windows", "uint64"},
    {"LONG",       "/Windows", "int32"},
    {"ULONG",      "/Windows", "uint32"},
    {"LONG64",     "/Windows", "int64"},
    {"ULONG64",    "/Windows", "uint64"},
    {"BOOL",       "/Windows", "int32"},
    {"BOOLEAN",    "/Windows", "byte"},
    {"BYTE",       "/Windows", "byte"},
    {"WORD",       "/Windows", "ushort"},
    {"CHAR",       "/Windows", "char"},
    {"UCHAR",      "/Windows", "byte"},
    {"SHORT",      "/Windows", "short"},
    {"USHORT",     "/Windows", "ushort"},
    {"WCHAR",      "/Windows", "wchar16"},
    {"HRESULT",    "/Windows", "int32"},
    {"NTSTATUS",   "/Windows", "int32"},
    {"SIZE_T",     "/Windows", "uint"},
    {"DWORD_PTR",  "/Windows", "uint"},
    {"INT_PTR",    "/Windows", "int"},
    {"UINT_PTR",   "/Windows", "uint"},
    {"LONG_PTR",   "/Windows", "int"},
    {"ULONG_PTR",  "/Windows", "uint"},
    {"LPARAM",     "/Windows", "long"},
    {"WPARAM",     "/Windows", "uint"},
    {"LRESULT",    "/Windows", "long"},
    {"ATOM",       "/Windows", "ushort"},
    {"HANDLE",     "/Windows", "void*"},
    {"HMODULE",    "/Windows", "void*"},
    {"HINSTANCE",  "/Windows", "void*"},
    {"HWND",       "/Windows", "void*"},
    {"HDC",        "/Windows", "void*"},
    {"HGDIOBJ",    "/Windows", "void*"},
    {"HFONT",      "/Windows", "void*"},
    {"HPEN",       "/Windows", "void*"},
    {"HBRUSH",     "/Windows", "void*"},
    {"HBITMAP",    "/Windows", "void*"},
    {"HMENU",      "/Windows", "void*"},
    {"HICON",      "/Windows", "void*"},
    {"HCURSOR",    "/Windows", "void*"},
    {"HKEY",       "/Windows", "void*"},
    {"SC_HANDLE",  "/Windows", "void*"},
    {"LPVOID",     "/Windows", "void*"},
    {"LPCVOID",    "/Windows", "void*"},
    {"LPSTR",      "/Windows", "char*"},
    {"LPCSTR",     "/Windows", "char*"},
    {"LPWSTR",     "/Windows", "wchar16*"},
    {"LPCWSTR",    "/Windows", "wchar16*"},
    {"LPTSTR",     "/Windows", "char*"},
    {"LPTCH",      "/Windows", "char*"},
    {"COLORREF",   "/Windows", "uint32"},
};

// --- GCC/ELF built-in type catalog ---
static const TypeDefSpec GCC_TYPEDEFS[] = {
    {"size_t",       "/gcc", "uint"},
    {"ssize_t",      "/gcc", "int"},
    {"ptrdiff_t",    "/gcc", "int"},
    {"int8_t",       "/gcc", "int8"},
    {"int16_t",      "/gcc", "short"},
    {"int32_t",      "/gcc", "int"},
    {"int64_t",      "/gcc", "longlong"},
    {"uint8_t",      "/gcc", "byte"},
    {"uint16_t",     "/gcc", "ushort"},
    {"uint32_t",     "/gcc", "uint"},
    {"uint64_t",     "/gcc", "ulonglong"},
    {"intptr_t",     "/gcc", "int"},
    {"uintptr_t",    "/gcc", "uint"},
    {"wchar_t",      "/gcc", "wchar16"},
    {"va_list",      "/gcc", "char*"},
    {"FILE",         "/gcc", "void*"},
    {"off_t",        "/gcc", "long"},
    {"mode_t",       "/gcc", "uint"},
    {"pid_t",        "/gcc", "int"},
    {"uid_t",        "/gcc", "uint"},
    {"gid_t",        "/gcc", "uint"},
};

ApplyDataArchiveAnalyzer::ApplyDataArchiveAnalyzer()
    : AbstractAnalyzer("Apply Data Archives",
                       "Applies known data type archives to the program.",
                       AnalyzerType::BYTE_ANALYZER) {
    // Before the demanglers (AbstractDemanglerAnalyzer's priority): Ghidra applies the
    // archive before Demangler GNU and matches the symbol names as the file states them.
    setPriority(AnalysisPriority::DATA_TYPE_PROPOGATION.before().before().before().before().before());
    setDefaultEnablement(true);
    setSupportsOneTimeAnalysis(true);
}

void ApplyDataArchiveAnalyzer::registerOptions(Options& options, Program* program) {
    options.registerBool(OPTION_NAME_CREATE_BOOKMARKS, createBookmarksEnabled_,
                         OPTION_DESCRIPTION_CREATE_BOOKMARKS);
    options.registerString(OPTION_NAME_ARCHIVE_CHOOSER, archiveChooser_,
                           OPTION_DESCRIPTION_ARCHIVE_CHOOSER);
}

void ApplyDataArchiveAnalyzer::optionsChanged(Options& options, Program* program) {
    createBookmarksEnabled_ = options.getBool(OPTION_NAME_CREATE_BOOKMARKS);
    archiveChooser_ = options.getString(OPTION_NAME_ARCHIVE_CHOOSER);
}

// The one pointer type without a target that the manager holds.
static DataType* genericPointer(DataTypeManager* dtm) {
    auto ptr = std::make_unique<PointerDataType>(dtm);
    DataType* held = dtm->addDataType(ptr.get(), nullptr);
    if (held == ptr.get()) ptr.release(); // the manager took it
    return held;
}

static DataType* resolveBaseType(DataTypeManager* dtm, const std::string& baseName, int ptrSize) {
    // Map shorthand names to actual types
    if (baseName == "void*") {
        return genericPointer(dtm);
    }
    if (baseName == "char*") {
        return genericPointer(dtm);
    }
    if (baseName == "wchar16*") {
        return genericPointer(dtm);
    }

    // Standard base types
    static const struct {
        const char* name;
        const char* builtinPath;
    } baseMap[] = {
        {"void",       "void"},
        {"byte",       "byte"},
        {"char",       "char"},
        {"short",      "short"},
        {"ushort",     "ushort"},
        {"int",        "int"},
        {"uint",       "uint"},
        {"int8",       "byte"},
        {"int16",      "short"},
        {"int32",      "int"},
        {"int64",      "longlong"},
        {"uint8",      "byte"},
        {"uint16",     "ushort"},
        {"uint32",     "uint"},
        {"uint64",     "ulonglong"},
        {"long",       "long"},
        {"ulong",      "ulong"},
        {"longlong",   "longlong"},
        {"ulonglong",  "ulonglong"},
        {"float",      "float"},
        {"double",     "double"},
        {"wchar16",    "ushort"},
        {"bool",       "bool"},
        {nullptr, nullptr}
    };

    for (int i = 0; baseMap[i].name; ++i) {
        if (baseName == baseMap[i].name) {
            return dtm->getDataType(CategoryPath::ROOT(), baseMap[i].builtinPath);
        }
    }
    return nullptr;
}

static void populateArchive(DataTypeArchiveImpl* archive, const TypeDefSpec* specs, int count) {
    DataTypeManagerImpl* dtm = archive->getDataTypeManagerImpl();
    int ptrSize = archive->getDefaultPointerSize();

    for (int i = 0; i < count; ++i) {
        const TypeDefSpec& spec = specs[i];
        DataType* baseType = resolveBaseType(dtm, spec.baseType, ptrSize);
        if (!baseType) continue;

        CategoryPath catPath(spec.category);
        TypedefDataType* td = new TypedefDataType(catPath, spec.name, baseType, dtm);
        dtm->addDataType(td);
    }
}

// The archives' function definitions this analyzer applies are the prototype names of
// generic_clib_64.gdt. Ghidra's ApplyFunctionDataTypesCmd looks them up in a map of symbol
// names, keyed by the trailing identifier part of the symbol's name, with one leading '_'
// allowed (and a "thunk" prefix for thunk symbols). Only the functions that are imports
// (the external function, its EXTERNAL-block function and its PLT stub) take the prototype
// here: a program's own code function, matched by a name that happens to equal a C library
// name, is left to the signature analyzers.
namespace {

std::string identifierTail(const std::string& name) {
    int i = static_cast<int>(name.size()) - 1;
    while (i >= 0) {
        const unsigned char c = static_cast<unsigned char>(name[static_cast<size_t>(i)]);
        if (!std::isalnum(c) && c != '_' && c != '$') break;
        --i;
    }
    return name.substr(static_cast<size_t>(i + 1));
}

// True for the records of an imported function: the external function itself, the function
// in the EXTERNAL block and the PLT stub all thunk (through each other) to an external.
bool isImportRecord(const Function* function) {
    const Function* current = function;
    for (int i = 0; i < 16 && current; ++i) {
        if (current->isExternal()) return true;
        if (!current->isThunk()) return false;
        current = current->getThunkedFunction();
    }
    return false;
}

void applyClibPrototypes(Program* program, int pointerSize, TaskMonitor* monitor, MessageLog& log) {
    FunctionManager* functions = program ? program->getFunctionManager() : nullptr;
    DataTypeManager* dtm = program ? program->getDataTypeManager() : nullptr;
    if (!functions || !dtm) return;
    const ClibArchive& archive = ClibArchive::instance();

    std::unordered_map<std::string, std::vector<Function*>> byName;
    for (FunctionIterator it = functions->getFunctions(true); it.hasNext();) {
        Function* function = it.next();
        if (function) byName[identifierTail(function->getName())].push_back(function);
    }

    std::vector<std::string> names;
    names.reserve(archive.prototypes().size());
    for (const auto& entry : archive.prototypes()) names.push_back(entry.first);
    std::sort(names.begin(), names.end());

    int applied = 0;
    const auto applyTo = [&](const std::string& key, const ClibArchive::Prototype& prototype) {
        const auto found = byName.find(key);
        if (found == byName.end()) return;
        for (Function* function : found->second) {
            if (!function || !isImportRecord(function)) continue;
            if (isDeclaredSignature(function->getSignatureSource())) continue;
            std::vector<DataType*> types;
            types.reserve(prototype.parameters.size());
            bool resolved = true;
            for (const auto& parameter : prototype.parameters) {
                DataType* type = archive.dataType(dtm, parameter.first, pointerSize, true);
                if (!type) { resolved = false; break; }
                types.push_back(type);
            }
            if (!resolved) continue;
            DataType* returned = archive.dataType(dtm, prototype.returnType, pointerSize, false);
            if (!returned) continue;
            std::vector<std::string> names;
            names.reserve(types.size());
            for (size_t i = 0; i < types.size(); ++i) {
                const std::string& given = prototype.parameters[i].second;
                names.push_back(given.empty() ? "param_" + std::to_string(i + 1) : given);
            }
            while (!function->getParameters().empty())
                function->removeVariable(function->getParameters().front());
            // The storage of the parameters by the program's default convention, as Ghidra
            // computes the variable storage of a function that has none of its own
            // (Function.updateFunction with DYNAMIC_STORAGE_FORMAL_PARAMS).
            std::vector<VariableStorage> storages;
            if (CompilerSpec* spec = program->getCompilerSpec()) {
                if (PrototypeModel* convention = spec->getDefaultCallingConvention()) {
                    std::vector<DataType*> storageTypes;
                    storageTypes.reserve(types.size() + 1);
                    storageTypes.push_back(returned);
                    storageTypes.insert(storageTypes.end(), types.begin(), types.end());
                    try {
                        storages = convention->getStorageLocations(program, storageTypes, true);
                    } catch (...) {
                        storages.clear();
                    }
                }
            }
            for (size_t i = 0; i < types.size(); ++i) {
                if (storages.size() == types.size() + 1)
                    function->addParameter(new ParameterImpl(names[i], static_cast<int>(i), types[i],
                                                             storages[i + 1], program, SourceType::IMPORTED),
                                           SignatureSource::IMPORTED);
                else
                    function->addParameter(new ParameterImpl(names[i], types[i], program), SignatureSource::IMPORTED);
            }
            function->setReturnType(returned, SignatureSource::IMPORTED);
            // The prototype replaces the table's known signatures, which run after the
            // byte analyzers: a signature object keeps them from replacing this one again,
            // and carries varargs, which the function record itself does not state.
            auto* signature = new FunctionSignatureImpl(function->getName());
            signature->setReturnType(returned);
            for (size_t i = 0; i < types.size(); ++i)
                signature->addArgument(new ParameterDefinitionImpl(names[i], types[i], "", static_cast<int>(i)));
            signature->setHasVarArgs(prototype.variadic);
            function->setSignature(signature, SignatureSource::IMPORTED);
            ++applied;
        }
    };
    const auto lookup = [&](const std::string& key, const ClibArchive::Prototype& prototype) {
        // Ghidra's lookupSymbol: the name itself, else with one leading '_'; the same with
        // a "thunk" prefix is a second call.
        if (byName.count(key)) applyTo(key, prototype);
        else if (byName.count("_" + key)) applyTo("_" + key, prototype);
    };

    for (const std::string& name : names) {
        if (monitor && monitor->isCancelled()) break;
        if (archive.ambiguous(name)) continue;
        const ClibArchive::Prototype* prototype = archive.prototype(name);
        if (!prototype) continue;
        lookup(name, *prototype);
        lookup("thunk" + name, *prototype);
    }
    Msg::info("Apply Data Archives", "Applied " + std::to_string(applied) +
              " C library prototypes to imported functions");
}

} // namespace

bool ApplyDataArchiveAnalyzer::added(Program* program, const AddressSetView& set,
                                      TaskMonitor* monitor, MessageLog& log) {
    if (!program) return false;

    Memory* memory = program->getMemory();
    DataTypeManager* progDTM = program->getDataTypeManager();
    if (!progDTM) return true;

    if (monitor) monitor->setMessage("Applying standard data type archives...");

    const std::string& format = program->getExecutableFormat();
    Language* lang = program->getLanguage();
    int ptrSize = 4;
    if (lang) {
        ptrSize = lang->getDefaultSpace()->getSize() / 8;
    } else {
        // No Language object is attached during analysis (only the language
        // ID string is known). Derive the pointer size from the ID's
        // third ':'-separated component ("family:endian:size:variant").
        const std::string lid = program->getLanguageID().getIdAsString();
        size_t first = lid.find(':');
        size_t second = (first == std::string::npos) ? std::string::npos
                                                     : lid.find(':', first + 1);
        if (second != std::string::npos) {
            size_t third = lid.find(':', second + 1);
            std::string sizeStr = lid.substr(second + 1,
                third == std::string::npos ? std::string::npos : third - second - 1);
            try {
                int sizeBits = std::stoi(sizeStr);
                if (sizeBits == 16 || sizeBits == 24) ptrSize = 2;
                else if (sizeBits <= 32) ptrSize = 4;
                else ptrSize = sizeBits / 8;
            } catch (...) {
                ptrSize = 4;
            }
        }
    }

    bool isPE = (format.find("PE") != std::string::npos ||
                 format.find("Portable Executable") != std::string::npos);
    bool isELF = (format.find("ELF") != std::string::npos);
    bool isMacho = (format.find("Mach-O") != std::string::npos ||
                    format.find("macho") != std::string::npos ||
                    format.find("MACHO") != std::string::npos);

    if (monitor) {
        monitor->setMessage(getName() + ": Detected format: " + format);
    }
    Msg::info(getName(), "Detected format: " + format + ", pointer size=" + std::to_string(ptrSize));

    int totalTypesAdded = 0;

    if (isPE) {
        if (monitor) monitor->setMessage(getName() + ": Applying Windows type archive...");
        DataTypeArchiveImpl winArchive("Windows Archive", ptrSize);
        populateArchive(&winArchive, WINDOWS_TYPEDEFS,
                        sizeof(WINDOWS_TYPEDEFS) / sizeof(WINDOWS_TYPEDEFS[0]));

        DataTypeManager* winDTM = winArchive.getDataTypeManager();
        std::vector<DataType*> types = winDTM->getDataTypes();
        for (auto* dt : types) {
            if (monitor && monitor->isCancelled()) break;
            if (!dt) continue;

            // Skip built-in primitives (they already exist in the program)
            std::string name = dt->getName();
            if (name == "void" || name == "bool" || name == "byte" || name == "char" ||
                name == "short" || name == "ushort" || name == "int" || name == "uint" ||
                name == "long" || name == "ulong" || name == "longlong" || name == "ulonglong" ||
                name == "float" || name == "double" || name == "string") continue;

            // Check if type already exists in program
            CategoryPath catPath = dt->getCategoryPath();
            if (progDTM->getDataType(catPath, name)) continue;

            DataType* clone = dt->clone(progDTM);
            if (clone) {
                DataType* resolved = progDTM->resolve(clone, nullptr);
                if (resolved) ++totalTypesAdded;
            }
        }
        Msg::info(getName(), "Applied " + std::to_string(totalTypesAdded) +
                  " Windows data types to program");
    }

    if (isELF) {
        if (monitor) monitor->setMessage(getName() + ": Applying GCC type archive...");
        DataTypeArchiveImpl gccArchive("GCC Archive", ptrSize);
        populateArchive(&gccArchive, GCC_TYPEDEFS,
                        sizeof(GCC_TYPEDEFS) / sizeof(GCC_TYPEDEFS[0]));

        DataTypeManager* gccDTM = gccArchive.getDataTypeManager();
        std::vector<DataType*> types = gccDTM->getDataTypes();
        for (auto* dt : types) {
            if (monitor && monitor->isCancelled()) break;
            if (!dt) continue;

            std::string name = dt->getName();
            if (name == "void" || name == "bool" || name == "byte" || name == "char" ||
                name == "short" || name == "ushort" || name == "int" || name == "uint" ||
                name == "long" || name == "ulong" || name == "longlong" || name == "ulonglong" ||
                name == "float" || name == "double" || name == "string") continue;
            // A 64-bit ELF gets its types from the generic_clib_64 archive itself; the old
            // partial table would add 32-bit-sized copies beside them (size_t:4 vs :8,
            // wchar_t:2 vs :4, FILE:8 vs :216, ...). Resolve the name through the archive
            // so the program has the archive's single type of that name.
            if (ptrSize == 8 && ClibArchive::instance().type(name)) {
                if (ClibArchive::instance().dataType(progDTM, name, ptrSize, false)) ++totalTypesAdded;
                continue;
            }

            CategoryPath catPath = dt->getCategoryPath();
            if (progDTM->getDataType(catPath, name)) continue;

            DataType* clone = dt->clone(progDTM);
            if (clone) {
                DataType* resolved = progDTM->resolve(clone, nullptr);
                if (resolved) ++totalTypesAdded;
            }
        }
        Msg::info(getName(), "Applied " + std::to_string(totalTypesAdded) +
                  " GCC data types to program");
    }

    // Ghidra's Apply Data Archives takes generic_clib_64 as the archive of a 64-bit ELF
    // (DataTypeArchiveUtility.getArchiveList) and applies its function definitions.
    if (isELF && ptrSize == 8) {
        if (monitor) monitor->setMessage(getName() + ": Applying C library prototypes...");
        applyClibPrototypes(program, ptrSize, monitor, log);
    }

    if (isMacho) {
        // macOS uses similar types to GCC/BSD
        if (monitor) monitor->setMessage(getName() + ": Applying Mach-O type archive...");
        DataTypeArchiveImpl machArchive("Mach-O Archive", ptrSize);
        populateArchive(&machArchive, GCC_TYPEDEFS,
                        sizeof(GCC_TYPEDEFS) / sizeof(GCC_TYPEDEFS[0]));

        DataTypeManager* mDTM = machArchive.getDataTypeManager();
        std::vector<DataType*> types = mDTM->getDataTypes();
        for (auto* dt : types) {
            if (monitor && monitor->isCancelled()) break;
            if (!dt) continue;

            std::string name = dt->getName();
            if (name == "void" || name == "bool" || name == "byte" || name == "char" ||
                name == "short" || name == "ushort" || name == "int" || name == "uint" ||
                name == "long" || name == "ulong" || name == "longlong" || name == "ulonglong" ||
                name == "float" || name == "double" || name == "string") continue;

            CategoryPath catPath = dt->getCategoryPath();
            if (progDTM->getDataType(catPath, name)) continue;

            DataType* clone = dt->clone(progDTM);
            if (clone) {
                DataType* resolved = progDTM->resolve(clone, nullptr);
                if (resolved) ++totalTypesAdded;
            }
        }
        Msg::info(getName(), "Applied " + std::to_string(totalTypesAdded) +
                  " Mach-O data types to program");
    }

    if (!isPE && !isELF && !isMacho) {
        Msg::info(getName(), "Unknown executable format '" + format +
                  "'. No standard data types applied.");
    }

    if (monitor) {
        monitor->setMessage(getName() + ": Applied " + std::to_string(totalTypesAdded) +
                            " standard data types");
    }

    return true;
}

} // namespace ghidra
