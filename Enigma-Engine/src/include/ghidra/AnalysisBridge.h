#pragma once

#include <ghidra/ProgramDB.h>
#include <ghidra/AutoAnalysisManager.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/SymbolTable.h>
#include <ghidra/DataTypeManager.h>
#include <ghidra/Listing.h>
#include <ghidra/DataType.h>
#include <ghidra/Pointer.h>
#include <ghidra/Array.h>
#include <ghidra/TypeDef.h>
#include <ghidra/Structure.h>
#include <ghidra/Union.h>
#include <ghidra/Enum.h>
#include <ghidra/TypeDatabase.h>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace ghidra_decompiler {
class FunctionSymbol;
class FuncProto;
struct PrototypePieces;
class Architecture;
class AddrSpace;
class Scope;
class Funcdata;
class Datatype;
class Address;
class TypeFactory;
}

namespace ghidra {

class AnalysisBridge {
public:
    AnalysisBridge(ProgramDB* program, ghidra_decompiler::Architecture* arch,
                   std::map<uint64_t, std::string>& symbolNames,
                   uint64_t baseAddr, uint64_t detectedBase, bool userSetBase);

    void execute();
    void runAnalysis();
    void bridgeFunctions();
    void bridgeFlowOverrides();
    static void bridgeFlowOverridesForFunction(
        Program* program, ghidra_decompiler::Architecture* arch, Function* func,
        const std::function<uint64_t(uint64_t)>& mapAddress);
    void bridgeTypes();

    /// Register the imports of a PE file as functions, with their library prototype and
    /// no-return flag, where calls through its import address table arrive once the
    /// table's constant entries are folded. Needs only the loaded file, no analysis.
    void bridgeImports();

    /// Add a function to the decompiler. `path` is its demangled path (the namespaces that hold
    /// it and its name last), so that the printer writes Class::method and leaves out what the
    /// calling function shares, as it does for Ghidra.
    static ghidra_decompiler::FunctionSymbol* addFunctionSymbol(ghidra_decompiler::Architecture* arch,
        const ghidra_decompiler::Address& address, const std::string& name,
        const std::vector<std::string>& path);

    /// Lock the prototypes that debug information or the user declared. A function whose
    /// entry point is in `members` gets __thiscall and a leading `this`, unless its
    /// parameters already begin with one.
    void bridgeFunctionSignatures(const std::set<uint64_t>& members = {}, bool readOnly = false);

    /// The decompiler's prototype for the parameters of `function`; false if a type is unknown.
    /// `returnKnown` tells whether the return type is stated or stays to be inferred.
    bool prototypeOf(Function* function, const std::set<uint64_t>& members,
                     ghidra_decompiler::PrototypePieces& pieces, bool& returnKnown);

    /// Register strings and named data as symbols of the decompiler's global scope
    void bridgeData();

    /// The name of data without a symbol: PTR_ and what is there for a pointer, else DAT_
    static std::string defaultDataName(ghidra_decompiler::Architecture& arch, Program& program, const Address& at,
                                       const ghidra_decompiler::Datatype* type);

    /// Make parameter names like param_1 a proposal, as Ghidra does for every function but the
    /// one that is decompiled
    static void unlockDefaultNames(ghidra_decompiler::FuncProto& prototype);

    /// The type of data at `at` that instructions read or write with `size` bytes, 0 if only
    /// its address is taken: a pointer if it holds one, else undefined.
    static ghidra_decompiler::Datatype* usedDataType(ghidra_decompiler::Architecture& arch, Program& program,
                                                     const Address& at, int size);
    void bridgeLabels();
    void bridgeReadOnlyRanges();
    void bridgeNoReturnFlags();
    void bridgeImportSignatures();
    void enrichSymbolNames();

    void setTypeDatabase(TypeDatabase* db) { typeDB_ = db; }

private:
    ProgramDB* program_;
    ghidra_decompiler::Architecture* arch_;
    std::map<uint64_t, std::string>& symbolNames_;
    uint64_t baseAddr_;
    uint64_t detectedBase_;
    bool userSetBase_;
    TypeDatabase* typeDB_ = nullptr;

    // Cache for ghidra DataType* -> decompiler Datatype* conversion
    std::unordered_map<std::string, ghidra_decompiler::Datatype*> typeCache_;

    AddressSpace* getRamSpace() const;
    uint64_t mapAddress(uint64_t addr) const;
    ghidra_decompiler::AddrSpace* getCodeSpace() const;
    ghidra_decompiler::Scope* getGlobalScope() const;
    ghidra_decompiler::Datatype* toDecompilerDatatype(DataType* dt);
    ghidra_decompiler::Datatype* resolveTypeName(const std::string& typeName);
    /// Lock the calling convention of a function, given its demangled path; leave it to the
    /// decompiler if unknown
    void setConvention(ghidra_decompiler::Funcdata& fd, const std::vector<std::string>& path);
    // Prototypes and types of the C library archive, for programs of a 64-bit Unix
    bool applyClibPrototype(ghidra_decompiler::Funcdata* fd, const std::string& name);
    ghidra_decompiler::Datatype* clibType(const std::string& text);
    bool applyLibraryPrototype(ghidra_decompiler::Funcdata* fd);
};

} // namespace ghidra
