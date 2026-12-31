#pragma once

#include <ghidra/Program.h>
#include <ghidra/Address.h>
#include <ghidra/TaskMonitor.h>
#include <ghidra/TypeDatabase.h>
#include <exception>
#include <string>
#include <memory>
#include <set>
#include <vector>
#include <utility>

namespace ghidra {

class Function;

struct DecompiledCall {
    Address entryAddress;
    std::string name;
    int stackPurgeSize;
};

struct DecompFunctionSummary {
    Address entryAddress;
    std::string name;
    int bodyAddressCount = 0;
    bool external = false;
    bool thunk = false;
};

/// A switch the decompiler has recovered
struct DecompiledSwitch {
    uint64_t address = 0;           ///< of the indirect jump
    std::vector<uint64_t> targets;  ///< in the order of the table
    std::vector<uint32_t> values;   ///< of the cases; targets without one are left out
};

class DecompileResults {
public:
    bool decompiled;
    Address entryPoint;
    std::string functionName;
    int functionSize;
    int stackPurgeSize;
    int parameterCount;             ///< parameters of the prototype the decompiler produced
    long firstParameterStorage = -1; ///< storage offset of the decompiler's first parameter
    std::string conventionName;
    std::string cCode;
    std::string markupXml;
    std::vector<uint64_t> lineAddresses;
    std::vector<std::pair<uint64_t, uint64_t>> opAddresses;
    std::vector<DecompiledCall> calls;
    std::vector<DecompiledSwitch> jumpTables;
    int callCount;

    DecompileResults();
};

class DecompInterface {
public:
    DecompInterface();
    ~DecompInterface();

    /// Open a program for decompilation. A program that was never analyzed is analyzed
    /// with the default analyzers first, because the decompiler takes function bounds,
    /// signatures, no-return flags and references from the program. Callers that run
    /// AutoAnalysisManager themselves after opening pass analyze = false.
    bool openProgram(Program* program, bool analyze = true);
    /// Entry points of functions that take `this`, for the next openProgram(). A mangled name
    /// lists the parameters of a member function but does not tell that it has `this` too.
    void setMemberFunctions(std::set<uint64_t> entryPoints);
    /// What the decompiler threw when the last openProgram() returned false; null when it
    /// failed without an exception.
    std::exception_ptr openFailure() const;
    void closeProgram();
    bool isOpen() const;

    std::vector<DecompFunctionSummary> getFunctions() const;
    /// Only the convention and parameter count are needed: decompile with the paramid action
    /// group, without printing C or declaring lost arguments (Ghidra's Call Convention ID).
    void setConventionAnalysis(bool v);
    DecompileResults decompileFunction(const Address& entryPoint, TaskMonitor* monitor);
    DecompileResults decompileFunction(Function* function, TaskMonitor* monitor);

    /// What the decompiler knows of the program: scopes, symbols, prototypes, properties,
    /// types and overrides, as its <save_state> element. Empty if no program is open. The
    /// last decompiled function is no longer valid afterwards.
    std::string encodeState();

    /// Disassemble N instructions at address, return assembly text (one line per instruction)
    std::string disassembleAt(const Address& addr, int numInstructions);

    /// Disassemble up to maxBytes starting at addr, return assembly text
    std::string disassembleAt(const Address& addr, int numInstructions, int maxBytes);

    /// Length in bytes of the instruction at the given offset in the default code space (0 on error)
    int instructionLengthAt(uint64_t offset) const;

    /// Access the type database for known API function prototypes
    TypeDatabase* getTypeDatabase() const;

    /// Re-register all function names from ProgramDB into the decompiler's symbol table.
    /// Call after any rename/edit that affects function or symbol names visible to the decompiler.
    void refreshFunctionSymbols();

    /// Read the SLEIGH specifications from this directory and nowhere else. Call before the
    /// first use of the engine. An embedding program with threads cannot set
    /// ENIGMA_SLEIGH_DIR instead: setenv() races with every getenv().
    static void setSpecificationDirectory(const std::string& directory);
    /// The directory set above; empty when the engine searches for one itself.
    static std::string specificationDirectory();

    static bool initializeLibrary();
    static void shutdownLibrary();

private:
    struct Impl;
    std::unique_ptr<Impl> impl;
};

} // namespace ghidra
