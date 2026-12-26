#pragma once

#include <ghidra/AbstractAnalyzer.h>
#include <vector>

namespace ghidra {

class DataType;
class Function;

/// Applies the signatures of a PDB file. Disabled for every program:
/// - PdbParser does not read real PDB files. It takes the block that lists the stream
///   directory for the directory, keys type records by offset instead of type index,
///   and reads their fields from the wrong position. A signature from it would outrank
///   what the decompiler infers.
/// - An analysis must not use the network. The former search for the PDB downloaded it
///   from Microsoft's symbol server, by a shell command with the file name that the
///   analyzed program states.
/// Before enabling it: read a PDB made by a linker correctly, compare its GUID and age
/// with the program's, and open only a file that the user named.
/// tests/test_pdb_disabled.cpp holds a program with its PDB.
class PdbUniversalAnalyzer : public AbstractAnalyzer {
public:
    PdbUniversalAnalyzer();
    virtual ~PdbUniversalAnalyzer() = default;

    virtual bool canAnalyze(Program* program) const override;
    virtual bool added(Program* program, const AddressSetView& set, TaskMonitor* monitor, MessageLog& log) override;

    /// Declare the signature of a function in place of the one an earlier analysis
    /// left, unless that has a better source. Returns the number of types applied.
    static int applySignature(Program* program, Function* function, DataType* result,
                              const std::vector<DataType*>& parameters);
};

} // namespace ghidra
