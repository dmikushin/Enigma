#pragma once

#include <ghidra/AbstractAnalyzer.h>
#include <vector>

namespace ghidra {

class DataType;
class Function;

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
