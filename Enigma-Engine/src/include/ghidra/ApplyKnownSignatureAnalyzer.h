#pragma once

#include <ghidra/AbstractAnalyzer.h>
#include <ghidra/DataType.h>
#include <ghidra/FunctionSignatureImpl.h>
#include <string>
#include <memory>

namespace ghidra {

class ApplyKnownSignatureAnalyzer : public AbstractAnalyzer {
public:
    ApplyKnownSignatureAnalyzer();
    ~ApplyKnownSignatureAnalyzer() override = default;

    bool canAnalyze(Program* program) const override;
    bool added(Program* program, const AddressSetView& set, TaskMonitor* monitor, MessageLog& log) override;

private:
    /// The signature of a known function in the types of dtm, nullptr if the name is not known.
    std::unique_ptr<FunctionSignatureImpl> makeSignature(DataTypeManager* dtm, const std::string& name);
    DataType* resolveType(DataTypeManager* dtm, const std::string& name);
    ParameterDefinition* makeParameter(DataTypeManager* dtm, const char* typeName, const std::string& paramName, int ordinal);
};

} // namespace ghidra
