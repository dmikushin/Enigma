#pragma once

#include <ghidra/AbstractAnalyzer.h>

namespace ghidra {

class Function;

class StackVariableAnalyzer : public AbstractAnalyzer {
public:
    StackVariableAnalyzer();
    ~StackVariableAnalyzer() override = default;

    bool canAnalyze(Program* program) const override;
    bool added(Program* program, const AddressSetView& set, TaskMonitor* monitor, MessageLog& log) override;
    void registerOptions(Options& options, Program* program) override;
    void optionsChanged(Options& options, Program* program) override;

private:
    void analyzeFunction(Program& program, Function& function, TaskMonitor* monitor) const;

    bool doCreateLocalStackVars_ = true;
    bool doCreateStackParams_ = false;
};

} // namespace ghidra
