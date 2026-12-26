#include <ghidra/PdbUniversalAnalyzer.h>
#include <ghidra/DataType.h>
#include <ghidra/Function.h>
#include <ghidra/ParameterImpl.h>
#include <ghidra/Program.h>
#include <ghidra/SignatureSource.h>
#include <ghidra/SourceType.h>
#include <ghidra/VariableStorage.h>

#include <string>

namespace ghidra {

PdbUniversalAnalyzer::PdbUniversalAnalyzer()
    : AbstractAnalyzer("PDB Universal",
                       "Disabled: the built-in PDB parser does not read real PDB files.",
                       AnalyzerType::BYTE_ANALYZER) {
    setPriority(AnalysisPriority::FORMAT_ANALYSIS.after().after().after());
    setDefaultEnablement(false);
    setSupportsOneTimeAnalysis(true);
}

bool PdbUniversalAnalyzer::canAnalyze(Program*) const {
    return false;
}

bool PdbUniversalAnalyzer::added(Program*, const AddressSetView&, TaskMonitor*, MessageLog&) {
    return true;
}

int PdbUniversalAnalyzer::applySignature(Program* program, Function* function, DataType* result,
                                         const std::vector<DataType*>& parameters) {
    int applied = 0;
    if (result) {
        function->setReturnType(result, SignatureSource::PDB);
        ++applied;
    }
    // Also when there are none: a former analysis may have left some.
    function->clearParameters(SignatureSource::PDB);
    for (size_t i = 0; i < parameters.size(); ++i, ++applied)
        function->addParameter(new ParameterImpl("p" + std::to_string(i), static_cast<int>(i), parameters[i],
                                                 VariableStorage(), program, SourceType::ANALYSIS),
                               SignatureSource::PDB);
    return applied;
}

} // namespace ghidra
