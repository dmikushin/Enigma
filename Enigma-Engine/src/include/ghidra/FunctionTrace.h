#pragma once

#include <cstdint>
#include <map>
#include <vector>

namespace ghidra_decompiler {
class Funcdata;
}

namespace ghidra {

class Program;

/// What following the values of registers through a function tells about it. Ghidra learns this
/// from its analyzers before it decompiles; ours cannot, as the instructions of the model have
/// no p-code.
struct FunctionTrace {
    /// Data an instruction uses at an address it states or computes
    struct Use {
        uint64_t address;
        int size;      ///< of what is read; 0 if the size does not matter to Ghidra: a write, or the address alone
    };
    /// Local variables on the stack (Ghidra: NewFunctionStackAnalysisCmd): offset from the stack
    /// pointer at the entry -> size in bytes, 0 if only the address is taken
    std::map<int64_t, int> locals;
    /// In the order of the flow (Ghidra: SymbolicPropogator, X86Analyzer)
    std::vector<Use> data;
};

FunctionTrace traceFunction(const ghidra_decompiler::Funcdata& fd, Program& program);

/// Tell the decompiler the names of the local variables, local_38 and the like, as proposals: it
/// finds the variables and their types itself. With keepSymbols they stay symbols of the function,
/// to be seen in its encoded state.
void declareStackLocals(ghidra_decompiler::Funcdata& fd, const FunctionTrace& trace, bool keepSymbols = false);

/// Symbols for the data the function uses, where there are none
void declareTracedData(ghidra_decompiler::Funcdata& fd, Program& program, const FunctionTrace& trace);

} // namespace ghidra
