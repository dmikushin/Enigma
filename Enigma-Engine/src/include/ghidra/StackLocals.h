#pragma once

#include <ghidra/Address.h>

#include <map>

namespace ghidra_decompiler {
class Funcdata;
}

namespace ghidra {

class Program;
class Function;

/// The local variables on the stack that Ghidra's Stack analyzer (NewFunctionStackAnalysisCmd)
/// gives a function: what its instructions read, write or take the address of relative to the
/// stack pointer. Offset from the stack pointer at the entry -> size in bytes, 0 if only the
/// address is taken.
std::map<int64_t, int> stackLocals(const ghidra_decompiler::Funcdata& fd, Program& program, const Function& function);

/// Tell the decompiler their names, local_38 and the like, as proposals: it finds the variables
/// and their types itself. With keepSymbols they stay symbols of the function, to be seen in its
/// encoded state.
void declareStackLocals(ghidra_decompiler::Funcdata& fd, Program& program, bool keepSymbols = false);

} // namespace ghidra
