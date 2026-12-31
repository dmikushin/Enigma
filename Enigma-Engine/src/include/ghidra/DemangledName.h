#pragma once

#include <string>
#include <vector>

namespace ghidra {

class Function;

// The name Ghidra's GnuDemangler gives an Itanium C++ symbol, as the namespaces that hold
// it and, last, the name itself: _ZNSt6vectorIiSaIiEE9push_backEOi is
// {"std", "vector<int,std::allocator<int>>", "push_back"}. Empty if the symbol is not one.
// GCC's suffixes of cloned functions (.constprop.0, .part.1, .cold) are left out.
std::vector<std::string> demangledPath(const std::string& mangled);

// The demangled path of a function: from the mangled name the GNU C++ Demangler remembered
// before renaming it, or from the namespace chain it gave the function and its name. Empty
// for an import record (its external location has the library namespace, not this path) and
// for a function that was never demangled.
std::vector<std::string> functionPath(const Function& function);

// The name of a function, variable, type or label as Ghidra's IllegalCharCppTransformer
// prints it: what C++ does not allow at its place becomes '_'.
std::string printableName(const std::string& name);

} // namespace ghidra
