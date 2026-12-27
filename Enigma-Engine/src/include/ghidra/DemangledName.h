#pragma once

#include <string>
#include <vector>

namespace ghidra {

// The name Ghidra's GnuDemangler gives an Itanium C++ symbol, as the namespaces that hold
// it and, last, the name itself: _ZNSt6vectorIiSaIiEE9push_backEOi is
// {"std", "vector<int,std::allocator<int>>", "push_back"}. Empty if the symbol is not one.
// GCC's suffixes of cloned functions (.constprop.0, .part.1, .cold) are left out.
std::vector<std::string> demangledPath(const std::string& mangled);

// The name of a function, variable, type or label as Ghidra's IllegalCharCppTransformer
// prints it: what C++ does not allow at its place becomes '_'.
std::string printableName(const std::string& name);

} // namespace ghidra
