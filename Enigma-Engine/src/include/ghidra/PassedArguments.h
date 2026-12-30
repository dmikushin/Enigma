#pragma once

#include <cstdint>
#include <map>

namespace ghidra {

// Address of each call of a decompiled function -> how many arguments it passes
using PassedArguments = std::map<uint64_t, int>;

// Whether a call of `before` has fewer arguments in `now`, or is gone. DecompInterface then
// withdraws the prototypes it gave to other calls in between.
inline bool losesArguments(const PassedArguments& before, const PassedArguments& now) {
    for (const auto& call : before) {
        const auto known = now.find(call.first);
        if (known == now.end() || known->second < call.second) return true;
    }
    return false;
}

} // namespace ghidra
