#pragma once

#include <ghidra/AbstractAnalyzer.h>

namespace ghidra {

class Function;

/// Gives functions with a mangled Itanium C++ name the parameters that name states,
/// as Ghidra's GNU demangler analyzer does. The name does not state the return type,
/// which stays inferred, nor whether a member function is static.
class DemangledSignatureAnalyzer : public AbstractAnalyzer {
public:
    DemangledSignatureAnalyzer();
    bool canAnalyze(Program* program) const override;
    bool added(Program* program, const AddressSetView& set, TaskMonitor* monitor, MessageLog& log) override;

    /// Apply the signature to one function. Constructors and destructors take `this`;
    /// member = true says that another member function does too. Returns false when the
    /// name states no signature or a better source already declared one.
    /// A class or enumeration passed by value has an unknown size, and like Ghidra apply()
    /// then gives up. With assumeRegister = true it takes one integer register for each, as
    /// enumerations and classes with a destructor do.
    static bool apply(Program* program, Function* function, bool member, bool assumeRegister = false);
};

} // namespace ghidra
