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
    /// What to do with a class or enumeration passed by value, whose size is unknown:
    /// - GiveUp: apply() fails;
    /// - Register: it takes one integer register, as enumerations and classes with a destructor do;
    /// - Stop: the parameters end before it.
    enum class ByValue { GiveUp, Register, Stop };
    static bool apply(Program* program, Function* function, bool member, ByValue byValue = ByValue::GiveUp);
};

} // namespace ghidra
