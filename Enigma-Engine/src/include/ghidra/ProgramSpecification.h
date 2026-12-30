#pragma once

#include <memory>

namespace ghidra {

class CompilerSpec;
class Language;
class ProgramAddressFactory;
class ProgramDB;

/// The Language and the CompilerSpec of a program, read by the decompiler's SLEIGH translator
/// from the .sla, .pspec and .cspec files that its language ID and compiler spec ID name. The
/// translator reads the instructions from the memory of the program, so that every program has
/// a specification of its own; the program owns it.
class ProgramSpecification {
public:
    /// Null if there is no such language or its files are damaged; the reason goes to stderr.
    static std::unique_ptr<ProgramSpecification> open(const ProgramDB& program);
    ~ProgramSpecification();

    Language* language() const;
    CompilerSpec* compilerSpec() const;

    /// Tells the factory of the program the constant, unique, register and stack space.
    void addSpacesTo(ProgramAddressFactory& factory) const;

private:
    struct Impl;
    explicit ProgramSpecification(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

} // namespace ghidra
