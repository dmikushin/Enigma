// The C of one function of an ELF file, as a call inside the caller's process.
//
// The interface names no engine type, so a caller needs neither the engine's
// headers nor its exceptions. enigma-decompile-one is one caller; its command
// line, streams and exit status are its own business and not visible here.
//
// Every call loads the file anew and destroys all it created before it returns;
// nothing but the engine's process-wide tables outlives it. What the engine
// itself does to the process:
// - it reads ENIGMA_SLEIGH_DIR from the environment at the first call only;
// - it reports its progress on std::cerr;
// - it has unprotected static state: make one call at a time.
#pragma once

#include <cstdint>
#include <string>

namespace enigma_driver {

enum class Error {
    None,
    Input,          // the file cannot be read, is not an ELF file, or is damaged
    Address,        // no executable memory at the address
    Decompiler,     // the engine gave up on the function
    Specifications, // the processor specification files are damaged
    Internal,       // anything else that was thrown
};

struct Result {
    Error error = Error::None;
    std::string message; // the reason, empty on success
    std::string c;       // the C text, empty on failure

    explicit operator bool() const { return error == Error::None; }
};

// `address` is in the space the engine loads the file at (for a file linked at
// fixed addresses: the address nm prints). A function is created there if the
// analysis did not find one. The analyzers run over the whole file.
// Every failure is reported in the result; no exception leaves the call.
Result decompileFunction(const std::string& path, uint64_t address) noexcept;

} // namespace enigma_driver
