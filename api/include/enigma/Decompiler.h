// The C text of one function of an ELF file, from inside a C++ program.
//
//     enigma::Decompiler decompiler;                         // finds the SLEIGH specifications
//     std::string c = decompiler.decompile("one.elf", 0x401000).c;
//
// Neither this header nor the library's exported symbols show the engine behind them.
//
// Initialization  The first Decompiler of a process loads the index of the specifications.
//                 The directory it used serves the whole process: a later Decompiler that
//                 names another one throws Error with ErrorCode::Specifications.
// Reuse           A Decompiler object has no state and serves any number of files. The state
//                 (specifications, caches of the engine) belongs to the process and grows a
//                 little with each call. An Error leaves object and process usable.
// Threads         Any thread may use any Decompiler, also a shared one. The engine's
//                 analyzers have unprotected static state, so decompile() holds a mutex of
//                 the process: constructors and calls run one at a time. Parallel work needs
//                 processes.
// Processes       A child made by fork() must exec() a program before it uses the library: it
//                 has a copy of the engine's state and perhaps of a locked mutex. Once a
//                 process has made a Decompiler, its forked children get an Error from every
//                 constructor and call. To isolate crashes, limit time or run in parallel,
//                 start a helper program, for example with posix_spawn().
// Ownership       Result and Error own copies of everything they hold.
// Messages        The engine reports its progress on std::cerr. The library
//                 does not refer to std::cout or stdout, so nothing of it goes there.
// Environment     ENIGMA_SLEIGH_DIR is a default for Options::specifications, ENIGMA_DEBUG
//                 adds messages on std::cerr. No other variable has an effect: the engine's
//                 function-name index (ENIGMA_FKS_DIR) is off. The library writes no files.
// Limits          A call cannot be cancelled and has no time limit. The analyzers run over
//                 the whole file: give it a small ELF that holds the function and what it
//                 refers to. Files that need more than 1 GiB of memory image are refused.
#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

#if defined(_WIN32)
#define ENIGMA_API
#else
#define ENIGMA_API __attribute__((visibility("default")))
#endif

namespace enigma {

enum class ErrorCode {
    InvalidFile,     // missing, unreadable, not ELF, damaged headers, another processor than
                     // the engine supports, or too large in memory
    InvalidAddress,  // the file is fine, but this is not in its executable memory
    Specifications,  // from the constructor: the directory has none, or another is in use;
                     // from decompile(): those of the file's processor are absent or damaged
    Failed           // anything else: the engine could not analyze or decompile the function
};

// The only exception the library throws on purpose; what() names the file and the reason.
class ENIGMA_API Error : public std::runtime_error {
public:
    Error(ErrorCode code, const std::string& message) : std::runtime_error(message), code_(code) {}
    ~Error() override;
    ErrorCode code() const noexcept { return code_; }

private:
    ErrorCode code_;
};

struct Options {
    // Directory of the SLEIGH specifications (*.ldefs, *.sla, ... or subdirectories with
    // them). Empty: $ENIGMA_SLEIGH_DIR, else the installed ones next to the library, else
    // those of the source tree the library was built from.
    std::string specifications;
};

struct Diagnostic {
    enum class Source {
        Analysis,   // a message an analyzer logged about the file
        Decompiler  // a warning; it is also a comment in the C text
    };
    Source source;
    std::string message;
};

struct Result {
    std::string c;       // the text enigma-decompile-one prints
    std::string markup;  // the decompiler's XML the text was made from
    std::vector<Diagnostic> diagnostics;
};

class ENIGMA_API Decompiler {
public:
    explicit Decompiler(const Options& options = {});

    // `address` is where Enigma loads the function: for a file linked at fixed addresses,
    // the address nm prints. A function is created there if the analysis finds none.
    Result decompile(const std::string& elfPath, std::uint64_t address) const;

    // The same, told which functions of the file take `this`: `members` has their addresses,
    // like the file MEMBERS of DecompileOne.java. A mangled name such as _ZN4Sink3putEPKci
    // does not tell a member function from a static one; without the list, calls to members
    // are taken for calls without `this`, and arguments are lost or shifted. It works on
    // functions whose parameters a mangled name or debug information declares. An address
    // without a function is ignored, and an empty list gives the text of the call above.
    Result decompile(const std::string& elfPath, std::uint64_t address,
                     const std::vector<std::uint64_t>& members) const;
};

} // namespace enigma
