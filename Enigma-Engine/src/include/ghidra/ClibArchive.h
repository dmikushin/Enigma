#pragma once

#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace ghidra {

// The prototypes and types Ghidra's generic_clib_64 archive states for the C library of a
// 64-bit Unix. Types are spelled as in the archive: a name, then " *" for each pointer and
// " [N]" for an array.
class ClibArchive {
public:
    struct Prototype {
        std::string returnType;
        std::vector<std::pair<std::string, std::string>> parameters; // type, name
        bool variadic = false;
    };
    struct Field {
        int offset;
        std::string name, type;
    };
    struct Type {
        char kind = 0; // B built-in, T typedef, S structure, U union, E enumeration, F function, X other
        int size = 0;
        std::string target;        // of a typedef
        std::vector<Field> fields; // of a structure
    };

    static const ClibArchive& instance();

    const Prototype* prototype(const std::string& function) const;
    const Type* type(const std::string& name) const;
    const std::unordered_map<std::string, Type>& types() const { return types_; }

private:
    ClibArchive();
    std::unordered_map<std::string, Prototype> prototypes_;
    std::unordered_map<std::string, Type> types_;
};

} // namespace ghidra
