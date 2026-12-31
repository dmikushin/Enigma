#pragma once

#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace ghidra {

class DataType;
class DataTypeManager;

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
        std::string category;      // archive category path: the source file, as /stddef.h or /
    };

    static const ClibArchive& instance();

    const Prototype* prototype(const std::string& function) const;
    const Type* type(const std::string& name) const;
    const std::unordered_map<std::string, Type>& types() const { return types_; }
    const std::unordered_map<std::string, Prototype>& prototypes() const { return prototypes_; }

    /// A name the archive defines more than once with non-equivalent signatures. Ghidra's
    /// Apply Data Archives applies no prototype of such a name (ApplyFunctionDataTypesCmd
    /// marks it null); GenericClib64.inc keeps one of the definitions.
    bool ambiguous(const std::string& function) const;

    /// The program's model type for an archive type expression ("char *", "timeval [2]"),
    /// created in `dtm` when absent. A function parameter of array type (also through a
    /// typedef) is the pointer to its element, as C passes it and as Ghidra's
    /// ApplyFunctionSignatureCmd settles it (settleCDataType). null if the archive does not
    /// define every type in the expression.
    DataType* dataType(DataTypeManager* dtm, const std::string& text, int pointerSize,
                       bool parameter) const;

private:
    ClibArchive();
    std::unordered_map<std::string, Prototype> prototypes_;
    std::unordered_map<std::string, Type> types_;
};

} // namespace ghidra
