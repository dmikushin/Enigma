// The C library archive: its records are read whole, and resolving a type comes to an end.
#include "ghidra/ClibArchive.h"

#include <iostream>
#include <set>
#include <string>

static int failures = 0;
static void check(const std::string& name, bool ok) {
    if (!ok || name[0] != ' ') std::cout << (ok ? "[PASS] " : "[FAIL] ") << name << "\n";
    failures += !ok;
}

// The type without its pointers and array bounds
static std::string base(std::string text) {
    for (size_t at; (at = text.find_last_of(' ')) != std::string::npos && (text[at + 1] == '*' || text[at + 1] == '[');)
        text.erase(at);
    return text;
}

int main() {
    const auto& archive = ghidra::ClibArchive::instance();
    const auto* strtol = archive.prototype("strtol");
    check("strtol", strtol && strtol->returnType == "long" && strtol->parameters.size() == 3 &&
                        strtol->parameters[1].first == "char * *" && strtol->parameters[1].second == "__endptr");
    const auto* isspace = archive.prototype("isspace");
    check("a parameter without a name", isspace && isspace->parameters.size() == 1);
    check("printf is variadic", archive.prototype("printf") && archive.prototype("printf")->variadic);
    const auto* dirent = archive.type("dirent");
    check("a structure", dirent && dirent->kind == 'S' && dirent->size == 280 && dirent->fields.back().name == "d_name");
    for (const auto& entry : archive.types()) {
        std::set<std::string> seen{entry.first};
        const auto* type = &entry.second;
        std::string name = entry.first;
        bool ends = true;
        while (ends && type && type->kind == 'T' && base(type->target) != name) { // a function type names itself
            name = base(type->target);
            ends = seen.insert(name).second;
            type = archive.type(name);
        }
        check("  typedef " + entry.first + " ends", ends);
    }
    return failures != 0;
}
