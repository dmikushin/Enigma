#include <ghidra/ClibArchive.h>

#include <cstdlib>
#include <sstream>

namespace ghidra {

static const char* const records[] = {
#include "GenericClib64.inc"
};

static std::vector<std::string> split(const std::string& text, char separator) {
    std::vector<std::string> parts;
    std::istringstream in(text);
    for (std::string part; std::getline(in, part, separator);) parts.push_back(part);
    return parts;
}

ClibArchive::ClibArchive() {
    for (const char* record : records) {
        const std::vector<std::string> p = split(record, '\t');
        if (p[0] == "P") {
            Prototype& f = prototypes_[p[1]];
            f.variadic = p[2][0] == 'v';
            f.returnType = p[3];
            for (size_t i = 4; i < p.size(); i += 2) // the last name may be empty
                f.parameters.emplace_back(p[i], i + 1 < p.size() ? p[i + 1] : "");
            continue;
        }
        Type& t = types_[p[1]];
        t.kind = p[0][0];
        t.size = std::atoi(p[2].c_str());
        if (t.kind == 'T') t.target = p[3];
        if (t.kind != 'S' || p.size() < 4) continue;
        for (const std::string& field : split(p[3], ';')) {
            const std::vector<std::string> f = split(field, ':');
            if (f.size() == 3) t.fields.push_back({std::atoi(f[0].c_str()), f[1], f[2]});
        }
    }
}

const ClibArchive& ClibArchive::instance() {
    static const ClibArchive archive;
    return archive;
}

const ClibArchive::Prototype* ClibArchive::prototype(const std::string& function) const {
    const auto it = prototypes_.find(function);
    return it == prototypes_.end() ? nullptr : &it->second;
}

const ClibArchive::Type* ClibArchive::type(const std::string& name) const {
    const auto it = types_.find(name);
    return it == types_.end() ? nullptr : &it->second;
}

} // namespace ghidra
