#include <ghidra/ClibArchive.h>

#include <ghidra/Array.h>
#include <ghidra/ArrayDataType.h>
#include <ghidra/CharDataType.h>
#include <ghidra/DataType.h>
#include <ghidra/DataTypeManager.h>
#include <ghidra/EnumDataType.h>
#include <ghidra/FunctionDefinitionDataType.h>
#include <ghidra/PointerDataType.h>
#include <ghidra/StructureDataType.h>
#include <ghidra/TypeDef.h>
#include <ghidra/TypedefDataType.h>
#include <ghidra/UnionDataType.h>
#include <ghidra/UnsignedCharDataType.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <set>
#include <sstream>

namespace ghidra {

static const char* const records[] = {
#include "GenericClib64.inc"
};

// generic_clib_64.gdt holds these function names more than once in different categories
// with non-equivalent definitions (exported from the archive with ExportClibTypes's
// iteration; GenericClib64.inc keeps the first of each).
static const std::set<std::string>& ambiguousNames() {
    static const std::set<std::string> names = {
        "__sigsetjmp", "callback", "cb", "ck", "f", "fn", "fp", "free_func", "func",
    };
    return names;
}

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

bool ClibArchive::ambiguous(const std::string& function) const {
    return ambiguousNames().count(function) != 0;
}

namespace {

std::string trimText(const std::string& s) {
    size_t a = s.find_first_not_of(' '), b = s.find_last_not_of(' ');
    return a == std::string::npos ? "" : s.substr(a, b - a + 1);
}

/// Builds the program's data types from the archive's type expressions. Every type it
/// makes is registered in the manager: one name, one DataType, as the archive resolves
/// them into a program's manager.
class TypeBuilder {
public:
    TypeBuilder(const ClibArchive& archive, DataTypeManager* dtm, int pointerSize)
        : archive_(archive), dtm_(dtm), pointerSize_(pointerSize) {}

    DataType* build(const std::string& text) { return expression(text, 0); }

    DataType* pointer(DataType* to) {
        if (!to) return nullptr;
        // PointerDataType's name is its target's name, " *" and the bit size.
        const std::string name = to->getName() + " *" + std::to_string(8 * pointerSize_);
        if (DataType* known = dtm_->getDataType(to->getCategoryPath(), name)) return known;
        return keep(new PointerDataType(to, pointerSize_, dtm_));
    }

private:
    DataType* keep(DataType* dt) {
        if (!dt) return nullptr;
        DataType* held = dtm_->addDataType(dt, nullptr);
        if (held != dt) delete dt; // the manager already had that name
        return held;
    }

    DataType* named(const std::string& name, int depth) {
        if (depth > 32) return nullptr;
        const CategoryPath root = CategoryPath::ROOT();
        if (DataType* known = dtm_->getDataType(root, name)) return known;
        const ClibArchive::Type* t = archive_.type(name);
        if (!t) return nullptr;
        switch (t->kind) {
        case 'B': {
            if (name == "char") return keep(new CharDataType(dtm_));
            if (name == "uchar") return keep(new UnsignedCharDataType(dtm_));
            if (name == "wchar_t") {
                DataType* base = dtm_->getDataType(root, "uint");
                if (base && base->getLength() == t->size)
                    return keep(new TypedefDataType(root, name, base, dtm_));
            }
            return nullptr;
        }
        case 'T': {
            if (t->target == name || t->target == name + " *") {
                // A function-pointer typedef that names its own type: the target is a
                // pointer; the typedef carries the name.
                const int size = t->size > 0 ? t->size : pointerSize_;
                auto* p = new PointerDataType(nullptr, size, dtm_);
                return keep(new TypedefDataType(root, name, p, dtm_, true));
            }
            DataType* target = expression(t->target, depth + 1);
            if (!target) return nullptr;
            return keep(new TypedefDataType(root, name, target, dtm_));
        }
        case 'S':
            return keep(new StructureDataType(root, name, std::max(0, t->size), dtm_));
        case 'U': {
            auto* u = new UnionDataType(root, name, dtm_);
            if (t->size > 0) {
                if (DataType* b = dtm_->getDataType(root, "byte")) u->add(b, t->size, "", "");
            }
            return keep(u);
        }
        case 'E': {
            const int size = t->size >= 1 && t->size <= 8 ? t->size : 4;
            return keep(new EnumDataType(root, name, size, dtm_));
        }
        case 'F':
            return keep(new FunctionDefinitionDataType(name, dtm_));
        default:
            return nullptr;
        }
    }

    DataType* expression(const std::string& raw, int depth) {
        if (depth > 32) return nullptr;
        const std::string s = trimText(raw);
        if (s.empty()) return nullptr;
        if (s.size() > 2 && s.compare(s.size() - 2, 2, " *") == 0)
            return pointer(expression(s.substr(0, s.size() - 2), depth + 1));
        if (s.back() == ']') {
            const size_t open = s.rfind('[');
            if (open != std::string::npos && open > 1 && s[open - 1] == ' ') {
                const std::string count = s.substr(open + 1, s.size() - open - 2);
                if (!count.empty() && std::all_of(count.begin(), count.end(),
                                                  [](unsigned char c) { return std::isdigit(c); })) {
                    DataType* element = expression(s.substr(0, open - 1), depth + 1);
                    if (!element) return nullptr;
                    const std::string name = element->getName() + "[" + count + "]";
                    if (DataType* known = dtm_->getDataType(element->getCategoryPath(), name)) return known;
                    return keep(new ArrayDataType(element, std::atoi(count.c_str()), -1, dtm_));
                }
            }
        }
        return named(s, depth);
    }

    const ClibArchive& archive_;
    DataTypeManager* dtm_;
    int pointerSize_;
};

} // namespace

DataType* ClibArchive::dataType(DataTypeManager* dtm, const std::string& text, int pointerSize,
                                bool parameter) const {
    if (!dtm || pointerSize <= 0) return nullptr;
    TypeBuilder builder(*this, dtm, pointerSize);
    DataType* type = builder.build(text);
    if (!type || !parameter) return type;
    DataType* base = type;
    for (int i = 0; i < 32; ++i) {
        auto* td = dynamic_cast<TypeDef*>(base);
        if (!td) break;
        DataType* next = td->getBaseDataType();
        if (!next || next == base) break;
        base = next;
    }
    if (auto* array = dynamic_cast<Array*>(base))
        return builder.pointer(array->getDataType());
    return type;
}

} // namespace ghidra
