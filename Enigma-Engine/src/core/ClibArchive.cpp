#include <ghidra/ClibArchive.h>

#include <ghidra/Array.h>
#include <ghidra/ArrayDataType.h>
#include <ghidra/DataType.h>
#include <ghidra/DataTypeManager.h>
#include <ghidra/EnumDataType.h>
#include <ghidra/FunctionDefinitionDataType.h>
#include <ghidra/Pointer.h>
#include <ghidra/PointerDataType.h>
#include <ghidra/StructureDataType.h>
#include <ghidra/TypeDef.h>
#include <ghidra/TypedefDataType.h>
#include <ghidra/UnionDataType.h>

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
        if (p.size() > 3) t.category = p.back();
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

/// Builds the archive's own data types in `dtm` from the archive's type expressions. A
/// named type is created in the archive's category for that type: the archive's source file,
/// as /stddef.h or /stdio.h, which is where Ghidra's Apply Data Archives puts the archive
/// type it copies into the program. Another analyzer may have already made a root type of
/// the same name with a different definition (the demangler's zero-size
/// StructureDataType("wchar_t"), for one), and that type is not the archive's. Only the
/// program's standard scalar built-ins, when they have the archive's size, are shared.
class TypeBuilder {
public:
    TypeBuilder(const ClibArchive& archive, DataTypeManager* dtm, int pointerSize)
        : archive_(archive), dtm_(dtm), pointerSize_(pointerSize) {}

    DataType* build(const std::string& text) { return expression(text, 0); }

    DataType* pointer(DataType* to) {
        if (!to) return nullptr;
        // PointerDataType's name is its target's name, " *" and the bit size.
        const std::string name = to->getName() + " *" + std::to_string(8 * pointerSize_);
        for (DataType* dt : dtm_->getDataTypes()) {
            if (!dt || dt->getName() != name || dt->getLength() != pointerSize_) continue;
            auto* p = dynamic_cast<Pointer*>(dt);
            if (!p) continue;
            DataType* target = p->getDataType();
            if (target && target->getName() == to->getName() && target->getLength() == to->getLength())
                return dt;
        }
        return keep(new PointerDataType(to, pointerSize_, dtm_));
    }

private:
    DataType* keep(DataType* dt) {
        if (!dt) return nullptr;
        DataType* held = dtm_->addDataType(dt, nullptr);
        if (held != dt) delete dt; // the manager already had that name
        return held;
    }

    /// An existing type of that name and size, preferably in the program's root category:
    /// the archive resolves to the program's type rather than creating a second one.
    DataType* existingByName(const std::string& name, int size) const {
        DataType* first = nullptr;
        for (DataType* dt : dtm_->getDataTypes()) {
            if (!dt || dt->getName() != name || dt->getLength() != size) continue;
            if (dt->getCategoryPath() == CategoryPath::ROOT()) return dt;
            if (!first) first = dt;
        }
        return first;
    }

    DataType* primitive(const std::string& name, int size) const {
        static const std::set<std::string> names = {
            "void", "short", "ushort", "int", "uint", "long", "ulong",
            "longlong", "ulonglong", "float", "double",
        };
        if (!names.count(name)) return nullptr;
        DataType* known = dtm_->getDataType(CategoryPath::ROOT(), name);
        return known && known->getLength() == size ? known : nullptr;
    }

    /// The archive category of a type: the source file the archive keeps it in, which is
    /// where Ghidra's Apply Data Archives copies the type (DataTypeManager.resolve clones
    /// the type with its archive category path). The root category "/" is the program's root.
    CategoryPath categoryOf(const ClibArchive::Type* t) const {
        return t && !t->category.empty() ? CategoryPath(t->category) : CategoryPath::ROOT();
    }

    DataType* named(const std::string& name, int depth) {
        if (depth > 32) return nullptr;
        const ClibArchive::Type* t = archive_.type(name);
        if (!t) return nullptr;
        const CategoryPath category = categoryOf(t);
        if (DataType* known = dtm_->getDataType(category, name)) return known;
        if (t->kind == 'B') {
            if (DataType* known = primitive(name, t->size)) return known;
        }
        if (DataType* known = existingByName(name, t->size)) return known;
        if (t->kind == 'B') {
            const std::string baseName =
                name == "char" || name == "uchar" ? "byte" : name == "wchar_t" ? "uint" : "";
            DataType* base = baseName.empty() ? nullptr : dtm_->getDataType(CategoryPath::ROOT(), baseName);
            if (base && base->getLength() == t->size)
                return keep(new TypedefDataType(category, name, base, dtm_));
            return nullptr;
        }
        switch (t->kind) {
        case 'T': {
            if (t->target == name || t->target == name + " *") {
                // A function-pointer typedef that names its own type: the target is a
                // pointer; the typedef carries the name.
                const int size = t->size > 0 ? t->size : pointerSize_;
                auto* p = new PointerDataType(nullptr, size, dtm_);
                return keep(new TypedefDataType(category, name, p, dtm_, true));
            }
            DataType* target = expression(t->target, depth + 1);
            if (!target) return nullptr;
            return keep(new TypedefDataType(category, name, target, dtm_));
        }
        case 'S':
            return keep(new StructureDataType(category, name, std::max(0, t->size), dtm_));
        case 'U': {
            auto* u = new UnionDataType(category, name, dtm_);
            if (t->size > 0) {
                if (DataType* b = dtm_->getDataType(CategoryPath::ROOT(), "byte")) u->add(b, t->size, "", "");
            }
            return keep(u);
        }
        case 'E': {
            const int size = t->size >= 1 && t->size <= 8 ? t->size : 4;
            return keep(new EnumDataType(category, name, size, dtm_));
        }
        case 'F':
            return keep(new FunctionDefinitionDataType(category, name, nullptr, dtm_));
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
                    const int n = std::atoi(count.c_str());
                    const int length = n > 0 ? element->getAlignedLength() * n : 1;
                    if (DataType* known = existingByName(name, length)) return known;
                    return keep(new ArrayDataType(element, n, -1, dtm_));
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
