#include <ghidra/DWARFAnalyzer.h>
#include <ghidra/ProgramDB.h>
#include <ghidra/Memory.h>
#include <ghidra/MemoryBlock.h>
#include <ghidra/SymbolTable.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/Function.h>
#include <ghidra/AddressFactory.h>
#include <ghidra/AddressSet.h>
#include <ghidra/ArrayDataType.h>
#include <ghidra/CharDataType.h>
#include <ghidra/DataTypeManagerImpl.h>
#include <ghidra/EnumDataType.h>
#include <ghidra/FunctionDefinitionDataType.h>
#include <ghidra/FunctionSignatureImpl.h>
#include <ghidra/ParameterDefinitionImpl.h>
#include <ghidra/ParameterImpl.h>
#include <ghidra/PointerDataType.h>
#include <ghidra/StructureDataType.h>
#include <ghidra/TypedefDataType.h>
#include <ghidra/Undefined1DataType.h>
#include <ghidra/Undefined2DataType.h>
#include <ghidra/Undefined4DataType.h>
#include <ghidra/Undefined8DataType.h>
#include <ghidra/UnionDataType.h>
#include <ghidra/UnsignedCharDataType.h>
#include <ghidra/SignatureSource.h>
#include <ghidra/VariableStorage.h>
#include <ghidra/TaskMonitor.h>
#include <ghidra/MessageLog.h>
#include <ghidra/Msg.h>

#include <algorithm>
#include <cctype>
#include <set>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

namespace ghidra {

namespace {

enum Tag : uint32_t {
    TAG_array = 0x01, TAG_class = 0x02, TAG_enumeration = 0x04, TAG_formal_parameter = 0x05,
    TAG_member = 0x0d, TAG_pointer = 0x0f, TAG_reference = 0x10, TAG_compile_unit = 0x11,
    TAG_structure = 0x13, TAG_subroutine = 0x15, TAG_typedef = 0x16, TAG_union = 0x17,
    TAG_subrange = 0x21, TAG_base = 0x24, TAG_const = 0x26, TAG_enumerator = 0x28,
    TAG_subprogram = 0x2e, TAG_volatile = 0x35, TAG_restrict = 0x37, TAG_rvalue_reference = 0x42,
    TAG_unspecified_parameters = 0x18, TAG_atomic = 0x47, TAG_skeleton_unit = 0x4a,
};

enum At : uint32_t {
    AT_name = 0x03, AT_byte_size = 0x0b, AT_low_pc = 0x11, AT_high_pc = 0x12, AT_const_value = 0x1c,
    AT_upper_bound = 0x2f, AT_abstract_origin = 0x31, AT_artificial = 0x34, AT_count = 0x37,
    AT_data_member_location = 0x38, AT_declaration = 0x3c, AT_encoding = 0x3e,
    AT_specification = 0x47, AT_type = 0x49, AT_object_pointer = 0x64, AT_linkage_name = 0x6e,
    AT_str_offsets_base = 0x72, AT_addr_base = 0x73, AT_noreturn = 0x87, AT_MIPS_linkage_name = 0x2007,
    AT_data_bit_offset = 0x6b, AT_bit_size = 0x0d,
};

// Reads one section and throws std::out_of_range instead of leaving it.
class Reader {
public:
    Reader(const std::vector<uint8_t>& data, uint64_t pos, uint64_t end)
        : data_(data), pos_(pos), end_(std::min<uint64_t>(end, data.size())) {}
    uint64_t pos() const { return pos_; }
    bool atEnd() const { return pos_ >= end_; }
    void skip(uint64_t n) {
        if (pos_ > end_ || n > end_ - pos_) throw std::out_of_range("DWARF data ends early");
        pos_ += n;
    }
    uint64_t u(int size) {
        uint64_t at = pos_;
        skip(size);
        uint64_t v = 0;
        for (int i = 0; i < size; ++i) v |= static_cast<uint64_t>(data_[at + i]) << (8 * i);
        return v;
    }
    uint64_t uleb() {
        uint64_t v = 0;
        for (int shift = 0;; shift += 7) {
            uint64_t byte = u(1);
            if (shift < 64) v |= (byte & 0x7f) << shift;
            if (!(byte & 0x80)) return v;
        }
    }
    int64_t sleb() {
        uint64_t v = 0;
        for (int shift = 0;;) {
            uint64_t byte = u(1);
            if (shift < 64) v |= (byte & 0x7f) << shift;
            shift += 7;
            if (byte & 0x80) continue;
            if (shift < 64 && (byte & 0x40)) v |= ~0ULL << shift;
            return static_cast<int64_t>(v);
        }
    }
    std::string str() {
        std::string s;
        while (char c = static_cast<char>(u(1))) s += c;
        return s;
    }

private:
    const std::vector<uint8_t>& data_;
    uint64_t pos_, end_;
};

struct Value {
    enum Kind { NONE, CONST, ADDR, ADDR_INDEX, REF, STRING, STR, LINE_STR, STR_INDEX } kind = NONE;
    uint64_t number = 0;  // constant, address, index, or offset in the string section
    std::string text;     // of an inline string
};

struct Die {
    uint32_t tag = 0;
    size_t unit = 0;
    size_t parent = static_cast<size_t>(-1);
    std::vector<std::pair<uint32_t, Value>> attributes;
    std::vector<size_t> children;
};

struct Unit {
    int version = 0, addressSize = 8, offsetSize = 4;
    uint64_t offset = 0;
    size_t root = 0;
};

class Dwarf {
public:
    std::vector<uint8_t> info, abbrev, str, lineStr, strOffsets, addr;
    std::vector<Die> dies;

    // Reads every unit. A damaged unit ends with a note in the log; the others stay usable.
    void read(TaskMonitor* monitor, MessageLog& log) {
        for (uint64_t at = 0; at < info.size() && !monitor->isCancelled();) {
            Reader header(info, at, info.size());
            uint64_t end = info.size();
            try {
                Unit unit;
                unit.offset = at;
                uint64_t length = header.u(4);
                if (length == 0xffffffff) {
                    unit.offsetSize = 8;
                    length = header.u(8);
                }
                if (length > info.size() - header.pos()) throw std::out_of_range("unit is longer than .debug_info");
                end = header.pos() + length;
                unit.version = static_cast<int>(header.u(2));
                if (unit.version < 2 || unit.version > 5) throw std::out_of_range("unknown DWARF version");
                uint64_t type = 1, abbrevs = 0;
                if (unit.version >= 5) {
                    type = header.u(1);
                    unit.addressSize = static_cast<int>(header.u(1));
                    abbrevs = header.u(unit.offsetSize);
                    if (type == 4 || type == 5) header.skip(8);                          // skeleton, split_compile
                    if (type == 2 || type == 6) header.skip(8 + unit.offsetSize);        // type, split_type
                } else {
                    abbrevs = header.u(unit.offsetSize);
                    unit.addressSize = static_cast<int>(header.u(1));
                }
                if (unit.addressSize != 4 && unit.addressSize != 8) throw std::out_of_range("unknown address size");
                units_.push_back(unit);
                readDies(Reader(info, header.pos(), end), abbreviations(abbrevs));
            } catch (const std::out_of_range& e) {
                log.append("DWARF", "unit at .debug_info+" + std::to_string(at) + ": " + e.what());
            }
            at = end;
        }
    }

    // The attribute of a DIE, or of the declaration or abstract instance it completes.
    const Value* find(size_t die, uint32_t attribute) const {
        for (int depth = 0; depth < 8; ++depth) {
            size_t origin = NO_DIE;
            for (const auto& a : dies[die].attributes) {
                if (a.first == attribute) return &a.second;
                if (a.first == AT_abstract_origin || a.first == AT_specification) origin = target(a.second);
            }
            if (origin == NO_DIE) break;
            die = origin;
        }
        return nullptr;
    }
    size_t reference(size_t die, uint32_t attribute) const {
        const Value* v = find(die, attribute);
        return v ? target(*v) : NO_DIE;
    }
    uint64_t number(size_t die, uint32_t attribute, uint64_t missing = 0) const {
        const Value* v = find(die, attribute);
        return v && v->kind == Value::CONST ? v->number : missing;
    }
    bool own(size_t die, uint32_t attribute) const {
        for (const auto& a : dies[die].attributes)
            if (a.first == attribute) return true;
        return false;
    }
    std::string string(size_t die, uint32_t attribute) const {
        const Value* v = find(die, attribute);
        if (!v) return "";
        try {
            switch (v->kind) {
                case Value::STRING: return v->text;
                case Value::STR: return Reader(str, v->number, str.size()).str();
                case Value::LINE_STR: return Reader(lineStr, v->number, lineStr.size()).str();
                case Value::STR_INDEX: {
                    const Unit& unit = units_[dies[die].unit];
                    uint64_t base = base_(unit, AT_str_offsets_base, unit.offsetSize == 8 ? 16 : 8);
                    uint64_t at = Reader(strOffsets, base + v->number * unit.offsetSize, strOffsets.size()).u(unit.offsetSize);
                    return Reader(str, at, str.size()).str();
                }
                default: return "";
            }
        } catch (const std::out_of_range&) {
            return "";
        }
    }
    bool address(size_t die, uint32_t attribute, uint64_t& out) const {
        const Value* v = find(die, attribute);
        if (!v) return false;
        out = v->number;
        if (v->kind == Value::ADDR) return true;
        if (v->kind != Value::ADDR_INDEX) return false;
        try {
            const Unit& unit = units_[dies[die].unit];
            uint64_t base = base_(unit, AT_addr_base, unit.offsetSize == 8 ? 16 : 8);
            out = Reader(addr, base + v->number * unit.addressSize, addr.size()).u(unit.addressSize);
            return true;
        } catch (const std::out_of_range&) {
            return false;
        }
    }
    int addressSize(size_t die) const { return units_[dies[die].unit].addressSize; }

    static constexpr size_t NO_DIE = static_cast<size_t>(-1);

private:
    struct Abbreviation {
        uint32_t tag = 0;
        bool hasChildren = false;
        struct Item { uint32_t attribute, form; int64_t constant; };
        std::vector<Item> items;
    };
    using Abbreviations = std::unordered_map<uint64_t, Abbreviation>;

    std::vector<Unit> units_;
    std::unordered_map<uint64_t, size_t> byOffset_;
    std::unordered_map<uint64_t, Abbreviations> abbreviations_;

    size_t target(const Value& v) const {
        if (v.kind != Value::REF) return NO_DIE;
        auto it = byOffset_.find(v.number);
        return it == byOffset_.end() ? NO_DIE : it->second;
    }

    uint64_t base_(const Unit& unit, uint32_t attribute, uint64_t missing) const {
        for (const auto& a : dies[unit.root].attributes)
            if (a.first == attribute) return a.second.number;
        return missing;
    }

    const Abbreviations& abbreviations(uint64_t offset) {
        auto known = abbreviations_.find(offset);
        if (known != abbreviations_.end()) return known->second;
        Abbreviations table;
        Reader r(abbrev, offset, abbrev.size());
        while (uint64_t code = r.uleb()) {
            Abbreviation a;
            a.tag = static_cast<uint32_t>(r.uleb());
            a.hasChildren = r.u(1) != 0;
            for (;;) {
                Abbreviation::Item item{static_cast<uint32_t>(r.uleb()), static_cast<uint32_t>(r.uleb()), 0};
                if (item.form == 0x21) item.constant = r.sleb();  // DW_FORM_implicit_const
                if (!item.attribute && !item.form) break;
                a.items.push_back(item);
            }
            table.emplace(code, std::move(a));
        }
        return abbreviations_.emplace(offset, std::move(table)).first->second;
    }

    void readDies(Reader r, const Abbreviations& table) {
        Unit& unit = units_.back();
        std::vector<size_t> parents;
        unit.root = dies.size();
        while (!r.atEnd()) {
            uint64_t offset = r.pos();
            uint64_t code = r.uleb();
            if (code == 0) {
                if (parents.size() <= 1) return;
                parents.pop_back();
                continue;
            }
            auto it = table.find(code);
            if (it == table.end()) throw std::out_of_range("unknown abbreviation code");
            Die die;
            die.tag = it->second.tag;
            die.unit = units_.size() - 1;
            die.parent = parents.empty() ? NO_DIE : parents.back();
            for (const auto& item : it->second.items) {
                Value v = value(r, unit, item.form, item.constant);
                if (wanted(item.attribute)) die.attributes.emplace_back(item.attribute, std::move(v));
            }
            size_t index = dies.size();
            byOffset_[offset] = index;
            if (!parents.empty()) dies[parents.back()].children.push_back(index);
            dies.push_back(std::move(die));
            if (it->second.hasChildren) parents.push_back(index);
            else if (parents.empty()) return;
        }
    }

    static bool wanted(uint32_t attribute) {
        switch (attribute) {
            case AT_name: case AT_byte_size: case AT_low_pc: case AT_high_pc: case AT_const_value:
            case AT_upper_bound: case AT_abstract_origin: case AT_artificial: case AT_count:
            case AT_data_member_location: case AT_declaration: case AT_encoding: case AT_specification:
            case AT_type: case AT_object_pointer: case AT_linkage_name: case AT_str_offsets_base:
            case AT_addr_base: case AT_noreturn: case AT_MIPS_linkage_name: case AT_data_bit_offset:
            case AT_bit_size:
                return true;
            default:
                return false;
        }
    }

    static Value value(Reader& r, const Unit& unit, uint32_t form, int64_t constant) {
        Value v;
        auto set = [&v](Value::Kind kind, uint64_t number) { v.kind = kind; v.number = number; };
        switch (form) {
            case 0x01: set(Value::ADDR, r.u(unit.addressSize)); break;                 // addr
            case 0x03: r.skip(r.u(2)); break;                                          // block2
            case 0x04: r.skip(r.u(4)); break;                                          // block4
            case 0x05: set(Value::CONST, r.u(2)); break;                               // data2
            case 0x06: set(Value::CONST, r.u(4)); break;                               // data4
            case 0x07: set(Value::CONST, r.u(8)); break;                               // data8
            case 0x08: v.kind = Value::STRING; v.text = r.str(); break;                // string
            case 0x09: case 0x18: r.skip(r.uleb()); break;                             // block, exprloc
            case 0x0a: r.skip(r.u(1)); break;                                          // block1
            case 0x0b: case 0x0c: set(Value::CONST, r.u(1)); break;                    // data1, flag
            case 0x0d: set(Value::CONST, static_cast<uint64_t>(r.sleb())); break;      // sdata
            case 0x0e: set(Value::STR, r.u(unit.offsetSize)); break;                   // strp
            case 0x0f: set(Value::CONST, r.uleb()); break;                             // udata
            case 0x10:                                                                 // ref_addr
                set(Value::REF, r.u(unit.version == 2 ? unit.addressSize : unit.offsetSize));
                break;
            case 0x11: set(Value::REF, unit.offset + r.u(1)); break;                   // ref1
            case 0x12: set(Value::REF, unit.offset + r.u(2)); break;                   // ref2
            case 0x13: set(Value::REF, unit.offset + r.u(4)); break;                   // ref4
            case 0x14: set(Value::REF, unit.offset + r.u(8)); break;                   // ref8
            case 0x15: set(Value::REF, unit.offset + r.uleb()); break;                 // ref_udata
            case 0x16: {                                                               // indirect
                uint32_t actual = static_cast<uint32_t>(r.uleb());
                if (actual == 0x16) throw std::out_of_range("nested DW_FORM_indirect");
                return value(r, unit, actual, actual == 0x21 ? r.sleb() : 0);
            }
            case 0x17: set(Value::CONST, r.u(unit.offsetSize)); break;                 // sec_offset
            case 0x19: set(Value::CONST, 1); break;                                    // flag_present
            case 0x1a: case 0x1f02: set(Value::STR_INDEX, r.uleb()); break;            // strx, GNU_str_index
            case 0x1b: case 0x1f01: set(Value::ADDR_INDEX, r.uleb()); break;           // addrx, GNU_addr_index
            case 0x1c: r.skip(4); break;                                               // ref_sup4
            case 0x1d: case 0x1f20: case 0x1f21: r.skip(unit.offsetSize); break;       // strp_sup, GNU_*_alt
            case 0x1e: r.skip(16); break;                                              // data16
            case 0x1f: set(Value::LINE_STR, r.u(unit.offsetSize)); break;              // line_strp
            case 0x20: case 0x24: r.skip(8); break;                                    // ref_sig8, ref_sup8
            case 0x21: set(Value::CONST, static_cast<uint64_t>(constant)); break;      // implicit_const
            case 0x22: case 0x23: r.uleb(); break;                                     // loclistx, rnglistx
            case 0x25: case 0x26: case 0x27: case 0x28:                                // strx1..strx4
                set(Value::STR_INDEX, r.u(static_cast<int>(form - 0x24)));
                break;
            case 0x29: case 0x2a: case 0x2b: case 0x2c:                                // addrx1..addrx4
                set(Value::ADDR_INDEX, r.u(static_cast<int>(form - 0x28)));
                break;
            default: throw std::out_of_range("unknown form " + std::to_string(form));
        }
        return v;
    }
};

std::string sanitize(const std::string& s) {
    std::string out;
    for (char c : s)
        out += std::isspace(static_cast<unsigned char>(c)) ? '_' : c;
    return out;
}

// Data types for the type DIEs, as DWARFDataTypeImporter makes them.
class Types {
public:
    Types(const Dwarf& dwarf, DataTypeManagerImpl* dtm) : dwarf_(dwarf), dtm_(dtm) {}

    // A built-in type; the manager starts without the character and undefined ones.
    DataType* named(const std::string& name) {
        if (DataType* type = dtm_->getDataType(CategoryPath::ROOT(), name)) return type;
        if (name == "char") return add(new CharDataType(dtm_));
        if (name == "uchar") return add(new UnsignedCharDataType(dtm_));
        if (name == "undefined2") return add(new Undefined2DataType(dtm_));
        if (name == "undefined4") return add(new Undefined4DataType(dtm_));
        if (name == "undefined8") return add(new Undefined8DataType(dtm_));
        return add(new Undefined1DataType(dtm_));
    }

    // NO_DIE is void: DWARF leaves DW_AT_type out.
    DataType* get(size_t die, int depth = 0) {
        if (die == Dwarf::NO_DIE) return named("void");
        auto known = cache_.find(die);
        if (known != cache_.end()) return known->second;
        if (depth > 64) return named("undefined1");
        DataType* type = make(die, depth);
        cache_[die] = type;
        return type;
    }

private:
    const Dwarf& dwarf_;
    DataTypeManagerImpl* dtm_;
    std::unordered_map<size_t, DataType*> cache_;

    DataType* referred(size_t die, int depth) { return get(dwarf_.reference(die, AT_type), depth + 1); }

    // Hands a new type to the manager, which may already hold one of this name.
    DataType* add(DataType* type) {
        DataType* kept = dtm_->addDataType(type);
        if (kept != type) delete type;
        return kept;
    }

    DataType* make(size_t die, int depth) {
        const Die& d = dwarf_.dies[die];
        std::string name = sanitize(dwarf_.string(die, AT_name));
        int size = static_cast<int>(std::min<uint64_t>(dwarf_.number(die, AT_byte_size), INT32_MAX));
        switch (d.tag) {
            case TAG_base: {
                // Names outside this set become typedefs, as in DWARFDataTypeManager.getBaseType().
                static const std::set<std::string> C_NAMES = {
                    "void", "bool", "float", "double", "char", "signed_char", "unsigned_char",
                    "short", "short_int", "signed_short_int", "unsigned_short_int", "short_unsigned_int",
                    "int", "signed_int", "unsigned_int",
                    "long", "long_int", "signed_long_int", "unsigned_long_int", "long_unsigned_int",
                    "long_long", "long_long_int", "signed_long_long_int", "unsigned_long_long_int",
                    "long_long_unsigned_int"};
                DataType* type = base(size, dwarf_.number(die, AT_encoding));
                if (name.empty() || name == type->getName() || C_NAMES.count(name)) return type;
                return add(new TypedefDataType(CategoryPath::ROOT(), name, type, dtm_));
            }
            case TAG_const: case TAG_volatile: case TAG_restrict: case TAG_atomic:
                return referred(die, depth);
            case TAG_pointer: case TAG_reference: case TAG_rvalue_reference:
                return add(new PointerDataType(referred(die, depth), size ? size : dwarf_.addressSize(die), dtm_));
            case TAG_typedef: {
                DataType* target = referred(die, depth);
                if (name.empty() || target->getName() == name) return target;
                return add(new TypedefDataType(CategoryPath::ROOT(), name, target, dtm_));
            }
            case TAG_enumeration: {
                auto* type = new EnumDataType(CategoryPath::ROOT(), name.empty() ? anonymous("enum", die) : name,
                                              size ? size : 1, dtm_);
                for (size_t child : d.children)
                    if (dwarf_.dies[child].tag == TAG_enumerator)
                        type->add(dwarf_.string(child, AT_name),
                                  static_cast<long long>(dwarf_.number(child, AT_const_value)));
                return add(type);
            }
            case TAG_array: {
                DataType* element = referred(die, depth);
                for (auto child = d.children.rbegin(); child != d.children.rend(); ++child) {
                    if (dwarf_.dies[*child].tag != TAG_subrange) continue;
                    uint64_t count = dwarf_.find(*child, AT_count) ? dwarf_.number(*child, AT_count)
                                   : dwarf_.find(*child, AT_upper_bound) ? dwarf_.number(*child, AT_upper_bound) + 1 : 0;
                    if (count == 0 || count > INT32_MAX / std::max(1, element->getLength())) return element;
                    element = add(new ArrayDataType(element, static_cast<int>(count), element->getLength(), dtm_));
                }
                return element;
            }
            case TAG_structure: case TAG_class: return structure(die, name, size, depth);
            case TAG_union: {
                auto* type = new UnionDataType(CategoryPath::ROOT(), name.empty() ? anonymous("union", die) : name, dtm_);
                DataType* const made = type;
                DataType* kept = cache_[die] = add(made);
                if (kept == made)
                    for (size_t child : d.children)
                        if (dwarf_.dies[child].tag == TAG_member)
                            type->add(referred(child, depth), dwarf_.string(child, AT_name), "");
                return kept;
            }
            case TAG_subroutine:
                return add(new FunctionDefinitionDataType(anonymous("func", die), dtm_));
            default: return named("undefined1");
        }
    }

    DataType* structure(size_t die, const std::string& name, int size, int depth) {
        bool declaration = dwarf_.own(die, AT_declaration);
        auto* type = new StructureDataType(CategoryPath::ROOT(), name.empty() ? anonymous("struct", die) : name, 0, dtm_);
        // Even comparing `type` reads its virtual table: add() may have deleted it.
        DataType* const made = type;
        DataType* kept = cache_[die] = add(made);  // before the members: they may point back
        if (kept != made) {
            // A declaration seen first is completed by the definition.
            type = dynamic_cast<StructureDataType*>(kept);
            if (declaration || !type || !type->isNotYetDefined()) return kept;
        }
        if (declaration) return kept;
        for (size_t child : dwarf_.dies[die].children) {
            if (dwarf_.dies[child].tag != TAG_member || !dwarf_.find(child, AT_data_member_location) ||
                dwarf_.find(child, AT_bit_size))
                continue;
            DataType* member = referred(child, depth);
            uint64_t offset = dwarf_.number(child, AT_data_member_location);
            if (offset + member->getLength() > static_cast<uint64_t>(size)) continue;
            type->insertAtOffset(static_cast<int>(offset), member, member->getLength(),
                                 dwarf_.string(child, AT_name), "");
        }
        type->setLength(size);
        return kept;
    }

    std::string anonymous(const char* kind, size_t die) { return std::string("anon_") + kind + "_" + std::to_string(die); }

    DataType* base(int size, uint64_t encoding) {
        // log2 of the size selects the name; other sizes have no built-in type.
        int width = size == 1 ? 0 : size == 2 ? 1 : size == 4 ? 2 : size == 8 ? 3 : -1;
        if (width >= 0) {
            static const char* const SIGNED[] = {"sbyte", "short", "int", "long"};
            static const char* const UNSIGNED[] = {"byte", "ushort", "uint", "ulong"};
            static const char* const FLOATING[] = {"", "", "float", "double"};
            std::string name;
            switch (encoding) {
                case 0x02: name = "bool"; break;                 // DW_ATE_boolean
                case 0x04: name = FLOATING[width]; break;        // DW_ATE_float
                case 0x05: name = SIGNED[width]; break;          // DW_ATE_signed
                case 0x06: name = "char"; break;                 // DW_ATE_signed_char
                case 0x07: name = UNSIGNED[width]; break;        // DW_ATE_unsigned
                case 0x08: name = "uchar"; break;                // DW_ATE_unsigned_char
                case 0x10: name = size == 1 ? "char" : ""; break; // DW_ATE_UTF
                default: break;
            }
            DataType* type = name.empty() ? nullptr : named(name);
            if (type && type->getLength() == size) return type;
            return named("undefined" + std::to_string(size));
        }
        return size > 0 ? add(new ArrayDataType(named("undefined1"), size, 1, dtm_)) : named("void");
    }
};

} // anonymous namespace

DWARFAnalyzer::DWARFAnalyzer()
    : AbstractAnalyzer("DWARF", "Extracts DWARF debug info: functions, types, parameters, calling conventions.",
                       AnalyzerType::BYTE_ANALYZER) {
setDefaultEnablement(true); setPriority(AnalysisPriority::FORMAT_ANALYSIS.after()); setSupportsOneTimeAnalysis(true);
}
bool DWARFAnalyzer::canAnalyze(Program* program) const { return program != nullptr; }
bool DWARFAnalyzer::getDefaultEnablement(Program* program) const { return program != nullptr; }
void DWARFAnalyzer::registerOptions(Options&, Program*) {}
void DWARFAnalyzer::optionsChanged(Options&, Program*) {}

// The bytes of a debug section: kept aside by the ELF loader, or a memory block
// in formats that map them.
static std::vector<uint8_t> debugSection(Program* program, const std::string& name) {
    if (auto* db = dynamic_cast<ProgramDB*>(program)) {
        const std::vector<uint8_t>& kept = db->getDebugSection("." + name);
        if (!kept.empty()) return kept;
    }
    for (MemoryBlock* block : program->getMemory()->getBlocks()) {
        if (block->getName() != "." + name && block->getName() != "__" + name) continue;
        std::vector<uint8_t> bytes(static_cast<size_t>(block->getSize()));
        int got = block->getBytes(block->getStart(), bytes.data(), static_cast<int>(bytes.size()));
        bytes.resize(std::max(got, 0));
        return bytes;
    }
    return {};
}

bool DWARFAnalyzer::added(Program* program, const AddressSetView& set,
                           TaskMonitor* monitor, MessageLog& log) {
    if (!program || !monitor) return false;
    Memory* memory = program->getMemory();
    FunctionManager* funcMgr = program->getFunctionManager();
    SymbolTable* symTable = program->getSymbolTable();
    auto* dtm = dynamic_cast<DataTypeManagerImpl*>(program->getDataTypeManager());
    auto* space = const_cast<AddressSpace*>(program->getAddressFactory()->getDefaultAddressSpace());
    if (!memory || !funcMgr || !symTable || !dtm || !space) return true;

    monitor->setMessage("Parsing DWARF debug info...");
    Dwarf dwarf;
    dwarf.info = debugSection(program, "debug_info");
    if (dwarf.info.empty()) return true;
    dwarf.abbrev = debugSection(program, "debug_abbrev");
    dwarf.str = debugSection(program, "debug_str");
    dwarf.lineStr = debugSection(program, "debug_line_str");
    dwarf.strOffsets = debugSection(program, "debug_str_offsets");
    dwarf.addr = debugSection(program, "debug_addr");
    dwarf.read(monitor, log);

    Types types(dwarf, dtm);
    int functions = 0;
    for (size_t die = 0; die < dwarf.dies.size() && !monitor->isCancelled(); ++die) {
        // The definition carries the address itself; a declaration or an abstract instance has none.
        if (dwarf.dies[die].tag != TAG_subprogram || !dwarf.own(die, AT_low_pc)) continue;
        uint64_t low = 0, high = 0;
        if (!dwarf.address(die, AT_low_pc, low) || low == 0) continue;
        if (!dwarf.address(die, AT_high_pc, high)) high = low + dwarf.number(die, AT_high_pc);
        Address entry(space, static_cast<int64_t>(low));
        MemoryBlock* block = memory->getBlock(entry);
        if (!block || !block->isExecute() || high <= low) continue;

        std::string name = dwarf.string(die, AT_linkage_name);
        if (name.empty()) name = dwarf.string(die, AT_MIPS_linkage_name);
        if (name.empty()) name = dwarf.string(die, AT_name);
        name = name.empty() ? "dwarf_func_" + std::to_string(low) : sanitize(name);
        symTable->createLabel(entry, "dwarf." + name, SourceType::ANALYSIS);
        Function* function = funcMgr->getFunctionAt(entry);
        if (!function) {
            try {
                function = funcMgr->createFunction(
                    name, entry, AddressSet(entry, Address(space, static_cast<int64_t>(high - 1))), SourceType::IMPORTED);
            } catch (const std::exception& e) {
                log.append("DWARF", "FunctionManager refused " + name + ": " + e.what());
            }
        }
        if (!function) continue;

        // The parameters of the concrete instance, or those of what it completes.
        size_t owner = die;
        auto parameters = [&dwarf](size_t of) {
            std::vector<size_t> found;
            for (size_t child : dwarf.dies[of].children)
                if (dwarf.dies[child].tag == TAG_formal_parameter) found.push_back(child);
            return found;
        };
        std::vector<size_t> list = parameters(owner);
        for (int depth = 0; list.empty() && depth < 8; ++depth) {
            size_t origin = Dwarf::NO_DIE;
            for (uint32_t link : {AT_abstract_origin, AT_specification})
                if (origin == Dwarf::NO_DIE && dwarf.own(owner, link)) origin = dwarf.reference(owner, link);
            if (origin == Dwarf::NO_DIE) break;
            owner = origin;
            list = parameters(owner);
        }

        // DW_TAG_unspecified_parameters on the subprogram (or what it completes): the
        // function is variadic. The decompiler needs the signature's varargs flag to
        // treat the extra input registers as variadic parameters and keep what the
        // va_list save area holds.
        auto variadicSubprogram = [&](size_t start) {
            size_t at = start;
            for (int depth = 0; depth < 8; ++depth) {
                for (size_t child : dwarf.dies[at].children)
                    if (dwarf.dies[child].tag == TAG_unspecified_parameters) return true;
                size_t origin = Dwarf::NO_DIE;
                for (uint32_t link : {AT_abstract_origin, AT_specification})
                    if (origin == Dwarf::NO_DIE && dwarf.own(at, link)) origin = dwarf.reference(at, link);
                if (origin == Dwarf::NO_DIE) break;
                at = origin;
            }
            return false;
        };
        const bool variadic = variadicSubprogram(die);

        function->setReturnType(types.get(dwarf.reference(die, AT_type)), SignatureSource::DWARF);
        function->clearParameters(SignatureSource::DWARF);
        bool takesThis = false;
        for (size_t i = 0; i < list.size(); ++i) {
            // DWARF marks the implicit object parameter as artificial, names it "this", ties it
            // to the function with DW_AT_object_pointer, or leaves it anonymous with a type that
            // is a pointer to the structure DIE that encloses the function
            // (Ghidra's DWARFUtil.isThisParam).
            const std::string name = dwarf.string(list[i], AT_name);
            bool isThis = i == 0 &&
                (dwarf.find(list[i], AT_artificial) || name == "this" ||
                 dwarf.reference(die, AT_object_pointer) == list[i]);
            if (i == 0 && !isThis && name.empty()) {
                const size_t parent = dwarf.dies[list[i]].parent;
                const size_t classDie = parent == Dwarf::NO_DIE ? Dwarf::NO_DIE : dwarf.dies[parent].parent;
                if (classDie != Dwarf::NO_DIE &&
                    (dwarf.dies[classDie].tag == TAG_structure || dwarf.dies[classDie].tag == TAG_class ||
                     dwarf.dies[classDie].tag == TAG_union)) {
                    const size_t type = dwarf.reference(list[i], AT_type);
                    isThis = type != Dwarf::NO_DIE && dwarf.dies[type].tag == TAG_pointer &&
                             dwarf.reference(type, AT_type) == classDie;
                }
            }
            if (isThis) takesThis = true;
            std::string parameter = isThis ? "this" : name;
            if (parameter.empty()) parameter = "param_" + std::to_string(i + 1);
            function->addParameter(new ParameterImpl(parameter, static_cast<int>(i),
                                                     types.get(dwarf.reference(list[i], AT_type)), VariableStorage(),
                                                     program, SourceType::IMPORTED), SignatureSource::DWARF);
        }
        // ThisCallingConventionDWARFFunctionFixup: a function with a `this` parameter is a member.
        if (takesThis && !function->getCallingConvention()) {
            if (PrototypeModel* member = funcMgr->getCallingConvention("__thiscall"))
                function->setCallingConvention(member);
        }
        if (dwarf.find(die, AT_noreturn)) function->setHasNoReturn(true, SignatureSource::DWARF);
        if (variadic) {
            auto* signature = new FunctionSignatureImpl(function->getName());
            signature->setReturnType(function->getReturnType());
            int ordinal = 0;
            for (Variable* param : function->getParameters())
                signature->addArgument(new ParameterDefinitionImpl(param->getName(), param->getDataType(), "", ordinal++));
            signature->setHasVarArgs(true);
            function->setSignature(signature, SignatureSource::DWARF);
        }
        ++functions;
    }

    Msg::info(getName(), "applied " + std::to_string(functions) + " function signatures from " +
              std::to_string(dwarf.dies.size()) + " debugging entries");
    return true;
}

} // namespace ghidra
