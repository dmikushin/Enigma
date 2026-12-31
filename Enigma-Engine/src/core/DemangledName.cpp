#include <ghidra/DemangledName.h>
#include <ghidra/Function.h>
#include <ghidra/Namespace.h>

#include <cctype>
#include <cstdlib>
#include <cxxabi.h>
#include <utility>

namespace ghidra {

namespace {

bool startsWith(const std::string& s, const std::string& prefix, size_t at = 0) {
    return s.compare(at, prefix.size(), prefix) == 0;
}

bool isWord(char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; }

void replaceAll(std::string& s, const std::string& from, const std::string& to) {
    for (size_t at = 0; (at = s.find(from, at)) != std::string::npos; at += to.size()) s.replace(at, from.size(), to);
}

// The end of the operator name that starts at `at` ("operator<<", "operator()",
// "operator new[]", "operator bool"), or `at` if none starts there.
size_t operatorEnd(const std::string& s, size_t at) {
    static const std::string word = "operator";
    if (!startsWith(s, word, at) || (at && isWord(s[at - 1]))) return at;
    size_t i = at + word.size();
    if (i < s.size() && isWord(s[i])) return at;
    static const char* const symbols[] = {"()", "[]", "->*", "->", "<<=", ">>=", "<=>", "<<", ">>", "<=", ">=", "==",
        "!=", "&&", "||", "++", "--", "+=", "-=", "*=", "/=", "%=", "^=", "&=", "|=", "+", "-", "*", "/", "%", "^",
        "&", "|", "~", "!", "=", "<", ">", ",", " new[]", " new", " delete[]", " delete", " co_await"};
    for (const char* symbol : symbols)
        if (startsWith(s, symbol, i)) return i + std::char_traits<char>::length(symbol);
    // A conversion: the type goes up to the parameter list.
    int depth = 0;
    for (; i < s.size(); ++i) {
        if (s[i] == '<') ++depth;
        else if (s[i] == '>') --depth;
        else if (s[i] == '(' && depth == 0) break;
    }
    return i;
}

// Calls f(index) for each character outside of all brackets; f returns false to stop.
// Operator names are passed over whole.
template <class F> void topLevel(const std::string& s, F f) {
    int depth = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        if (depth == 0) {
            const size_t end = operatorEnd(s, i);
            if (end != i) {
                if (!f(i)) return;
                i = end - 1;
                continue;
            }
        }
        const char c = s[i];
        if (c == '>' && i && s[i - 1] == '-') continue;
        if (c == ')' || c == '>' || c == ']' || c == '}') --depth;
        if (depth == 0 && !f(i)) return;
        if (c == '(' || c == '<' || c == '[' || c == '{') ++depth;
    }
}

// basic_string<char, ...> and its like have names of their own in std.
void useStandardTypedefs(std::string& s) {
    static const std::string basic = "basic_";
    for (size_t at = 0; (at = s.find(basic, at)) != std::string::npos;) {
        const size_t open = s.find('<', at);
        if ((at && isWord(s[at - 1])) || open == std::string::npos) { ++at; continue; }
        const std::string name = s.substr(at + basic.size(), open - at - basic.size());
        const bool wide = startsWith(s, "wchar_t, std::char_traits<wchar_t>", open + 1);
        const bool narrow = startsWith(s, "char, std::char_traits<char>", open + 1);
        static const char* const names[] = {"string", "ios", "streambuf", "istream", "ostream", "iostream", "stringbuf",
            "istringstream", "ostringstream", "stringstream", "filebuf", "ifstream", "ofstream", "fstream"};
        bool known = false;
        for (const char* n : names) known = known || name == n;
        if (!known || (!wide && !narrow)) { ++at; continue; }
        int depth = 0;
        size_t end = open;
        do {
            depth += s[end] == '<' ? 1 : s[end] == '>' ? -1 : 0;
        } while (++end < s.size() && depth);
        const std::string arguments = s.substr(open, end - open), type = wide ? "wchar_t" : "char";
        const std::string traits = "<" + type + ", std::char_traits<" + type + ">";
        const bool allocates = name.find("string") != std::string::npos;
        if (arguments != traits + (allocates ? ", std::allocator<" + type + "> >" : " >")) { ++at; continue; }
        s.replace(at, end - at, (wide ? "w" : "") + name);
    }
}

// Without the spaces a type does not need; an underscore for those it does.
std::string withoutSpaces(const std::string& s) {
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] != ' ') { out += s[i]; continue; }
        const char before = i ? s[i - 1] : ' ', after = i + 1 < s.size() ? s[i + 1] : ' ';
        if (isWord(before) && (isWord(after) || after == '{')) out += '_';
    }
    return out;
}

} // namespace

std::vector<std::string> demangledPath(const std::string& mangled) {
    if (!startsWith(mangled, "_Z")) return {};
    int status = 0;
    char* raw = abi::__cxa_demangle(mangled.substr(0, mangled.find('.')).c_str(), nullptr, nullptr, &status);
    if (status != 0 || !raw) return {};
    std::string text = raw;
    std::free(raw);

    std::string special;
    static const std::pair<const char*, const char*> prefixes[] = {
        {"guard variable for ", ""}, {"non-virtual thunk to ", ""}, {"virtual thunk to ", ""},
        {"covariant return thunk to ", ""}, {"transaction clone for ", ""}, {"vtable for ", "vtable"},
        {"typeinfo for ", "typeinfo"}, {"typeinfo name for ", "typeinfo-name"}, {"VTT for ", "VTT"}};
    for (const auto& prefix : prefixes)
        if (startsWith(text, prefix.first)) {
            text.erase(0, std::char_traits<char>::length(prefix.first));
            special = prefix.second;
        }
    useStandardTypedefs(text);
    replaceAll(text, "unsigned __int128", "unsigned__int128"); // Ghidra's spelling

    // The parameter list is the last group in parentheses that ends the text but for
    // qualifiers; the name begins after the last space outside of brackets before it.
    size_t parameters = std::string::npos, begin = 0;
    topLevel(text, [&](size_t i) {
        if (startsWith(text, "::", i)) parameters = std::string::npos;
        if (text[i] == '(' && !startsWith(text, "(anonymous namespace)", i) && parameters == std::string::npos) parameters = i;
        return true;
    });
    if (special.empty() && parameters != std::string::npos) text.erase(parameters);
    replaceAll(text, ") const::", ")::");
    topLevel(text, [&](size_t i) {
        if (text[i] == ' ' && !(i && text[i - 1] == '<')) {
            // "operator<< <X>": the arguments belong to the operator
            if (i + 1 < text.size() && text[i + 1] == '<') return false;
            begin = i + 1;
        }
        return true;
    });
    if (special.empty()) text.erase(0, begin);

    std::vector<std::string> path;
    size_t start = 0;
    const auto add = [&](size_t end) {
        std::string part = text.substr(start, end - start);
        if (operatorEnd(part, 0)) {
            const size_t stop = operatorEnd(part, 0);
            std::string name = part.substr(0, stop);
            for (const char* word : {" new", " delete"})
                if (startsWith(name, word, 8)) name[8] = '.';
            path.push_back(name[8] == ' ' ? "operator.cast.to." + withoutSpaces(name.substr(9)) : name);
        } else {
            path.push_back(withoutSpaces(part));
        }
    };
    topLevel(text, [&](size_t i) {
        if (i >= start && startsWith(text, "::", i)) {
            add(i);
            start = i + 2;
        }
        return true;
    });
    add(text.size());
    // A constructor or destructor follows the typedef its class got.
    if (path.size() > 1) {
        std::string& name = path.back();
        const std::string& parent = path[path.size() - 2];
        const size_t at = name[0] == '~' ? 1 : 0;
        const std::string plain = parent[0] == 'w' ? parent.substr(1) : parent;
        const std::string full = "basic_" + plain;
        if (startsWith(name, full, at) && (name.size() == at + full.size() || name[at + full.size()] == '<'))
            name.replace(at, full.size(), parent);
    }
    if (!special.empty()) path.push_back(special);
    for (const std::string& part : path)
        if (part.empty()) return {};
    return path;
}

std::vector<std::string> functionPath(const Function& function) {
    if (function.isExternal() || function.isThunk()) return {};
    if (!function.getMangledName().empty()) return demangledPath(function.getMangledName());
    const Namespace* parent = function.getParentNamespace();
    if (!parent) return {};
    std::vector<std::string> names;
    for (const Namespace* space = parent; space && !space->isGlobal(); space = space->getParent())
        names.insert(names.begin(), space->getName());
    names.push_back(function.getName());
    return names;
}

std::string printableName(const std::string& name) {
    static const std::string inTemplate = "_*:()[],&~", inOperator = "_*()[]&+-|=!/%^~";
    std::string out = name;
    const bool isOperator = startsWith(name, "operator");
    int depth = 0;
    for (size_t i = 0; i < name.size(); ++i) {
        const char c = name[i];
        const auto u = static_cast<unsigned char>(c);
        if (std::isalpha(u) || u >= 128) continue;
        if (c == '<') { ++depth; continue; }
        if (c == '>') { depth = depth > 0 ? depth - 1 : 0; continue; }
        if (std::isdigit(u) && (i > 0 || depth > 0)) continue;
        if (c == '_' || (c == '~' && i == 0)) continue;
        if (depth > 0 && inTemplate.find(c) != std::string::npos) continue;
        if (isOperator && i >= 8 && i <= 10 && inOperator.find(c) != std::string::npos) continue;
        out[i] = '_';
    }
    return out;
}

} // namespace ghidra
