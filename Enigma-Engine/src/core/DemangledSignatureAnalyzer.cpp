#include <ghidra/DemangledSignatureAnalyzer.h>
#include <ghidra/AddressSet.h>
#include <ghidra/CharDataType.h>
#include <ghidra/Composite.h>
#include <ghidra/DemangledName.h>
#include <ghidra/Enum.h>
#include <ghidra/DataTypeManagerImpl.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionDefinitionDataType.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/FunctionSignatureImpl.h>
#include <ghidra/Msg.h>
#include <ghidra/ParameterImpl.h>
#include <ghidra/PointerDataType.h>
#include <ghidra/Program.h>
#include <ghidra/SignatureSource.h>
#include <ghidra/StructureDataType.h>
#include <ghidra/TaskMonitor.h>
#include <ghidra/TypeDef.h>
#include <ghidra/UnsignedCharDataType.h>

#include <cctype>
#include <cstdlib>
#include <cxxabi.h>
#include <map>
#include <string>
#include <vector>

namespace ghidra {

namespace {

std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(' '), b = s.find_last_not_of(' ');
    return a == std::string::npos ? "" : s.substr(a, b - a + 1);
}

// Splits at `separator` outside of all brackets.
std::vector<std::string> split(const std::string& s, const std::string& separator) {
    std::vector<std::string> parts;
    int depth = 0;
    size_t begin = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '<' || s[i] == '(' || s[i] == '[' || s[i] == '{') ++depth;
        else if (s[i] == '>' || s[i] == ')' || s[i] == ']' || s[i] == '}') --depth;
        else if (depth == 0 && s.compare(i, separator.size(), separator) == 0) {
            parts.push_back(s.substr(begin, i - begin));
            i += separator.size() - 1;
            begin = i + 1;
        }
    }
    parts.push_back(s.substr(begin));
    return parts;
}

// Whether `token` appears outside every bracketed group. A function pointer or a pointer to a
// member inside a template argument, as in std::pair<string, void (*)(bool)>, is part of a class
// type and not the shape of the parameter itself.
bool containsAtTopLevel(const std::string& s, const char* token) {
    const size_t n = std::char_traits<char>::length(token);
    int depth = 0;
    for (size_t i = 0; i + n <= s.size(); ++i) {
        if (depth == 0 && s.compare(i, n, token) == 0) return true;
        if (s[i] == '<' || s[i] == '(' || s[i] == '[' || s[i] == '{') ++depth;
        else if ((s[i] == '>' || s[i] == ')' || s[i] == ']' || s[i] == '}') && depth > 0) --depth;
    }
    return false;
}

// A pointer-to-member-function parameter such as "void (A::*)(int)" has its "::*" inside the
// parameter's own top-level parentheses, at bracket depth 1, not at depth 0. Rewrite it to the
// equivalent free-function-pointer spelling so the anonymous function type is named as Ghidra
// names it ("_func_void *"). A pointer to member data ("int A::*") has no such parentheses.
bool memberFunctionPointerText(const std::string& s, std::string& rewritten) {
    int angle = 0, paren = 0, bracket = 0, brace = 0;
    size_t groupOpen = std::string::npos;
    for (size_t i = 0; i < s.size(); ++i) {
        if (angle == 0 && bracket == 0 && brace == 0 && paren == 1 &&
            i + 3 <= s.size() && s.compare(i, 3, "::*") == 0) {
            size_t close = i + 3;
            int depth = 1;
            while (close < s.size() && depth > 0) {
                if (s[close] == '(') ++depth;
                else if (s[close] == ')') --depth;
                ++close;
            }
            if (depth != 0 || close > s.size()) return false;
            const size_t argsOpen = s.find('(', close);
            const size_t argsClose = s.rfind(')');
            if (argsOpen == std::string::npos || argsClose == std::string::npos || argsClose < argsOpen)
                return false;
            const std::string returned = trim(s.substr(0, groupOpen));
            const std::string args = s.substr(argsOpen + 1, argsClose - argsOpen - 1);
            rewritten = returned + " (*)(" + args + ")";
            return true;
        }
        const char c = s[i];
        if (c == '<') ++angle;
        else if (c == '>' && angle > 0) --angle;
        else if (c == '[') ++bracket;
        else if (c == ']' && bracket > 0) --bracket;
        else if (c == '{') ++brace;
        else if (c == '}' && brace > 0) --brace;
        else if (c == '(') {
            if (paren == 0 && angle == 0 && bracket == 0 && brace == 0) groupOpen = i;
            ++paren;
        } else if (c == ')' && paren > 0) --paren;
    }
    return false;
}

// The last component of a qualified name without template arguments.
std::string baseName(const std::string& qualified) {
    std::string name = split(qualified, "::").back();
    size_t arguments = name.find('<');
    if (arguments != std::string::npos && arguments > 0) {
        // The library's own typedefs: basic_string<char, ...> is string.
        bool ofChar = name.compare(arguments, 5, "<char") == 0;
        name.resize(arguments);
        if (ofChar && name.compare(0, 6, "basic_") == 0) name.erase(0, 6);
    }
    return trim(name);
}

class Types {
public:
    explicit Types(DataTypeManagerImpl* dtm) : dtm_(dtm) {}

    DataType* pointer(DataType* to) { return keep(new PointerDataType(to, 8, dtm_)); }

    DataType* structure(const std::string& demangled, const std::vector<std::string>& namespaces = {}) {
        const std::string name = printableName(demangled);
        // Ghidra's DemangledDataType puts a type it creates in /Demangler/<namespace path>.
        CategoryPath scope("/Demangler");
        for (const std::string& ns : namespaces) scope = scope.extend(printableName(trim(ns)));
        if (!namespaces.empty()) {
            if (DataType* known = dtm_->getDataType(scope, name))
                if (usable(known)) return known;
        }
        DataType* known = dtm_->getDataType(CategoryPath::ROOT(), name);
        if (namespaces.empty()) {
            if (!known) return keep(new StructureDataType(CategoryPath::ROOT(), name, 0, dtm_));
            if (usable(known)) return known;
            // The class std::string is not the built-in type "string".
            return keep(new StructureDataType(CategoryPath("/Demangler"), name, 0, dtm_));
        }
        if (known && usable(known)) return known;
        return keep(new StructureDataType(scope, name, 0, dtm_));
    }

    // Ghidra's DataTypeNamingUtil.setMangledAnonymousFunctionName: _func_<return>_<params>,
    // with spaces replaced by '_' and '*' by "ptr"; the types are the demangled base names.
    std::string mangledTypeName(std::string text) {
        int indirections = 0;
        text = trim(text);
        for (bool stripped = true; stripped && !text.empty();) {
            stripped = false;
            for (const char* qualifier : {" const", " volatile", " restrict", " __restrict"}) {
                size_t n = std::char_traits<char>::length(qualifier);
                if (text.size() > n && text.compare(text.size() - n, n, qualifier) == 0) {
                    text = trim(text.substr(0, text.size() - n));
                    stripped = true;
                }
            }
            if (text.size() > 1 && text.compare(text.size() - 2, 2, "&&") == 0) {
                text = trim(text.substr(0, text.size() - 2));
                ++indirections;
                stripped = true;
            } else if (!text.empty() && (text.back() == '*' || text.back() == '&')) {
                text = trim(text.substr(0, text.size() - 1));
                ++indirections;
                stripped = true;
            }
        }
        std::string name;
        if (DataType* type = builtin(text)) name = type->getName();
        else name = baseName(text);
        for (int i = 0; i < indirections; ++i) name += " *";
        std::string mangled;
        for (char c : name) {
            if (c == ' ') mangled += '_';
            else if (c == '*') mangled += "ptr";
            else mangled += c;
        }
        return mangled;
    }

    std::string anonymousFunctionName(const std::string& text) {
        size_t open = text.find("(*");
        if (open == std::string::npos) open = text.find("(&");
        if (open == std::string::npos) return "code";
        const std::string returned = trim(text.substr(0, open));
        const size_t close = text.find(')', open);
        const size_t argsOpen = close == std::string::npos ? std::string::npos : text.find('(', close + 1);
        const size_t argsClose = text.rfind(')');
        std::string args;
        if (argsOpen != std::string::npos && argsClose != std::string::npos && argsClose > argsOpen)
            args = text.substr(argsOpen + 1, argsClose - argsOpen - 1);
        std::string name = "_func_" + mangledTypeName(returned);
        for (const std::string& part : split(args, ",")) {
            const std::string p = trim(part);
            if (p.empty() || p == "void") continue;
            name += "_" + mangledTypeName(p);
        }
        return name;
    }

    DataType* parse(std::string text) {
        // "R (*)(A)" and "R (&)[4]": all that matters is that it is a pointer.
        if (containsAtTopLevel(text, "(*") || containsAtTopLevel(text, "(&")) {
            const std::string name = anonymousFunctionName(text);
            return pointer(keep(new FunctionDefinitionDataType(
                CategoryPath("/Demangler/!_anon_funcs_"), name, nullptr, dtm_)));
        }
        std::string memberFunction;
        if (memberFunctionPointerText(text, memberFunction)) {
            const std::string name = anonymousFunctionName(memberFunction);
            return pointer(keep(new FunctionDefinitionDataType(
                CategoryPath("/Demangler/!_anon_funcs_"), name, nullptr, dtm_)));
        }
        if (containsAtTopLevel(text, "::*"))
            return pointer(keep(new FunctionDefinitionDataType("code", dtm_)));
        int indirections = 0;
        text = trim(text);
        for (bool stripped = true; stripped && !text.empty();) {
            stripped = false;
            for (const char* qualifier : {" const", " volatile", " restrict", " __restrict"}) {
                size_t n = std::char_traits<char>::length(qualifier);
                if (text.size() > n && text.compare(text.size() - n, n, qualifier) == 0) {
                    text = trim(text.substr(0, text.size() - n));
                    stripped = true;
                }
            }
            if (text.size() > 1 && text.compare(text.size() - 2, 2, "&&") == 0) {
                text = trim(text.substr(0, text.size() - 2));
                ++indirections;
                stripped = true;
            } else if (!text.empty() && (text.back() == '*' || text.back() == '&')) {
                text = trim(text.substr(0, text.size() - 1));
                ++indirections;
                stripped = true;
            }
        }
        if (text.empty()) return nullptr;
        DataType* type = builtin(text);
        if (!type) {
            std::string name = baseName(text);
            if (name.empty()) return nullptr;
            // A class or enumeration passed by value had an unknown size, so the
            // registers of the parameters were unknown: Ghidra's decompiler ignores
            // such a signature and infers the call. An enumeration the program already
            // declares by name (debug information puts it at the root) is an integer
            // of its declared size, passed in one register; take it. A class still is
            // not taken here: its ABI class depends on more than a size.
            if (!indirections) {
                DataType* known = dtm_->getDataType(CategoryPath::ROOT(), name);
                if (known && dynamic_cast<Enum*>(known) && known->getLength() > 0) return known;
                return nullptr;
            }
            const std::vector<std::string> parts = split(text, "::");
            const std::vector<std::string> namespaces = parts.size() > 1
                ? std::vector<std::string>(parts.begin(), parts.end() - 1) : std::vector<std::string>();
            type = structure(name, namespaces);
        }
        for (; indirections > 0; --indirections) type = pointer(type);
        return type;
    }

private:
    DataTypeManagerImpl* dtm_;

    static bool usable(DataType* known) {
        return dynamic_cast<Composite*>(known) || dynamic_cast<Enum*>(known) ||
               dynamic_cast<TypeDef*>(known);
    }

    DataType* keep(DataType* type) {
        DataType* kept = dtm_->addDataType(type);
        if (kept != type) delete type;
        return kept;
    }

    DataType* builtin(const std::string& name) {
        static const std::map<std::string, std::string> NAMES = {
            {"void", "void"}, {"bool", "bool"}, {"char", "char"}, {"signed char", "char"},
            {"unsigned char", "uchar"}, {"short", "short"}, {"unsigned short", "ushort"},
            {"int", "int"}, {"unsigned int", "uint"}, {"long", "long"}, {"unsigned long", "ulong"},
            {"long long", "longlong"}, {"unsigned long long", "ulonglong"},
            {"float", "float"}, {"double", "double"}, {"long double", "longdouble"},
            {"wchar_t", "wchar_t"}};
        auto it = NAMES.find(name);
        if (it == NAMES.end()) return nullptr;
        if (DataType* type = dtm_->getDataType(CategoryPath::ROOT(), it->second)) return type;
        if (it->second == "char") return keep(new CharDataType(dtm_));
        if (it->second == "uchar") return keep(new UnsignedCharDataType(dtm_));
        return nullptr;
    }
};

} // namespace

DemangledSignatureAnalyzer::DemangledSignatureAnalyzer()
    : AbstractAnalyzer("Demangled Signatures",
                       "Applies the parameters stated by mangled C++ names.",
                       AnalyzerType::BYTE_ANALYZER) {
    setPriority(AnalysisPriority::FORMAT_ANALYSIS.after().after());  // debug information comes first
    setDefaultEnablement(true);
    setSupportsOneTimeAnalysis(true);
}

bool DemangledSignatureAnalyzer::canAnalyze(Program* program) const {
    return program != nullptr;
}

// "void std::vector<int>::insert<int>": the mangled name of a template function states what it
// returns. Empty if `name`, the text in front of the parameters, states nothing.
static std::string returnType(const std::string& name) {
    int depth = 0;
    size_t space = std::string::npos;
    for (size_t i = 0; i < name.size(); ++i) {
        if (depth == 0 && name.compare(i, 8, "operator") == 0) break;
        if (name[i] == '<' || name[i] == '(' || name[i] == '[') ++depth;
        else if (name[i] == '>' || name[i] == ')' || name[i] == ']') --depth;
        else if (name[i] == ' ' && depth == 0) space = i;
    }
    return space == std::string::npos ? "" : name.substr(0, space);
}

// Whether a demangled type is a non-trivial class passed by value (not a pointer, reference or
// builtin). The signature of a template function or of a class template's function-type argument
// states the return type; a non-template member's return type is not in the mangling.
static bool classByValue(const std::string& type) {
    std::string t = trim(type);
    for (bool stripped = true; stripped && !t.empty();) {
        stripped = false;
        for (const char* qualifier : {" const", " volatile", " restrict", " __restrict"}) {
            const size_t n = std::char_traits<char>::length(qualifier);
            if (t.size() > n && t.compare(t.size() - n, n, qualifier) == 0) {
                t = trim(t.substr(0, t.size() - n));
                stripped = true;
            }
        }
    }
    if (t.empty() || t.back() == '*' || t.back() == '&') return false;
    if (t.find("(*") != std::string::npos || t.find("(&") != std::string::npos ||
        t.find("::*") != std::string::npos || t.find('(') != std::string::npos)
        return false;
    int angleDepth = 0;
    for (char c : t) {
        if (c == '<') ++angleDepth;
        else if (c == '>' && --angleDepth < 0) return false;
    }
    if (angleDepth != 0) return false;  // a truncated template name is not a class type
    static const std::map<std::string, bool> builtins = {
        {"void", true}, {"bool", true}, {"char", true}, {"signed char", true}, {"unsigned char", true},
        {"short", true}, {"unsigned short", true}, {"int", true}, {"unsigned int", true},
        {"long", true}, {"unsigned long", true}, {"long long", true}, {"unsigned long long", true},
        {"float", true}, {"double", true}, {"long double", true}, {"wchar_t", true}};
    return builtins.find(t) == builtins.end();
}

// For a class template whose first template argument is a function type, e.g.
// std::_Function_handler<std::string(const std::string&), Functor>::_M_invoke, return the stated
// return type of that function type. A real function type has a top-level '(' after its return
// type, outside any nested <>; a type argument such as HashTable<Pair<... (LinkMode)1 ...>>
// contains only parenthesized constants inside its template arguments and is not a function type.
static std::string templateFunctionReturn(const std::string& classScope) {
    const size_t open = classScope.find('<');
    if (open == std::string::npos) return "";
    int depth = 0;
    size_t close = std::string::npos;
    for (size_t i = open; i < classScope.size(); ++i) {
        if (classScope[i] == '<') ++depth;
        else if (classScope[i] == '>' && --depth == 0) { close = i; break; }
    }
    if (close == std::string::npos) return "";
    const std::string inside = classScope.substr(open + 1, close - open - 1);
    const std::vector<std::string> args = split(inside, ",");
    if (args.empty()) return "";
    const std::string first = trim(args.front());
    int angle = 0;
    size_t paren = std::string::npos;
    for (size_t i = 0; i < first.size(); ++i) {
        if (first[i] == '<') ++angle;
        else if (first[i] == '>') { if (--angle < 0) return ""; }
        else if (first[i] == '(' && angle == 0) { paren = i; break; }
    }
    if (paren == std::string::npos) return "";
    const std::string returnTypeText = trim(first.substr(0, paren));
    if (returnTypeText.empty() || returnTypeText.find("::*") != std::string::npos) return "";
    return returnTypeText;
}

bool DemangledSignatureAnalyzer::apply(Program* program, Function* function, bool member, ByValue byValue) {
    auto* dtm = program ? dynamic_cast<DataTypeManagerImpl*>(program->getDataTypeManager()) : nullptr;
    if (!dtm || !function) return false;
    if (signatureSourceOutranks(function->getSignatureSource(), SignatureSource::IMPORT_HEURISTIC)) return false;
    std::string mangled = function->getMangledName().empty() ? function->getName() : function->getMangledName();
    if (mangled.compare(0, 2, "_Z") != 0) return false;
    mangled = mangled.substr(0, mangled.find('.'));  // .constprop.0, .part.0

    int status = 0;
    char* raw = abi::__cxa_demangle(mangled.c_str(), nullptr, nullptr, &status);
    if (status != 0 || !raw) return false;
    std::string text = raw;
    std::free(raw);

    // NAME(PARAMETERS) QUALIFIERS; data and special names have no parameter list.
    size_t close = text.rfind(')');
    if (close == std::string::npos) return false;
    size_t open = close;
    for (int depth = 0;; --open) {
        if (text[open] == ')') ++depth;
        if (text[open] == '(' && --depth == 0) break;
        if (open == 0) return false;
    }
    std::string list = text.substr(open + 1, close - open - 1);
    std::vector<std::string> scope = split(text.substr(0, open), "::");
    if (list.find("anonymous namespace") == 0) return false;

    Types types(dtm);
    std::vector<DataType*> parameters;
    bool variadic = false;
    if (!trim(list).empty()) {
        for (const std::string& part : split(list, ",")) {
            if (trim(part) == "...") {
                variadic = true;
                break;
            }
            DataType* type = types.parse(part);
            if (!type && byValue == ByValue::Stop) break;
            if (!type && byValue == ByValue::Register && part.find("__int128") == std::string::npos) type = types.parse("unsigned long");
            if (!type) return false;
            parameters.push_back(type);
        }
    }

    std::string owner = scope.size() > 1 ? baseName(scope[scope.size() - 2]) : "";
    size_t space = owner.rfind(' ');  // a template's return type precedes its name
    if (space != std::string::npos) owner.erase(0, space + 1);
    std::string name = baseName(scope.back());
    bool structor = !owner.empty() && (name == owner || name == "~" + owner);
    // The name alone does not tell a member from a static one or a namespace from a class.
    // These are Ghidra's guesses (DemangledFunction.isThisCall): operators that lack an
    // operand, and names that begin with that of their scope.
    bool guessed = false;
    const std::vector<std::string> path = demangledPath(mangled);
    if (path.size() > 1 && !(path.size() == 2 && path[0] == "std")) {
        const std::string& last = path.back();
        const std::string& within = path[path.size() - 2];
        const bool overloads = last.compare(0, 8, "operator") == 0 && last.compare(0, 12, "operator.new") != 0 &&
                               last.compare(0, 15, "operator.delete") != 0;
        guessed = overloads ? parameters.size() <= 1 : last[0] == '~' || last.compare(0, within.size(), within) == 0;
    }
    bool takesThis = !owner.empty() && (structor || member || guessed);

    std::string typePrefix = text.substr(0, open);
    for (const char* thunk : {"virtual thunk to ", "non-virtual thunk to ", "covariant return thunk to "}) {
        const std::string p(thunk);
        if (typePrefix.compare(0, p.size(), p) == 0) { typePrefix.erase(0, p.size()); break; }
    }
    std::string returnText = returnType(typePrefix);
    bool staticOrNonMember = false;
    if (!returnText.empty()) {
        // A function or function template whose stated return type is preceded by its qualified
        // name (`std::pair<...> std::_Rb_tree<...>::_M_insert_unique<...>`) is a member; only an
        // unqualified name is clearly a free (non-member) function's stated return type.
        const std::string rest = trim(typePrefix.substr(returnText.size()));
        staticOrNonMember = rest.find("::") == std::string::npos;
    } else if (scope.size() > 1) {
        // A member of a class template whose function-type argument states the return type, e.g.
        // std::_Function_handler<std::string(const std::string&), Functor>::_M_invoke, is the
        // static dispatch function.
        returnText = templateFunctionReturn(scope[scope.size() - 2]);
        staticOrNonMember = !returnText.empty();
    }
    function->setHiddenSretSignature(staticOrNonMember && classByValue(returnText));

    while (!function->getParameters().empty()) function->removeVariable(function->getParameters().front());
    // The class has the arguments of its template in its name, as in Ghidra.
    if (takesThis) {
        std::vector<std::string> namespaces;
        if (path.size() > 2)
            namespaces.assign(path.begin(), path.end() - 2);
        function->addParameter(new ParameterImpl(
            "this", types.pointer(types.structure(path.size() > 1 ? path[path.size() - 2] : owner, namespaces)),
            program));
    }
    for (size_t i = 0; i < parameters.size(); ++i)
        function->addParameter(new ParameterImpl("param_" + std::to_string(i + 1), parameters[i], program));
    if (name == "operator new" || name == "operator new[]")
        function->setReturnType(types.parse("void*"));
    else if (name == "operator delete" || name == "operator delete[]")
        function->setReturnType(types.parse("void"));
    else if (DataType* returned = types.parse(returnType(text.substr(0, open))))
        function->setReturnType(returned);
    auto* signature = new FunctionSignatureImpl(function->getName());
    signature->setHasVarArgs(variadic);
    function->setSignature(signature);
    function->setSignatureSource(SignatureSource::IMPORT_HEURISTIC);
    return true;
}

bool DemangledSignatureAnalyzer::added(Program* program, const AddressSetView& set,
                                       TaskMonitor* monitor, MessageLog& log) {
    FunctionManager* funcMgr = program ? program->getFunctionManager() : nullptr;
    if (!funcMgr) return false;
    int applied = 0;
    FunctionIterator it = funcMgr->getFunctions(set, true);
    PrototypeModel* member = funcMgr->getCallingConvention("__thiscall");
    while (it.hasNext() && !(monitor && monitor->isCancelled())) {
        Function* function = it.next();
        if (!apply(program, function, false)) continue;
        ++applied;
        if (!function->getParameters().empty() && function->getParameters()[0]->getName() == "this")
            function->setCallingConvention(member);
    }
    Msg::info(getName(), "applied " + std::to_string(applied) + " signatures");
    return true;
}

} // namespace ghidra
