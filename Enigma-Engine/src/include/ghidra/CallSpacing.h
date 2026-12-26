#pragma once

#include <cctype>
#include <string>

namespace ghidra {

/// Remove the space PrintC emits between a callee and its argument list: "f (x)" -> "f(x)".
/// String and character literals and comments are copied unchanged. The space comes from
/// PrintC::function_call (spacing 1; Ghidra has 0) and PrintC::emitPrototype...; when these
/// have Ghidra's values this function has nothing left to do and can be deleted.
inline std::string removeCallSpace(const std::string& text) {
    static const char* const keywords[] = {"if", "while", "for", "switch", "return", "sizeof", "case", "do", "else"};
    std::string out;
    out.reserve(text.size());
    for (size_t i = 0; i < text.size();) {
        size_t end = i + 1;
        if (text[i] == '"' || text[i] == '\'') {
            while (end < text.size() && text[end] != text[i]) end += text[end] == '\\' ? 2 : 1;
            ++end;
        } else if (text.compare(i, 2, "/*") == 0) {
            end = text.find("*/", i + 2);
            end = end == std::string::npos ? text.size() : end + 2;
        } else if (text.compare(i, 2, " (") == 0 && !out.empty() &&
                   (std::isalnum(static_cast<unsigned char>(out.back())) || out.back() == '_' || out.back() == ')')) {
            size_t start = out.size();
            while (start > 0 && (std::isalnum(static_cast<unsigned char>(out[start - 1])) || out[start - 1] == '_'))
                --start;
            bool keyword = false;
            for (const char* word : keywords) keyword = keyword || out.compare(start, std::string::npos, word) == 0;
            if (!keyword) {
                ++i;
                continue;
            }
        }
        out.append(text, i, end - i);
        i = end;
    }
    return out;
}

} // namespace ghidra
