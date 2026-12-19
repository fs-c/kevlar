#pragma once
// Writes JSON text. Objects and arrays are built from members whose values are JSON already.
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

namespace Json {

// The length of the valid UTF-8 sequence at text[i], or 0 if there is none.
inline size_t Utf8Length(std::string_view text, size_t i) {
    unsigned char c = text[i];
    size_t length = c >= 0xF0 && c <= 0xF4 ? 4 : c >= 0xE0 ? 3 : c >= 0xC2 && c <= 0xDF ? 2 : 0;
    if (c >= 0xF5 || !length || i + length > text.size()) return 0;
    for (size_t k = 1; k < length; k++)
        if (((unsigned char)text[i + k] & 0xC0) != 0x80) return 0;
    unsigned char next = text[i + 1];
    if ((c == 0xE0 && next < 0xA0) || (c == 0xED && next >= 0xA0) || (c == 0xF0 && next < 0x90) || (c == 0xF4 && next >= 0x90))
        return 0; // overlong, surrogate or beyond U+10FFFF
    return length;
}

// A JSON string. Bytes that are not valid UTF-8 become the Latin-1 character of the same value.
inline std::string String(std::string_view text) {
    std::string out = "\"";
    for (size_t i = 0; i < text.size();) {
        unsigned char c = text[i];
        if (c >= 0x80) {
            if (size_t length = Utf8Length(text, i)) {
                out.append(text.substr(i, length));
                i += length;
                continue;
            }
        }
        i++;
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20 || c >= 0x7F) {
                char escaped[8];
                snprintf(escaped, sizeof(escaped), "\\u%04x", c);
                out += escaped;
            } else {
                out += (char)c;
            }
        }
    }
    return out + "\"";
}

inline std::string Hex(uint64_t value) {
    char text[24];
    snprintf(text, sizeof(text), "\"0x%llx\"", (unsigned long long)value);
    return text;
}

inline std::string Number(int64_t value) { return std::to_string(value); }
inline std::string Number(uint64_t value) { return std::to_string(value); }
inline std::string Number(int value) { return std::to_string(value); }
inline std::string Number(double value) {
    char text[32];
    snprintf(text, sizeof(text), "%.6g", value);
    return text;
}
inline std::string Bool(bool value) { return value ? "true" : "false"; }

class Object {
public:
    Object& Add(std::string_view key, const std::string& json) {
        if (!Text.empty()) Text += ',';
        Text += String(key);
        Text += ':';
        Text += json;
        return *this;
    }
    bool Empty() const { return Text.empty(); }
    std::string Str() const { return "{" + Text + "}"; }

private:
    std::string Text;
};

inline std::string Array(const std::vector<std::string>& items) {
    std::string out = "[";
    for (size_t i = 0; i < items.size(); i++) {
        if (i) out += ',';
        out += items[i];
    }
    return out + "]";
}

}
