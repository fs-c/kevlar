#pragma once
// Writes JSON text. Objects and arrays are built from members whose values are JSON already.
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

namespace Json {

// The length of the valid UTF-8 sequence at text[i], or 0 if there is none.
inline size_t Utf8Length(std::string_view Text, size_t I) {
    unsigned char C = Text[I];
    size_t Length = C >= 0xF0 && C <= 0xF4 ? 4 : C >= 0xE0 ? 3 : C >= 0xC2 && C <= 0xDF ? 2 : 0;
    if (C >= 0xF5 || !Length || I + Length > Text.size()) return 0;
    for (size_t K = 1; K < Length; K++)
        if (((unsigned char)Text[I + K] & 0xC0) != 0x80) return 0;
    unsigned char Next = Text[I + 1];
    if ((C == 0xE0 && Next < 0xA0) || (C == 0xED && Next >= 0xA0) || (C == 0xF0 && Next < 0x90) || (C == 0xF4 && Next >= 0x90))
        return 0; // overlong, surrogate or beyond U+10FFFF
    return Length;
}

// A JSON string. Bytes that are not valid UTF-8 become the Latin-1 character of the same value.
inline std::string String(std::string_view Text) {
    std::string Out = "\"";
    for (size_t I = 0; I < Text.size();) {
        unsigned char C = Text[I];
        if (C >= 0x80) {
            if (size_t Length = Utf8Length(Text, I)) {
                Out.append(Text.substr(I, Length));
                I += Length;
                continue;
            }
        }
        I++;
        switch (C) {
        case '"': Out += "\\\""; break;
        case '\\': Out += "\\\\"; break;
        case '\n': Out += "\\n"; break;
        case '\r': Out += "\\r"; break;
        case '\t': Out += "\\t"; break;
        default:
            if (C < 0x20 || C >= 0x7F) {
                char Escaped[8];
                snprintf(Escaped, sizeof(Escaped), "\\u%04x", C);
                Out += Escaped;
            } else {
                Out += (char)C;
            }
        }
    }
    return Out + "\"";
}

inline std::string Hex(uint64_t Value) {
    char Text[24];
    snprintf(Text, sizeof(Text), "\"0x%llx\"", (unsigned long long)Value);
    return Text;
}

inline std::string Number(int64_t Value) { return std::to_string(Value); }
inline std::string Number(uint64_t Value) { return std::to_string(Value); }
inline std::string Number(int Value) { return std::to_string(Value); }
inline std::string Number(double Value) {
    char Text[32];
    snprintf(Text, sizeof(Text), "%.6g", Value);
    return Text;
}
inline std::string Bool(bool Value) { return Value ? "true" : "false"; }

class Object {
public:
    Object& Add(std::string_view Key, const std::string& Json) {
        if (!Text_.empty()) Text_ += ',';
        Text_ += String(Key);
        Text_ += ':';
        Text_ += Json;
        return *this;
    }
    // The members of another one.
    Object& Append(const Object& Other) {
        if (!Text_.empty() && !Other.Text_.empty()) Text_ += ',';
        Text_ += Other.Text_;
        return *this;
    }
    bool Empty() const { return Text_.empty(); }
    std::string Str() const { return "{" + Text_ + "}"; }

private:
    std::string Text_;
};

inline std::string Array(const std::vector<std::string>& Items) {
    std::string Out = "[";
    for (size_t I = 0; I < Items.size(); I++) {
        if (I) Out += ',';
        Out += Items[I];
    }
    return Out + "]";
}

}
