#include "win32/text.h"

#include <clocale>
#include <cwctype>
#include "win32/win32.h"

void AppendUtf8(std::string& Out, char32_t C) {
    if (C < 0x80) {
        Out += (char)C;
    } else if (C < 0x800) {
        Out += (char)(0xC0 | (C >> 6));
        Out += (char)(0x80 | (C & 0x3F));
    } else if (C < 0x10000) {
        Out += (char)(0xE0 | (C >> 12));
        Out += (char)(0x80 | ((C >> 6) & 0x3F));
        Out += (char)(0x80 | (C & 0x3F));
    } else {
        Out += (char)(0xF0 | (C >> 18));
        Out += (char)(0x80 | ((C >> 12) & 0x3F));
        Out += (char)(0x80 | ((C >> 6) & 0x3F));
        Out += (char)(0x80 | (C & 0x3F));
    }
}

std::string Narrow(std::wstring_view S) {
    std::string Out;
    Out.reserve(S.size());
    for (size_t I = 0; I < S.size(); I++) {
        char32_t C = (uint16_t)S[I];
        if (C >= 0xD800 && C < 0xDC00 && I + 1 < S.size()) {
            char32_t Low = (uint16_t)S[I + 1];
            if (Low >= 0xDC00 && Low < 0xE000) {
                C = 0x10000 + ((C - 0xD800) << 10) + (Low - 0xDC00);
                I++;
            }
        }
        AppendUtf8(Out, C);
    }
    return Out;
}

std::string Narrow(const wchar_t* S) { return S ? Narrow(std::wstring_view(S, wcslen(S))) : std::string(); }

std::wstring Widen(std::string_view S) {
    std::wstring Out;
    Out.reserve(S.size());
    for (size_t I = 0; I < S.size();) {
        unsigned char Lead = (unsigned char)S[I];
        size_t Extra = Lead >= 0xF0 ? 3 : Lead >= 0xE0 ? 2 : Lead >= 0xC0 ? 1 : 0;
        bool Valid = I + Extra < S.size();
        char32_t C = Extra == 3 ? Lead & 0x07 : Extra == 2 ? Lead & 0x0F : Extra == 1 ? Lead & 0x1F : Lead;
        for (size_t K = 1; Valid && K <= Extra; K++) {
            unsigned char Next = (unsigned char)S[I + K];
            Valid = (Next & 0xC0) == 0x80;
            C = (C << 6) | (Next & 0x3F);
        }
        if (!Valid) { // not UTF-8: keep the byte as a Latin-1 character
            C = Lead;
            Extra = 0;
        }
        I += Extra + 1;
        if (C > 0xFFFF) {
            C -= 0x10000;
            Out += (wchar_t)(0xD800 + (C >> 10));
            Out += (wchar_t)(0xDC00 + (C & 0x3FF));
        } else {
            Out += (wchar_t)C;
        }
    }
    return Out;
}

static locale_t AllLanguages() {
    static locale_t Locale = newlocale(LC_CTYPE_MASK, "C.UTF-8", nullptr);
    return Locale;
}
wchar_t ToUpper(wchar_t C) { return AllLanguages() ? (wchar_t)towupper_l(C, AllLanguages()) : (wchar_t)towupper(C); }
wchar_t ToLower(wchar_t C) { return AllLanguages() ? (wchar_t)towlower_l(C, AllLanguages()) : (wchar_t)towlower(C); }
