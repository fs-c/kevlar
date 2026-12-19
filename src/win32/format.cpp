#include "win32/format.h"

#include "nt/ntoskrnl_struct.h"
#include "win32/text.h"
#include "win32/win32.h"

#include <algorithm>
#include <bit>
#include <cstdio>

namespace {

// Longest string argument that is read when the format gives no precision.
constexpr size_t kMaxString = 0x8000;
constexpr int kMaxPad = 0x1000;

struct HostArgs {
    va_list Ap;
    static constexpr bool Guest = false;
    template <class T> T Int() { return va_arg(Ap, T); }
    double Double() { return va_arg(Ap, double); }
    const void* Pointer() { return va_arg(Ap, const void*); }
    static const void* Resolve(const void* p) { return p; }
};

struct GuestArgs {
    const GuestFormatArgs& Args;
    size_t Index = 0;
    static constexpr bool Guest = true;
    uint64_t Next() { return Index < Args.Count ? Args.Values[Index++] : 0; }
    template <class T> T Int() { return (T)Next(); }
    double Double() { return std::bit_cast<double>(Next()); }
    const void* Pointer() { return (const void*)Next(); }
    const void* Resolve(const void* p) const { return p && Args.Resolve ? Args.Resolve((uint64_t)p) : nullptr; }
};

struct Spec {
    bool Left = false, Zero = false, Plus = false, Space = false, Alt = false;
    int Width = 0;
    int Precision = -1;
    enum { Default, Char, Short, Long, Wide, Int64 } Length = Default;
    char Conversion = 0;
};

std::string Pad(std::string text, const Spec& s) {
    size_t width = (size_t)s.Width;
    if (text.size() < width) text.insert(s.Left ? text.size() : 0, width - text.size(), ' ');
    return text;
}

// Formats a number with libc after rebuilding a plain host specification.
template <class T> std::string Number(const Spec& s, const char* length, T value) {
    std::string fmt = "%";
    if (s.Left) fmt += '-';
    if (s.Zero) fmt += '0';
    if (s.Plus) fmt += '+';
    if (s.Space) fmt += ' ';
    if (s.Alt) fmt += '#';
    if (s.Width) fmt += std::to_string(s.Width);
    if (s.Precision >= 0) fmt += "." + std::to_string(s.Precision);
    fmt += length;
    fmt += s.Conversion;
    int n = snprintf(nullptr, 0, fmt.c_str(), value);
    if (n <= 0) return {};
    std::string out((size_t)n + 1, '\0');
    snprintf(out.data(), out.size(), fmt.c_str(), value);
    out.resize((size_t)n);
    return out;
}

const char* ParseSpec(const char* p, Spec& s, auto& args) {
    for (;; p++) {
        if (*p == '-') s.Left = true;
        else if (*p == '0') s.Zero = true;
        else if (*p == '+') s.Plus = true;
        else if (*p == ' ') s.Space = true;
        else if (*p == '#') s.Alt = true;
        else break;
    }
    auto number = [&] {
        int v = 0;
        for (; *p >= '0' && *p <= '9'; p++) v = std::min(v * 10 + (*p - '0'), kMaxPad);
        return v;
    };
    if (*p == '*') {
        int v = args.template Int<int>();
        if (v < 0) s.Left = true;
        s.Width = std::min(v < 0 ? -(int64_t)v : (int64_t)v, (int64_t)kMaxPad);
        p++;
    } else {
        s.Width = number();
    }
    if (*p == '.') {
        p++;
        if (*p == '*') {
            s.Precision = std::clamp(args.template Int<int>(), -1, kMaxPad);
            p++;
        } else {
            s.Precision = number();
        }
    }
    for (;; p++) {
        if (*p == 'h') s.Length = s.Length == Spec::Short ? Spec::Char : Spec::Short;
        else if (*p == 'l') s.Length = s.Length == Spec::Long ? Spec::Int64 : Spec::Long;
        else if (*p == 'w') s.Length = Spec::Wide;
        else if (*p == 'z' || *p == 'j' || *p == 't' || *p == 'L') s.Length = Spec::Int64;
        else if (*p == 'I' && p[1] == '6' && p[2] == '4') s.Length = Spec::Int64, p += 2;
        else if (*p == 'I' && p[1] == '3' && p[2] == '2') s.Length = Spec::Default, p += 2;
        else if (*p == 'I') s.Length = Spec::Int64;
        else break;
    }
    if (*p) s.Conversion = *p++;
    return p;
}

std::string ReadWide(const void* p, size_t max) {
    if (!p) return "(null)";
    return Narrow(std::wstring_view((const wchar_t*)p, wcsnlen((const wchar_t*)p, max)));
}
std::string ReadNarrow(const void* p, size_t max) {
    if (!p) return "(null)";
    return std::string((const char*)p, strnlen((const char*)p, max));
}

template <class Args> std::string Run(const char* p, Args& args, bool wideFormat) {
    std::string out;
    if (!p) return out;
    while (*p) {
        if (*p != '%') {
            out += *p++;
            continue;
        }
        const char* start = p++;
        if (*p == '%') {
            out += *p++;
            continue;
        }
        Spec s;
        p = ParseSpec(p, s, args);

        bool native = s.Conversion == 's' || s.Conversion == 'c' || s.Conversion == 'Z';
        bool wide = s.Length == Spec::Long || s.Length == Spec::Wide ? true
            : s.Length == Spec::Short                                ? false
            : s.Conversion == 'Z'                                    ? false
                                                                     : native == wideFormat;
        switch (s.Conversion) {
        case 's':
        case 'S': {
            const void* text = args.Resolve(args.Pointer());
            size_t max = s.Precision >= 0 ? (size_t)s.Precision : kMaxString;
            out += Pad(wide ? ReadWide(text, max) : ReadNarrow(text, max), s);
            break;
        }
        case 'Z': { // ANSI_STRING*, or UNICODE_STRING* for %wZ
            auto str = (const _UNICODE_STRING*)args.Resolve(args.Pointer());
            const void* text = str ? args.Resolve(str->Buffer) : nullptr;
            size_t bytes = str ? str->Length : 0;
            size_t chars = wide ? bytes / sizeof(wchar_t) : bytes;
            if (s.Precision >= 0) chars = std::min(chars, (size_t)s.Precision);
            if (str && !bytes) out += Pad("", s);
            else if (!text) out += Pad("(null)", s);
            else if (wide) out += Pad(Narrow(std::wstring_view((const wchar_t*)text, chars)), s);
            else out += Pad(std::string((const char*)text, chars), s);
            break;
        }
        case 'c':
        case 'C': {
            int c = args.template Int<int>();
            std::string text;
            if (wide) AppendUtf8(text, (char32_t)(uint16_t)c);
            else text += (char)c;
            out += Pad(text, s);
            break;
        }
        case 'd':
        case 'i': {
            long long v = s.Length == Spec::Int64 ? args.template Int<long long>() : args.template Int<int>();
            if (s.Length == Spec::Short) v = (short)v;
            if (s.Length == Spec::Char) v = (signed char)v;
            out += Number(s, "ll", v);
            break;
        }
        case 'u':
        case 'x':
        case 'X':
        case 'o': {
            unsigned long long v = s.Length == Spec::Int64 ? args.template Int<unsigned long long>() : args.template Int<unsigned int>();
            if (s.Length == Spec::Short) v = (unsigned short)v;
            if (s.Length == Spec::Char) v = (unsigned char)v;
            out += Number(s, "ll", v);
            break;
        }
        case 'p': {
            auto v = (unsigned long long)args.Pointer();
            char text[32];
            snprintf(text, sizeof(text), Args::Guest ? "%016llX" : "0x%llx", v);
            out += Pad(text, s);
            break;
        }
        case 'f':
        case 'F':
        case 'e':
        case 'E':
        case 'g':
        case 'G':
        case 'a':
        case 'A':
            out += Number(s, "", args.Double());
            break;
        case 'n': // never write through it, but keep the arguments in step
            args.Pointer();
            break;
        default:
            out.append(start, (size_t)(p - start));
            break;
        }
    }
    return out;
}

} // namespace

std::string FormatHost(const char* fmt, va_list ap) {
    HostArgs args;
    va_copy(args.Ap, ap);
    std::string out = Run(fmt, args, false);
    va_end(args.Ap);
    return out;
}

std::string FormatGuest(const char* fmt, const GuestFormatArgs& guest) {
    GuestArgs args { guest };
    return Run(fmt, args, false);
}

std::wstring FormatGuest(const wchar_t* fmt, const GuestFormatArgs& guest) {
    GuestArgs args { guest };
    return Widen(Run(Narrow(fmt).c_str(), args, true));
}
