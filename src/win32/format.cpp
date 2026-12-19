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
    static constexpr bool kGuest = false;
    template <class T> T Int() { return va_arg(Ap, T); }
    double Double() { return va_arg(Ap, double); }
    const void* Pointer() { return va_arg(Ap, const void*); }
    static const void* Resolve(const void* P) { return P; }
};

struct GuestArgs {
    const GuestFormatArgs& Args;
    size_t Index = 0;
    static constexpr bool kGuest = true;
    uint64_t Next() { return Index < Args.Count ? Args.Values[Index++] : 0; }
    template <class T> T Int() { return (T)Next(); }
    double Double() { return std::bit_cast<double>(Next()); }
    const void* Pointer() { return (const void*)Next(); }
    const void* Resolve(const void* P) const { return P && Args.Resolve ? Args.Resolve((uint64_t)P) : nullptr; }
};

struct Spec {
    bool Left = false, Zero = false, Plus = false, Space = false, Alt = false;
    int Width = 0;
    int Precision = -1;
    enum { Default, Char, Short, Long, Wide, Int64 } Length = Default;
    char Conversion = 0;
};

std::string Pad(std::string Text, const Spec& S) {
    size_t Width = (size_t)S.Width;
    if (Text.size() < Width) Text.insert(S.Left ? Text.size() : 0, Width - Text.size(), ' ');
    return Text;
}

// Formats a number with libc after rebuilding a plain host specification.
template <class T> std::string Number(const Spec& S, const char* Length, T Value) {
    std::string Fmt = "%";
    if (S.Left) Fmt += '-';
    if (S.Zero) Fmt += '0';
    if (S.Plus) Fmt += '+';
    if (S.Space) Fmt += ' ';
    if (S.Alt) Fmt += '#';
    if (S.Width) Fmt += std::to_string(S.Width);
    if (S.Precision >= 0) Fmt += "." + std::to_string(S.Precision);
    Fmt += Length;
    Fmt += S.Conversion;
    int N = snprintf(nullptr, 0, Fmt.c_str(), Value);
    if (N <= 0) return {};
    std::string Out((size_t)N + 1, '\0');
    snprintf(Out.data(), Out.size(), Fmt.c_str(), Value);
    Out.resize((size_t)N);
    return Out;
}

const char* ParseSpec(const char* P, Spec& S, auto& Args) {
    for (;; P++) {
        if (*P == '-') S.Left = true;
        else if (*P == '0') S.Zero = true;
        else if (*P == '+') S.Plus = true;
        else if (*P == ' ') S.Space = true;
        else if (*P == '#') S.Alt = true;
        else break;
    }
    auto Number = [&] {
        int V = 0;
        for (; *P >= '0' && *P <= '9'; P++) V = std::min(V * 10 + (*P - '0'), kMaxPad);
        return V;
    };
    if (*P == '*') {
        int V = Args.template Int<int>();
        if (V < 0) S.Left = true;
        S.Width = std::min(V < 0 ? -(int64_t)V : (int64_t)V, (int64_t)kMaxPad);
        P++;
    } else {
        S.Width = Number();
    }
    if (*P == '.') {
        P++;
        if (*P == '*') {
            S.Precision = std::clamp(Args.template Int<int>(), -1, kMaxPad);
            P++;
        } else {
            S.Precision = Number();
        }
    }
    for (;; P++) {
        if (*P == 'h') S.Length = S.Length == Spec::Short ? Spec::Char : Spec::Short;
        else if (*P == 'l') S.Length = S.Length == Spec::Long ? Spec::Int64 : Spec::Long;
        else if (*P == 'w') S.Length = Spec::Wide;
        else if (*P == 'z' || *P == 'j' || *P == 't' || *P == 'L') S.Length = Spec::Int64;
        else if (*P == 'I' && P[1] == '6' && P[2] == '4') S.Length = Spec::Int64, P += 2;
        else if (*P == 'I' && P[1] == '3' && P[2] == '2') S.Length = Spec::Default, P += 2;
        else if (*P == 'I') S.Length = Spec::Int64;
        else break;
    }
    if (*P) S.Conversion = *P++;
    return P;
}

std::string ReadWide(const void* P, size_t Max) {
    if (!P) return "(null)";
    return Narrow(std::wstring_view((const wchar_t*)P, wcsnlen((const wchar_t*)P, Max)));
}
std::string ReadNarrow(const void* P, size_t Max) {
    if (!P) return "(null)";
    return std::string((const char*)P, strnlen((const char*)P, Max));
}

template <class ArgSource> std::string Run(const char* P, ArgSource& Args, bool WideFormat) {
    std::string Out;
    if (!P) return Out;
    while (*P) {
        if (*P != '%') {
            Out += *P++;
            continue;
        }
        const char* Start = P++;
        if (*P == '%') {
            Out += *P++;
            continue;
        }
        Spec S;
        P = ParseSpec(P, S, Args);

        bool Native = S.Conversion == 's' || S.Conversion == 'c' || S.Conversion == 'Z';
        bool Wide = S.Length == Spec::Long || S.Length == Spec::Wide ? true
                    : S.Length == Spec::Short                        ? false
                    : S.Conversion == 'Z'                            ? false
                                                                     : Native == WideFormat;
        switch (S.Conversion) {
        case 's':
        case 'S': {
            const void* Text = Args.Resolve(Args.Pointer());
            size_t Max = S.Precision >= 0 ? (size_t)S.Precision : kMaxString;
            Out += Pad(Wide ? ReadWide(Text, Max) : ReadNarrow(Text, Max), S);
            break;
        }
        case 'Z': { // ANSI_STRING*, or UNICODE_STRING* for %wZ
            auto Str = (const _UNICODE_STRING*)Args.Resolve(Args.Pointer());
            const void* Text = Str ? Args.Resolve(Str->Buffer) : nullptr;
            size_t Bytes = Str ? Str->Length : 0;
            size_t Chars = Wide ? Bytes / sizeof(wchar_t) : Bytes;
            if (S.Precision >= 0) Chars = std::min(Chars, (size_t)S.Precision);
            if (Str && !Bytes) Out += Pad("", S);
            else if (!Text) Out += Pad("(null)", S);
            else if (Wide) Out += Pad(Narrow(std::wstring_view((const wchar_t*)Text, Chars)), S);
            else Out += Pad(std::string((const char*)Text, Chars), S);
            break;
        }
        case 'c':
        case 'C': {
            int C = Args.template Int<int>();
            std::string Text;
            if (Wide) AppendUtf8(Text, (char32_t)(uint16_t)C);
            else Text += (char)C;
            Out += Pad(Text, S);
            break;
        }
        case 'd':
        case 'i': {
            long long V = S.Length == Spec::Int64 ? Args.template Int<long long>() : Args.template Int<int>();
            if (S.Length == Spec::Short) V = (short)V;
            if (S.Length == Spec::Char) V = (signed char)V;
            Out += Number(S, "ll", V);
            break;
        }
        case 'u':
        case 'x':
        case 'X':
        case 'o': {
            unsigned long long V = S.Length == Spec::Int64 ? Args.template Int<unsigned long long>() : Args.template Int<unsigned int>();
            if (S.Length == Spec::Short) V = (unsigned short)V;
            if (S.Length == Spec::Char) V = (unsigned char)V;
            Out += Number(S, "ll", V);
            break;
        }
        case 'p': {
            auto V = (unsigned long long)Args.Pointer();
            char Text[32];
            snprintf(Text, sizeof(Text), ArgSource::kGuest ? "%016llX" : "0x%llx", V);
            Out += Pad(Text, S);
            break;
        }
        case 'f':
        case 'F':
        case 'e':
        case 'E':
        case 'g':
        case 'G':
        case 'a':
        case 'A': Out += Number(S, "", Args.Double()); break;
        case 'n': // never write through it, but keep the arguments in step
            Args.Pointer();
            break;
        default: Out.append(Start, (size_t)(P - Start)); break;
        }
    }
    return Out;
}

} // namespace

std::string FormatHost(const char* Fmt, va_list Ap) {
    HostArgs Args;
    va_copy(Args.Ap, Ap);
    std::string Out = Run(Fmt, Args, false);
    va_end(Args.Ap);
    return Out;
}

std::string FormatGuest(const char* Fmt, const GuestFormatArgs& Guest) {
    GuestArgs Args{ Guest };
    return Run(Fmt, Args, false);
}

std::wstring FormatGuest(const wchar_t* Fmt, const GuestFormatArgs& Guest) {
    GuestArgs Args{ Guest };
    return Widen(Run(Narrow(Fmt).c_str(), Args, true));
}
