// Wide-string primitives. libc's versions assume a 4-byte wchar_t, but this project is
// built with -fshort-wchar, so the ones used here or by std::wstring are replaced.
#include "win32/win32.h"

extern "C" {
size_t wcslen(const wchar_t* s) noexcept {
    size_t n = 0;
    while (s && s[n]) n++;
    return n;
}
int wcscmp(const wchar_t* a, const wchar_t* b) noexcept {
    while (*a && *a == *b) a++, b++;
    return (int)*a - (int)*b;
}
int wcsncmp(const wchar_t* a, const wchar_t* b, size_t n) noexcept {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return (int)a[i] - (int)b[i];
        if (!a[i]) return 0;
    }
    return 0;
}
wchar_t* wcschr(const wchar_t* s, wchar_t c) noexcept {
    for (; s && *s; s++)
        if (*s == c) return (wchar_t*)s;
    return c == 0 ? (wchar_t*)s : nullptr;
}
wchar_t* wcsrchr(const wchar_t* s, wchar_t c) noexcept {
    const wchar_t* last = nullptr;
    for (; s && *s; s++)
        if (*s == c) last = s;
    return (wchar_t*)(c == 0 ? s : last);
}
wchar_t* wcsstr(const wchar_t* h, const wchar_t* n) noexcept {
    if (!h || !n) return nullptr;
    size_t len = wcslen(n);
    if (!len) return (wchar_t*)h;
    for (; *h; h++)
        if (wcsncmp(h, n, len) == 0) return (wchar_t*)h;
    return nullptr;
}
wchar_t* wcscpy(wchar_t* d, const wchar_t* s) noexcept {
    memcpy(d, s, (wcslen(s) + 1) * sizeof(wchar_t));
    return d;
}
wchar_t* wcsncpy(wchar_t* d, const wchar_t* s, size_t n) noexcept {
    size_t i = 0;
    for (; i < n && s[i]; i++) d[i] = s[i];
    for (; i < n; i++) d[i] = 0;
    return d;
}
wchar_t* wcscat(wchar_t* d, const wchar_t* s) noexcept {
    wcscpy(d + wcslen(d), s);
    return d;
}
wchar_t* wcsncat(wchar_t* d, const wchar_t* s, size_t n) noexcept {
    wchar_t* end = d + wcslen(d);
    size_t i = 0;
    for (; i < n && s[i]; i++) end[i] = s[i];
    end[i] = 0;
    return d;
}
size_t wcsnlen(const wchar_t* s, size_t n) noexcept {
    size_t i = 0;
    while (i < n && s[i]) i++;
    return i;
}
wchar_t* wmemcpy(wchar_t* d, const wchar_t* s, size_t n) noexcept { return (wchar_t*)memcpy(d, s, n * sizeof(wchar_t)); }
wchar_t* wmemmove(wchar_t* d, const wchar_t* s, size_t n) noexcept { return (wchar_t*)memmove(d, s, n * sizeof(wchar_t)); }
wchar_t* wmemset(wchar_t* s, wchar_t c, size_t n) noexcept {
    for (size_t i = 0; i < n; i++) s[i] = c;
    return s;
}
int wmemcmp(const wchar_t* a, const wchar_t* b, size_t n) noexcept {
    for (size_t i = 0; i < n; i++)
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}
wchar_t* wmemchr(const wchar_t* s, wchar_t c, size_t n) noexcept {
    for (size_t i = 0; i < n; i++)
        if (s[i] == c) return (wchar_t*)&s[i];
    return nullptr;
}
}

template <class C> static int Lower(C c) {
    int v = (int)std::make_unsigned_t<std::conditional_t<sizeof(C) == 1, char, short>>(c);
    return v >= 'A' && v <= 'Z' ? v + 32 : v;
}
template <class C> static int CompareNoCase(const C* a, const C* b, size_t n) {
    static const C Empty[1] = {};
    if (!a) a = Empty;
    if (!b) b = Empty;
    for (size_t i = 0; i < n; i++) {
        int ca = Lower(a[i]), cb = Lower(b[i]);
        if (ca != cb) return ca - cb;
        if (!ca) break;
    }
    return 0;
}

int _stricmp(const char* a, const char* b) { return CompareNoCase(a, b, SIZE_MAX); }
int _strnicmp(const char* a, const char* b, size_t n) { return CompareNoCase(a, b, n); }
int _wcsicmp(const wchar_t* a, const wchar_t* b) { return CompareNoCase(a, b, SIZE_MAX); }
int _wcsnicmp(const wchar_t* a, const wchar_t* b, size_t n) { return CompareNoCase(a, b, n); }
int towupper(int c) { return c >= 'a' && c <= 'z' ? c - 32 : c; }
int towlower(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
wchar_t* _wcslwr(wchar_t* s) {
    for (wchar_t* p = s; p && *p; p++) *p = (wchar_t)towlower(*p);
    return s;
}

static constexpr int kEinval = 22;
static constexpr int kErange = 34;

template <class C> static int CopyString(C* dst, size_t n, const C* src, size_t len) {
    if (!dst || !n) return kEinval;
    dst[0] = 0;
    if (!src) return kEinval;
    if (len >= n) return kErange;
    memcpy(dst, src, len * sizeof(C));
    dst[len] = 0;
    return 0;
}
template <class C> static int AppendString(C* dst, size_t n, const C* src) {
    if (!dst || !src || !n) return kEinval;
    size_t used = std::char_traits<C>::length(dst), len = std::char_traits<C>::length(src);
    if (used + len >= n) return kErange;
    memcpy(dst + used, src, (len + 1) * sizeof(C));
    return 0;
}

int strcpy_s(char* dst, size_t n, const char* src) { return CopyString(dst, n, src, src ? strlen(src) : 0); }
int wcscpy_s(wchar_t* dst, size_t n, const wchar_t* src) { return CopyString(dst, n, src, wcslen(src)); }
int strcat_s(char* dst, size_t n, const char* src) { return AppendString(dst, n, src); }
int wcscat_s(wchar_t* dst, size_t n, const wchar_t* src) { return AppendString(dst, n, src); }
int strncpy_s(char* dst, size_t n, const char* src, size_t count) {
    size_t len = src ? strnlen(src, count) : 0;
    if (count == _TRUNCATE && n && len >= n) len = n - 1;
    return CopyString(dst, n, src, len);
}
