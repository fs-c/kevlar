#include "win32_compat.h"
#include "include/ntoskrnl_struct.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include "core/exec/unicorn_engine.h"
#include <chrono>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <map>
#include <unordered_map>
#include <filesystem>
#include <fstream>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <errno.h>
#include <time.h>
#include <limits.h>
#include <dlfcn.h>

// ---------------------------------------------------------------------------
// wide-string primitives (wchar_t is 2 bytes: compiled with -fshort-wchar)
// ---------------------------------------------------------------------------
extern "C" size_t wcslen(const wchar_t* s) noexcept { size_t n = 0; if (!s) return 0; while (s[n]) n++; return n; }
extern "C" wchar_t* wcscpy(wchar_t* d, const wchar_t* s) noexcept { wchar_t* r = d; while ((*d++ = *s++)) {} return r; }
extern "C" wchar_t* wcsncpy(wchar_t* d, const wchar_t* s, size_t n) noexcept { size_t i = 0; for (; i < n && s[i]; i++) d[i] = s[i]; for (; i < n; i++) d[i] = 0; return d; }
extern "C" wchar_t* wcscat(wchar_t* d, const wchar_t* s) noexcept { wchar_t* r = d; while (*d) d++; while ((*d++ = *s++)) {} return r; }
extern "C" wchar_t* wcsncat(wchar_t* d, const wchar_t* s, size_t n) noexcept { wchar_t* r = d; while (*d) d++; size_t i = 0; while (i < n && s[i]) { *d++ = s[i++]; } *d = 0; return r; }
extern "C" int wcscmp(const wchar_t* a, const wchar_t* b) noexcept { while (*a && *a == *b) { a++; b++; } return (int)*a - (int)*b; }
extern "C" int wcsncmp(const wchar_t* a, const wchar_t* b, size_t n) noexcept { for (size_t i = 0; i < n; i++) { if (a[i] != b[i]) return (int)a[i] - (int)b[i]; if (!a[i]) return 0; } return 0; }
extern "C" wchar_t* wcschr(const wchar_t* s, wchar_t c) noexcept { if (!s) return nullptr; for (; *s; s++) if (*s == c) return (wchar_t*)s; return c == 0 ? (wchar_t*)s : nullptr; }
extern "C" wchar_t* wcsrchr(const wchar_t* s, wchar_t c) noexcept { if (!s) return nullptr; const wchar_t* last = nullptr; for (; *s; s++) if (*s == c) last = s; return (wchar_t*)(c == 0 ? s : last); }
extern "C" wchar_t* wcsstr(const wchar_t* h, const wchar_t* n) noexcept { if (!h || !n) return nullptr; if (!*n) return (wchar_t*)h; for (; *h; h++) { const wchar_t* a = h, *b = n; while (*a && *b && *a == *b) { a++; b++; } if (!*b) return (wchar_t*)h; } return nullptr; }
extern "C" wchar_t* wmemcpy(wchar_t* d, const wchar_t* s, size_t n) noexcept { for (size_t i = 0; i < n; i++) d[i] = s[i]; return d; }
extern "C" wchar_t* wmemmove(wchar_t* d, const wchar_t* s, size_t n) noexcept { if (d < s) { for (size_t i = 0; i < n; i++) d[i] = s[i]; } else if (d > s) { for (size_t i = n; i-- > 0;) d[i] = s[i]; } return d; }
extern "C" int wmemcmp(const wchar_t* a, const wchar_t* b, size_t n) noexcept { for (size_t i = 0; i < n; i++) { if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1; } return 0; }
extern "C" wchar_t* wmemchr(const wchar_t* s, wchar_t c, size_t n) noexcept { for (size_t i = 0; i < n; i++) if (s[i] == c) return (wchar_t*)&s[i]; return nullptr; }
extern "C" size_t wcsnlen(const wchar_t* s, size_t n) noexcept { size_t i = 0; while (i < n && s[i]) i++; return i; }

int _stricmp(const char* a, const char* b) {
    if (!a) a = ""; if (!b) b = "";
    while (*a && *b) { int ca = (unsigned char)*a, cb = (unsigned char)*b; if (ca >= 'A' && ca <= 'Z') ca += 32; if (cb >= 'A' && cb <= 'Z') cb += 32; if (ca != cb) return ca - cb; a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}
int _strnicmp(const char* a, const char* b, size_t n) {
    if (!a) a = ""; if (!b) b = "";
    for (size_t i = 0; i < n; i++) { int ca = (unsigned char)a[i], cb = (unsigned char)b[i]; if (ca >= 'A' && ca <= 'Z') ca += 32; if (cb >= 'A' && cb <= 'Z') cb += 32; if (ca != cb) return ca - cb; if (!ca) return 0; }
    return 0;
}
static inline wchar_t lc_w(wchar_t c) { if (c >= L'A' && c <= L'Z') return (wchar_t)(c + 32); return c; }
int _wcsicmp(const wchar_t* a, const wchar_t* b) {
    if (!a) a = L""; if (!b) b = L"";
    while (*a && *b) { wchar_t ca = lc_w(*a), cb = lc_w(*b); if (ca != cb) return (int)ca - (int)cb; a++; b++; }
    return (int)lc_w(*a) - (int)lc_w(*b);
}
int _wcsnicmp(const wchar_t* a, const wchar_t* b, size_t n) {
    if (!a) a = L""; if (!b) b = L"";
    for (size_t i = 0; i < n; i++) { wchar_t ca = lc_w(a[i]), cb = lc_w(b[i]); if (ca != cb) return (int)ca - (int)cb; if (!ca) return 0; }
    return 0;
}
wchar_t* _wcslwr(wchar_t* s) { if (!s) return s; for (wchar_t* p = s; *p; p++) *p = lc_w(*p); return s; }
wchar_t* _wcsdup(const wchar_t* s) { if (!s) return nullptr; size_t n = wcslen(s) + 1; wchar_t* p = (wchar_t*)malloc(n * sizeof(wchar_t)); if (p) memcpy(p, s, n * sizeof(wchar_t)); return p; }
int towupper(int c) { if (c >= 'a' && c <= 'z') return c - 32; return c; }
int towlower(int c) { if (c >= 'A' && c <= 'Z') return c + 32; return c; }
wchar_t* lstrcpyW(wchar_t* d, const wchar_t* s) { return wcscpy(d, s); }
int lstrlenW(const wchar_t* s) { return (int)wcslen(s); }
int lstrcmpW(const wchar_t* a, const wchar_t* b) { return wcscmp(a, b); }
int lstrcmpiW(const wchar_t* a, const wchar_t* b) { return _wcsicmp(a, b); }
int lstrcmpA(const char* a, const char* b) { return strcmp(a, b); }
int lstrlenA(const char* s) { return (int)strlen(s); }
int lstrcpyA(char* d, const char* s) { strcpy(d, s); return (int)strlen(d); }

extern "C" size_t wcstombs(char* dst, const wchar_t* src, size_t n) noexcept {
    if (!src) return 0;
    size_t pos = 0;
    for (size_t i = 0; src[i]; i++) {
        unsigned int c = (unsigned int)src[i];
        char buf[4]; size_t len = 0;
        if (c < 0x80) buf[len++] = (char)c;
        else if (c < 0x800) { buf[len++] = (char)(0xC0 | (c >> 6)); buf[len++] = (char)(0x80 | (c & 0x3F)); }
        else { buf[len++] = (char)(0xE0 | (c >> 12)); buf[len++] = (char)(0x80 | ((c >> 6) & 0x3F)); buf[len++] = (char)(0x80 | (c & 0x3F)); }
        if (dst) {
            if (pos + len >= n) break;
            for (size_t j = 0; j < len; j++) dst[pos++] = buf[j];
        } else {
            pos += len;
        }
    }
    if (dst && n > 0) dst[pos < n ? pos : n - 1] = 0;
    return pos;
}
extern "C" size_t mbstowcs(wchar_t* dst, const char* src, size_t n) noexcept {
    if (!src) return 0;
    size_t out = 0, i = 0;
    while (src[i]) {
        unsigned char c = (unsigned char)src[i];
        unsigned int cp = c;
        if (c >= 0xF0 && src[i+1] && src[i+2] && src[i+3]) { cp = ((c & 7) << 18) | ((src[i+1] & 0x3F) << 12) | ((src[i+2] & 0x3F) << 6) | (src[i+3] & 0x3F); i += 4; }
        else if (c >= 0xE0 && src[i+1] && src[i+2]) { cp = ((c & 0xF) << 12) | ((src[i+1] & 0x3F) << 6) | (src[i+2] & 0x3F); i += 3; }
        else if (c >= 0xC0 && src[i+1]) { cp = ((c & 0x1F) << 6) | (src[i+1] & 0x3F); i += 2; }
        else i += 1;
        if (dst) { if (out >= n) break; dst[out++] = (wchar_t)cp; }
        else out++;
    }
    return out;
}
size_t wcstombs_s(size_t* ret, char* dst, size_t dstsz, const wchar_t* src, size_t n) {
    (void)n;
    size_t pos = 0;
    if (dst && dstsz) {
        for (const wchar_t* p = src; *p && pos + 4 < dstsz; p++) {
            unsigned int c = (unsigned int)*p;
            if (c < 0x80) dst[pos++] = (char)c;
            else if (c < 0x800) { dst[pos++] = (char)(0xC0 | (c >> 6)); dst[pos++] = (char)(0x80 | (c & 0x3F)); }
            else { dst[pos++] = (char)(0xE0 | (c >> 12)); dst[pos++] = (char)(0x80 | ((c >> 6) & 0x3F)); dst[pos++] = (char)(0x80 | (c & 0x3F)); }
        }
        dst[pos] = 0;
    }
    if (ret) *ret = pos;
    return 0;
}
int MultiByteToWideChar(unsigned int, DWORD, const char* src, int cb, wchar_t* dst, int cch) {
    if (!src) return 0;
    size_t len = (cb < 0) ? strlen(src) + 1 : (size_t)cb;
    size_t out = 0;
    for (size_t i = 0; i < len; ) {
        unsigned char c = (unsigned char)src[i];
        unsigned int cp = c;
        if (c >= 0xF0 && i + 3 < len) { cp = ((c & 7) << 18) | ((src[i+1] & 0x3F) << 12) | ((src[i+2] & 0x3F) << 6) | (src[i+3] & 0x3F); i += 4; }
        else if (c >= 0xE0 && i + 2 < len) { cp = ((c & 0xF) << 12) | ((src[i+1] & 0x3F) << 6) | (src[i+2] & 0x3F); i += 3; }
        else if (c >= 0xC0 && i + 1 < len) { cp = ((c & 0x1F) << 6) | (src[i+1] & 0x3F); i += 2; }
        else i += 1;
        if (cp > 0xFFFF) {
            cp -= 0x10000;
            if (dst && (int)out + 1 < cch) { dst[out] = (wchar_t)(0xD800 + (cp >> 10)); dst[out+1] = (wchar_t)(0xDC00 + (cp & 0x3FF)); }
            out += 2;
        } else {
            if (dst && (int)out < cch) dst[out] = (wchar_t)cp;
            out += 1;
        }
    }
    return (int)out;
}
int WideCharToMultiByte(unsigned int, DWORD, const wchar_t* src, int cch, char* dst, int cb, const char*, BOOL*) {
    if (!src) return 0;
    size_t len = (cch < 0) ? wcslen(src) + 1 : (size_t)cch;
    size_t out = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned int c = (unsigned int)src[i];
        char buf[4]; size_t n = 0;
        if (c < 0x80) buf[n++] = (char)c;
        else if (c < 0x800) { buf[n++] = (char)(0xC0 | (c >> 6)); buf[n++] = (char)(0x80 | (c & 0x3F)); }
        else { buf[n++] = (char)(0xE0 | (c >> 12)); buf[n++] = (char)(0x80 | ((c >> 6) & 0x3F)); buf[n++] = (char)(0x80 | (c & 0x3F)); }
        if (dst) { if ((int)(out + n) > cb) break; memcpy(dst + out, buf, n); }
        out += n;
    }
    return (int)out;
}
int GetACP(void) { return 1252; }
int GetOEMCP(void) { return 437; }

int sprintf_s(char* buf, size_t n, const char* fmt, ...) {
    va_list ap; va_start(ap, fmt); int r = vsnprintf(buf, n, fmt, ap); va_end(ap);
    if (r < 0) { if (n) buf[0] = 0; return -1; }
    if ((size_t)r >= n) { if (n) buf[n-1] = 0; }
    return r;
}
int strcpy_s(char* dst, size_t n, const char* src) { if (!dst || !src || n == 0) return -1; size_t len = strlen(src); if (len + 1 > n) { dst[0] = 0; return -1; } memcpy(dst, src, len + 1); return 0; }
int strncpy_s(char* dst, size_t n, const char* src, size_t count) {
    if (!dst || !src || n == 0) return -1;
    size_t len = strlen(src);
    if (count == (size_t)-1) count = len;
    if (count >= n) count = n - 1;
    if (len > count) len = count;
    memcpy(dst, src, len); dst[len] = 0; return 0;
}
int wcscpy_s(wchar_t* dst, size_t n, const wchar_t* src) { if (!dst || !src || n == 0) return -1; size_t len = wcslen(src); if (len + 1 > n) { dst[0] = 0; return -1; } memcpy(dst, src, (len + 1) * sizeof(wchar_t)); return 0; }
int wcscat_s(wchar_t* dst, size_t n, const wchar_t* src) { if (!dst || !src || n == 0) return -1; size_t dl = wcslen(dst), sl = wcslen(src); if (dl + sl + 1 > n) return -1; memcpy(dst + dl, src, (sl + 1) * sizeof(wchar_t)); return 0; }

// wide printf: supports the common subset used by drivers
static void append_w(std::wstring& out, const wchar_t* s, size_t n = (size_t)-1) {
    if (!s) s = L"(null)";
    if (n == (size_t)-1) n = wcslen(s);
    out.append(s, n);
}
static std::wstring wformat_impl(const wchar_t* fmt, va_list ap) {
    std::wstring out;
    if (!fmt) return out;
    for (const wchar_t* p = fmt; *p; ) {
        if (*p != L'%') { out.push_back(*p++); continue; }
        p++;
        if (*p == L'%') { out.push_back(L'%'); p++; continue; }
        bool left = false, zero = false, plus = false;
        while (*p == L'-' || *p == L'0' || *p == L'+' || *p == L' ' || *p == L'#') { if (*p == L'-') left = true; if (*p == L'0') zero = true; if (*p == L'+') plus = true; p++; }
        int width = 0;
        while (*p >= L'0' && *p <= L'9') { width = width * 10 + (int)(*p - L'0'); p++; }
        int prec = -1;
        if (*p == L'.') { p++; prec = 0; while (*p >= L'0' && *p <= L'9') { prec = prec * 10 + (int)(*p - L'0'); p++; } }
        int lmod = 0;
        while (*p == L'l' || *p == L'h' || *p == L'L' || *p == L'z' || *p == L'I') { if (*p == L'l') lmod++; p++; }
        wchar_t spec = *p ? *p++ : 0;
        wchar_t buf[512];
        const wchar_t* str = buf;
        size_t slen = 0;
        switch (spec) {
        case L's': {
            if (lmod == 0) { // wchar_t* in MSVC wide printf
                const wchar_t* s = va_arg(ap, const wchar_t*); if (!s) s = L"(null)";
                if (prec >= 0) { size_t n = wcsnlen(s, (size_t)prec); append_w(out, s, n); } else append_w(out, s);
                continue;
            } else {
                const char* s = va_arg(ap, const char*); if (!s) s = "(null)";
                std::wstring tmp; size_t n = prec >= 0 ? (size_t)prec : strlen(s);
                for (size_t i = 0; i < n && s[i]; i++) tmp.push_back((wchar_t)(unsigned char)s[i]);
                append_w(out, tmp.c_str(), tmp.size()); continue;
            }
        }
        case L'S': {
            if (lmod > 0) {
                const wchar_t* s = va_arg(ap, const wchar_t*); if (!s) s = L"(null)";
                append_w(out, s); continue;
            } else {
                const char* s = va_arg(ap, const char*); if (!s) s = "(null)";
                std::wstring tmp; for (size_t i = 0; s[i]; i++) tmp.push_back((wchar_t)(unsigned char)s[i]);
                append_w(out, tmp.c_str()); continue;
            }
        }
        case L'c': { int c = va_arg(ap, int); out.push_back((wchar_t)c); continue; }
        case L'd': case L'i': {
            long long v = (lmod >= 2) ? va_arg(ap, long long) : (long long)va_arg(ap, int);
            snprintf((char*)buf, sizeof(buf)/sizeof(wchar_t) > 64 ? 64 : 64, "%lld", v);
            std::wstring t; for (const char* q = (char*)buf; *q; q++) t.push_back((wchar_t)*q);
            append_w(out, t.c_str()); continue;
        }
        case L'u': {
            unsigned long long v = (lmod >= 2) ? va_arg(ap, unsigned long long) : (unsigned long long)va_arg(ap, unsigned int);
            snprintf((char*)buf, 64, "%llu", v);
            std::wstring t; for (const char* q = (char*)buf; *q; q++) t.push_back((wchar_t)*q);
            append_w(out, t.c_str()); continue;
        }
        case L'x': case L'X': case L'p': {
            unsigned long long v = (spec == L'p' || lmod >= 1) ? (unsigned long long)va_arg(ap, void*) : (unsigned long long)va_arg(ap, unsigned int);
            char tmp[64]; snprintf(tmp, sizeof(tmp), (spec == L'X') ? "%llX" : "%llx", v);
            std::wstring t; if (spec == L'p') t.push_back(L'0'), t.push_back(L'x'); for (const char* q = tmp; *q; q++) t.push_back((wchar_t)*q);
            append_w(out, t.c_str()); continue;
        }
        default:
            (void)zero; (void)left; (void)plus; (void)prec; (void)width;
            if (spec) out.push_back(L'%'), out.push_back(spec);
            continue;
        }
        (void)str; (void)slen;
    }
    return out;
}
int vswprintf_s(wchar_t* buf, size_t n, const wchar_t* fmt, va_list ap) {
    if (!buf || n == 0) return -1;
    std::wstring s = wformat_impl(fmt, ap);
    if (s.size() + 1 > n) { wcsncpy(buf, s.c_str(), n - 1); buf[n - 1] = 0; return -1; }
    memcpy(buf, s.c_str(), (s.size() + 1) * sizeof(wchar_t));
    return (int)s.size();
}
int swprintf_s(wchar_t* buf, size_t n, const wchar_t* fmt, ...) {
    va_list ap; va_start(ap, fmt); int r = vswprintf_s(buf, n, fmt, ap); va_end(ap); return r;
}
int _vsnwprintf(wchar_t* buf, size_t n, const wchar_t* fmt, va_list ap) {
    if (!buf || n == 0) return -1;
    std::wstring s = wformat_impl(fmt, ap);
    size_t copy = s.size() < n - 1 ? s.size() : n - 1;
    memcpy(buf, s.c_str(), copy * sizeof(wchar_t)); buf[copy] = 0;
    return (int)s.size();
}
int _snprintf(char* buf, size_t n, const char* fmt, ...) {
    va_list ap; va_start(ap, fmt); int r = vsnprintf(buf, n, fmt, ap); va_end(ap); return r;
}

// ---------------------------------------------------------------------------
// memory
// ---------------------------------------------------------------------------
void* _aligned_malloc(size_t size, size_t alignment) {
    if (alignment < sizeof(void*)) alignment = sizeof(void*);
    void* p = nullptr;
    if (posix_memalign(&p, alignment, size ? size : 1) != 0) return nullptr;
    return p;
}
void _aligned_free(void* p) { free(p); }
void* VirtualAlloc(void* addr, size_t size, DWORD, DWORD) {
    void* p = mmap(addr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | (addr ? MAP_FIXED : 0), -1, 0);
    return p == MAP_FAILED ? nullptr : p;
}
BOOL VirtualFree(void* addr, size_t size, DWORD) { return munmap(addr, size) == 0; }
BOOL VirtualProtect(void* addr, size_t size, DWORD, DWORD* oldprot) { (void)addr; (void)size; if (oldprot) *oldprot = PAGE_READWRITE; return TRUE; }
size_t VirtualQuery(const void* addr, MEMORY_BASIC_INFORMATION* mbi, size_t len) {
    if (!mbi || len < sizeof(*mbi)) return 0;
    memset(mbi, 0, sizeof(*mbi));
    mbi->BaseAddress = (PVOID)((uintptr_t)addr & ~0xFFFULL);
    mbi->AllocationBase = mbi->BaseAddress;
    mbi->RegionSize = 0x100000;
    mbi->State = MEM_COMMIT;
    mbi->Protect = PAGE_READWRITE;
    mbi->Type = MEM_PRIVATE;
    return sizeof(*mbi);
}

// ---------------------------------------------------------------------------
// timing
// ---------------------------------------------------------------------------
static std::chrono::steady_clock::time_point g_start = std::chrono::steady_clock::now();
BOOL QueryPerformanceCounter(LARGE_INTEGER* out) {
    auto now = std::chrono::steady_clock::now();
    auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
    if (out) out->QuadPart = ns;
    return TRUE;
}
BOOL QueryPerformanceFrequency(LARGE_INTEGER* out) { if (out) out->QuadPart = 1000000000LL; return TRUE; }
ULONGLONG GetTickCount64(void) {
    auto now = std::chrono::steady_clock::now();
    return (ULONGLONG)std::chrono::duration_cast<std::chrono::milliseconds>(now - g_start).count();
}
DWORD GetTickCount(void) { return (DWORD)GetTickCount64(); }
void Sleep(DWORD ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }
static void epoch_to_systemtime(long long ms, SYSTEMTIME* st) {
    time_t t = (time_t)(ms / 1000); struct tm tmv; localtime_r(&t, &tmv);
    if (!st) return;
    st->wYear = (WORD)(tmv.tm_year + 1900); st->wMonth = (WORD)(tmv.tm_mon + 1); st->wDayOfWeek = (WORD)tmv.tm_wday;
    st->wDay = (WORD)tmv.tm_mday; st->wHour = (WORD)tmv.tm_hour; st->wMinute = (WORD)tmv.tm_min; st->wSecond = (WORD)tmv.tm_sec; st->wMilliseconds = (WORD)(ms % 1000);
}
void GetLocalTime(SYSTEMTIME* st) { auto now = std::chrono::system_clock::now(); epoch_to_systemtime(std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count(), st); }
void GetSystemTime(SYSTEMTIME* st) { auto now = std::chrono::system_clock::now(); epoch_to_systemtime(std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count(), st); }
BOOL SystemTimeToFileTime(const SYSTEMTIME* st, FILETIME* ft) {
    struct tm tmv{}; tmv.tm_year = st->wYear - 1900; tmv.tm_mon = st->wMonth - 1; tmv.tm_mday = st->wDay; tmv.tm_hour = st->wHour; tmv.tm_min = st->wMinute; tmv.tm_sec = st->wSecond;
    time_t t = timegm(&tmv);
    ULONGLONG v = (ULONGLONG)(t + 11644473600LL) * 10000000ULL + (ULONGLONG)st->wMilliseconds * 10000ULL;
    ft->dwLowDateTime = (DWORD)(v & 0xFFFFFFFF); ft->dwHighDateTime = (DWORD)(v >> 32); return TRUE;
}
BOOL FileTimeToSystemTime(const FILETIME* ft, SYSTEMTIME* st) {
    ULONGLONG v = ((ULONGLONG)ft->dwHighDateTime << 32) | ft->dwLowDateTime;
    long long ms = (long long)(v / 10000ULL) - 11644473600000LL;
    epoch_to_systemtime(ms, st); return TRUE;
}
DWORD GetTimeZoneInformation(TIME_ZONE_INFORMATION* tzi) { if (tzi) memset(tzi, 0, sizeof(*tzi)); return 0; }

// ---------------------------------------------------------------------------
// handles, threads, synchronization
// ---------------------------------------------------------------------------
enum class HType { Thread, Event, Mutex, Semaphore, File };
struct HObj {
    HType type;
    std::thread thread;
    std::mutex mu;
    std::condition_variable cv;
    bool manual = false;
    bool signaled = false;
    long long count = 0;
    long long maxcount = 0;
    int fd = -1;
    DWORD tid = 0;
    bool joinable = false;
    bool closed = false;
};
static std::mutex g_hlock;
static std::unordered_map<uintptr_t, std::shared_ptr<HObj>> g_handles;
static uintptr_t g_next_handle = 0x1000;

static HANDLE new_handle(std::shared_ptr<HObj> h) {
    std::lock_guard<std::mutex> lk(g_hlock);
    uintptr_t id = g_next_handle++;
    g_handles[id] = std::move(h);
    return (HANDLE)id;
}
static std::shared_ptr<HObj> get_handle(HANDLE h) {
    std::lock_guard<std::mutex> lk(g_hlock);
    auto it = g_handles.find((uintptr_t)h);
    return it == g_handles.end() ? nullptr : it->second;
}

struct ThreadStartThunk { LPTHREAD_START_ROUTINE fn; LPVOID param; };
static void thread_trampoline(std::shared_ptr<HObj> h, LPTHREAD_START_ROUTINE fn, LPVOID param) {
    fn(param);
    {
        std::lock_guard<std::mutex> lk(h->mu);
        h->signaled = true;
    }
    h->cv.notify_all();
}
HANDLE CreateThread(SECURITY_ATTRIBUTES*, size_t, LPTHREAD_START_ROUTINE fn, LPVOID param, DWORD, DWORD* tid) {
    auto h = std::make_shared<HObj>(); h->type = HType::Thread;
    HANDLE handle = new_handle(h);
    h->thread = std::thread(thread_trampoline, h, fn, param);
    h->joinable = true;
    h->tid = (DWORD)(uintptr_t)handle;
    if (tid) *tid = h->tid;
    return handle;
}
void ExitThread(DWORD) { throw std::runtime_error("ExitThread"); }
HANDLE CreateEventW(SECURITY_ATTRIBUTES*, BOOL manual, BOOL initial, const wchar_t*) { auto h = std::make_shared<HObj>(); h->type = HType::Event; h->manual = manual; h->signaled = initial; return new_handle(h); }
HANDLE CreateEventA(SECURITY_ATTRIBUTES*, BOOL manual, BOOL initial, const char*) { return CreateEventW(nullptr, manual, initial, nullptr); }
HANDLE CreateEvent(SECURITY_ATTRIBUTES*, BOOL manual, BOOL initial, const char*) { return CreateEventW(nullptr, manual, initial, nullptr); }
HANDLE CreateMutexW(SECURITY_ATTRIBUTES*, BOOL initial, const wchar_t*) { auto h = std::make_shared<HObj>(); h->type = HType::Mutex; h->signaled = !initial; return new_handle(h); }
HANDLE CreateMutex(SECURITY_ATTRIBUTES*, BOOL initial, const char*) { return CreateMutexW(nullptr, initial, nullptr); }
HANDLE CreateSemaphoreW(SECURITY_ATTRIBUTES*, LONG initial, LONG max, const wchar_t*) { auto h = std::make_shared<HObj>(); h->type = HType::Semaphore; h->count = initial; h->maxcount = max; h->signaled = initial > 0; return new_handle(h); }
BOOL SetEvent(HANDLE hh) { auto h = get_handle(hh); if (!h) return FALSE; { std::lock_guard<std::mutex> lk(h->mu); h->signaled = true; } h->cv.notify_all(); return TRUE; }
BOOL ResetEvent(HANDLE hh) { auto h = get_handle(hh); if (!h) return FALSE; { std::lock_guard<std::mutex> lk(h->mu); h->signaled = false; } return TRUE; }
BOOL ReleaseMutex(HANDLE hh) { auto h = get_handle(hh); if (!h) return FALSE; { std::lock_guard<std::mutex> lk(h->mu); h->signaled = true; } h->cv.notify_all(); return TRUE; }
DWORD WaitForSingleObject(HANDLE hh, DWORD ms) {
    auto h = get_handle(hh);
    if (!h) return WAIT_FAILED;
    std::unique_lock<std::mutex> lk(h->mu);
    auto ready = [&]() {
        if (h->type == HType::Thread) return h->signaled;
        if (h->type == HType::Semaphore) return h->count > 0;
        if (h->type == HType::Mutex) return h->signaled;
        return h->signaled;
    };
    if (h->type == HType::Thread && h->joinable) {
        // cannot join while holding h->mu? thread uses h->mu at exit; release
        lk.unlock();
        if (ms == INFINITE) h->thread.join();
        else {
            auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
            while (!h->signaled && std::chrono::steady_clock::now() < deadline) Sleep(1);
            if (h->signaled && h->thread.joinable()) h->thread.join();
        }
        return h->signaled ? WAIT_OBJECT_0 : WAIT_TIMEOUT;
    }
    if (ready()) {
        if (h->type == HType::Event && !h->manual) h->signaled = false;
        else if (h->type == HType::Mutex) h->signaled = false;
        else if (h->type == HType::Semaphore) { if (h->count > 0) h->count--; if (h->count == 0) h->signaled = false; }
        return WAIT_OBJECT_0;
    }
    if (ms == 0) return WAIT_TIMEOUT;
    if (ms == INFINITE) h->cv.wait(lk, ready); else h->cv.wait_for(lk, std::chrono::milliseconds(ms), ready);
    if (!ready()) return WAIT_TIMEOUT;
    if (h->type == HType::Event && !h->manual) h->signaled = false;
    else if (h->type == HType::Mutex) h->signaled = false;
    else if (h->type == HType::Semaphore) { if (h->count > 0) h->count--; if (h->count == 0) h->signaled = false; }
    return WAIT_OBJECT_0;
}
DWORD WaitForMultipleObjects(DWORD count, const HANDLE* handles, BOOL all, DWORD ms) {
    if (count == 0) return WAIT_TIMEOUT;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    for (;;) {
        if (all) {
            bool ok = true;
            for (DWORD i = 0; i < count; i++) { auto h = get_handle(handles[i]); if (!h) return WAIT_FAILED; std::lock_guard<std::mutex> lk(h->mu); if (h->type == HType::Semaphore ? h->count == 0 : !h->signaled) { ok = false; break; } }
            if (ok) { for (DWORD i = 0; i < count; i++) { auto h = get_handle(handles[i]); std::lock_guard<std::mutex> lk(h->mu); if (h->type == HType::Event && !h->manual) h->signaled = false; else if (h->type == HType::Mutex) h->signaled = false; else if (h->type == HType::Semaphore && h->count > 0) { h->count--; if (!h->count) h->signaled = false; } } return WAIT_OBJECT_0; }
        } else {
            for (DWORD i = 0; i < count; i++) {
                auto h = get_handle(handles[i]); if (!h) return WAIT_FAILED;
                std::lock_guard<std::mutex> lk(h->mu);
                bool ready = (h->type == HType::Semaphore) ? h->count > 0 : h->signaled;
                if (ready) { if (h->type == HType::Event && !h->manual) h->signaled = false; else if (h->type == HType::Mutex) h->signaled = false; else if (h->type == HType::Semaphore) { h->count--; if (!h->count) h->signaled = false; } return WAIT_OBJECT_0 + i; }
            }
        }
        if (ms != INFINITE && std::chrono::steady_clock::now() >= deadline) return WAIT_TIMEOUT;
        Sleep(1);
    }
}
BOOL CloseHandle(HANDLE hh) {
    std::shared_ptr<HObj> h;
    { std::lock_guard<std::mutex> lk(g_hlock); auto it = g_handles.find((uintptr_t)hh); if (it == g_handles.end()) return FALSE; h = it->second; g_handles.erase(it); }
    if (!h) return FALSE;
    if (h->type == HType::Thread) {
        if (h->joinable && h->thread.joinable()) { if (h->thread.get_id() != std::this_thread::get_id()) h->thread.join(); else h->thread.detach(); }
    }
    if (h->type == HType::File && h->fd >= 0) ::close(h->fd);
    return TRUE;
}
DWORD GetCurrentThreadId(void) { return (DWORD)(uintptr_t)pthread_self(); }
DWORD GetCurrentProcessId(void) { return (DWORD)getpid(); }
HANDLE GetCurrentThread(void) { return (HANDLE)(uintptr_t)pthread_self(); }
HANDLE GetCurrentProcess(void) { return (HANDLE)(uintptr_t)getpid(); }
HANDLE OpenThread(DWORD, BOOL, DWORD tid) { (void)tid; SetLastError(87); return NULL; }
BOOL SetThreadPriority(HANDLE, int) { return TRUE; }
BOOL SetPriorityClass(HANDLE, DWORD) { return TRUE; }
static thread_local DWORD g_lasterr = 0;
DWORD GetLastError(void) { return g_lasterr; }
void SetLastError(DWORD e) { g_lasterr = e; }

// ---------------------------------------------------------------------------
// files
// ---------------------------------------------------------------------------
static std::string narrow_path(const wchar_t* w) {
    if (!w) return "";
    std::string out;
    for (; *w; w++) {
        unsigned int c = (unsigned int)*w;
        if (c < 0x80) out.push_back((char)c);
        else if (c < 0x800) { out.push_back((char)(0xC0 | (c >> 6))); out.push_back((char)(0x80 | (c & 0x3F))); }
        else { out.push_back((char)(0xE0 | (c >> 12))); out.push_back((char)(0x80 | ((c >> 6) & 0x3F))); out.push_back((char)(0x80 | (c & 0x3F))); }
    }
    return out;
}
static HANDLE open_file_common(const std::string& p, DWORD access, DWORD disp, DWORD flags) {
    bool want_write = (access & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_ALL)) != 0;
    bool want_read = (access & (GENERIC_READ | FILE_READ_DATA | GENERIC_ALL)) != 0;
    if (!want_read && !want_write) want_read = true;
    int oflags = O_CLOEXEC;
    bool create = false;
    if (disp == CREATE_NEW) { oflags |= O_CREAT | O_EXCL; create = true; }
    else if (disp == CREATE_ALWAYS) { oflags |= O_CREAT | O_TRUNC; create = true; }
    else if (disp == OPEN_ALWAYS) { oflags |= O_CREAT; create = true; }
    else if (disp == TRUNCATE_EXISTING) { oflags |= O_TRUNC; }
    if (want_write) oflags |= O_RDWR; else oflags |= O_RDONLY;
    int fd = ::open(p.c_str(), oflags, 0666);
    if (fd < 0 && create && !want_write) { fd = ::open(p.c_str(), O_RDONLY | oflags, 0666); }
    if (fd < 0) { g_lasterr = (errno == ENOENT) ? ERROR_FILE_NOT_FOUND : ERROR_ACCESS_DENIED; return INVALID_HANDLE_VALUE; }
    struct stat st; if (fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && !(oflags & O_DIRECTORY)) {}
    auto h = std::make_shared<HObj>(); h->type = HType::File; h->fd = fd; h->signaled = true;
    return new_handle(h);
}
HANDLE CreateFileW(const wchar_t* name, DWORD access, DWORD, SECURITY_ATTRIBUTES*, DWORD disp, DWORD flags, HANDLE) {
    std::string p = narrow_path(name);
    return open_file_common(p, access, disp, flags);
}
HANDLE CreateFileA(const char* name, DWORD access, DWORD, SECURITY_ATTRIBUTES*, DWORD disp, DWORD flags, HANDLE) {
    return open_file_common(name ? name : "", access, disp, flags);
}
BOOL ReadFile(HANDLE hh, void* buf, DWORD n, DWORD* read, void*) {
    auto h = get_handle(hh); if (!h || h->type != HType::File || h->fd < 0) return FALSE;
    ssize_t r = ::read(h->fd, buf, n);
    if (r < 0) { g_lasterr = errno; return FALSE; }
    if (read) *read = (DWORD)r;
    return TRUE;
}
BOOL WriteFile(HANDLE hh, const void* buf, DWORD n, DWORD* written, void*) {
    auto h = get_handle(hh); if (!h || h->type != HType::File || h->fd < 0) return FALSE;
    ssize_t r = ::write(h->fd, buf, n);
    if (r < 0) { g_lasterr = errno; return FALSE; }
    if (written) *written = (DWORD)r;
    return TRUE;
}
DWORD GetFileAttributesW(const wchar_t* name) {
    struct stat st; if (!name || stat(narrow_path(name).c_str(), &st) != 0) return INVALID_FILE_ATTRIBUTES;
    DWORD a = FILE_ATTRIBUTE_NORMAL; if (S_ISDIR(st.st_mode)) a = FILE_ATTRIBUTE_DIRECTORY; return a;
}
BOOL GetFileAttributesExW(const wchar_t* name, int, WIN32_FILE_ATTRIBUTE_DATA* data) {
    struct stat st; if (!name || stat(narrow_path(name).c_str(), &st) != 0) { g_lasterr = ERROR_FILE_NOT_FOUND; return FALSE; }
    if (data) {
        memset(data, 0, sizeof(*data));
        data->dwFileAttributes = S_ISDIR(st.st_mode) ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
        data->nFileSizeLow = (DWORD)(st.st_size & 0xFFFFFFFF);
        data->nFileSizeHigh = (DWORD)(((uint64_t)st.st_size) >> 32);
        ULONGLONG t = (ULONGLONG)(st.st_mtime + 11644473600LL) * 10000000ULL;
        data->ftLastWriteTime.dwLowDateTime = (DWORD)t; data->ftLastWriteTime.dwHighDateTime = (DWORD)(t >> 32);
    }
    return TRUE;
}
BOOL DeleteFileW(const wchar_t* name) { return unlink(narrow_path(name).c_str()) == 0; }
HANDLE GetStdHandle(DWORD n) { if (n == STD_OUTPUT_HANDLE || n == STD_ERROR_HANDLE) return (HANDLE)(intptr_t)1; return (HANDLE)(intptr_t)0; }
BOOL GetConsoleMode(HANDLE, DWORD* m) { if (m) *m = 0; return TRUE; }
BOOL SetConsoleMode(HANDLE, DWORD) { return TRUE; }
BOOL SetConsoleTextAttribute(HANDLE, WORD) { return TRUE; }
BOOL GetConsoleScreenBufferInfo(HANDLE, CONSOLE_SCREEN_BUFFER_INFO* i) {
    if (i) { memset(i, 0, sizeof(*i)); i->dwSize = {80, 25}; i->srWindow = {0, 0, 79, 24}; i->dwMaximumWindowSize = {80, 25}; }
    return TRUE;
}
BOOL SetConsoleCursorPosition(HANDLE, COORD) { return TRUE; }
BOOL FillConsoleOutputAttribute(HANDLE, WORD, DWORD, COORD, DWORD* w) { if (w) *w = 0; return TRUE; }
BOOL FillConsoleOutputCharacterA(HANDLE, CHAR, DWORD, COORD, DWORD* w) { if (w) *w = 0; return TRUE; }

// ---------------------------------------------------------------------------
// PE loader / fake ntdll / module APIs
// ---------------------------------------------------------------------------
struct LoadedPe { uint8_t* base; size_t size; std::unordered_map<std::string, void*> exports; };
static std::unordered_map<std::string, LoadedPe> g_pe_modules;
static std::unordered_map<std::string, void*> g_ntdll_exports;
static std::string g_exe_path;

static uintptr_t apply_relocs(uint8_t* img, uintptr_t load_base, uintptr_t preferred) {
    auto dos = (IMAGE_DOS_HEADER*)img;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    auto nt = (IMAGE_NT_HEADERS*)(img + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    auto& reloc = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (!reloc.VirtualAddress || !reloc.Size) return 0;
    int64_t delta = (int64_t)load_base - (int64_t)preferred;
    if (!delta) return 0;
    auto cur = img + reloc.VirtualAddress;
    auto end = cur + reloc.Size;
    uintptr_t count = 0;
    while (cur + sizeof(IMAGE_BASE_RELOCATION) <= end) {
        auto blk = (IMAGE_BASE_RELOCATION*)cur;
        if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) break;
        uint32_t n = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        auto ent = (WORD*)(cur + sizeof(IMAGE_BASE_RELOCATION));
        for (uint32_t i = 0; i < n; i++) {
            uint16_t type = ent[i] >> 12, off = ent[i] & 0xFFF;
            uint8_t* p = img + blk->VirtualAddress + off;
            if (type == IMAGE_REL_BASED_DIR64) { *(uint64_t*)p += delta; count++; }
            else if (type == IMAGE_REL_BASED_HIGHLOW) { *(uint32_t*)p += (uint32_t)delta; count++; }
        }
        cur += blk->SizeOfBlock;
    }
    return count;
}
static LoadedPe* load_pe_file(const std::string& path, const std::string& name) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return nullptr;
    f.seekg(0, std::ios::end); size_t fsz = (size_t)f.tellg(); f.seekg(0);
    std::vector<uint8_t> file(fsz); if (!file.empty()) f.read((char*)file.data(), fsz);
    if (file.size() < sizeof(IMAGE_DOS_HEADER)) return nullptr;
    auto dos = (IMAGE_DOS_HEADER*)file.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
    if ((size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > file.size()) return nullptr;
    auto nt = (IMAGE_NT_HEADERS*)(file.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;
    size_t img_size = nt->OptionalHeader.SizeOfImage;
    if (!img_size) return nullptr;
    uint8_t* img = (uint8_t*)mmap(nullptr, img_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (img == MAP_FAILED) return nullptr;
    memset(img, 0, img_size);
    size_t hdr = std::min<size_t>(nt->OptionalHeader.SizeOfHeaders, file.size());
    memcpy(img, file.data(), hdr);
    auto sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        size_t va = sec[i].VirtualAddress;
        size_t raw = sec[i].PointerToRawData;
        size_t rawsz = sec[i].SizeOfRawData;
        size_t vsz = sec[i].Misc.VirtualSize;
        size_t n = std::min(rawsz, file.size() > raw ? file.size() - raw : (size_t)0);
        if (va + n <= img_size && n) memcpy(img + va, file.data() + raw, n);
        if (vsz && va + vsz > img_size) {}
    }
    uintptr_t preferred = nt->OptionalHeader.ImageBase;
    apply_relocs(img, (uintptr_t)img, preferred);
    LoadedPe lp; lp.base = img; lp.size = img_size;
    // parse exports
    auto& edir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (edir.VirtualAddress && edir.Size && edir.VirtualAddress + edir.Size <= img_size) {
        auto exp = (IMAGE_EXPORT_DIRECTORY*)(img + edir.VirtualAddress);
        if (exp->AddressOfNames && exp->AddressOfNameOrdinals && exp->AddressOfFunctions) {
            auto names = (DWORD*)(img + exp->AddressOfNames);
            auto ords = (WORD*)(img + exp->AddressOfNameOrdinals);
            auto funcs = (DWORD*)(img + exp->AddressOfFunctions);
            for (DWORD i = 0; i < exp->NumberOfNames; i++) {
                const char* nm = (const char*)(img + names[i]);
                DWORD frva = funcs[ords[i]];
                if (frva >= edir.VirtualAddress && frva < edir.VirtualAddress + edir.Size) continue;
                lp.exports[nm] = img + frva;
            }
        }
    }
    std::string key = name; for (auto& c : key) c = (char)tolower((unsigned char)c);
    g_pe_modules[key] = lp;
    return &g_pe_modules[key];
}
static inline void* gp(void* p) {
    if (!p) return nullptr;
    void* h = UnicornMem::UcToHost((uint64_t)p);
    return h ? h : p;
}
static inline uint64_t gp_u(uint64_t a) {
    if (!a) return 0;
    void* h = UnicornMem::UcToHost(a);
    return h ? (uint64_t)h : a;
}
static void register_ntdll_exports() {
    // functions that KEVLAR's handlers call through __NtRoutine / GetProcAddress
    g_ntdll_exports["RtlPcToFileHeader"] = (void*)(uintptr_t)+[](void* pc, void** base) -> void* {
        // find mapped module containing pc
        uint64_t addr = (uint64_t)pc;
        void* result = nullptr;
        if (addr >= 0xFFFFF80100000000ULL && addr < 0xFFFFF80100000000ULL + 0x10000000ULL) result = (void*)0xFFFFF80100000000ULL;
        else {
            for (auto& kv : g_pe_modules) { uint64_t b = (uint64_t)kv.second.base; if (addr >= b && addr < b + kv.second.size) { result = kv.second.base; break; } }
            if (!result) {
                for (auto& m : UnicornEmu::MappedSysMods) { if (addr >= m.UcBase && addr < m.UcBase + m.Size) { result = (void*)m.UcBase; break; } }
            }
        }
        if (base) *(void**)gp(base) = result;
        return result;
    };
    g_ntdll_exports["RtlGetVersion"] = (void*)(uintptr_t)+[](RTL_OSVERSIONINFOW* vi) -> LONG { vi = (RTL_OSVERSIONINFOW*)gp(vi); if (!vi) return 0xC0000005; vi->dwMajorVersion = 10; vi->dwMinorVersion = 0; vi->dwBuildNumber = 26100; vi->dwPlatformId = 2; return 0; };
    g_ntdll_exports["RtlRandomEx"] = (void*)(uintptr_t)+[](unsigned long* seed) -> uint64_t { seed = (unsigned long*)gp(seed); if (!seed) return 0; *seed = (*seed * 1103515245u + 12345u); return *seed; };
    g_ntdll_exports["RtlTimeToTimeFields"] = (void*)(uintptr_t)+[](LARGE_INTEGER* t, void* tf) -> void { t = (LARGE_INTEGER*)gp(t); tf = gp(tf); if (!t || !tf) return; long long ms = (long long)(t->QuadPart / 10000ULL) - 11644473600000LL; SYSTEMTIME st; epoch_to_systemtime(ms, &st); auto p = (SHORT*)tf; p[0]=st.wYear; p[1]=st.wMonth; p[2]=st.wDay; p[3]=st.wHour; p[4]=st.wMinute; p[5]=st.wSecond; p[6]=st.wMilliseconds; p[7]=st.wDayOfWeek; };
    g_ntdll_exports["RtlTimeFieldsToTime"] = (void*)(uintptr_t)+[](void* tf, LARGE_INTEGER* t) -> BOOLEAN { tf = gp(tf); t = (LARGE_INTEGER*)gp(t); if (!tf || !t) return FALSE; auto p = (SHORT*)tf; SYSTEMTIME st{}; st.wYear=p[0]; st.wMonth=p[1]; st.wDay=p[2]; st.wHour=p[3]; st.wMinute=p[4]; st.wSecond=p[5]; st.wMilliseconds=p[6]; FILETIME ft{}; SystemTimeToFileTime(&st, &ft); t->QuadPart = ((long long)ft.dwHighDateTime << 32) | ft.dwLowDateTime; return TRUE; };
    g_ntdll_exports["RtlGUIDFromString"] = (void*)(uintptr_t)+[](void* us, GUID* g) -> LONG { us = gp(us); g = (GUID*)gp(g); if (!us || !g) return 0xC0000005; auto u = (UNICODE_STRING*)us; if (!u->Buffer) return 0xC000000D; const wchar_t* ubuf = (const wchar_t*)gp(u->Buffer); unsigned int d[11] = {0}; int di = 0; const wchar_t* q = ubuf; if (*q == L'{') q++; for (; *q && di < 11; ) { unsigned int v = 0; int got = 0; while (*q) { wchar_t c = *q; int x = (c >= L'0' && c <= L'9') ? (int)(c - L'0') : (c >= L'a' && c <= L'f') ? (int)(c - L'a' + 10) : (c >= L'A' && c <= L'F') ? (int)(c - L'A' + 10) : -1; if (x < 0) break; v = (v << 4) | (unsigned)x; got = 1; q++; } if (!got) { q++; continue; } d[di++] = v; } g->Data1=d[0]; g->Data2=(USHORT)d[1]; g->Data3=(USHORT)d[2]; g->Data4[0]=(UCHAR)d[3]; g->Data4[1]=(UCHAR)d[4]; for(int i=0;i<6;i++) g->Data4[2+i]=(UCHAR)d[5+i]; return 0; };
    g_ntdll_exports["RtlStringFromGUID"] = (void*)(uintptr_t)+[](GUID* g, void* us) -> LONG { g = (GUID*)gp(g); us = gp(us); if (!g || !us) return 0xC0000005; auto u = (UNICODE_STRING*)us; wchar_t tmp[64]; swprintf_s(tmp, 64, L"{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}", g->Data1, g->Data2, g->Data3, g->Data4[0], g->Data4[1], g->Data4[2], g->Data4[3], g->Data4[4], g->Data4[5], g->Data4[6], g->Data4[7], g->Data4[8], g->Data4[9]); size_t n = wcslen(tmp); uint64_t ub = UnicornMem::AllocateVariable(UnicornThread::GetCurrentEngine(), (n+1)*sizeof(wchar_t), "GuidStr"); if (ub) { void* uh = UnicornMem::UcToHost(ub); memcpy(uh, tmp, (n+1)*sizeof(wchar_t)); u->Buffer = (wchar_t*)ub; } else { u->Buffer = (wchar_t*)malloc((n+1)*sizeof(wchar_t)); memcpy(u->Buffer, tmp, (n+1)*sizeof(wchar_t)); } u->Length = (USHORT)(n*2); u->MaximumLength = (USHORT)((n+1)*2); return 0; };
    g_ntdll_exports["NtQuerySystemInformation"] = (void*)(uintptr_t)+[](ULONG cls, void* buf, ULONG len, PULONG retlen) -> LONG {
        if (cls == 0x05) {
            struct FakeProc { uint64_t Pid; const wchar_t* Name; };
            static const FakeProc Procs[] = {
                { 4, L"System" },
                { KEVLAR_FAKE_SERVICE_PID, L"Service.exe" },
                { KEVLAR_FAKE_GAME_PID, L"Game.exe" },
            };
            const ULONG RecSize = 0x100;
            const ULONG ProcCount = (ULONG)(sizeof(Procs) / sizeof(Procs[0]));
            const ULONG need = RecSize * ProcCount;
            if (retlen) *retlen = need;
            if (!buf || len < need) return 0xC0000004;
            memset(buf, 0, need);

            auto Uc = UnicornThread::GetCurrentEngine();
            if (!Uc) Uc = UnicornEmu::PrimaryEngine;
            static std::mutex NamesMu;
            static std::unordered_map<uc_engine*, uint64_t> NamesByEngine;
            uint64_t NamesVa = 0;
            {
                std::lock_guard<std::mutex> Lk(NamesMu);
                auto It = NamesByEngine.find(Uc);
                if (It != NamesByEngine.end()) NamesVa = It->second;
                else if (Uc) {
                    NamesVa = UnicornMem::AllocateVariable(Uc, 0x100, "ProcessNames");
                    if (NamesVa) NamesByEngine[Uc] = NamesVa;
                }
            }
            auto HostNames = NamesVa ? (wchar_t*)UnicornMem::UcToHost(NamesVa) : nullptr;
            size_t NameOff = 0;
            for (ULONG i = 0; i < ProcCount; i++) {
                auto* p = (uint8_t*)buf + i * RecSize;
                *(uint32_t*)(p + 0x00) = (i + 1 < ProcCount) ? RecSize : 0; // NextEntryOffset
                *(uint32_t*)(p + 0x04) = 0;      // NumberOfThreads
                *(uint32_t*)(p + 0x48) = 8;      // BasePriority
                *(uint64_t*)(p + 0x50) = Procs[i].Pid;
                *(uint64_t*)(p + 0x58) = (i == 0) ? 0 : 4;
                *(uint32_t*)(p + 0x64) = 1;      // SessionId
                size_t NameLen = wcslen(Procs[i].Name);
                if (HostNames && (NameOff + NameLen + 1) * sizeof(wchar_t) <= 0x100) {
                    memcpy(HostNames + NameOff, Procs[i].Name, (NameLen + 1) * sizeof(wchar_t));
                    *(uint16_t*)(p + 0x38) = (uint16_t)(NameLen * sizeof(wchar_t));
                    *(uint16_t*)(p + 0x3a) = (uint16_t)((NameLen + 1) * sizeof(wchar_t));
                    *(uint64_t*)(p + 0x40) = NamesVa + NameOff * sizeof(wchar_t);
                    NameOff += NameLen + 1;
                }
            }
            return 0;
        }
        if (cls != 0x0B) { if (retlen) *retlen = 0; return 0; }
        struct Mod { const char* path; uint32_t size; uint32_t offset; };
        std::vector<Mod> mods = {
            {"\\SystemRoot\\system32\\ntoskrnl.exe", 0x1a00000, 0x1d},
            {"\\SystemRoot\\system32\\hal.dll", 0x30000, 0x1a},
            {"\\SystemRoot\\system32\\drivers\\fltMgr.sys", 0x91000, 0x29},
            {"\\SystemRoot\\system32\\ci.dll", 0x80000, 0x1b},
        };
        ULONG need = (ULONG)offsetof(RTL_PROCESS_MODULES, Modules) + (ULONG)mods.size() * sizeof(RTL_PROCESS_MODULE_INFORMATION);
        if (retlen) *retlen = need;
        if (!buf || len < need) return 0xC0000004;
        auto out = (RTL_PROCESS_MODULES*)buf;
        out->NumberOfModules = (uint32_t)mods.size();
        uint8_t* base = (uint8_t*)buf + offsetof(RTL_PROCESS_MODULES, Modules);
        for (size_t i = 0; i < mods.size(); i++) {
            auto* m = (RTL_PROCESS_MODULE_INFORMATION*)(base + i * sizeof(RTL_PROCESS_MODULE_INFORMATION));
            memset(m, 0, sizeof(*m));
            m->ImageBase = 0xfffff80000000000ULL + i * 0x10000000ULL;
            m->ImageSize = mods[i].size;
            m->OffsetToFileName = (uint16_t)(strrchr(mods[i].path, '\\') - mods[i].path + 1);
            m->FullPathName[0] = 0;
            strncpy((char*)m->FullPathName, mods[i].path, 255);
        }
        return 0;
    };
    g_ntdll_exports["NtCreateFile"] = (void*)(uintptr_t)+[](PHANDLE fh, ACCESS_MASK, OBJECT_ATTRIBUTES* oa, PVOID iosb, void*, ULONG, ULONG, ULONG, ULONG, void*, ULONG) -> LONG {
        if (!fh || !oa) return 0xC0000005;
        UNICODE_STRING* un = oa->ObjectName; std::string p;
        if (un && un->Buffer) { std::string raw((const char*)un->Buffer, un->Length); p = narrow_path(un->Buffer); }
        // rewrite \??\C:\... to local path if possible
        if (p.rfind("\\??\\", 0) == 0) p = p.substr(4);
        for (auto& c : p) if (c == '\\') c = '/';
        HANDLE h = open_file_common(p, 0x100001, OPEN_ALWAYS, 0);
        if (h == INVALID_HANDLE_VALUE) return 0xC0000034;
        *fh = h; if (iosb) { ((_IO_STATUS_BLOCK*)iosb)->Status = 0; ((_IO_STATUS_BLOCK*)iosb)->Information = 1; }
        return 0;
    };
    g_ntdll_exports["NtOpenFile"] = g_ntdll_exports["NtCreateFile"];
    g_ntdll_exports["NtReadFile"] = (void*)(uintptr_t)+[](HANDLE h, HANDLE, PVOID, PVOID, PVOID iosb, PVOID buf, ULONG len, PLARGE_INTEGER off, PULONG) -> LONG { DWORD rd=0; BOOL ok = ReadFile(h, buf, len, &rd, nullptr); if (iosb) { ((_IO_STATUS_BLOCK*)iosb)->Status = ok?0:0xC0000005; ((_IO_STATUS_BLOCK*)iosb)->Information = rd; } return ok?0:0xC0000005; };
    g_ntdll_exports["NtWriteFile"] = (void*)(uintptr_t)+[](HANDLE h, HANDLE, PVOID, PVOID, PVOID iosb, PVOID buf, ULONG len, PLARGE_INTEGER, PULONG) -> LONG { DWORD wr=0; BOOL ok = WriteFile(h, buf, len, &wr, nullptr); if (iosb) { ((_IO_STATUS_BLOCK*)iosb)->Status = ok?0:0xC0000005; ((_IO_STATUS_BLOCK*)iosb)->Information = wr; } return ok?0:0xC0000005; };
    g_ntdll_exports["NtClose"] = (void*)(uintptr_t)+[](HANDLE h) -> LONG { CloseHandle(h); return 0; };
    g_ntdll_exports["NtFlushBuffersFile"] = (void*)(uintptr_t)+[](HANDLE, PVOID) -> LONG { return 0; };
    g_ntdll_exports["NtSetInformationFile"] = (void*)(uintptr_t)+[](HANDLE, PVOID, PVOID, ULONG, ULONG) -> LONG { return 0; };
    g_ntdll_exports["NtQueryInformationFile"] = (void*)(uintptr_t)+[](HANDLE, PVOID iosb, PVOID info, ULONG len, ULONG) -> LONG { if (info && len) memset(info, 0, len); if (iosb) { ((_IO_STATUS_BLOCK*)iosb)->Status = 0; ((_IO_STATUS_BLOCK*)iosb)->Information = 0; } return 0; };
    g_ntdll_exports["NtQueryDirectoryFile"] = (void*)(uintptr_t)+[](HANDLE, HANDLE, PVOID, PVOID, PVOID iosb, PVOID info, ULONG len, ULONG, BOOLEAN, PVOID, BOOLEAN) -> LONG { if (info && len) memset(info, 0, len); if (iosb) { ((_IO_STATUS_BLOCK*)iosb)->Status = 0; ((_IO_STATUS_BLOCK*)iosb)->Information = 0; } return 0; };
    g_ntdll_exports["NtOpenDirectoryObject"] = (void*)(uintptr_t)+[](PHANDLE h, ACCESS_MASK, OBJECT_ATTRIBUTES*) -> LONG { if (h) *h = (HANDLE)0x2003; return 0; };
    g_ntdll_exports["ZwOpenSymbolicLinkObject"] = (void*)(uintptr_t)+[](PHANDLE h, ACCESS_MASK, OBJECT_ATTRIBUTES*) -> LONG { if (h) *h = (HANDLE)0x2004; return 0; };
    g_ntdll_exports["ZwMakeTemporaryObject"] = (void*)(uintptr_t)+[](HANDLE) -> LONG { return 0; };
    g_ntdll_exports["NtQueryInformationProcess"] = (void*)(uintptr_t)+[](HANDLE, ULONG, PVOID info, ULONG len, PULONG retlen) -> LONG { if (info && len) memset(info, 0, len); if (retlen) *retlen = len; return 0; };
    g_ntdll_exports["NtQueryVirtualMemory"] = (void*)(uintptr_t)+[](HANDLE, PVOID, ULONG, PVOID info, ULONG len, PULONG retlen) -> LONG { if (info && len) memset(info, 0, len); if (retlen) *retlen = len; return 0; };
    g_ntdll_exports["NtMapViewOfSection"] = (void*)(uintptr_t)+[](HANDLE, HANDLE, PVOID* base, ULONG, ULONG, PLARGE_INTEGER, PSIZE_T viewsize, ULONG, ULONG, ULONG) -> LONG { static uint64_t fake = 0x50000000; if (base) *base = (void*)(fake += 0x100000); if (viewsize) *viewsize = 0x1000; return 0; };
    g_ntdll_exports["NtUnmapViewOfSection"] = (void*)(uintptr_t)+[](HANDLE, PVOID) -> LONG { return 0; };
    g_ntdll_exports["NtProtectVirtualMemory"] = (void*)(uintptr_t)+[](HANDLE, PVOID*, PSIZE_T, ULONG, PULONG old) -> LONG { if (old) *old = PAGE_READWRITE; return 0; };
    g_ntdll_exports["NtAllocateVirtualMemory"] = (void*)(uintptr_t)+[](HANDLE, PVOID* base, ULONG_PTR, PSIZE_T size, ULONG, ULONG) -> LONG { if (base && !*base) *base = (void*)0x60000000; return 0; };
    g_ntdll_exports["NtFreeVirtualMemory"] = (void*)(uintptr_t)+[](HANDLE, PVOID*, PSIZE_T, ULONG) -> LONG { return 0; };
    g_ntdll_exports["NtReadVirtualMemory"] = (void*)(uintptr_t)+[](HANDLE, void*, void*, SIZE_T, PSIZE_T n) -> LONG { if (n) *n = 0; return 0; };
    g_ntdll_exports["NtWriteVirtualMemory"] = (void*)(uintptr_t)+[](HANDLE, void*, void*, SIZE_T, PSIZE_T n) -> LONG { if (n) *n = 0; return 0; };
    g_ntdll_exports["NtDuplicateObject"] = (void*)(uintptr_t)+[](HANDLE, HANDLE, HANDLE, PHANDLE out, ACCESS_MASK, ULONG, ULONG) -> LONG { if (out) *out = (HANDLE)0x3000; return 0; };
    g_ntdll_exports["NtDeviceIoControlFile"] = (void*)(uintptr_t)+[](HANDLE, HANDLE, PVOID, PVOID, PVOID iosb, ULONG, PVOID, ULONG, PVOID, ULONG) -> LONG { if (iosb) { ((_IO_STATUS_BLOCK*)iosb)->Status = 0; ((_IO_STATUS_BLOCK*)iosb)->Information = 0; } return 0; };
    g_ntdll_exports["NtOpenKey"] = (void*)(uintptr_t)+[](PHANDLE h, ACCESS_MASK, OBJECT_ATTRIBUTES*) -> LONG { if (h) *h = (HANDLE)0x4000; return 0; };
    g_ntdll_exports["NtOpenKeyEx"] = g_ntdll_exports["NtOpenKey"];
    g_ntdll_exports["NtFlushKey"] = (void*)(uintptr_t)+[](HANDLE) -> LONG { return 0; };
    g_ntdll_exports["NtSetValueKey"] = (void*)(uintptr_t)+[](HANDLE, PVOID, ULONG, ULONG, PVOID, ULONG) -> LONG { return 0; };
    g_ntdll_exports["NtDeleteKey"] = (void*)(uintptr_t)+[](HANDLE) -> LONG { return 0; };
    g_ntdll_exports["NtEnumerateKey"] = (void*)(uintptr_t)+[](HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG) -> LONG { return 0xC0000008; };
    g_ntdll_exports["NtEnumerateValueKey"] = (void*)(uintptr_t)+[](HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG) -> LONG { return 0xC0000008; };
    g_ntdll_exports["NtDeleteValueKey"] = (void*)(uintptr_t)+[](HANDLE, PVOID) -> LONG { return 0; };
    g_ntdll_exports["NtCreateKey"] = (void*)(uintptr_t)+[](PHANDLE h, ACCESS_MASK, OBJECT_ATTRIBUTES*, ULONG, PVOID, ULONG, PULONG disp) -> LONG { if (h) *h = (HANDLE)0x4001; if (disp) *disp = 1; return 0; };
    g_ntdll_exports["NtQueryKey"] = (void*)(uintptr_t)+[](HANDLE, ULONG, PVOID info, ULONG len, PULONG retlen) -> LONG { if (info && len) memset(info, 0, len); if (retlen) *retlen = len; return 0; };
    g_ntdll_exports["NtQueryValueKey"] = (void*)(uintptr_t)+[](HANDLE, PVOID, ULONG, PVOID info, ULONG len, PULONG retlen) -> LONG { if (info && len) memset(info, 0, len); if (retlen) *retlen = 0; return 0xC0000034; };
    g_ntdll_exports["NtQueryFullAttributesFile"] = (void*)(uintptr_t)+[](OBJECT_ATTRIBUTES*, PVOID info) -> LONG { if (info) memset(info, 0, 56); return 0xC0000034; };
    g_ntdll_exports["ZwOpenSection"] = (void*)(uintptr_t)+[](PHANDLE h, ACCESS_MASK, OBJECT_ATTRIBUTES*) -> LONG { if (h) *h = (HANDLE)0x2005; return 0; };
    g_ntdll_exports["__C_specific_handler"] = (void*)(uintptr_t)+[](void*, void*, void*, void*) -> int { return 0; };
    // simple CRT string exports for passthrough
    g_ntdll_exports["wcslen"] = (void*)wcslen;
    g_ntdll_exports["wcscmp"] = (void*)wcscmp;
    g_ntdll_exports["wcsncmp"] = (void*)wcsncmp;
    g_ntdll_exports["_wcsicmp"] = (void*)_wcsicmp;
    g_ntdll_exports["_wcsnicmp"] = (void*)_wcsnicmp;
    g_ntdll_exports["_wcslwr"] = (void*)_wcslwr;
    g_ntdll_exports["wcsstr"] = (void*)wcsstr;
    g_ntdll_exports["wcsncat"] = (void*)wcsncat;
    g_ntdll_exports["_stricmp"] = (void*)_stricmp;
    g_ntdll_exports["_strnicmp"] = (void*)_strnicmp;
    g_ntdll_exports["strlen"] = (void*)strlen;
    g_ntdll_exports["strcmp"] = (void*)strcmp;
    g_ntdll_exports["strncmp"] = (void*)strncmp;
    g_ntdll_exports["strstr"] = (void*)(uintptr_t)+[](const char* a, const char* b) -> char* { return (char*)strstr(a, b); };
    g_ntdll_exports["strrchr"] = (void*)(uintptr_t)+[](const char* a, int c) -> char* { return (char*)strrchr(a, c); };
    g_ntdll_exports["toupper"] = (void*)toupper;
    g_ntdll_exports["tolower"] = (void*)tolower;
    g_ntdll_exports["RtlInitString"] = (void*)(uintptr_t)+[](void* dst, const char* src) -> void { dst = gp(dst); if (!dst) return; auto s = (STRING*)dst; src = (const char*)gp((void*)src); size_t n = src ? strlen(src) : 0; s->Length = (USHORT)n; s->MaximumLength = (USHORT)(n + 1); s->Buffer = (char*)src; };
    g_ntdll_exports["RtlInitUnicodeString"] = (void*)(uintptr_t)+[](UNICODE_STRING* dst, const wchar_t* src) -> void { dst = (UNICODE_STRING*)gp(dst); if (!dst) return; if (!src) { dst->Length = 0; dst->MaximumLength = 0; dst->Buffer = nullptr; return; } size_t n = wcslen(src); dst->Length = (USHORT)(n * sizeof(wchar_t)); dst->MaximumLength = (USHORT)((n + 1) * sizeof(wchar_t)); dst->Buffer = (wchar_t*)src; };
    g_ntdll_exports["RtlCompareString"] = (void*)(uintptr_t)+[](const STRING* a, const STRING* b, BOOLEAN ci) -> LONG { a = (const STRING*)gp((void*)a); b = (const STRING*)gp((void*)b); if (!a || !b) return 0; const unsigned char* x = (const unsigned char*)gp(a->Buffer); const unsigned char* y = (const unsigned char*)gp(b->Buffer); USHORT n = a->Length < b->Length ? a->Length : b->Length; for (USHORT i = 0; i < n; i++) { unsigned char ca = x ? x[i] : 0, cb = y ? y[i] : 0; if (ci) { if (ca >= 'A' && ca <= 'Z') ca += 32; if (cb >= 'A' && cb <= 'Z') cb += 32; } if (ca != cb) return (LONG)ca - (LONG)cb; } return (LONG)a->Length - (LONG)b->Length; };
    g_ntdll_exports["RtlCompareUnicodeString"] = (void*)(uintptr_t)+[](const UNICODE_STRING* a, const UNICODE_STRING* b, BOOLEAN ci) -> LONG { a = (const UNICODE_STRING*)gp((void*)a); b = (const UNICODE_STRING*)gp((void*)b); if (!a || !b) return 0; const wchar_t* x = (const wchar_t*)gp(a->Buffer); const wchar_t* y = (const wchar_t*)gp(b->Buffer); USHORT na = a->Length / sizeof(wchar_t), nb = b->Length / sizeof(wchar_t); USHORT n = na < nb ? na : nb; for (USHORT i = 0; i < n; i++) { wchar_t ca = x ? x[i] : 0, cb = y ? y[i] : 0; if (ci) { if (ca >= L'A' && ca <= L'Z') ca += 32; if (cb >= L'A' && cb <= L'Z') cb += 32; } if (ca != cb) return (LONG)ca - (LONG)cb; } return (LONG)na - (LONG)nb; };
    g_ntdll_exports["RtlEqualUnicodeString"] = (void*)(uintptr_t)+[](const UNICODE_STRING* a, const UNICODE_STRING* b, BOOLEAN ci) -> BOOLEAN { auto fn = (LONG(*)(const UNICODE_STRING*, const UNICODE_STRING*, BOOLEAN))g_ntdll_exports["RtlCompareUnicodeString"]; return fn(a, b, ci) == 0; };
    g_ntdll_exports["RtlMultiByteToUnicodeN"] = (void*)(uintptr_t)+[](wchar_t* dst, ULONG maxBytes, PULONG bytesOut, const char* src, ULONG srcLen) -> LONG { dst = (wchar_t*)gp(dst); src = (const char*)gp((void*)src); bytesOut = (PULONG)gp(bytesOut); if (!dst || !src) { if (bytesOut) *bytesOut = 0; return 0; } ULONG out = 0; for (ULONG i = 0; i < srcLen && out + 2 <= maxBytes; i++) { dst[out / 2] = (wchar_t)(unsigned char)src[i]; out += 2; } if (bytesOut) *bytesOut = out; return 0; };
    g_ntdll_exports["RtlWriteRegistryValue"] = (void*)(uintptr_t)+[](ULONG, const wchar_t*, const wchar_t*, ULONG, void*, ULONG) -> LONG { return 0; };
    g_ntdll_exports["RtlDeleteRegistryValue"] = (void*)(uintptr_t)+[](ULONG, const wchar_t*, const wchar_t*) -> LONG { return 0; };
    g_ntdll_exports["RtlWalkFrameChain"] = (void*)(uintptr_t)+[](void* callers, ULONG count, ULONG) -> ULONG { callers = gp(callers); if (callers && count) memset(callers, 0, (size_t)count * 8); return 0; };
    g_ntdll_exports["RtlCaptureContext"] = (void*)(uintptr_t)+[](PCONTEXT c) -> void { c = (PCONTEXT)gp(c); if (c) memset(c, 0, sizeof(CONTEXT)); };
}
void* GetProcAddress(HMODULE mod, const char* name) {
    if (!name) return nullptr;
    std::string n(name);
    auto it = g_ntdll_exports.find(n);
    if (it != g_ntdll_exports.end()) return it->second;
    if (mod) {
        for (auto& kv : g_pe_modules) if ((HMODULE)kv.second.base == mod) {
            auto e = kv.second.exports.find(n); if (e != kv.second.exports.end()) return e->second;
        }
    }
    return nullptr;
}
HMODULE LoadLibraryA(const char* name) {
    if (!name) return nullptr;
    std::string n(name);
    std::string low = n; for (auto& c : low) c = (char)tolower((unsigned char)c);
    if (low == "ntdll.dll") return (HMODULE)0x1; // fake ntdll handle
    if (low == "bcrypt.dll") return nullptr;
    if (g_pe_modules.count(low)) return (HMODULE)g_pe_modules[low].base;
    // try exe dir
    std::string dir = g_exe_path; auto slash = dir.find_last_of('/'); dir = slash == std::string::npos ? "" : dir.substr(0, slash + 1);
    for (std::string p : {n, dir + n}) {
        if (load_pe_file(p, n)) return (HMODULE)g_pe_modules[low].base;
    }
    return nullptr;
}
HMODULE LoadLibraryExA(const char* name, HANDLE, DWORD) {
    if (!name) return nullptr;
    std::string n(name);
    std::string low = n; for (auto& c : low) c = (char)tolower((unsigned char)c);
    if (g_pe_modules.count(low)) return (HMODULE)g_pe_modules[low].base;
    std::string dir = g_exe_path; auto slash = dir.find_last_of('/'); dir = slash == std::string::npos ? "" : dir.substr(0, slash + 1);
    for (std::string p : {n, dir + n}) {
        if (load_pe_file(p, n)) return (HMODULE)g_pe_modules[low].base;
    }
    return nullptr;
}
BOOL FreeLibrary(HMODULE) { return TRUE; }
HMODULE GetModuleHandleA(const char* name) {
    if (!name) return nullptr;
    std::string n(name); std::string low = n; for (auto& c : low) c = (char)tolower((unsigned char)c);
    if (low == "ntdll.dll") return (HMODULE)0x1;
    if (g_pe_modules.count(low)) return (HMODULE)g_pe_modules[low].base;
    return nullptr;
}
DWORD GetModuleFileNameA(HMODULE, char* buf, DWORD n) {
    if (!buf || !n) return 0;
    std::string p = g_exe_path.empty() ? "kevlar" : g_exe_path;
    if (p.size() + 1 > n) p = p.substr(0, n - 1);
    memcpy(buf, p.c_str(), p.size() + 1);
    return (DWORD)p.size();
}
BOOL GetModuleHandleExA(DWORD flags, LPCSTR name, HMODULE* out) {
    if (out) *out = nullptr;
    if ((flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) && name) {
        uint64_t addr = (uint64_t)(uintptr_t)name;
        for (auto& kv : g_pe_modules) { if (addr >= (uint64_t)kv.second.base && addr < (uint64_t)kv.second.base + kv.second.size) { if (out) *out = (HMODULE)kv.second.base; return TRUE; } }
    }
    return FALSE;
}
void GetNativeSystemInfo(SYSTEM_INFO* si) {
    if (!si) return; memset(si, 0, sizeof(*si));
    si->wProcessorArchitecture = 9; si->dwPageSize = 4096; si->lpMinimumApplicationAddress = (LPVOID)0x10000; si->lpMaximumApplicationAddress = (LPVOID)0x7FFFFFFEFFFFULL;
    si->dwNumberOfProcessors = (DWORD)std::max(4u, std::thread::hardware_concurrency()); si->dwAllocationGranularity = 65536; si->wProcessorLevel = 6; si->wProcessorRevision = 0;
}
BOOL SetUnhandledExceptionFilter(void*) { return TRUE; }
int _set_abort_behavior(int, unsigned) { return 0; }

// set executable path from argv[0]
void compat_set_exe_path(const char* argv0) {
    if (!argv0) return;
    char buf[PATH_MAX]; ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) { buf[n] = 0; g_exe_path = buf; } else g_exe_path = argv0;
    register_ntdll_exports();
    // map KUSER_SHARED_DATA at 0x7FFE0000 (Linux wchar_t is 2 bytes; fields are fixed offsets)
    void* p = mmap((void*)0x7FFE0000ULL, 0x1000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (p != MAP_FAILED) {
        memset(p, 0, 0x1000);
        auto b = (uint8_t*)p;
        *(uint32_t*)(b + 0x260) = 26100; // NtBuildNumber
        *(uint32_t*)(b + 0x264) = 1;     // NtProductType
        *(uint32_t*)(b + 0x26C) = 10;    // NtMajorVersion
        *(uint32_t*)(b + 0x270) = 0;     // NtMinorVersion
        *(uint16_t*)(b + 0x26A) = 9;     // NtProcessorArchitecture
    }
}

// ---------------------------------------------------------------------------
// custom printf: handles %ls/%ws/%hs and short-wchar correctly
// ---------------------------------------------------------------------------
static std::string wto_utf8(const wchar_t* s, size_t maxlen = (size_t)-1) {
    std::string out;
    if (!s) return "(null)";
    for (size_t i = 0; s[i] && i < maxlen; i++) {
        unsigned int c = (unsigned int)s[i];
        if (c < 0x80) out.push_back((char)c);
        else if (c < 0x800) { out.push_back((char)(0xC0 | (c >> 6))); out.push_back((char)(0x80 | (c & 0x3F))); }
        else { out.push_back((char)(0xE0 | (c >> 12))); out.push_back((char)(0x80 | ((c >> 6) & 0x3F))); out.push_back((char)(0x80 | (c & 0x3F))); }
    }
    return out;
}
struct ArgReader {
    uint64_t* arr = nullptr;
    int idx = 0;
    alignas(16) unsigned char st[sizeof(va_list)];
    void set_va(va_list ap) { memcpy(st, ap, sizeof(va_list)); }
    template <typename T> T get() {
        if (arr) { uint64_t v = arr[idx++]; return (T)v; }
        va_list& a = *reinterpret_cast<va_list*>(st);
        return va_arg(a, T);
    }
    template <typename T> T getf() {
        if (arr) { uint64_t v = arr[idx++]; T d; memcpy(&d, &v, sizeof(d) < sizeof(v) ? sizeof(d) : sizeof(v)); return d; }
        va_list& a = *reinterpret_cast<va_list*>(st);
        return va_arg(a, T);
    }
};
static std::string format_core(const char* fmt, ArgReader& r, bool wide_output, std::wstring* wout, std::string* sout) {
    std::string out;
    if (!fmt) return out;
    const char* p = fmt;
    while (*p) {
        if (*p != '%') { out.push_back(*p++); continue; }
        const char* start = p++;
        if (*p == '%') { out.push_back('%'); p++; continue; }
        bool left = false;
        while (*p == '-' || *p == '0' || *p == '+' || *p == ' ' || *p == '#') { if (*p == '-') left = true; p++; }
        int width = 0; bool starw = false;
        if (*p == '*') { starw = true; p++; } else while (*p >= '0' && *p <= '9') { width = width * 10 + (*p - '0'); p++; }
        int prec = -1;
        if (*p == '.') { p++; prec = 0; if (*p == '*') { p++; } else while (*p >= '0' && *p <= '9') { prec = prec * 10 + (*p - '0'); p++; } }
        std::string lenmod;
        while (*p == 'h' || *p == 'l' || *p == 'L' || *p == 'z' || *p == 'I' || *p == 'j' || *p == 't' || *p == 'w') {
            if (*p == 'I' && p[1] == '6' && p[2] == '4') { lenmod += "ll"; p += 3; continue; }
            lenmod.push_back(*p++);
        }
        char spec = *p ? *p++ : 0;
        if (starw) { int w = r.get<int>(); if (w > width) width = w; }
        std::string piece;
        char tmp[1024];
        switch (spec) {
        case 's': case 'S': {
            if (lenmod.find('l') != std::string::npos || lenmod.find('w') != std::string::npos || spec == 'S') {
                const wchar_t* ws = r.get<const wchar_t*>();
                piece = wto_utf8(ws, prec >= 0 ? (size_t)prec : (size_t)-1);
            } else {
                const char* cs = r.get<const char*>();
                if (!cs) cs = "(null)";
                piece = prec >= 0 ? std::string(cs, strnlen(cs, (size_t)prec)) : std::string(cs);
            }
            break;
        }
        case 'c': { int c = r.get<int>(); piece.push_back((char)c); break; }
        case 'd': case 'i': {
            long long v;
            if (lenmod.find("ll") != std::string::npos) v = r.get<long long>();
            else if (lenmod.find('z') != std::string::npos) v = (long long)r.get<size_t>();
            else v = (long long)r.get<int>();
            snprintf(tmp, sizeof(tmp), "%lld", v);
            piece = tmp;
            break;
        }
        case 'u': case 'x': case 'X': case 'o': {
            unsigned long long v;
            if (lenmod.find("ll") != std::string::npos) v = r.get<unsigned long long>();
            else if (lenmod.find('z') != std::string::npos) v = (unsigned long long)r.get<size_t>();
            else v = (unsigned long long)r.get<unsigned int>();
            char cf[32]; snprintf(cf, sizeof(cf), "%%ll%c", spec);
            snprintf(tmp, sizeof(tmp), cf, v);
            piece = tmp;
            break;
        }
        case 'p': { void* v = r.get<void*>(); snprintf(tmp, sizeof(tmp), "%p", v); piece = tmp; break; }
        case 'f': case 'g': case 'e': case 'F': {
            double v = r.getf<double>();
            char cf[32]; snprintf(cf, sizeof(cf), "%%%s%c", lenmod.c_str(), spec);
            snprintf(tmp, sizeof(tmp), cf, v);
            piece = tmp;
            break;
        }
        default:
            piece = std::string(start, p - start);
            break;
        }
        if ((int)piece.size() < width) {
            bool zero = false;
            for (const char* q = start + 1; q < p && *q != spec; q++) if (*q == '0' && q == start + 1) zero = true;
            int pad = width - (int)piece.size();
            if (left) piece.append(pad, ' ');
            else if (zero && spec != 's' && spec != 'S') piece = std::string(pad, '0') + piece;
            else piece = std::string(pad, ' ') + piece;
        }
        out += piece;
    }
    (void)wide_output; (void)wout; (void)sout;
    return out;
}
int kevlar_vsnprintf(char* buf, size_t n, const char* fmt, va_list ap) {
    if (!buf || n == 0) return 0;
    ArgReader r; r.set_va(ap);
    std::string s = format_core(fmt, r, false, nullptr, nullptr);
    size_t copy = s.size() < n - 1 ? s.size() : n - 1;
    memcpy(buf, s.data(), copy); buf[copy] = 0;
    return (int)s.size();
}
static std::wstring utf8_to_w(const std::string& s) {
    std::wstring w;
    for (size_t i = 0; i < s.size(); ) {
        unsigned char c = (unsigned char)s[i];
        unsigned int cp = c;
        if (c >= 0xF0 && i + 3 < s.size()) { cp = ((c & 7) << 18) | ((s[i+1] & 0x3F) << 12) | ((s[i+2] & 0x3F) << 6) | (s[i+3] & 0x3F); i += 4; }
        else if (c >= 0xE0 && i + 2 < s.size()) { cp = ((c & 0xF) << 12) | ((s[i+1] & 0x3F) << 6) | (s[i+2] & 0x3F); i += 3; }
        else if (c >= 0xC0 && i + 1 < s.size()) { cp = ((c & 0x1F) << 6) | (s[i+1] & 0x3F); i += 2; }
        else i += 1;
        if (cp > 0xFFFF) { cp -= 0x10000; w.push_back((wchar_t)(0xD800 + (cp >> 10))); w.push_back((wchar_t)(0xDC00 + (cp & 0x3FF))); }
        else w.push_back((wchar_t)cp);
    }
    return w;
}
int kevlar_vswprintf(wchar_t* buf, size_t n, const wchar_t* fmt, va_list ap) {
    if (!buf || n == 0) return 0;
    std::string nf = wto_utf8(fmt);
    ArgReader r; r.set_va(ap);
    std::string s = format_core(nf.c_str(), r, true, nullptr, nullptr);
    std::wstring ws = utf8_to_w(s);
    size_t copy = ws.size() < n - 1 ? ws.size() : n - 1;
    memcpy(buf, ws.data(), copy * sizeof(wchar_t)); buf[copy] = 0;
    return (int)ws.size();
}
int kevlar_vswprintf_s_args(wchar_t* buf, size_t n, const wchar_t* fmt, uint64_t* args) {
    if (!buf || n == 0) return -1;
    std::string nf = wto_utf8(fmt);
    ArgReader r; r.arr = args;
    std::string s = format_core(nf.c_str(), r, true, nullptr, nullptr);
    std::wstring ws = utf8_to_w(s);
    size_t copy = ws.size() < n - 1 ? ws.size() : n - 1;
    memcpy(buf, ws.data(), copy * sizeof(wchar_t)); buf[copy] = 0;
    return (int)ws.size();
}
int kevlar_vsnwprintf_args(wchar_t* buf, size_t n, const wchar_t* fmt, uint64_t* args) {
    if (!buf || n == 0) return -1;
    std::string nf = wto_utf8(fmt);
    ArgReader r; r.arr = args;
    std::string s = format_core(nf.c_str(), r, true, nullptr, nullptr);
    std::wstring ws = utf8_to_w(s);
    size_t copy = ws.size() < n - 1 ? ws.size() : n - 1;
    memcpy(buf, ws.data(), copy * sizeof(wchar_t)); buf[copy] = 0;
    return (int)ws.size();
}
std::string kevlar_wtoa(const wchar_t* s) { return narrow_path(s); }
std::wstring kevlar_atow(const char* s) { if (!s) return L""; std::wstring w; for (; *s; s++) w.push_back((wchar_t)(unsigned char)*s); return w; }
int StringFromGUID2(const GUID& g, wchar_t* buf, int cch) {
    if (!buf || cch <= 0) return 0;
    wchar_t tmp[64];
    swprintf_s(tmp, 64, L"{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
        g.Data1, g.Data2, g.Data3, g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3], g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7], g.Data4[8], g.Data4[9]);
    size_t n = wcslen(tmp);
    if ((int)n + 1 > cch) return 0;
    memcpy(buf, tmp, (n + 1) * sizeof(wchar_t));
    return (int)n + 1;
}
BOOL ReleaseSemaphore(HANDLE hh, LONG releaseCount, LONG* prevCount) {
    auto h = get_handle(hh); if (!h) return FALSE;
    std::lock_guard<std::mutex> lk(h->mu);
    if (prevCount) *prevCount = (LONG)h->count;
    h->count += releaseCount;
    if (h->maxcount && h->count > h->maxcount) h->count = h->maxcount;
    if (h->count > 0) h->signaled = true;
    h->cv.notify_all();
    return TRUE;
}
LONG RegCreateKeyExW(HKEY, const wchar_t*, DWORD, wchar_t*, DWORD, DWORD, SECURITY_ATTRIBUTES*, HKEY* out, DWORD* disp) { if (out) *out = (HKEY)0x5000; if (disp) *disp = 1; return 0; }
LONG RegSetValueExW(HKEY, const wchar_t*, DWORD, DWORD, const BYTE*, DWORD) { return 0; }
LONG RegOpenKeyExW(HKEY, const wchar_t*, DWORD, DWORD, HKEY* out) { if (out) *out = (HKEY)0x5001; return 0; }
LONG RegDeleteValueW(HKEY, const wchar_t*) { return 0; }
LONG RegCloseKey(HKEY) { return 0; }
int strcat_s(char* dst, size_t n, const char* src) { if (!dst || !src || n == 0) return -1; size_t dl = strlen(dst), sl = strlen(src); if (dl + sl + 1 > n) return -1; memcpy(dst + dl, src, sl + 1); return 0; }
int strncat_s(char* dst, size_t n, const char* src, size_t count) { if (!dst || !src || n == 0) return -1; size_t dl = strlen(dst), sl = strlen(src); if (count < sl) sl = count; if (dl + sl + 1 > n) return -1; memcpy(dst + dl, src, sl); dst[dl + sl] = 0; return 0; }
int wcsncat_s(wchar_t* dst, size_t n, const wchar_t* src, size_t count) { if (!dst || !src || n == 0) return -1; size_t dl = wcslen(dst), sl = wcslen(src); if (count < sl) sl = count; if (dl + sl + 1 > n) return -1; memcpy(dst + dl, src, sl * sizeof(wchar_t)); dst[dl + sl] = 0; return 0; }
bool kevlar_read_handle_all(HANDLE hh, std::vector<uint8_t>& out) {
    auto h = get_handle(hh);
    if (!h || h->type != HType::File || h->fd < 0) return false;
    off_t cur = lseek(h->fd, 0, SEEK_CUR);
    off_t end = lseek(h->fd, 0, SEEK_END);
    if (end < 0) return false;
    lseek(h->fd, 0, SEEK_SET);
    out.resize((size_t)end);
    size_t done = 0;
    while (done < out.size()) {
        ssize_t r = ::read(h->fd, out.data() + done, out.size() - done);
        if (r <= 0) break;
        done += (size_t)r;
    }
    out.resize(done);
    lseek(h->fd, cur, SEEK_SET);
    return true;
}
extern "C" wchar_t* wmemset(wchar_t* s, wchar_t c, size_t n) noexcept { for (size_t i = 0; i < n; i++) s[i] = c; return s; }
