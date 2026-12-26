// Wide-string primitives. libc's versions assume a 4-byte wchar_t, but this project is
// built with -fshort-wchar, so the ones used here or by std::wstring are replaced.
#include "win32/win32.h"

extern "C" {
size_t wcslen(const wchar_t* S) noexcept {
    size_t N = 0;
    while (S && S[N]) N++;
    return N;
}
int wcscmp(const wchar_t* A, const wchar_t* B) noexcept {
    while (*A && *A == *B) A++, B++;
    return (int)*A - (int)*B;
}
int wcsncmp(const wchar_t* A, const wchar_t* B, size_t N) noexcept {
    for (size_t I = 0; I < N; I++) {
        if (A[I] != B[I]) return (int)A[I] - (int)B[I];
        if (!A[I]) return 0;
    }
    return 0;
}
wchar_t* wcschr(const wchar_t* S, wchar_t C) noexcept {
    for (; S && *S; S++)
        if (*S == C) return (wchar_t*)S;
    return C == 0 ? (wchar_t*)S : nullptr;
}
wchar_t* wcsrchr(const wchar_t* S, wchar_t C) noexcept {
    const wchar_t* Last = nullptr;
    for (; S && *S; S++)
        if (*S == C) Last = S;
    return (wchar_t*)(C == 0 ? S : Last);
}
wchar_t* wcsstr(const wchar_t* H, const wchar_t* N) noexcept {
    if (!H || !N) return nullptr;
    size_t Len = wcslen(N);
    if (!Len) return (wchar_t*)H;
    for (; *H; H++)
        if (wcsncmp(H, N, Len) == 0) return (wchar_t*)H;
    return nullptr;
}
wchar_t* wcscpy(wchar_t* D, const wchar_t* S) noexcept {
    memcpy(D, S, (wcslen(S) + 1) * sizeof(wchar_t));
    return D;
}
wchar_t* wcsncpy(wchar_t* D, const wchar_t* S, size_t N) noexcept {
    size_t I = 0;
    for (; I < N && S[I]; I++) D[I] = S[I];
    for (; I < N; I++) D[I] = 0;
    return D;
}
wchar_t* wcscat(wchar_t* D, const wchar_t* S) noexcept {
    wcscpy(D + wcslen(D), S);
    return D;
}
wchar_t* wcsncat(wchar_t* D, const wchar_t* S, size_t N) noexcept {
    wchar_t* End = D + wcslen(D);
    size_t I = 0;
    for (; I < N && S[I]; I++) End[I] = S[I];
    End[I] = 0;
    return D;
}
size_t wcsnlen(const wchar_t* S, size_t N) noexcept {
    size_t I = 0;
    while (I < N && S[I]) I++;
    return I;
}
wchar_t* wmemcpy(wchar_t* D, const wchar_t* S, size_t N) noexcept { return (wchar_t*)memcpy(D, S, N * sizeof(wchar_t)); }
wchar_t* wmemmove(wchar_t* D, const wchar_t* S, size_t N) noexcept { return (wchar_t*)memmove(D, S, N * sizeof(wchar_t)); }
wchar_t* wmemset(wchar_t* S, wchar_t C, size_t N) noexcept {
    for (size_t I = 0; I < N; I++) S[I] = C;
    return S;
}
int wmemcmp(const wchar_t* A, const wchar_t* B, size_t N) noexcept {
    for (size_t I = 0; I < N; I++)
        if (A[I] != B[I]) return A[I] < B[I] ? -1 : 1;
    return 0;
}
wchar_t* wmemchr(const wchar_t* S, wchar_t C, size_t N) noexcept {
    for (size_t I = 0; I < N; I++)
        if (S[I] == C) return (wchar_t*)&S[I];
    return nullptr;
}
}

template <class Char> static int Lower(Char C) {
    int V = (int)std::make_unsigned_t<std::conditional_t<sizeof(C) == 1, char, short>>(C);
    return V >= 'A' && V <= 'Z' ? V + 32 : V;
}
template <class C> static int CompareNoCase(const C* A, const C* B, size_t N) {
    static const C kEmpty[1] = {};
    if (!A) A = kEmpty;
    if (!B) B = kEmpty;
    for (size_t I = 0; I < N; I++) {
        int Ca = Lower(A[I]), Cb = Lower(B[I]);
        if (Ca != Cb) return Ca - Cb;
        if (!Ca) break;
    }
    return 0;
}

int _stricmp(const char* A, const char* B) { return CompareNoCase(A, B, SIZE_MAX); }
int _strnicmp(const char* A, const char* B, size_t N) { return CompareNoCase(A, B, N); }
int _wcsicmp(const wchar_t* A, const wchar_t* B) { return CompareNoCase(A, B, SIZE_MAX); }
int _wcsnicmp(const wchar_t* A, const wchar_t* B, size_t N) { return CompareNoCase(A, B, N); }
int towupper(int C) { return C >= 'a' && C <= 'z' ? C - 32 : C; }
int towlower(int C) { return C >= 'A' && C <= 'Z' ? C + 32 : C; }
wchar_t* _wcslwr(wchar_t* S) {
    for (wchar_t* P = S; P && *P; P++) *P = (wchar_t)towlower(*P);
    return S;
}

static constexpr int kEinval = 22;
static constexpr int kErange = 34;

template <class C> static int CopyString(C* Dst, size_t N, const C* Src, size_t Len) {
    if (!Dst || !N) return kEinval;
    Dst[0] = 0;
    if (!Src) return kEinval;
    if (Len >= N) return kErange;
    memcpy(Dst, Src, Len * sizeof(C));
    Dst[Len] = 0;
    return 0;
}
template <class C> static int AppendString(C* Dst, size_t N, const C* Src) {
    if (!Dst || !Src || !N) return kEinval;
    size_t Used = std::char_traits<C>::length(Dst), Len = std::char_traits<C>::length(Src);
    if (Used + Len >= N) return kErange;
    memcpy(Dst + Used, Src, (Len + 1) * sizeof(C));
    return 0;
}

int strcpy_s(char* Dst, size_t N, const char* Src) { return CopyString(Dst, N, Src, Src ? strlen(Src) : 0); }
int wcscpy_s(wchar_t* Dst, size_t N, const wchar_t* Src) { return CopyString(Dst, N, Src, wcslen(Src)); }
int strcat_s(char* Dst, size_t N, const char* Src) { return AppendString(Dst, N, Src); }
int wcscat_s(wchar_t* Dst, size_t N, const wchar_t* Src) { return AppendString(Dst, N, Src); }
int strncpy_s(char* Dst, size_t N, const char* Src, size_t Count) {
    size_t Len = Src ? strnlen(Src, Count) : 0;
    if (Count == _TRUNCATE && N && Len >= N) Len = N - 1;
    return CopyString(Dst, N, Src, Len);
}
