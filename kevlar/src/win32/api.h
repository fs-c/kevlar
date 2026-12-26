#pragma once
// Host implementations of the Win32/CRT functions the emulator uses.
#include "win32/types.h"

#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <string>

// ---- strings (strings.cpp) ----
int _stricmp(const char* A, const char* B);
int _strnicmp(const char* A, const char* B, size_t N);
int _wcsicmp(const wchar_t* A, const wchar_t* B);
int _wcsnicmp(const wchar_t* A, const wchar_t* B, size_t N);
wchar_t* _wcslwr(wchar_t* S);
int towupper(int C);
int towlower(int C);

// The *_s functions return 0 on success. On overflow they return an error and leave an
// empty string in dst, or keep dst unchanged for the concatenating ones.
int strcpy_s(char* Dst, size_t N, const char* Src);
int strcat_s(char* Dst, size_t N, const char* Src);
int strncpy_s(char* Dst, size_t N, const char* Src, size_t Count);
int wcscpy_s(wchar_t* Dst, size_t N, const wchar_t* Src);
int wcscat_s(wchar_t* Dst, size_t N, const wchar_t* Src);
template <size_t N> inline int strcpy_s(char (&Dst)[N], const char* Src) { return strcpy_s(Dst, N, Src); }
template <size_t N> inline int strcat_s(char (&Dst)[N], const char* Src) { return strcat_s(Dst, N, Src); }

// ---- memory and system (runtime.cpp) ----
void* _aligned_malloc(size_t Size, size_t Alignment);
void _aligned_free(void* P);

BOOL QueryPerformanceCounter(LARGE_INTEGER* Out);
BOOL QueryPerformanceFrequency(LARGE_INTEGER* Out);
ULONGLONG GetTickCount64();
void Sleep(DWORD Ms);
// Current UTC time in 100 ns units since 1601-01-01 (a FILETIME / KeQuerySystemTime value).
int64_t GetSystemTimeAsNtTime();
// Logical processors reported to the guest. Never fewer than 4.
uint32_t GuestProcessorCount();

// ---- threads and synchronization (sync.cpp) ----
typedef DWORD(WINAPI* LPTHREAD_START_ROUTINE)(LPVOID);
HANDLE CreateThread(SECURITY_ATTRIBUTES* Sa, size_t Stack, LPTHREAD_START_ROUTINE Fn, LPVOID Param, DWORD Flags, DWORD* Tid);
HANDLE CreateEventW(SECURITY_ATTRIBUTES* Sa, BOOL Manual, BOOL Initial, const wchar_t* Name);
HANDLE CreateMutexW(SECURITY_ATTRIBUTES* Sa, BOOL Initial, const wchar_t* Name);
HANDLE CreateSemaphoreW(SECURITY_ATTRIBUTES* Sa, LONG Initial, LONG Max, const wchar_t* Name);
// Another handle to the same object; null if there is none.
HANDLE DuplicateHandle(HANDLE H);
// Gives a new object a name. If there is an object with it, returns another handle to that one and
// closes H; null if it is of another kind. A name lasts as long as a handle to its object.
HANDLE NameHandle(HANDLE H, const wchar_t* Name, bool* Existed);
// Another handle to the object with the name, which has to be of the kind of Kind; null otherwise.
HANDLE FindNamedHandle(HANDLE Kind, const wchar_t* Name, bool* Existed);
// The calling thread ends: mutexes that it still has go to who waits, with WAIT_ABANDONED.
void AbandonMutexes();
BOOL SetEvent(HANDLE H);
BOOL ResetEvent(HANDLE H);
BOOL ReleaseMutex(HANDLE H);
BOOL ReleaseSemaphore(HANDLE H, LONG ReleaseCount, LONG* Previous);
DWORD WaitForSingleObject(HANDLE H, DWORD Ms);
DWORD WaitForMultipleObjects(DWORD Count, const HANDLE* Handles, BOOL All, DWORD Ms);
BOOL CloseHandle(HANDLE H);
DWORD GetCurrentThreadId();

// ---- files (file.cpp) ----
// Paths are UTF-8 host paths. Directories can be opened for reading their attributes.
HANDLE CreateFileA(const char* Path, DWORD Access, DWORD Share, SECURITY_ATTRIBUTES* Sa, DWORD Disposition, DWORD Flags, HANDLE Tmpl);
// A null offset means "at the current file position"; otherwise the position after the
// call is offset + bytes transferred, as it is for a synchronous NT file object.
BOOL ReadFile(HANDLE H, void* Buf, DWORD N, DWORD* Read, const int64_t* Offset = nullptr);
BOOL WriteFile(HANDLE H, const void* Buf, DWORD N, DWORD* Written, const int64_t* Offset = nullptr);
BOOL GetFileSizeEx(HANDLE H, int64_t* Size);
BOOL SetFilePosition(HANDLE H, int64_t Position);
BOOL GetFilePosition(HANDLE H, int64_t* Position);
BOOL SetFileLength(HANDLE H, int64_t Length);
bool IsFileHandle(HANDLE H);
bool IsDirectoryHandle(HANDLE H);

// ---- interlocked / intrinsics ----
#define InterlockedAdd64(dst, val) __atomic_add_fetch((dst), (val), __ATOMIC_SEQ_CST)
#define _InterlockedCompareExchange64(dst, exch, comp) __sync_val_compare_and_swap((dst), (comp), (exch))
#define _InterlockedCompareExchange(dst, exch, comp) __sync_val_compare_and_swap((dst), (comp), (exch))
#define _InterlockedExchange64(dst, val) __atomic_exchange_n((volatile LONGLONG*)(dst), (LONGLONG)(val), __ATOMIC_SEQ_CST)
#define _InterlockedExchange(dst, val) __atomic_exchange_n((volatile LONG*)(dst), (LONG)(val), __ATOMIC_SEQ_CST)
#define _interlockedbittestandreset(addr, bit)                                                                                                       \
    ({                                                                                                                                               \
        volatile LONG* _a = (volatile LONG*)(addr);                                                                                                  \
        LONG _m = 1L << (bit);                                                                                                                       \
        LONG _o = __atomic_fetch_and(_a, ~_m, __ATOMIC_SEQ_CST);                                                                                     \
        (BOOLEAN)((_o & _m) != 0);                                                                                                                   \
    })
#define _interlockedbittestandset(addr, bit)                                                                                                         \
    ({                                                                                                                                               \
        volatile LONG* _a = (volatile LONG*)(addr);                                                                                                  \
        LONG _m = 1L << (bit);                                                                                                                       \
        LONG _o = __atomic_fetch_or(_a, _m, __ATOMIC_SEQ_CST);                                                                                       \
        (BOOLEAN)((_o & _m) != 0);                                                                                                                   \
    })
#define __rdtsc() __builtin_ia32_rdtsc()
#define __cpuidex(out, leaf, sub)                                                                                                                    \
    do {                                                                                                                                             \
        int _l = (leaf), _s = (sub);                                                                                                                 \
        unsigned _a, _b, _c, _d;                                                                                                                     \
        __asm__ __volatile__("cpuid" : "=a"(_a), "=b"(_b), "=c"(_c), "=d"(_d) : "a"(_l), "c"(_s));                                                   \
        (out)[0] = (int)_a;                                                                                                                          \
        (out)[1] = (int)_b;                                                                                                                          \
        (out)[2] = (int)_c;                                                                                                                          \
        (out)[3] = (int)_d;                                                                                                                          \
    } while (0)
