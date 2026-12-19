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
int _stricmp(const char* a, const char* b);
int _strnicmp(const char* a, const char* b, size_t n);
int _wcsicmp(const wchar_t* a, const wchar_t* b);
int _wcsnicmp(const wchar_t* a, const wchar_t* b, size_t n);
wchar_t* _wcslwr(wchar_t* s);
int towupper(int c);
int towlower(int c);

// The *_s functions return 0 on success. On overflow they return an error and leave an
// empty string in dst, or keep dst unchanged for the concatenating ones.
int strcpy_s(char* dst, size_t n, const char* src);
int strcat_s(char* dst, size_t n, const char* src);
int strncpy_s(char* dst, size_t n, const char* src, size_t count);
int wcscpy_s(wchar_t* dst, size_t n, const wchar_t* src);
int wcscat_s(wchar_t* dst, size_t n, const wchar_t* src);
template <size_t N> inline int strcpy_s(char (&dst)[N], const char* src) { return strcpy_s(dst, N, src); }
template <size_t N> inline int strcat_s(char (&dst)[N], const char* src) { return strcat_s(dst, N, src); }

// ---- memory and system (runtime.cpp) ----
void* _aligned_malloc(size_t size, size_t alignment);
void _aligned_free(void* p);

BOOL QueryPerformanceCounter(LARGE_INTEGER* out);
BOOL QueryPerformanceFrequency(LARGE_INTEGER* out);
ULONGLONG GetTickCount64();
void Sleep(DWORD ms);
// Current UTC time in 100 ns units since 1601-01-01 (a FILETIME / KeQuerySystemTime value).
int64_t GetSystemTimeAsNtTime();
// Logical processors reported to the guest. Never fewer than 4.
uint32_t GuestProcessorCount();

// ---- threads and synchronization (sync.cpp) ----
typedef DWORD (WINAPI *LPTHREAD_START_ROUTINE)(LPVOID);
HANDLE CreateThread(SECURITY_ATTRIBUTES* sa, size_t stack, LPTHREAD_START_ROUTINE fn, LPVOID param, DWORD flags, DWORD* tid);
HANDLE CreateEventW(SECURITY_ATTRIBUTES* sa, BOOL manual, BOOL initial, const wchar_t* name);
HANDLE CreateMutexW(SECURITY_ATTRIBUTES* sa, BOOL initial, const wchar_t* name);
HANDLE CreateSemaphoreW(SECURITY_ATTRIBUTES* sa, LONG initial, LONG max, const wchar_t* name);
BOOL SetEvent(HANDLE h);
BOOL ResetEvent(HANDLE h);
BOOL ReleaseMutex(HANDLE h);
BOOL ReleaseSemaphore(HANDLE h, LONG release_count, LONG* previous);
DWORD WaitForSingleObject(HANDLE h, DWORD ms);
DWORD WaitForMultipleObjects(DWORD count, const HANDLE* handles, BOOL all, DWORD ms);
BOOL CloseHandle(HANDLE h);
DWORD GetCurrentThreadId();

// ---- files (file.cpp) ----
// Paths are UTF-8 host paths. Directories can be opened for reading their attributes.
HANDLE CreateFileA(const char* path, DWORD access, DWORD share, SECURITY_ATTRIBUTES* sa, DWORD disposition, DWORD flags, HANDLE tmpl);
// A null offset means "at the current file position"; otherwise the position after the
// call is offset + bytes transferred, as it is for a synchronous NT file object.
BOOL ReadFile(HANDLE h, void* buf, DWORD n, DWORD* read, const int64_t* offset = nullptr);
BOOL WriteFile(HANDLE h, const void* buf, DWORD n, DWORD* written, const int64_t* offset = nullptr);
BOOL GetFileSizeEx(HANDLE h, int64_t* size);
BOOL SetFilePosition(HANDLE h, int64_t position);
BOOL GetFilePosition(HANDLE h, int64_t* position);
BOOL SetFileLength(HANDLE h, int64_t length);
bool IsFileHandle(HANDLE h);
bool IsDirectoryHandle(HANDLE h);

// ---- interlocked / intrinsics ----
#define InterlockedAdd64(dst, val) __atomic_add_fetch((dst), (val), __ATOMIC_SEQ_CST)
#define _InterlockedCompareExchange64(dst, exch, comp) __sync_val_compare_and_swap((dst), (comp), (exch))
#define _InterlockedCompareExchange(dst, exch, comp) __sync_val_compare_and_swap((dst), (comp), (exch))
#define _InterlockedExchange64(dst, val) __atomic_exchange_n((volatile LONGLONG*)(dst), (LONGLONG)(val), __ATOMIC_SEQ_CST)
#define _InterlockedExchange(dst, val) __atomic_exchange_n((volatile LONG*)(dst), (LONG)(val), __ATOMIC_SEQ_CST)
#define _interlockedbittestandreset(addr, bit) ({ volatile LONG* _a = (volatile LONG*)(addr); LONG _m = 1L << (bit); LONG _o = __atomic_fetch_and(_a, ~_m, __ATOMIC_SEQ_CST); (BOOLEAN)((_o & _m) != 0); })
#define _interlockedbittestandset(addr, bit) ({ volatile LONG* _a = (volatile LONG*)(addr); LONG _m = 1L << (bit); LONG _o = __atomic_fetch_or(_a, _m, __ATOMIC_SEQ_CST); (BOOLEAN)((_o & _m) != 0); })
#define __rdtsc() __builtin_ia32_rdtsc()
#define __cpuidex(out, leaf, sub) do { int _l=(leaf), _s=(sub); unsigned _a,_b,_c,_d; __asm__ __volatile__("cpuid" : "=a"(_a), "=b"(_b), "=c"(_c), "=d"(_d) : "a"(_l), "c"(_s)); (out)[0]=(int)_a; (out)[1]=(int)_b; (out)[2]=(int)_c; (out)[3]=(int)_d; } while(0)
