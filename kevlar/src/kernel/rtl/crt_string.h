#pragma once
// C runtime string functions that ntoskrnl exports (wcscpy, _stricmp, swprintf_s, ...).
#include "kernel/handlers.h"

int h_vswprintf_s(wchar_t* Buffer, size_t NumberOfElements, const wchar_t* Format, uint64_t GuestArgs);
int h_swprintf_s(wchar_t* Buffer, size_t SizeOfBuffer, const wchar_t* Format, ...);
errno_t h_wcscpy_s(wchar_t* Dest, rsize_t DestSize, const wchar_t* Src);
errno_t h_wcscat_s(wchar_t* StrDestination, size_t NumberOfElements, const wchar_t* StrSource);
int h__vsnwprintf(wchar_t* Buffer, size_t Count, const wchar_t* Format, uint64_t GuestArgs);
int h__wcsnicmp(const wchar_t* Str1, const wchar_t* Str2, uint64_t Count);
int h__wcsicmp(const wchar_t* Str1, const wchar_t* Str2);
int h__stricmp(const char* Str1, const char* Str2);
int h__strnicmp(const char* Str1, const char* Str2, uint64_t Count);
void h_ProbeForRead(void* Address, size_t Len, ULONG Align);
void h_ProbeForWrite(void* Address, size_t Len, ULONG Align);
size_t h_wcslen(const wchar_t* Str);
size_t h_strlen(const char* Str);
wchar_t* h_wcsrchr(const wchar_t* Str, wchar_t Ch);
wchar_t* h_wcschr(const wchar_t* Str, wchar_t Ch);
char* h_strrchr(const char* Str, int Ch);
int h_wcscmp(const wchar_t* Str1, const wchar_t* Str2);
int h_strcmp(const char* Str1, const char* Str2);
int h_wcsncmp(const wchar_t* Str1, const wchar_t* Str2, size_t Count);
int h_strncmp(const char* Str1, const char* Str2, size_t Count);
wchar_t* h_wcsstr(const wchar_t* Str, const wchar_t* SubStr);
char* h_strstr(const char* Str, const char* SubStr);
int h_towupper(int C);
int h_towlower(int C);
int h_toupper(int C);
int h_tolower(int C);
wchar_t* h__wcslwr(wchar_t* Str);
wchar_t* h_wcsncat(wchar_t* Dest, const wchar_t* Src, size_t Count);
