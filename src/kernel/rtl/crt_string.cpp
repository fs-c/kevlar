#include "kernel/rtl/crt_string.h"
#include "win32/format.h"

static const void* ResolveGuest(uint64_t Address) { return UnicornMem::UcToHost(Address); }

// Formats into a guest buffer of Capacity characters. Returns the length, or -1 if the text
// does not fit; Strict (the _s functions) then leaves an empty string instead of a cut one.
static int FormatWide(const char* Api, wchar_t* Buffer, size_t Capacity, const wchar_t* Format, const uint64_t* Args, size_t ArgCount, bool Strict) {
    auto HostBuffer = UcPtr(Buffer);
    auto HostFormat = UcPtr((wchar_t*)Format);
    if (!HostBuffer || !HostFormat || !Capacity) {
        Logger::Log("{RED}\t%s: buf=%p fmt=%p size=%zu{RESET}\n", Api, HostBuffer, HostFormat, Capacity);
        return -1;
    }
    auto Text = FormatGuest(HostFormat, { Args, ArgCount, ResolveGuest });
    Logger::Log("{GRY}\t%s: \"%ls\" -> \"%ls\"{RESET}\n", Api, HostFormat, Text.c_str());

    bool Fits = Strict ? Text.size() < Capacity : Text.size() <= Capacity;
    if (!Fits && Strict) {
        HostBuffer[0] = 0;
        return -1;
    }
    size_t Copied = std::min(Text.size(), Capacity);
    memcpy(HostBuffer, Text.data(), Copied * sizeof(wchar_t));
    if (Copied < Capacity) HostBuffer[Copied] = 0;
    return Fits ? (int)Text.size() : -1;
}

// A Windows va_list is a pointer to consecutive 8-byte slots.
static size_t ReadVaList(uint64_t GuestArgs, uint64_t (&Args)[16]) {
    size_t Count = 0;
    while (GuestArgs && Count < std::size(Args) && uc_mem_read(CurrentEngine(), GuestArgs + Count * 8, &Args[Count], 8) == UC_ERR_OK) Count++;
    return Count;
}

int h_vswprintf_s(wchar_t* Buffer, size_t NumberOfElements, const wchar_t* Format, uint64_t GuestArgs) {
    uint64_t Args[16];
    size_t Count = ReadVaList(GuestArgs, Args);
    return FormatWide("vswprintf_s", Buffer, NumberOfElements, Format, Args, Count, true);
}

int h__vsnwprintf(wchar_t* Buffer, size_t Count, const wchar_t* Format, uint64_t GuestArgs) {
    uint64_t Args[16];
    size_t ArgCount = ReadVaList(GuestArgs, Args);
    return FormatWide("_vsnwprintf", Buffer, Count, Format, Args, ArgCount, false);
}

int h_swprintf_s(wchar_t* Buffer, size_t SizeOfBuffer, const wchar_t* Format, ...) {
    uint64_t Args[kMaxGuestArgs - 3];
    va_list Ap;
    va_start(Ap, Format);
    for (auto& Arg : Args) Arg = va_arg(Ap, uint64_t);
    va_end(Ap);
    return FormatWide("swprintf_s", Buffer, SizeOfBuffer, Format, Args, std::size(Args), true);
}

errno_t h_wcscpy_s(wchar_t* Dest, rsize_t DestSize, const wchar_t* Src) { return wcscpy_s(UcPtr(Dest), DestSize, UcPtr((wchar_t*)Src)); }

errno_t h_wcscat_s(wchar_t* StrDestination, size_t NumberOfElements, const wchar_t* StrSource) {
    auto HostDest = UcPtr(StrDestination);
    auto HostSrc = UcPtr((wchar_t*)StrSource);
    return wcscat_s(HostDest, NumberOfElements, HostSrc);
}

void h_ProbeForRead(void* Address, size_t Len, ULONG Align) {
    Logger::Log("{CYN}\tProbeForRead -> {%llx}(len: %d) align: %d{RESET}\n", Address, Len, Align);
}
void h_ProbeForWrite(void* Address, size_t Len, ULONG Align) {
    Logger::Log("{CYN}\tProbeForWrite -> {%llx}(len: %d) align: %d{RESET}\n", Address, Len, Align);
}

int h__wcsnicmp(const wchar_t* Str1, const wchar_t* Str2, uint64_t Count) {
    auto Host1 = UcPtr((wchar_t*)Str1);
    auto Host2 = UcPtr((wchar_t*)Str2);
    return _wcsnicmp(Host1, Host2, (size_t)Count);
}

int h__wcsicmp(const wchar_t* Str1, const wchar_t* Str2) {
    auto Host1 = UcPtr((wchar_t*)Str1);
    auto Host2 = UcPtr((wchar_t*)Str2);
    return _wcsicmp(Host1, Host2);
}

int h__stricmp(const char* Str1, const char* Str2) {
    auto Host1 = UcPtr((char*)Str1);
    auto Host2 = UcPtr((char*)Str2);
    return _stricmp(Host1, Host2);
}

int h__strnicmp(const char* Str1, const char* Str2, uint64_t Count) {
    auto Host1 = UcPtr((char*)Str1);
    auto Host2 = UcPtr((char*)Str2);
    return _strnicmp(Host1, Host2, (size_t)Count);
}

size_t h_wcslen(const wchar_t* Str) {
    auto Host = UcPtr((wchar_t*)Str);
    if (!Host) return 0;
    return wcslen(Host);
}

size_t h_strlen(const char* Str) {
    auto Host = UcPtr((char*)Str);
    if (!Host) return 0;
    return strlen(Host);
}

wchar_t* h_wcsrchr(const wchar_t* Str, wchar_t Ch) {
    auto Host = UcPtr((wchar_t*)Str);
    if (!Host) return nullptr;
    auto Ret = wcsrchr(Host, Ch);
    if (!Ret) return nullptr;
    uint64_t Offset = (uint64_t)Ret - (uint64_t)Host;
    return (wchar_t*)((uint64_t)Str + Offset);
}

wchar_t* h_wcschr(const wchar_t* Str, wchar_t Ch) {
    auto Host = UcPtr((wchar_t*)Str);
    if (!Host) return nullptr;
    auto Ret = wcschr(Host, Ch);
    if (!Ret) return nullptr;
    uint64_t Offset = (uint64_t)Ret - (uint64_t)Host;
    return (wchar_t*)((uint64_t)Str + Offset);
}

char* h_strrchr(const char* Str, int Ch) {
    auto Host = UcPtr((char*)Str);
    if (!Host) return nullptr;
    auto Ret = strrchr(Host, Ch);
    if (!Ret) return nullptr;
    uint64_t Offset = (uint64_t)Ret - (uint64_t)Host;
    return (char*)((uint64_t)Str + Offset);
}

int h_wcscmp(const wchar_t* Str1, const wchar_t* Str2) {
    auto Host1 = UcPtr((wchar_t*)Str1);
    auto Host2 = UcPtr((wchar_t*)Str2);
    return wcscmp(Host1, Host2);
}

int h_strcmp(const char* Str1, const char* Str2) {
    auto Host1 = UcPtr((char*)Str1);
    auto Host2 = UcPtr((char*)Str2);
    return strcmp(Host1, Host2);
}

int h_wcsncmp(const wchar_t* Str1, const wchar_t* Str2, size_t Count) {
    auto Host1 = UcPtr((wchar_t*)Str1);
    auto Host2 = UcPtr((wchar_t*)Str2);
    return wcsncmp(Host1, Host2, Count);
}

int h_strncmp(const char* Str1, const char* Str2, size_t Count) {
    auto Host1 = UcPtr((char*)Str1);
    auto Host2 = UcPtr((char*)Str2);
    return strncmp(Host1, Host2, Count);
}

wchar_t* h_wcsstr(const wchar_t* Str, const wchar_t* SubStr) {
    auto Host1 = UcPtr((wchar_t*)Str);
    auto Host2 = UcPtr((wchar_t*)SubStr);
    if (!Host1 || !Host2) return nullptr;
    auto Ret = wcsstr(Host1, Host2);
    if (!Ret) return nullptr;
    uint64_t Offset = (uint64_t)Ret - (uint64_t)Host1;
    return (wchar_t*)((uint64_t)Str + Offset);
}

char* h_strstr(const char* Str, const char* SubStr) {
    auto Host1 = UcPtr((char*)Str);
    auto Host2 = UcPtr((char*)SubStr);
    if (!Host1 || !Host2) return nullptr;
    auto Ret = strstr(Host1, Host2);
    if (!Ret) return nullptr;
    uint64_t Offset = (uint64_t)Ret - (uint64_t)Host1;
    return (char*)((uint64_t)Str + Offset);
}

int h_towupper(int C) { return towupper(C); }
int h_towlower(int C) { return towlower(C); }
int h_toupper(int C) { return toupper(C); }
int h_tolower(int C) { return tolower(C); }

wchar_t* h__wcslwr(wchar_t* Str) {
    if (auto Host = UcPtr(Str)) _wcslwr(Host);
    return Str;
}

wchar_t* h_wcsncat(wchar_t* Dest, const wchar_t* Src, size_t Count) {
    auto HostDest = UcPtr(Dest);
    auto HostSrc = UcPtr((wchar_t*)Src);
    if (HostDest && HostSrc) wcsncat(HostDest, HostSrc, Count);
    return Dest;
}
