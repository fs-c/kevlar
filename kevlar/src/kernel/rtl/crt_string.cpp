// C runtime string functions that ntoskrnl exports (wcscpy, _stricmp, swprintf_s, ...).
#include "kernel/handlers.h"
#include "engine/gaps.h"
#include "engine/memory.h"
#include "win32/format.h"

static const void* ResolveGuest(uint64_t Address) { return UnicornMem::UcToHost(Address); }

// Formats into a guest buffer of Capacity characters. Returns the length, or -1 if the text
// does not fit; Strict (the _s functions) then leaves an empty string instead of a cut one.
static int FormatWide(const char* Api, wchar_t* Buffer, size_t Capacity, const wchar_t* Format, const uint64_t* Args, size_t ArgCount, bool Strict) {
    if (!Buffer || !Format || !Capacity) {
        Logger::Log("{RED}\t%s: buf=%p fmt=%p size=%zu{RESET}\n", Api, Buffer, Format, Capacity);
        return -1;
    }
    auto HostFormat = UcString(Format).data();
    auto Text = FormatGuest(HostFormat, { Args, ArgCount, ResolveGuest });
    Logger::Log("{GRY}\t%s: \"%ls\" -> \"%ls\"{RESET}\n", Api, HostFormat, Text.c_str());

    bool Fits = Strict ? Text.size() < Capacity : Text.size() <= Capacity;
    if (!Fits && Strict) {
        *UcPtr(Buffer) = 0;
        return -1;
    }
    size_t Copied = std::min(Text.size(), Capacity);
    auto HostBuffer = UcBuffer(Buffer, std::min(Copied + 1, Capacity) * sizeof(wchar_t));
    memcpy(HostBuffer, Text.data(), Copied * sizeof(wchar_t));
    if (Copied < Capacity) HostBuffer[Copied] = 0;
    return Fits ? (int)Text.size() : -1;
}

// A Windows va_list is a pointer to consecutive 8-byte slots.
static size_t ReadVaList(uint64_t GuestArgs, uint64_t (&Args)[16]) {
    size_t Count = 0;
    while (GuestArgs && Count < std::size(Args) && UnicornMem::Read(CurrentEngine(), GuestArgs + Count * 8, &Args[Count], 8)) Count++;
    return Count;
}

static int h_vswprintf_s(wchar_t* Buffer, size_t NumberOfElements, const wchar_t* Format, uint64_t GuestArgs) {
    uint64_t Args[16];
    size_t Count = ReadVaList(GuestArgs, Args);
    return FormatWide("vswprintf_s", Buffer, NumberOfElements, Format, Args, Count, true);
}

static int h__vsnwprintf(wchar_t* Buffer, size_t Count, const wchar_t* Format, uint64_t GuestArgs) {
    uint64_t Args[16];
    size_t ArgCount = ReadVaList(GuestArgs, Args);
    return FormatWide("_vsnwprintf", Buffer, Count, Format, Args, ArgCount, false);
}

static int h_swprintf_s(wchar_t* Buffer, size_t SizeOfBuffer, const wchar_t* Format, ...) {
    uint64_t Args[kMaxGuestArgs - 3];
    va_list Ap;
    va_start(Ap, Format);
    for (auto& Arg : Args) Arg = va_arg(Ap, uint64_t);
    va_end(Ap);
    return FormatWide("swprintf_s", Buffer, SizeOfBuffer, Format, Args, std::size(Args), true);
}

static errno_t h_wcscpy_s(wchar_t* Dest, rsize_t DestSize, const wchar_t* Src) {
    return wcscpy_s(UcBuffer(Dest, DestSize * sizeof(wchar_t)), DestSize, UcString(Src).data());
}

static errno_t h_wcscat_s(wchar_t* StrDestination, size_t NumberOfElements, const wchar_t* StrSource) {
    return wcscat_s(UcBuffer(StrDestination, NumberOfElements * sizeof(wchar_t)), NumberOfElements, UcString(StrSource).data());
}

// Windows raises an access violation for addresses that are not of user mode. KEVLAR lets them pass, as
// the buffers of requests from a scenario, which no process sends, are in kernel memory.
static void Probe(const char* Api, void* Address, size_t Len, ULONG Align) {
    Logger::Log("{CYN}\t%s: %p, %zu bytes, aligned to %u{RESET}\n", Api, Address, Len, Align);
    if (!Len) return;
    if (Align && ((uint64_t)Address & (Align - 1))) UnicornEmu::RaiseFromHandler(STATUS_DATATYPE_MISALIGNMENT);
    if (!UnicornMem::IsUserAddress((uint64_t)Address + Len - 1))
        Gaps::Report(Gaps::Kind::Ignored, Gaps::Text("kernel addresses given to %s", Api),
            Gaps::Text("%p, %zu bytes: the driver does not get an access violation", Address, Len));
}
static void h_ProbeForRead(void* Address, size_t Len, ULONG Align) { Probe("ProbeForRead", Address, Len, Align); }
static void h_ProbeForWrite(void* Address, size_t Len, ULONG Align) {
    Probe("ProbeForWrite", Address, Len, Align);
    uint64_t Allowed = UnicornMem::Allowed((uint64_t)Address, Len, UnicornMem::Access::Write);
    if (Allowed < Len) throw GuestFault((uint64_t)Address + Allowed, true);
}

static int h__wcsnicmp(const wchar_t* Str1, const wchar_t* Str2, uint64_t Count) {
    return _wcsnicmp(UcString(Str1, Count).data(), UcString(Str2, Count).data(), Count);
}
static int h__wcsicmp(const wchar_t* Str1, const wchar_t* Str2) { return _wcsicmp(UcString(Str1).data(), UcString(Str2).data()); }
static int h__stricmp(const char* Str1, const char* Str2) { return _stricmp(UcString(Str1).data(), UcString(Str2).data()); }
static int h__strnicmp(const char* Str1, const char* Str2, uint64_t Count) {
    return _strnicmp(UcString(Str1, Count).data(), UcString(Str2, Count).data(), Count);
}

static size_t h_wcslen(const wchar_t* Str) { return UcString(Str).size(); }
static size_t h_strlen(const char* Str) { return UcString(Str).size(); }

// The guest address of what a host function found in a guest string.
template <typename Char> static Char* InGuest(const Char* Guest, std::basic_string_view<Char> Host, const Char* Found) {
    return Found ? (Char*)Guest + (Found - Host.data()) : nullptr;
}

static wchar_t* h_wcsrchr(const wchar_t* Str, wchar_t Ch) {
    auto Host = UcString(Str);
    return InGuest(Str, Host, wcsrchr(Host.data(), Ch));
}
static wchar_t* h_wcschr(const wchar_t* Str, wchar_t Ch) {
    auto Host = UcString(Str);
    return InGuest(Str, Host, wcschr(Host.data(), Ch));
}
static char* h_strrchr(const char* Str, int Ch) {
    auto Host = UcString(Str);
    return InGuest(Str, Host, strrchr(Host.data(), Ch));
}

static int h_wcscmp(const wchar_t* Str1, const wchar_t* Str2) { return wcscmp(UcString(Str1).data(), UcString(Str2).data()); }
static int h_strcmp(const char* Str1, const char* Str2) { return strcmp(UcString(Str1).data(), UcString(Str2).data()); }
static int h_wcsncmp(const wchar_t* Str1, const wchar_t* Str2, size_t Count) {
    return wcsncmp(UcString(Str1, Count).data(), UcString(Str2, Count).data(), Count);
}
static int h_strncmp(const char* Str1, const char* Str2, size_t Count) {
    return strncmp(UcString(Str1, Count).data(), UcString(Str2, Count).data(), Count);
}

static wchar_t* h_wcsstr(const wchar_t* Str, const wchar_t* SubStr) {
    auto Host = UcString(Str);
    return InGuest(Str, Host, wcsstr(Host.data(), UcString(SubStr).data()));
}
static char* h_strstr(const char* Str, const char* SubStr) {
    auto Host = UcString(Str);
    return InGuest(Str, Host, (const char*)strstr(Host.data(), UcString(SubStr).data()));
}

static int h_towupper(int C) { return towupper(C); }
static int h_towlower(int C) { return towlower(C); }
static int h_toupper(int C) { return toupper(C); }
static int h_tolower(int C) { return tolower(C); }

static wchar_t* h__wcslwr(wchar_t* Str) {
    _wcslwr((wchar_t*)UcString(Str).data());
    return Str;
}

static wchar_t* h_wcsncat(wchar_t* Dest, const wchar_t* Src, size_t Count) {
    size_t Length = UcString(Dest).size();
    auto Source = UcString(Src, Count);
    auto Host = UcBuffer(Dest, (Length + Source.size() + 1) * sizeof(wchar_t));
    memcpy(Host + Length, Source.data(), Source.size() * sizeof(wchar_t));
    Host[Length + Source.size()] = 0;
    return Dest;
}

void Kernel::RegisterCrtString() {
    AddHandler("_vsnwprintf", h__vsnwprintf);
    AddHandler("ProbeForRead", h_ProbeForRead);
    AddHandler("ProbeForWrite", h_ProbeForWrite);
    AddHandler("vswprintf_s", h_vswprintf_s);
    AddHandler("swprintf_s", h_swprintf_s);
    AddHandler("wcscpy_s", h_wcscpy_s);
    AddHandler("wcscat_s", h_wcscat_s);
    AddHandler("_wcsnicmp", h__wcsnicmp);
    AddHandler("_wcsicmp", h__wcsicmp);
    AddHandler("_stricmp", h__stricmp);
    AddHandler("_strnicmp", h__strnicmp);
    AddHandler("wcslen", h_wcslen);
    AddHandler("strlen", h_strlen);
    AddHandler("wcsrchr", h_wcsrchr);
    AddHandler("wcschr", h_wcschr);
    AddHandler("strrchr", h_strrchr);
    AddHandler("wcscmp", h_wcscmp);
    AddHandler("strcmp", h_strcmp);
    AddHandler("wcsncmp", h_wcsncmp);
    AddHandler("strncmp", h_strncmp);
    AddHandler("wcsstr", h_wcsstr);
    AddHandler("strstr", h_strstr);
    AddHandler("towupper", h_towupper);
    AddHandler("towlower", h_towlower);
    AddHandler("toupper", h_toupper);
    AddHandler("tolower", h_tolower);
    AddHandler("_wcslwr", h__wcslwr);
    AddHandler("wcsncat", h_wcsncat);
}
