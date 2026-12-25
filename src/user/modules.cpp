// Modules of programs: finding, loading, their functions and resources.
#include "engine/engine.h"
#include "pe/pe_file.h"
#include "user/handlers.h"
#include "win32/pe_image.h"

#include <optional>

using User::Store;

static uint64_t ModuleHandle(const std::wstring& Name) {
    auto Module = User::FindModule(User::ResolveName(Narrow(Name)));
    return Module ? Module->Base : User::Fail<uint64_t>(126, 0);
}
static uint64_t OwnBase() { return User::Current()->Program->Base; }

static uint64_t LoadByName(const std::wstring& Name) {
    auto Module = User::LoadModule(Narrow(std::wstring_view(Name)));
    return Module ? Module->Base : User::Fail<uint64_t>(126, 0);
}

// Of an exported function; 0 if there is none.
static uint64_t AddressOf(uint64_t Base, const std::string& Name) {
    auto Module = User::ModuleAt(Base ? Base : OwnBase());
    auto Found = Module ? User::FindExport(*Module, Name) : User::Export{};
    if (Found.In) User::LoadModule(Found.In->Name); // it can be another DLL, which only a forwarder names
    return Found.Address;
}

uint32_t User::ModuleFileName(uint64_t Base, std::wstring& Path) {
    auto Module = Base ? User::ModuleAt(Base) : User::Current()->Program;
    if (!Module) return User::Fail(126, 0);
    Path = Widen(Module->GuestPath);
    return (uint32_t)Path.size();
}

// The guest address of the data entry of a resource. Name and Type are numbers or strings. The
// directory is the program's own data, so every read is checked.
static uint64_t FindResource(uint64_t Base, uint64_t Name, uint64_t Type, bool Wide) {
    if (!Base) Base = OwnBase();
    auto Module = User::ModuleAt(Base);
    if (!Module) return User::Fail<uint64_t>(6, 0);
    auto Nt = (PIMAGE_NT_HEADERS)(Module->Pe->Image() + ((PIMAGE_DOS_HEADER)Module->Pe->Image())->e_lfanew);
    uint32_t Rva = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress, At = 0;
    if (!Rva) return User::Fail<uint64_t>(1812, 0);
    uint64_t Root = Base + Rva, Wanted[3] = { Type, Name, 0 };
    for (int Level = 0; Level < 3; Level++) {
        int Named = *UcPtr((uint16_t*)(Root + At + 12)), Numbered = *UcPtr((uint16_t*)(Root + At + 14));
        std::optional<uint32_t> Next;
        for (int I = 0; I < Named + Numbered && !Next; I++) {
            auto Entry = UcBuffer((uint32_t*)(Root + At + 16 + I * 8), 8);
            uint32_t Id = Entry[0], Offset = Entry[1];
            if (Level == 2) {
                Next = Offset; // the first language
            } else if (Id & 0x80000000) {
                if (Wanted[Level] < 0x10000) continue;
                uint64_t Text = Root + (Id & 0x7FFFFFFF);
                uint16_t Length = *UcPtr((uint16_t*)Text);
                std::wstring Entry(UcBuffer((wchar_t*)(Text + 2), 2 * Length), Length);
                auto Text2 = Wide ? User::TextOf((wchar_t*)Wanted[Level]) : User::TextOf((char*)Wanted[Level]);
                if (_wcsicmp(Entry.c_str(), Text2.c_str()) == 0) Next = Offset;
            } else if (Id == Wanted[Level]) {
                Next = Offset;
            }
        }
        if (!Next) return User::Fail<uint64_t>(Level ? 1814 : 1813, 0);
        At = *Next & 0x7FFFFFFF;
    }
    return Root + At;
}

// ---- the loader's functions in ntdll ----

static constexpr NTSTATUS kDllNotFound = 0xC0000135, kEntryPointNotFound = 0xC0000139, kOrdinalNotFound = 0xC0000138;

static NTSTATUS LoadDll(const wchar_t*, uint32_t*, UNICODE_STRING* Name, uint64_t* Base) {
    auto Module = User::LoadModule(Narrow(ReadUnicodeString(Name)));
    Store(Base, Module ? Module->Base : 0);
    return Module ? STATUS_SUCCESS : kDllNotFound;
}

static NTSTATUS DllHandle(UNICODE_STRING* Name, uint64_t* Base) {
    auto Module = User::FindModule(Narrow(ReadUnicodeString(Name)));
    Store(Base, Module ? Module->Base : 0);
    return Module ? STATUS_SUCCESS : kDllNotFound;
}

static NTSTATUS ProcedureAddress(uint64_t Base, _STRING* Name, uint32_t Ordinal, uint64_t* Out) {
    auto Text = Name ? UcPtr(Name) : HostPtr<_STRING>(nullptr);
    auto Address = AddressOf(Base, Text ? std::string(UcBuffer(Text->Buffer, Text->Length), Text->Length) : "#" + std::to_string(Ordinal));
    Store(Out, Address);
    return Address ? STATUS_SUCCESS : Name ? kEntryPointNotFound : kOrdinalNotFound;
}

void User::RegisterModules() {
    AddHandler("GetModuleHandleA", [](const char* Name) { return Name ? ModuleHandle(User::TextOf(Name)) : OwnBase(); });
    AddHandler("GetModuleHandleW", [](const wchar_t* Name) { return Name ? ModuleHandle(User::TextOf(Name)) : OwnBase(); });
    AddHandler("GetModuleHandleExW", [](uint32_t Flags, const wchar_t* Name, uint64_t* Out) {
        auto Module = Flags & 4 ? User::ModuleAt((uint64_t)Name) : nullptr;
        uint64_t Base = Flags & 4 ? (Module ? Module->Base : 0) : Name ? ModuleHandle(User::TextOf(Name)) : OwnBase();
        Store(Out, Base);
        return Base ? 1 : 0;
    });
    AddHandler("LoadLibraryA", [](const char* Name) { return LoadByName(User::TextOf(Name)); });
    AddHandler("LoadLibraryW", [](const wchar_t* Name) { return LoadByName(User::TextOf(Name)); });
    AddHandler("LoadLibraryExA", [](const char* Name, HANDLE, uint32_t) { return LoadByName(User::TextOf(Name)); });
    AddHandler("LoadLibraryExW", [](const wchar_t* Name, HANDLE, uint32_t) { return LoadByName(User::TextOf(Name)); });
    AddHandler("FreeLibrary", [](uint64_t) { return 1; });
    AddHandler("GetProcAddress", [](uint64_t Base, const char* Name) {
        auto Address = AddressOf(Base, (uint64_t)Name < 0x10000 ? "#" + std::to_string((uint64_t)Name) : std::string(UcString(Name)));
        return Address ? Address : User::Fail<uint64_t>(127, 0);
    });
    AddHandler("GetModuleFileNameW", [](uint64_t Base, wchar_t* Out, uint32_t Size) {
        std::wstring Path;
        uint32_t Length = User::ModuleFileName(Base, Path);
        if (!Length || !Size) return 0u;
        bool Fits = Length < Size;
        User::CopyText(Out, Path.substr(0, Fits ? Length : Size - 1));
        User::SetLastError(Fits ? 0 : 122);
        return Fits ? Length : Size;
    });
    AddHandler("GetModuleFileNameA", [](uint64_t Base, char* Out, uint32_t Size) {
        std::wstring Path;
        if (!User::ModuleFileName(Base, Path) || !Size) return 0u;
        auto Text = Narrow(std::wstring_view(Path));
        bool Fits = Text.size() < Size;
        User::CopyText(Out, Text.substr(0, Fits ? Text.size() : Size - 1));
        User::SetLastError(Fits ? 0 : 122);
        return Fits ? (uint32_t)Text.size() : Size;
    });
    AddHandler("FindResourceA", [](uint64_t Base, uint64_t Name, uint64_t Type) { return FindResource(Base, Name, Type, false); });
    AddHandler("FindResourceW", [](uint64_t Base, uint64_t Name, uint64_t Type) { return FindResource(Base, Name, Type, true); });
    AddHandler("LoadResource", [](uint64_t Base, uint32_t* Entry) { return Entry ? (Base ? Base : OwnBase()) + *UcPtr(Entry) : 0ULL; });
    AddHandler("SizeofResource", [](uint64_t, uint32_t* Entry) { return Entry ? UcPtr(Entry)[1] : 0u; });
    AddHandler("LockResource", [](uint64_t Data) { return Data; });

    AddHandler("LdrLoadDll", LoadDll);
    AddHandler("LdrUnloadDll", [](uint64_t) { return STATUS_SUCCESS; });
    AddHandler("LdrGetDllHandle", [](const wchar_t*, uint32_t*, UNICODE_STRING* Name, uint64_t* Base) { return DllHandle(Name, Base); });
    AddHandler("LdrGetDllHandleEx", [](uint32_t, const wchar_t*, uint32_t*, UNICODE_STRING* Name, uint64_t* Base) { return DllHandle(Name, Base); });
    AddHandler("LdrGetProcedureAddress", ProcedureAddress);
    AddHandler("LdrGetProcedureAddressForCaller",
        [](uint64_t Base, _STRING* Name, uint32_t Ordinal, uint64_t* Out, uint32_t, void*) { return ProcedureAddress(Base, Name, Ordinal, Out); });
}
