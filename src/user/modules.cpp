// Modules of programs: finding and loading them, and their functions.
#include "engine/engine.h"
#include "engine/gaps.h"
#include "pe/pe_file.h"
#include "user/handlers.h"

using User::Store;

static uint64_t ModuleHandle(const std::wstring& Name) {
    auto Module = User::FindModule(User::ResolveName(Narrow(Name)));
    return Module ? Module->Base : User::Fail<uint64_t>(126, 0);
}
static uint64_t OwnBase() { return User::Current()->Program->Base; }

// Images stay until the process ends. For the DLLs of Windows that makes no difference.
static void ReportUnload(uint64_t Base) {
    auto Module = User::ModuleAt(Base & ~3ULL); // the low bits mark handles for data
    if (Module && Module->IsPrivate) Gaps::Report(Gaps::Kind::Ignored, "DLLs that are unloaded", Module->Name + " stays, and is not told");
}

static uint64_t LoadByName(const std::wstring& Name) {
    NTSTATUS Status = STATUS_SUCCESS;
    auto Module = User::LoadModule(Narrow(std::wstring_view(Name)), &Status);
    return Module ? Module->Base : User::Fail<uint64_t>(User::ErrorOf(Status), 0);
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

// ---- the loader's functions in ntdll ----

static constexpr NTSTATUS kDllNotFound = 0xC0000135, kEntryPointNotFound = 0xC0000139, kOrdinalNotFound = 0xC0000138;

static NTSTATUS LoadDll(const wchar_t*, uint32_t*, UNICODE_STRING* Name, uint64_t* Base) {
    NTSTATUS Status = STATUS_SUCCESS;
    auto Module = User::LoadModule(Narrow(ReadUnicodeString(Name)), &Status);
    Store(Base, Module ? Module->Base : 0);
    return Module ? STATUS_SUCCESS : Status;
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

// Binds one import of a module that does so when it needs it. The descriptor has the RVAs of the DLL's name, where its
// handle goes, the addresses and the names; the slot is one of the addresses.
static uint64_t ResolveDelayed(uint64_t Base, const uint32_t* Descriptor, void*, void*, uint64_t* Slot, uint32_t) {
    auto Importer = User::ModuleAt(Base);
    if (!Importer) return 0;
    auto Fields = UcBuffer(Descriptor, 32);
    std::string Dll(UcString((const char*)(Base + Fields[1])));
    uint64_t Index = ((uint64_t)Slot - Base - Fields[3]) / 8, Name = *UcPtr((uint64_t*)(Base + Fields[4]) + Index);
    auto Text = Name >> 63 ? "#" + std::to_string((uint16_t)Name) : std::string(UcString((const char*)(Base + (uint32_t)Name + 2)));
    auto Module = User::LoadModule(Dll);
    if (Module) Store((void*)(Base + Fields[2]), Module->Base);
    auto Found = User::BindImport(*Importer, Dll, Text);
    if (Found.In) User::LoadModule(Found.In->Name);
    Store(Slot, Found.Address);
    return Found.Address;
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
    static constexpr auto kLoadEx = [](const std::wstring& Name, uint32_t Flags) {
        if ((Flags & (1 | 2 | 0x20 | 0x40)) &&
            !FindModule(ResolveName(Narrow(
                std::wstring_view(Name))))) // DONT_RESOLVE_DLL_REFERENCES, LOAD_LIBRARY_AS_DATAFILE, ..._AS_IMAGE_RESOURCE, ..._AS_DATAFILE_EXCLUSIVE
            Gaps::Report(
                Gaps::Kind::Ignored, "DLLs that are loaded only to be read", Gaps::Text("%ls, flags 0x%x: it runs, too", Name.c_str(), Flags));
        return LoadByName(Name);
    };
    AddHandler("LoadLibraryExA", [](const char* Name, HANDLE, uint32_t Flags) { return kLoadEx(User::TextOf(Name), Flags); });
    AddHandler("LoadLibraryExW", [](const wchar_t* Name, HANDLE, uint32_t Flags) { return kLoadEx(User::TextOf(Name), Flags); });
    AddHandler("FreeLibrary", [](uint64_t Base) { return ReportUnload(Base), 1; });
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
        auto Text = AnsiOf(Path);
        bool Fits = Text.size() < Size;
        User::CopyText(Out, Text.substr(0, Fits ? Text.size() : Size - 1));
        User::SetLastError(Fits ? 0 : 122);
        return Fits ? (uint32_t)Text.size() : Size;
    });
    AddHandler("LdrResolveDelayLoadedAPI", ResolveDelayed);
    for (auto Name : { "LdrSetDllManifestProber", "LdrControlFlowGuardEnforced" }) AddHandler(Name, [](uint64_t) { return 0; });
    for (auto Name : { "LdrQueryImageFileExecutionOptions", "LdrQueryImageFileExecutionOptionsEx" }) // no program has any
        AddHandler(Name, [](void*, const wchar_t*, uint32_t, void*, uint32_t, uint32_t*) { return (NTSTATUS)0xC0000034; });
    AddHandler("LdrLoadDll", LoadDll);
    AddHandler("LdrUnloadDll", [](uint64_t Base) { return ReportUnload(Base), STATUS_SUCCESS; });
    AddHandler("LdrGetDllHandle", [](const wchar_t*, uint32_t*, UNICODE_STRING* Name, uint64_t* Base) { return DllHandle(Name, Base); });
    AddHandler("LdrGetDllHandleEx", [](uint32_t, const wchar_t*, uint32_t*, UNICODE_STRING* Name, uint64_t* Base) { return DllHandle(Name, Base); });
    AddHandler("LdrGetProcedureAddress", ProcedureAddress);
    AddHandler("LdrGetProcedureAddressForCaller",
        [](uint64_t Base, _STRING* Name, uint32_t Ordinal, uint64_t* Out, uint32_t, void*) { return ProcedureAddress(Base, Name, Ordinal, Out); });
}
