#include "base/files.h"
#include "env/drivers.h"

#include "base/numbers.h"
#include "engine/engine.h"
#include "engine/memory.h"
#include "env/environment.h"
#include "env/guest_struct.h"
#include "env/virtual_registry.h"
#include "nt/ntoskrnl_struct.h"
#include "pe/pe_file.h"
#include "win32/text.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <mutex>

using Drivers::Driver;

static std::array<std::atomic<Driver*>, Drivers::kMax> Slots; // they live as long as the process

DriverIdentity MakeDriverIdentity(const std::string& FileName) {
    DriverIdentity Result;
    Result.FileName = Widen(FileName);
    Result.ServiceName = Widen(FileName.substr(0, FileName.find_last_of('.')));
    Result.ObjectName = L"\\Driver\\" + Result.ServiceName;
    Result.ImagePath = L"\\SystemRoot\\system32\\drivers\\" + Result.FileName;
    Result.RegistryPath = L"\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\" + Result.ServiceName;
    return Result;
}

bool StartsAtBoot(const std::wstring& ServiceKey) {
    auto Read = [&](const wchar_t* Key, const wchar_t* Value) {
        auto Found = VirtualReg::ReadValue(ServiceKey + Key, Value);
        return Found && Found->Data.size() >= 4 ? *(const uint32_t*)Found->Data.data() : 3; // SERVICE_DEMAND_START
    };
    // Of drivers for hardware that is not there, Windows notes that they start only when it is. The value is one for all
    // hardware profiles.
    bool Overridden = VirtualReg::ReadValue(ServiceKey + L"\\StartOverride", L"0").has_value();
    return (Overridden ? Read(L"\\StartOverride", L"0") : Read(L"", L"Start")) <= 1; // _BOOT_START, _SYSTEM_START
}

bool CreateServiceKey(const DriverIdentity& Driver) {
    const auto& Key = Driver.RegistryPath;
    return VirtualReg::CreateKey(Key) && VirtualReg::WriteString(Key, L"ImagePath", 2 /* REG_EXPAND_SZ */, Driver.ImagePath) &&
           VirtualReg::WriteString(Key, L"DisplayName", 1 /* REG_SZ */, Driver.ServiceName) &&
           VirtualReg::WriteDword(Key, L"Type", 1) &&  // SERVICE_KERNEL_DRIVER
           VirtualReg::WriteDword(Key, L"Start", 0) && // SERVICE_BOOT_START
           VirtualReg::WriteDword(Key, L"ErrorControl", 1);
}

// From the headers in the file: drivers can wipe those in memory.
static std::vector<Drivers::Section> SectionsOf(const PEFile& Pe, uint64_t Base) {
    std::vector<Drivers::Section> Result;
    auto Nt = (const IMAGE_NT_HEADERS*)(Pe.Image() + ((const IMAGE_DOS_HEADER*)Pe.Image())->e_lfanew);
    auto Header = IMAGE_FIRST_SECTION(Nt);
    for (int I = 0; I < Nt->FileHeader.NumberOfSections; I++) {
        auto& Entry = Header[I];
        std::string Name((const char*)Entry.Name, strnlen((const char*)Entry.Name, sizeof(Entry.Name)));
        Result.push_back({ Name, Base + Entry.VirtualAddress, PAGE_ALIGN_UP((uint64_t)Entry.Misc.VirtualSize),
            (Entry.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 });
    }
    return Result;
}

std::unique_ptr<Driver> Drivers::Prepare(
    const std::string& File, const Sha256Digest& Digest, const DriverIdentity& Identity, std::shared_ptr<PEFile> Pe) {
    size_t Index = All().size();
    if (Index == kMax) return nullptr;
    auto D = std::make_unique<Driver>();
    D->Index = Index;
    D->Identity = Identity;
    D->File = File;
    D->Digest = Digest;
    D->Name = Narrow(Identity.FileName);
    D->Label = Index ? D->Name : "drv";
    int Same = 1;
    for (auto Other : All()) Same += _stricmp(Other->Name.c_str(), D->Name.c_str()) == 0;
    if (Index && Same > 1) D->Label += "#" + std::to_string(Same); // the file is loaded again
    D->Base = DRIVER_BASE_UC + Index * DRIVER_RANGE_SIZE;
    D->Size = PAGE_ALIGN_UP(Pe->GetVirtualSize());
    D->Entry = D->Base + Pe->GetEP();
    D->Sections = SectionsOf(*Pe, D->Base);
    D->Pe = std::move(Pe);
    return D;
}

Driver* Drivers::Add(std::unique_ptr<Driver> New) {
    auto D = New.release();
    Slots[D->Index] = D;
    return D;
}

std::vector<Driver*> Drivers::All() {
    std::vector<Driver*> Result;
    for (auto& Slot : Slots)
        if (auto D = Slot.load()) Result.push_back(D);
    return Result;
}

Driver* Drivers::First() { return Slots[0]; }

Driver* Drivers::At(uint64_t Address) {
    uint64_t Index = (Address - DRIVER_BASE_UC) / DRIVER_RANGE_SIZE;
    return Index < kMax ? Slots[Index].load() : nullptr;
}

// Services whose driver is one that the user gave.
static std::mutex ServicesLock;
static auto& Services = *new std::vector<std::pair<std::wstring, Driver*>>;

Driver* Drivers::FindService(const std::wstring& Name) {
    for (auto D : All())
        if (!D->Unloaded && _wcsicmp(D->Identity.ServiceName.c_str(), Name.c_str()) == 0) return D;
    std::lock_guard Guard(ServicesLock);
    for (auto& [Service, D] : Services)
        if (!D->Unloaded && _wcsicmp(Service.c_str(), Name.c_str()) == 0) return D;
    return nullptr;
}

Driver* Drivers::FindFile(const std::string& Name) {
    for (auto D : All())
        if (!D->Unloaded && _stricmp(D->Name.c_str(), Name.c_str()) == 0) return D;
    return nullptr;
}

Driver* Drivers::StandInFor(const std::string& File, const std::string& Name) {
    std::optional<std::vector<uint8_t>> Wanted;
    for (auto D : All()) {
        if (!D->Given || D->Unloaded) continue;
        if (!Wanted) Wanted = ReadWholeFile(File);
        if (_stricmp(D->Name.c_str(), Name.c_str()) == 0 || (Wanted && ReadWholeFile(D->File) == Wanted)) return D;
    }
    return nullptr;
}

void Drivers::AddService(Driver& D, const std::wstring& Name) {
    std::lock_guard Guard(ServicesLock);
    Services.emplace_back(Name, &D);
}

const Drivers::Section* Drivers::SectionAt(uint64_t Address) {
    auto D = At(Address);
    if (!D) return nullptr;
    for (auto& S : D->Sections)
        if (Address - S.Start < S.Size) return &S;
    return nullptr;
}

// ---- kernel structures ----

static bool AddLoaderEntry(Driver& D) {
    auto Name = "KldrEntry." + (D.Index ? D.Label : std::string("Driver"));
    GuestStruct<KLDR_DATA_TABLE_ENTRY> Entry(Name.c_str(), Bytes(D.Identity.ImagePath) + Bytes(D.Identity.FileName));
    if (!Entry.Host) return false;
    auto& Data = *Entry.Host;
    Entry.SetString(Data.FullDllName, D.Identity.ImagePath);
    Entry.SetString(Data.BaseDllName, D.Identity.FileName);
    Data.DllBase = (PVOID)D.Base;
    Data.EntryPoint = (PVOID)D.Entry;
    Data.SizeOfImage = Data.SizeOfImageNotRounded = (ULONG)D.Pe->GetVirtualSize();
    Data.LoadCount = 1;
    Data.u1.EntireField = 0x0026;

    auto Image = D.Pe->Image();
    auto Nt = (PIMAGE_NT_HEADERS)(Image + ((PIMAGE_DOS_HEADER)Image)->e_lfanew);
    auto& Exceptions = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (Exceptions.VirtualAddress && Exceptions.Size) {
        Data.ExceptionTable = (PVOID)(D.Base + Exceptions.VirtualAddress);
        Data.ExceptionTableSize = Exceptions.Size;
    }
    Data.CheckSum = Nt->OptionalHeader.CheckSum;
    Data.TimeDateStamp = Nt->FileHeader.TimeDateStamp;
    D.LoaderEntry = Entry.Uc;

    // Last in PsLoadedModuleList.
    auto HeadUc = (uint64_t)Environment::PsLoadedModuleList;
    auto Head = (LIST_ENTRY*)UnicornMem::UcToHost(HeadUc);
    if (!Head) {
        Data.InLoadOrderLinks.Flink = Data.InLoadOrderLinks.Blink = (LIST_ENTRY*)Entry.Uc;
        return true;
    }
    Data.InLoadOrderLinks.Flink = (LIST_ENTRY*)HeadUc;
    Data.InLoadOrderLinks.Blink = Head->Blink;
    if (auto Last = (LIST_ENTRY*)UnicornMem::UcToHost((uint64_t)Head->Blink)) Last->Flink = (LIST_ENTRY*)Entry.Uc;
    Head->Blink = (LIST_ENTRY*)Entry.Uc;
    return true;
}

void Drivers::RemoveLoaderEntry(Driver& D) {
    auto Links = (LIST_ENTRY*)UnicornMem::UcToHost(D.LoaderEntry);
    auto Next = Links ? (LIST_ENTRY*)UnicornMem::UcToHost((uint64_t)Links->Flink) : nullptr;
    auto Previous = Links ? (LIST_ENTRY*)UnicornMem::UcToHost((uint64_t)Links->Blink) : nullptr;
    if (!Next || !Previous) return;
    Next->Blink = Links->Blink;
    Previous->Flink = Links->Flink;
}

// Maps a block of its own for a structure, and returns it.
static uint8_t* MapBlock(uint64_t Address, const std::string& Name) {
    auto Host = (uint8_t*)_aligned_malloc(0x10000, 0x1000);
    if (!Host) return nullptr;
    memset(Host, 0, 0x10000);
    return UnicornEmu::MapRegionPtr(UnicornThread::GetCurrentEngine(), Address, 0x10000, UC_PROT_ALL, Host, Name.c_str()) ? Host : nullptr;
}

template <typename String> static void PlaceString(uint8_t* Block, uint64_t BlockUc, size_t Offset, String& Field, const std::wstring& Text) {
    memcpy(Block + Offset, Text.c_str(), Bytes(Text));
    Field.Buffer = (WCHAR*)(BlockUc + Offset);
    Field.Length = (USHORT)(Text.size() * sizeof(wchar_t));
    Field.MaximumLength = (USHORT)Bytes(Text);
}

bool Drivers::CreateObjects(Driver& D) {
    static const std::wstring kHardwareDatabase = L"\\REGISTRY\\MACHINE\\HARDWARE\\DESCRIPTION\\System";
    auto& Identity = D.Identity;
    if (std::max({ Identity.ObjectName.size(), Identity.RegistryPath.size(), Identity.ImagePath.size() }) > 0x4000) return false;
    GuestStruct<_DRIVER_EXTENSION> Extension("DriverExtension", Bytes(Identity.ServiceName));
    GuestStruct<UNICODE_STRING> Hardware("HardwareDatabase", Bytes(kHardwareDatabase));
    if (!AddLoaderEntry(D) || !Extension.Host || !Hardware.Host) return false;

    auto Suffix = D.Index ? " of " + D.Label : std::string();
    D.Object = D.Index ? OTHER_DRIVER_OBJ_BASE_UC + D.Index * 0x20000 : DRIVER_OBJ_BASE_UC;
    D.RegistryPath = D.Object + 0x10000;
    auto Block = MapBlock(D.Object, "DriverObject" + Suffix), Path = MapBlock(D.RegistryPath, "RegistryPath" + Suffix);
    if (!Block || !Path) return false;
    PlaceString(Path, D.RegistryPath, 0x100, *(UNICODE_STRING*)Path, Identity.RegistryPath);

    Extension.Host->DriverObject = (_DRIVER_OBJECT*)D.Object;
    Extension.SetString((UNICODE_STRING&)Extension.Host->ServiceKeyName, Identity.ServiceName);
    Hardware.SetString(*Hardware.Host, kHardwareDatabase);
    auto& Object = *(_DRIVER_OBJECT*)Block;
    Object.Type = 4; // IO_TYPE_DRIVER
    Object.Size = sizeof(Object);
    Object.Flags = 0x12; // DRVO_LEGACY_DRIVER | DRVO_INITIALIZED
    PlaceString(Block, D.Object, PAGE_ALIGN_UP(sizeof(Object)), Object.DriverName, Identity.ObjectName);
    Object.DriverStart = (PVOID)D.Base;
    Object.DriverSize = (ULONG)D.Pe->GetVirtualSize();
    Object.DriverInit = (decltype(Object.DriverInit))D.Entry;
    Object.DriverSection = (PVOID)D.LoaderEntry;
    Object.DriverExtension = (_DRIVER_EXTENSION*)Extension.Uc;
    Object.HardwareDatabase = (decltype(Object.HardwareDatabase))Hardware.Uc;
    for (auto& Routine : Object.MajorFunction) Routine = (decltype(+Routine))UnicornEmu::InvalidDeviceRequest();
    return true;
}

// ---- places ----

std::optional<Drivers::Place> Drivers::ParsePlace(std::string Text) {
    Place Result;
    auto Mark = Text.find('!');
    if (Mark != std::string::npos) {
        Result.Driver = Text.substr(0, Mark);
        Text = Text.substr(Mark + 1);
        if (Result.Driver.empty()) return std::nullopt;
    } else if (auto Plus = Text.find('+'); Plus != std::string::npos && Text.substr(0, Plus).find('.') != std::string::npos) {
        Result.Driver = Text.substr(0, Plus);
        Text = Text.substr(Plus + 1);
        if (!ParseNumber(Text)) return std::nullopt;
    } else if (Text.starts_with("drv+")) {
        Text = Text.substr(4);
    }
    if (Result.Driver == "drv") Result.Driver.clear();
    if (auto Rva = ParseNumber(Text)) {
        Result.Offset = *Rva;
        return Result;
    }
    auto Plus = Text.find('+');
    Result.Export = Text.substr(0, Plus);
    if (Result.Export.empty() || (!isalpha((unsigned char)Result.Export[0]) && Result.Export[0] != '_')) return std::nullopt;
    if (Plus != std::string::npos) {
        auto Offset = ParseNumber(Text.substr(Plus + 1));
        if (!Offset) return std::nullopt;
        Result.Offset = *Offset;
    }
    return Result;
}

std::string Drivers::TextOf(const Place& Place) {
    char Offset[24];
    snprintf(Offset, sizeof(Offset), "0x%llx", (unsigned long long)Place.Offset);
    if (Place.Export.empty()) return (Place.Driver.empty() ? "" : Place.Driver + "+") + Offset;
    return (Place.Driver.empty() ? "" : Place.Driver + "!") + Place.Export + (Place.Offset ? std::string("+") + Offset : "");
}

bool Drivers::IsIn(const Place& Place, const Driver& D) {
    return Place.Driver.empty() ? D.Index == 0 : _stricmp(Place.Driver.c_str(), D.Name.c_str()) == 0;
}

std::optional<uint64_t> Drivers::AddressOf(const Place& Place, const Driver& D) {
    if (Place.Export.empty()) return D.Base + Place.Offset;
    uint64_t Rva = D.Pe->GetExport(Place.Export);
    if (!Rva) return std::nullopt;
    return D.Base + Rva + Place.Offset;
}

bool Drivers::IsAt(const Place& Place, uint64_t Address) {
    auto D = At(Address);
    return D && IsIn(Place, *D) && AddressOf(Place, *D) == Address;
}
