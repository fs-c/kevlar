#include "kernel/ob/ob_directory.h"
#include "engine/gaps.h"
#include "env/drivers.h"
#include "env/virtual_registry.h"
#include "kernel/io/io_device.h"

#include <algorithm>
#include <memory>

namespace {

struct DirectoryEntry {
    std::wstring Name;
    const wchar_t* Type;
};

struct Directory {
    const wchar_t* Path;
    uint64_t Handle;
};
// Every open of a directory returns the same handle.
constexpr Directory kDirectories[] = {
    { L"\\Driver", 0x2003 },
    { L"\\FileSystem", 0x2004 },
    { L"\\??", 0x2005 },
};

struct DeviceSpec {
    const wchar_t* Name;
    ULONG Type; // FILE_DEVICE_*
};

struct KnownDriver {
    const wchar_t* Directory;
    const wchar_t* Name;
    std::vector<DeviceSpec> Devices;
    const wchar_t* Image = nullptr; // the module's file in System32\drivers
};

// clang-format off: one driver per line
// Drivers that the kernel creates itself, without an image of their own.
const std::vector<KnownDriver> kKernelDrivers = {
    { L"\\Driver", L"PnpManager", {} },
    { L"\\Driver", L"WMIxWDM", { { L"\\Device\\WMIDataDevice", 0x22 }, { L"\\Device\\WMIAdminDevice", 0x22 } } },
    { L"\\Driver", L"ACPI_HAL", {} },
    { L"\\Driver", L"SoftwareDevice", {} },
    { L"\\Driver", L"DeviceApi", {} },
    { L"\\FileSystem", L"RAW", { { L"\\Device\\RawDisk", 0x08 }, { L"\\Device\\RawCdRom", 0x03 }, { L"\\Device\\RawTape", 0x20 } } },
};

// Drivers that every Windows system has loaded, by the name of their object. Their modules
// are usually not in the run.
const std::vector<KnownDriver> kStandardDrivers = {
    { L"\\Driver", L"ACPI", {}, L"ACPI.sys" },
    { L"\\Driver", L"pci", {}, L"pci.sys" },
    { L"\\Driver", L"disk", { { L"\\Device\\Harddisk0\\DR0", 0x07 } }, L"disk.sys" },
    { L"\\Driver", L"partmgr", {}, L"partmgr.sys" },
    { L"\\Driver", L"volmgr", { { L"\\Device\\VolMgrControl", 0x22 }, { L"\\Device\\HarddiskVolume3", 0x07 } }, L"volmgr.sys" },
    { L"\\Driver", L"mountmgr", { { L"\\Device\\MountPointManager", 0x6D } }, L"mountmgr.sys" },
    { L"\\Driver", L"Wdf01000", {}, L"Wdf01000.sys" },
    { L"\\Driver", L"Null", { { L"\\Device\\Null", 0x15 } }, L"Null.SYS" },
    { L"\\Driver", L"Beep", { { L"\\Device\\Beep", 0x01 } }, L"Beep.SYS" },
    { L"\\FileSystem", L"FltMgr", { { L"\\FileSystem\\Filters\\FltMgr", 0x08 } }, L"FLTMGR.SYS" },
    { L"\\FileSystem", L"Ntfs", {}, L"Ntfs.sys" },
    { L"\\FileSystem", L"Npfs", { { L"\\Device\\NamedPipe", 0x11 } }, L"Npfs.SYS" },
    { L"\\FileSystem", L"Msfs", { { L"\\Device\\Mailslot", 0x0C } }, L"Msfs.SYS" },
    { L"\\FileSystem", L"Mup", { { L"\\Device\\Mup", 0x10 } }, L"mup.sys" },
    { L"\\FileSystem", L"Fs_Rec", {}, L"fs_rec.sys" },
};
// clang-format on

struct Driver {
    std::wstring Directory, Name;
    const Environment::SystemModule* Module = nullptr;
    std::vector<DeviceSpec> Devices;
    bool MadeUp = false; // a standard or configured driver whose module the run lacks
    uint64_t Object = 0;
    std::vector<std::pair<std::wstring, uint64_t>> DeviceObjects;
    std::wstring Image; // of a made-up driver: the module file the run lacks ("volmgr.sys")

    std::wstring Path() const { return Directory + L"\\" + Name; }
};

std::mutex Lock;
std::vector<Driver> Known; // in the order of the directory listing
bool Built = false;

bool SameName(const std::wstring& A, const std::wstring& B) { return _wcsicmp(A.c_str(), B.c_str()) == 0; }

Driver* Find(const std::wstring& Directory, const std::wstring& Name) {
    for (auto& D : Known)
        if (SameName(D.Directory, Directory) && SameName(D.Name, Name)) return &D;
    return nullptr;
}

const KnownDriver* FindStandard(const std::wstring& Name) {
    for (auto& Spec : kStandardDrivers)
        if (SameName(Spec.Name, Name)) return &Spec;
    return nullptr;
}

// Requires the lock. Kernel drivers (type 1) and file systems (type 2) that the registry starts
// at boot or with the system.
void AddConfiguredDrivers() {
    constexpr auto kServices = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services";
    for (auto& Service : VirtualReg::ListKeys(kServices)) {
        auto Key = std::wstring(kServices) + L"\\" + Service;
        auto Type = VirtualReg::ReadValue(Key, L"Type"), Start = VirtualReg::ReadValue(Key, L"Start");
        if (!Type || !Start || Type->Data.size() < 4 || Start->Data.size() < 4) continue;
        uint32_t TypeValue = *(uint32_t*)Type->Data.data(), StartValue = *(uint32_t*)Start->Data.data();
        if ((TypeValue != 1 && TypeValue != 2) || StartValue > 1) continue;
        std::wstring Directory = TypeValue == 2 ? L"\\FileSystem" : L"\\Driver";
        if (Find(Directory, Service) || Drivers::FindService(Service)) continue;
        // ImagePath is "System32\drivers\x.sys" or "\SystemRoot\...": the module is its last component.
        std::wstring Image = Service + L".sys";
        if (auto Path = VirtualReg::ReadValue(Key, L"ImagePath"); Path && Path->Data.size() >= sizeof(wchar_t)) {
            std::wstring Text((const wchar_t*)Path->Data.data(), Path->Data.size() / sizeof(wchar_t));
            Text = Text.substr(0, Text.find(L'\0'));
            if (auto Slash = Text.find_last_of(L"\\/"); !Text.empty()) Image = Slash == std::wstring::npos ? Text : Text.substr(Slash + 1);
        }
        Driver D{ Directory, Service, nullptr, {}, true };
        D.Image = Image;
        Known.push_back(std::move(D));
    }
}

// Requires the lock. The drivers that the run has loaded so far, instead of others with their names.
void AddLoadedDrivers() {
    for (auto D : Drivers::All()) {
        auto Listed = std::find_if(Known.begin(), Known.end(), [&](auto& Other) { return Other.Object == D->Object; });
        if (D->Unloaded || !D->Object) {
            if (D->Object && Listed != Known.end()) Known.erase(Listed);
            continue;
        }
        if (Listed != Known.end()) continue;
        auto& Path = D->Identity.ObjectName;
        auto Slash = Path.find_last_of(L'\\');
        Driver Entry{ Path.substr(0, Slash), Path.substr(Slash + 1), nullptr, {}, false, D->Object };
        if (auto Same = Find(Entry.Directory, Entry.Name)) *Same = std::move(Entry);
        else Known.push_back(std::move(Entry));
    }
}

// Requires the lock.
void Build() {
    AddLoadedDrivers();
    if (Built) return;
    Built = true;
    for (auto& Module : Environment::SystemModules()) {
        auto Dot = Module.Name.find_last_of('.');
        if (Dot == std::string::npos || _stricmp(Module.Name.c_str() + Dot, ".sys") != 0) continue;
        auto Name = Widen(Module.Name.substr(0, Dot));
        auto Standard = FindStandard(Name);
        if (Standard) Name = Standard->Name; // the usual spelling: FltMgr for fltMgr.sys
        if (Drivers::FindService(Name)) continue;
        Known.push_back({ Standard ? Standard->Directory : L"\\Driver", Name, &Module, Standard ? Standard->Devices : std::vector<DeviceSpec>() });
    }
    for (auto& Spec : kKernelDrivers) Known.push_back({ Spec.Directory, Spec.Name, nullptr, Spec.Devices });
    for (auto& Spec : kStandardDrivers) {
        if (Find(Spec.Directory, Spec.Name)) continue;
        Driver D{ Spec.Directory, Spec.Name, nullptr, Spec.Devices, true };
        D.Image = Spec.Image;
        Known.push_back(std::move(D));
    }
    AddConfiguredDrivers();
}

std::vector<DirectoryEntry> ListEntries(uint64_t Handle) {
    std::vector<DirectoryEntry> Entries;
    if (Handle == 0x2005) {
        Entries.push_back({ L"??", L"SymbolicLink" });
        return Entries;
    }
    std::lock_guard Guard(Lock);
    Build();
    for (auto& D : Known)
        if (SameName(D.Directory, Handle == 0x2003 ? L"\\Driver" : L"\\FileSystem")) Entries.push_back({ D.Name, L"Driver" });
    return Entries;
}

// The loader entry of a module, from PsLoadedModuleList.
uint64_t LoaderEntry(uint64_t Base) {
    uint64_t Head = (uint64_t)Environment::PsLoadedModuleList, Current = Head;
    for (int I = 0; I < 1000; I++) {
        auto Entry = (PKLDR_DATA_TABLE_ENTRY)UnicornMem::UcToHost(Current);
        if (!Entry) return 0;
        if ((uint64_t)Entry->DllBase == Base) return Current;
        Current = (uint64_t)Entry->InLoadOrderLinks.Flink;
        if (Current == Head) return 0;
    }
    return 0;
}

// The dispatch routine of every major function a driver does not handle.
NTSTATUS h_IopInvalidDeviceRequest(PVOID /*DeviceObject*/, PVOID Irp) {
    constexpr NTSTATUS kInvalidDeviceRequest = (NTSTATUS)0xC0000010;
    if (auto HostIrp = (_IRP*)UcPtr(Irp)) {
        HostIrp->IoStatus.Status = kInvalidDeviceRequest;
        HostIrp->IoStatus.Information = 0;
    }
    h_IofCompleteRequest(Irp, 0);
    return kInvalidDeviceRequest;
}

// Places text in guest memory as a UNICODE_STRING's buffer.
class Strings {
public:
    Strings(uint64_t Guest, uint8_t* Host, size_t Offset) : Guest_(Guest), Host_(Host), Offset_(Offset) {}
    template <typename T> void Put(T& Target, const std::wstring& Text) {
        size_t Bytes = Text.size() * sizeof(wchar_t);
        memcpy(Host_ + Offset_, Text.c_str(), Bytes + sizeof(wchar_t));
        Target.Buffer = (WCHAR*)(Guest_ + Offset_);
        Target.Length = (USHORT)Bytes;
        Target.MaximumLength = (USHORT)(Bytes + sizeof(wchar_t));
        Offset_ = (Offset_ + Bytes + sizeof(wchar_t) + 0xF) & ~0xFULL;
    }
    static size_t Size(const std::wstring& Text) { return (Text.size() * sizeof(wchar_t) + sizeof(wchar_t) + 0xF) & ~0xFULL; }

private:
    uint64_t Guest_;
    uint8_t* Host_;
    size_t Offset_;
};

// Requires the lock. The DRIVER_OBJECT with its extension, names and devices.
uint64_t CreateObject(Driver& D) {
    constexpr const wchar_t* kHardwareDatabase = L"\\REGISTRY\\MACHINE\\HARDWARE\\DESCRIPTION\\SYSTEM";
    constexpr size_t kExtension = (sizeof(_DRIVER_OBJECT) + 0xF) & ~0xFULL;
    constexpr size_t kDatabaseString = kExtension + ((sizeof(_DRIVER_EXTENSION) + 0xF) & ~0xFULL);
    constexpr size_t kStrings = kDatabaseString + 0x10;
    auto Path = D.Path();
    size_t Size = kStrings + Strings::Size(Path) + Strings::Size(D.Name) + Strings::Size(kHardwareDatabase);
    auto Uc = CurrentEngine();
    uint64_t Object = UnicornMem::AllocateVariable(Uc, Size, "DriverObject");
    auto Host = (uint8_t*)UnicornMem::UcToHost(Object);
    if (!Host) return 0;

    auto Drv = (_DRIVER_OBJECT*)Host;
    auto Extension = (_DRIVER_EXTENSION*)(Host + kExtension);
    Strings Text(Object, Host, kStrings);
    Drv->Type = 4;
    Drv->Size = sizeof(_DRIVER_OBJECT);
    Drv->Flags = 0x12; // DRVO_LEGACY_DRIVER | DRVO_INITIALIZED
    if (D.Module) {
        Drv->DriverStart = (PVOID)D.Module->Base;
        Drv->DriverSize = D.Module->Size;
        Drv->DriverSection = (PVOID)LoaderEntry(D.Module->Base);
        Drv->DriverInit = (decltype(Drv->DriverInit))(D.Module->Base + (D.Module->Pe ? D.Module->Pe->GetEP() : 0));
    }
    Drv->DriverExtension = (_DRIVER_EXTENSION*)(Object + kExtension);
    Extension->DriverObject = (_DRIVER_OBJECT*)Object;
    Extension->Count = 1;
    Text.Put(Extension->ServiceKeyName, D.Name);
    Text.Put(Drv->DriverName, Path);
    Text.Put(*(UNICODE_STRING*)(Host + kDatabaseString), kHardwareDatabase);
    Drv->HardwareDatabase = (_PRIMITIVE_UNICODE_STRING*)(Object + kDatabaseString);
    static uint64_t InvalidRequest = UnicornEmu::AllocateSentinel("IopInvalidDeviceRequest", (PVOID)h_IopInvalidDeviceRequest);
    for (auto& Routine : Drv->MajorFunction) Routine = (decltype(Routine))InvalidRequest;

    // IoCreateDevice puts new devices first.
    for (auto& Spec : D.Devices) {
        uint64_t Device = UnicornMem::AllocateVariable(Uc, sizeof(_DEVICE_OBJECT), "DeviceObject");
        auto HostDevice = (_DEVICE_OBJECT*)UnicornMem::UcToHost(Device);
        if (!HostDevice) continue;
        HostDevice->Type = 3;
        HostDevice->Size = sizeof(_DEVICE_OBJECT);
        HostDevice->ReferenceCount = 1;
        HostDevice->DriverObject = (_DRIVER_OBJECT*)Object;
        HostDevice->NextDevice = Drv->DeviceObject;
        HostDevice->Flags = 0x40; // DO_DEVICE_HAS_NAME
        HostDevice->DeviceType = Spec.Type;
        HostDevice->StackSize = 1;
        Drv->DeviceObject = (_DEVICE_OBJECT*)Device;
        D.DeviceObjects.push_back({ Spec.Name, Device });
    }
    if (D.MadeUp)
        Gaps::Report(Gaps::Kind::Invented, "driver object without its module",
            Gaps::Text("%ls at 0x%llx: %ls is not in the modules directory, so DriverStart is 0", Path.c_str(), Object, D.Image.c_str()));
    return Object;
}

// Requires the lock.
uint64_t ObjectOf(Driver& D) {
    if (!D.Object) D.Object = CreateObject(D);
    return D.Object;
}

}

bool ObjectDirectory::IsHandle(HANDLE Handle) {
    for (auto& Directory : kDirectories)
        if (Directory.Handle == (uint64_t)Handle) return true;
    return false;
}

uint64_t ObjectDirectory::FindDriverObject(const std::wstring& Name) {
    auto Slash = Name.find_last_of(L'\\');
    if (Slash == std::wstring::npos || Slash == 0) return 0;
    std::lock_guard Guard(Lock);
    Build();
    auto D = Find(Name.substr(0, Slash), Name.substr(Slash + 1));
    return D ? ObjectOf(*D) : 0;
}

uint64_t ObjectDirectory::FindDeviceObject(const std::wstring& Name) {
    std::lock_guard Guard(Lock);
    Build();
    for (auto& D : Known)
        for (auto& Spec : D.Devices)
            if (SameName(Spec.Name, Name)) {
                ObjectOf(D);
                for (auto& [DeviceName, Device] : D.DeviceObjects)
                    if (SameName(DeviceName, Name)) return Device;
            }
    return 0;
}

std::wstring ObjectDirectory::NameOfDevice(uint64_t Device) {
    std::lock_guard Guard(Lock);
    for (auto& D : Known)
        for (auto& [Name, Object] : D.DeviceObjects)
            if (Object == Device) return Name;
    return {};
}

std::vector<ObjectDirectory::MissingModule> ObjectDirectory::MissingModules() {
    std::lock_guard Guard(Lock);
    std::vector<MissingModule> Missing;
    for (auto& D : Known)
        if (D.MadeUp && D.Object) Missing.push_back({ D.Path(), D.Image });
    std::sort(Missing.begin(), Missing.end(), [](auto& A, auto& B) { return _wcsicmp(A.Module.c_str(), B.Module.c_str()) < 0; });
    return Missing;
}

NTSTATUS h_NtOpenDirectoryObject(PHANDLE DirectoryHandle, ACCESS_MASK /*DesiredAccess*/, OBJECT_ATTRIBUTES* ObjectAttributes) {
    auto Path = ReadObjectName(ObjectAttributes);
    uint64_t Handle = 0;
    for (auto& Directory : kDirectories)
        if (_wcsicmp(Path.c_str(), Directory.Path) == 0) Handle = Directory.Handle;
    if (auto HostHandle = UcPtr(DirectoryHandle)) *HostHandle = (HANDLE)Handle;
    NTSTATUS Status = Handle ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND;
    Logger::Log("{CYN}\tNtOpenDirectoryObject: %ls -> %08x{RESET}\n", Path.c_str(), Status);
    return Status;
}

NTSTATUS h_ZwQueryDirectoryObject(
    HANDLE DirectoryHandle, PVOID Buffer, ULONG Length, BOOLEAN ReturnSingleEntry, BOOLEAN RestartScan, PULONG Context, PULONG ReturnLength) {
    struct ObjectDirectoryInformation {
        UNICODE_STRING Name;
        UNICODE_STRING TypeName;
    };
    auto HostContext = UcPtr(Context);
    if (!ObjectDirectory::IsHandle(DirectoryHandle)) return STATUS_INVALID_HANDLE;
    if (!Buffer || !HostContext) return STATUS_INVALID_PARAMETER;

    auto Entries = ListEntries((uint64_t)DirectoryHandle);
    size_t First = RestartScan ? 0 : *HostContext;
    if (First >= Entries.size()) return STATUS_NO_MORE_ENTRIES;

    // The records come first, followed by an empty one, then the strings.
    size_t Last = First, Records = sizeof(ObjectDirectoryInformation), Strings = 0;
    while (Last < Entries.size() && (!ReturnSingleEntry || Last <= First)) {
        size_t Text = (Entries[Last].Name.size() + wcslen(Entries[Last].Type) + 2) * sizeof(wchar_t);
        if (Records + sizeof(ObjectDirectoryInformation) + Strings + Text > Length) break;
        Records += sizeof(ObjectDirectoryInformation);
        Strings += Text;
        Last++;
    }
    if (auto HostReturnLength = UcPtr(ReturnLength)) *HostReturnLength = (ULONG)(Records + Strings);
    if (Last == First) return STATUS_BUFFER_TOO_SMALL;

    auto HostBuffer = (uint8_t*)UcBuffer(Buffer, Records + Strings);
    memset(HostBuffer, 0, Records + Strings);
    size_t TextOffset = Records;
    auto Place = [&](UNICODE_STRING& Target, const std::wstring& Text) {
        size_t Bytes = Text.size() * sizeof(wchar_t);
        memcpy(HostBuffer + TextOffset, Text.c_str(), Bytes);
        Target.Length = (USHORT)Bytes;
        Target.MaximumLength = (USHORT)(Bytes + sizeof(wchar_t));
        Target.Buffer = (PWSTR)((uint64_t)Buffer + TextOffset);
        TextOffset += Bytes + sizeof(wchar_t);
    };
    auto Record = (ObjectDirectoryInformation*)HostBuffer;
    for (size_t I = First; I < Last; I++, Record++) {
        Place(Record->Name, Entries[I].Name);
        Place(Record->TypeName, Entries[I].Type);
    }
    *HostContext = (ULONG)Last;
    Logger::Log("{CYN}\tZwQueryDirectoryObject: handle=%p len=%u entries=%zu next=%zu{RESET}\n", DirectoryHandle, Length, Last - First, Last);
    return Last < Entries.size() && !ReturnSingleEntry ? STATUS_MORE_ENTRIES : STATUS_SUCCESS;
}
