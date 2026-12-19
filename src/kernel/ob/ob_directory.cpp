#include "kernel/ob/ob_directory.h"
#include "engine/gaps.h"
#include "env/kernel_structs.h"

struct DirectoryEntry {
    std::wstring Name;
    const wchar_t* Type;
};

struct Directory {
    const wchar_t* Path;
    uint64_t Handle;
};
// Every open of a directory returns the same handle.
static constexpr Directory kDirectories[] = {
    { L"\\Driver", 0x2003 },
    { L"\\FileSystem", 0x2004 },
    { L"\\??", 0x2005 },
};

static std::vector<DirectoryEntry> ListEntries(uint64_t Handle) {
    std::vector<DirectoryEntry> Entries;
    if (Handle == 0x2003) {
        Entries.push_back({ GetDriverIdentity().ServiceName, L"Driver" });
        for (auto Name : { L"FltMgr", L"Null", L"Beep", L"Wdf01000" }) Entries.push_back({ Name, L"Driver" });
    } else if (Handle == 0x2004) {
        for (auto Name : { L"FltMgr", L"ntfs", L"fastfat", L"cdfs", L"exfat", L"udfs", L"refs" }) Entries.push_back({ Name, L"FileSystemDriver" });
    } else if (Handle == 0x2005) {
        Entries.push_back({ L"??", L"SymbolicLink" });
    }
    return Entries;
}

bool ObjectDirectory::IsHandle(HANDLE Handle) {
    for (auto& Directory : kDirectories)
        if (Directory.Handle == (uint64_t)Handle) return true;
    return false;
}

uint64_t ObjectDirectory::GetDriverObject(const std::wstring& Name) {
    if (_wcsicmp(Name.c_str(), GetDriverIdentity().ObjectName.c_str()) == 0) return DRIVER_OBJ_BASE_UC;

    static std::mutex Lock;
    static std::unordered_map<std::wstring, uint64_t> Objects;
    std::wstring Key = Name;
    _wcslwr(Key.data());
    std::lock_guard Guard(Lock);
    auto& Object = Objects[Key];
    if (Object) return Object;

    constexpr size_t kNameOffset = (sizeof(_DRIVER_OBJECT) + 0xF) & ~0xFULL;
    size_t NameBytes = Name.size() * sizeof(wchar_t);
    Object = UnicornMem::AllocateVariable(CurrentEngine(), kNameOffset + NameBytes + sizeof(wchar_t), "DriverObject");
    auto Host = (_DRIVER_OBJECT*)UnicornMem::UcToHost(Object);
    if (!Host) return 0;
    Host->Type = 4;
    Host->Size = sizeof(_DRIVER_OBJECT);
    Host->Flags = 0x12;
    memcpy((uint8_t*)Host + kNameOffset, Name.c_str(), NameBytes);
    Host->DriverName.Buffer = (WCHAR*)(Object + kNameOffset);
    Host->DriverName.Length = (USHORT)NameBytes;
    Host->DriverName.MaximumLength = (USHORT)(NameBytes + sizeof(wchar_t));
    if (auto Module = Environment::FindSystemModule(Narrow(Name.substr(Name.find_last_of(L'\\') + 1)))) {
        Host->DriverStart = (PVOID)Module->Base;
        Host->DriverSize = Module->Size;
    }
    Gaps::Report(Gaps::Kind::Invented, "driver object of another driver", Gaps::Text("%ls at 0x%llx", Name.c_str(), Object));
    return Object;
}

NTSTATUS h_NtOpenDirectoryObject(PHANDLE DirectoryHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes) {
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
    auto HostBuffer = (uint8_t*)UcPtr(Buffer);
    auto HostContext = UcPtr(Context);
    if (!ObjectDirectory::IsHandle(DirectoryHandle)) return STATUS_INVALID_HANDLE;
    if (!HostBuffer || !HostContext) return STATUS_INVALID_PARAMETER;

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
