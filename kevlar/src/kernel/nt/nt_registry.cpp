// Registry access (Zw*Key), on the virtual registry.
#include "kernel/handlers.h"
#include "engine/gaps.h"
#include "engine/clock.h"
#include "env/virtual_registry.h"
#include "exports/static_export_provider.h"
#include "kernel/ke/ke_event.h"
#include "kernel/ob/ob_object.h"
#include "user/handlers.h"

// Full NT path of the key named by guest OBJECT_ATTRIBUTES.
static std::wstring ReadKeyPath(OBJECT_ATTRIBUTES* ObjectAttributes) {
    auto Name = ReadObjectName(ObjectAttributes);
    HANDLE Root = ReadObjectRoot(ObjectAttributes);
    if (!Root) return Name;
    auto Path = VirtualReg::GetPath(Root);
    return Name.empty() ? Path : Path + L"\\" + Name;
}

static bool StartsWith(const std::wstring& Path, const wchar_t* Prefix) { return _wcsnicmp(Path.c_str(), Prefix, wcslen(Prefix)) == 0; }

// The boot configuration is not modelled. Its elements exist once they are opened, with the
// "off" value of the format encoded in the element id.
static void PopulateBcdElement(const std::wstring& Path) {
    std::wstring Lower = Path;
    _wcslwr(Lower.data());
    auto Pos = Lower.find(L"\\elements\\");
    if (Pos == Lower.npos) return;
    auto Id = Lower.substr(Pos + 10, Lower.find(L'\\', Pos + 10) - (Pos + 10));
    if (Id.size() != 8 || Id.find_first_not_of(L"0123456789abcdef") != Id.npos) return;

    uint8_t Boolean = 0;
    switch ((strtoul(Narrow(Id).c_str(), nullptr, 16) >> 24) & 0xF) {
    case 6: VirtualReg::WriteValue(Path, L"Element", 3 /* REG_BINARY */, &Boolean, sizeof(Boolean)); break;
    case 5: VirtualReg::WriteDword(Path, L"Element", 0); break;
    case 2: VirtualReg::WriteString(Path, L"Element", 1 /* REG_SZ */, L""); break;
    }
}

static NTSTATUS OpenKey(PHANDLE KeyHandle, OBJECT_ATTRIBUTES* ObjectAttributes) {
    auto Path = ReadKeyPath(ObjectAttributes);
    NTSTATUS Status = STATUS_OBJECT_NAME_NOT_FOUND;
    if (VirtualReg::KeyExists(Path)) {
        Status = STATUS_SUCCESS;
    } else if ((StartsWith(Path, L"\\Registry\\Machine\\BCD") || StartsWith(Path, L"\\Registry\\User\\")) && VirtualReg::CreateKey(Path)) {
        Gaps::Report(Gaps::Kind::Invented, "registry key every system has", Gaps::Text("%ls", Path.c_str()));
        PopulateBcdElement(Path);
        Status = STATUS_SUCCESS;
    }
    if (auto HostHandle = UcPtr(KeyHandle)) *HostHandle = Status == STATUS_SUCCESS ? VirtualReg::OpenHandle(Path) : nullptr;
    Logger::Log("{YEL}\tOpen key %ls -> %08x{RESET}\n", Path.c_str(), Status);
    return Status;
}

static NTSTATUS h_ZwOpenKey(PHANDLE KeyHandle, ACCESS_MASK /*DesiredAccess*/, OBJECT_ATTRIBUTES* ObjectAttributes) {
    return OpenKey(KeyHandle, ObjectAttributes);
}

static NTSTATUS h_ZwOpenKeyEx(PHANDLE KeyHandle, ACCESS_MASK /*DesiredAccess*/, OBJECT_ATTRIBUTES* ObjectAttributes, ULONG OpenOptions) {
    if (OpenOptions & 8) Gaps::Report(Gaps::Kind::Ignored, "symbolic links in the registry", "REG_OPTION_OPEN_LINK");
    return OpenKey(KeyHandle, ObjectAttributes);
}

static NTSTATUS h_ZwCreateKey(PHANDLE KeyHandle, ACCESS_MASK /*DesiredAccess*/, OBJECT_ATTRIBUTES* ObjectAttributes, ULONG /*TitleIndex*/,
    PUNICODE_STRING /*Class*/, ULONG CreateOptions, PULONG Disposition) {
    auto Path = ReadKeyPath(ObjectAttributes);
    if (CreateOptions & 2)
        Gaps::Report(Gaps::Kind::Ignored, "symbolic links in the registry", Gaps::Text("%ls becomes an ordinary key", Path.c_str()));
    bool Existed = VirtualReg::KeyExists(Path);
    NTSTATUS Status = Existed || VirtualReg::CreateKey(Path) ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND;
    if (auto HostHandle = UcPtr(KeyHandle)) *HostHandle = Status == STATUS_SUCCESS ? VirtualReg::OpenHandle(Path) : nullptr;
    if (auto HostDisposition = UcPtr(Disposition)) *HostDisposition = Existed ? 2 : 1; // REG_OPENED_EXISTING_KEY, REG_CREATED_NEW_KEY
    Logger::Log("{YEL}\tCreate key %ls -> %08x (%s){RESET}\n", Path.c_str(), Status, Existed ? "existed" : "new");
    return Status;
}

static NTSTATUS h_ZwFlushKey(HANDLE KeyHandle) { return VirtualReg::IsHandle(KeyHandle) ? STATUS_SUCCESS : STATUS_INVALID_HANDLE; }

static NTSTATUS h_ZwDeleteKey(HANDLE KeyHandle) {
    auto Path = VirtualReg::GetPath(KeyHandle);
    NTSTATUS Status = Path.empty() ? STATUS_INVALID_HANDLE : VirtualReg::DeleteKey(Path);
    Logger::Log("{YEL}\tDelete key %ls -> %08x{RESET}\n", Path.c_str(), Status);
    return Status;
}

static NTSTATUS h_ZwSetValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName, ULONG /*TitleIndex*/, ULONG Type, PVOID Data, ULONG DataSize) {
    auto Path = VirtualReg::GetPath(KeyHandle);
    auto Name = ReadUnicodeString(ValueName);
    NTSTATUS Status = Path.empty()                                                                   ? STATUS_INVALID_HANDLE
                      : VirtualReg::WriteValue(Path, Name, Type, UcBuffer(Data, DataSize), DataSize) ? STATUS_SUCCESS
                                                                                                     : STATUS_ACCESS_DENIED;
    Logger::Log("{CYN}\tSet value %ls\\%ls type=%u size=%u -> %08x{RESET}\n", Path.c_str(), Name.c_str(), Type, DataSize, Status);
    return Status;
}

static NTSTATUS h_ZwDeleteValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName) {
    auto Path = VirtualReg::GetPath(KeyHandle);
    auto Name = ReadUnicodeString(ValueName);
    NTSTATUS Status = Path.empty() ? STATUS_INVALID_HANDLE : VirtualReg::DeleteValue(Path, Name) ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND;
    Logger::Log("{CYN}\tDelete value %ls\\%ls -> %08x{RESET}\n", Path.c_str(), Name.c_str(), Status);
    return Status;
}

// Collects a KEY_*_INFORMATION structure and copies it to the guest the way NT does: the
// fixed part must fit, whatever follows may be cut off.
struct InformationWriter {
    std::vector<uint8_t> Data;
    size_t FixedSize = 0;

    void Add(uint32_t Value) { Append(&Value, sizeof(Value)); }
    void Append(const void* Bytes, size_t Size) { Data.insert(Data.end(), (const uint8_t*)Bytes, (const uint8_t*)Bytes + Size); }
    void Append(const std::wstring& Text) { Append(Text.data(), Text.size() * sizeof(wchar_t)); }
    void EndOfFixedPart() { FixedSize = Data.size(); }

    NTSTATUS Finish(PVOID Buffer, ULONG Length, PULONG ResultLength) {
        if (auto HostLength = UcPtr(ResultLength)) *HostLength = (ULONG)Data.size();
        if (Length < FixedSize) return STATUS_BUFFER_TOO_SMALL;
        size_t Copied = std::min<size_t>(Data.size(), Length);
        if (Buffer) memcpy(UcBuffer(Buffer, Copied), Data.data(), Copied);
        return Length < Data.size() ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
    }
};

static NTSTATUS WriteValueInformation(
    uint32_t InfoClass, const std::wstring& Name, const VirtualReg::Value& Value, PVOID Buffer, ULONG Length, PULONG ResultLength) {
    InformationWriter Out;
    auto NameBytes = (uint32_t)(Name.size() * sizeof(wchar_t)), DataBytes = (uint32_t)Value.Data.size();
    Out.Add(0); // TitleIndex
    Out.Add(Value.Type);
    switch (InfoClass) {
    case 0: // KeyValueBasicInformation
        Out.Add(NameBytes);
        Out.EndOfFixedPart();
        Out.Append(Name);
        break;
    case 1: { // KeyValueFullInformation
        uint32_t DataOffset = (20 + NameBytes + 7) & ~7u;
        Out.Add(DataOffset);
        Out.Add(DataBytes);
        Out.Add(NameBytes);
        Out.EndOfFixedPart();
        Out.Append(Name);
        Out.Data.resize(DataOffset);
        Out.Append(Value.Data.data(), DataBytes);
        break;
    }
    case 2: // KeyValuePartialInformation
        Out.Add(DataBytes);
        Out.EndOfFixedPart();
        Out.Append(Value.Data.data(), DataBytes);
        break;
    default:
        Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("ZwQueryValueKey class %u", InfoClass), "returning STATUS_INVALID_PARAMETER");
        return STATUS_INVALID_PARAMETER;
    }
    return Out.Finish(Buffer, Length, ResultLength);
}

static NTSTATUS h_ZwQueryValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName, KEY_VALUE_INFORMATION_CLASS KeyValueInformationClass,
    PVOID KeyValueInformation, ULONG Length, PULONG ResultLength) {
    auto Path = VirtualReg::GetPath(KeyHandle);
    if (Path.empty()) return STATUS_INVALID_HANDLE;
    auto Name = ReadUnicodeString(ValueName);
    auto Value = VirtualReg::ReadValue(Path, Name);
    NTSTATUS Status = Value ? WriteValueInformation(KeyValueInformationClass, Name, *Value, KeyValueInformation, Length, ResultLength)
                            : STATUS_OBJECT_NAME_NOT_FOUND;
    Logger::Log("{CYN}\tQuery value %ls\\%ls -> %08x{RESET}\n", Path.c_str(), Name.c_str(), Status);
    return Status;
}

static NTSTATUS h_ZwEnumerateValueKey(
    HANDLE KeyHandle, ULONG Index, uint32_t KeyValueInformationClass, PVOID KeyValueInformation, ULONG Length, PULONG ResultLength) {
    auto Path = VirtualReg::GetPath(KeyHandle);
    if (Path.empty()) return STATUS_INVALID_HANDLE;
    auto Names = VirtualReg::ListValues(Path);
    auto Value = Index < Names.size() ? VirtualReg::ReadValue(Path, Names[Index]) : std::nullopt;
    if (!Value) return STATUS_NO_MORE_ENTRIES;
    return WriteValueInformation(KeyValueInformationClass, Names[Index], *Value, KeyValueInformation, Length, ResultLength);
}

static NTSTATUS WriteKeyInformation(const std::wstring& Path, uint32_t InfoClass, PVOID Buffer, ULONG Length, PULONG ResultLength) {
    InformationWriter Out;
    auto Name = InfoClass == 3 ? Path : Path.substr(Path.find_last_of(L'\\') + 1);
    auto NameBytes = (uint32_t)(Name.size() * sizeof(wchar_t));
    int64_t LastWriteTime = GuestClock::BootTime();

    if (InfoClass == 3) { // KeyNameInformation
        Out.Add(NameBytes);
        Out.EndOfFixedPart();
        Out.Append(Name);
        return Out.Finish(Buffer, Length, ResultLength);
    }
    if (InfoClass == 7) { // KeyHandleTagsInformation: whether the 32-bit registry was asked for
        Out.Add(0);
        Out.EndOfFixedPart();
        return Out.Finish(Buffer, Length, ResultLength);
    }
    if (InfoClass == 5) { // KeyFlagsInformation: of the 32-bit registry, whether it is volatile or a link, and of its virtualization
        Out.Append(std::wstring(6, L'\0'));
        Out.EndOfFixedPart();
        return Out.Finish(Buffer, Length, ResultLength);
    }
    if (InfoClass > 2 && InfoClass != 4) {
        Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("ZwQueryKey class %u", InfoClass), "returning STATUS_INVALID_PARAMETER");
        return STATUS_INVALID_PARAMETER;
    }

    Out.Append(&LastWriteTime, sizeof(LastWriteTime));
    Out.Add(0);           // TitleIndex
    if (InfoClass == 0) { // KeyBasicInformation
        Out.Add(NameBytes);
        Out.EndOfFixedPart();
        Out.Append(Name);
        return Out.Finish(Buffer, Length, ResultLength);
    }
    if (InfoClass != 4) {
        Out.Add(0xFFFFFFFF); // ClassOffset: no class
        Out.Add(0);          // ClassLength
    }
    if (InfoClass == 1) { // KeyNodeInformation
        Out.Add(NameBytes);
        Out.EndOfFixedPart();
        Out.Append(Name);
        return Out.Finish(Buffer, Length, ResultLength);
    }

    // KeyFullInformation and KeyCachedInformation
    auto Keys = VirtualReg::ListKeys(Path);
    auto Values = VirtualReg::ListValues(Path);
    size_t LongestKey = 0, LongestValue = 0, LargestData = 0;
    for (auto& Key : Keys) LongestKey = std::max(LongestKey, Key.size() * sizeof(wchar_t));
    for (auto& Value : Values) {
        LongestValue = std::max(LongestValue, Value.size() * sizeof(wchar_t));
        if (auto Read = VirtualReg::ReadValue(Path, Value)) LargestData = std::max(LargestData, Read->Data.size());
    }
    Out.Add((uint32_t)Keys.size());
    Out.Add((uint32_t)LongestKey);
    if (InfoClass == 2) Out.Add(0); // MaxClassLen
    for (size_t Field : { Values.size(), LongestValue, LargestData }) Out.Add((uint32_t)Field);
    if (InfoClass == 4) Out.Add(NameBytes);
    Out.EndOfFixedPart();
    return Out.Finish(Buffer, Length, ResultLength);
}

static NTSTATUS h_ZwQueryKey(HANDLE KeyHandle, uint32_t KeyInformationClass, PVOID KeyInformation, ULONG Length, PULONG ResultLength) {
    auto Path = VirtualReg::GetPath(KeyHandle);
    NTSTATUS Status = Path.empty() ? STATUS_INVALID_HANDLE : WriteKeyInformation(Path, KeyInformationClass, KeyInformation, Length, ResultLength);
    Logger::Log("{GRY}\tZwQueryKey: %ls class=%u -> %08x{RESET}\n", Path.c_str(), KeyInformationClass, Status);
    return Status;
}

static NTSTATUS h_ZwEnumerateKey(
    HANDLE KeyHandle, ULONG Index, uint32_t KeyInformationClass, PVOID KeyInformation, ULONG Length, PULONG ResultLength) {
    auto Path = VirtualReg::GetPath(KeyHandle);
    if (Path.empty()) return STATUS_INVALID_HANDLE;
    auto Keys = VirtualReg::ListKeys(Path);
    if (Index >= Keys.size()) return STATUS_NO_MORE_ENTRIES;
    return WriteKeyInformation(Path + L"\\" + Keys[Index], KeyInformationClass, KeyInformation, Length, ResultLength);
}

// The entries are { UNICODE_STRING* Name; ULONG DataLength, DataOffset, Type; }. The data of the values follows one another.
static NTSTATUS h_ZwQueryMultipleValueKey(
    HANDLE KeyHandle, PVOID ValueEntries, ULONG EntryCount, PVOID Buffer, PULONG BufferLength, PULONG RequiredLength) {
    struct Entry {
        UNICODE_STRING* Name;
        ULONG DataLength, DataOffset, Type;
    };
    constexpr ULONG kMaxEntries = 0x10000;
    auto Path = VirtualReg::GetPath(KeyHandle);
    if (Path.empty()) return STATUS_INVALID_HANDLE;
    if (EntryCount > kMaxEntries) return STATUS_INSUFFICIENT_RESOURCES;
    auto Entries = UcBuffer((Entry*)ValueEntries, EntryCount * sizeof(Entry));
    auto Room = UcPtr(BufferLength);
    ULONG Size = 0;
    bool Fits = true;
    for (ULONG I = 0; I < EntryCount; I++) {
        auto Value = VirtualReg::ReadValue(Path, ReadUnicodeString(Entries[I].Name));
        if (!Value) return STATUS_OBJECT_NAME_NOT_FOUND;
        Size = (Size + 3) & ~3u;
        auto Length = (ULONG)Value->Data.size();
        Fits = Fits && Size + Length <= *Room;
        if (Fits) {
            if (Length) memcpy(UcBuffer((uint8_t*)Buffer + Size, Length), Value->Data.data(), Length);
            Entries[I].DataLength = Length;
            Entries[I].DataOffset = Size;
            Entries[I].Type = Value->Type;
        }
        Size += Length;
    }
    if (Fits) *Room = Size;
    if (auto Host = UcPtr(RequiredLength)) *Host = Size;
    return Fits ? STATUS_SUCCESS : STATUS_BUFFER_OVERFLOW;
}

static NTSTATUS h_ZwNotifyChangeKey(HANDLE KeyHandle, HANDLE EventHandle, PVOID ApcRoutine, PVOID /*ApcContext*/, PVOID IoStatusBlock,
    ULONG CompletionFilter, BOOLEAN WatchTree, PVOID /*Buffer*/, ULONG /*BufferSize*/, BOOLEAN Asynchronous) {
    constexpr uint32_t kCleanup = 0x10B, kEnumerate = 0x10C; // STATUS_NOTIFY_CLEANUP, STATUS_NOTIFY_ENUM_DIR: it says not what changed
    uint64_t Event = EventHandle ? ObjectFromHandle(EventHandle) : 0;
    if (EventHandle && !Event) return STATUS_INVALID_HANDLE;
    if (Event && ObjectTypeOf(Event) != ExEventObjectType) return (NTSTATUS)0xC0000024; // STATUS_OBJECT_TYPE_MISMATCH
    if (ApcRoutine) Gaps::Report(Gaps::Kind::Undelivered, "APCs for changes of registry keys", UnicornEmu::DescribeAddress((uint64_t)ApcRoutine));
    if (Event) h_KeClearEvent((_KEVENT*)Event);

    // The change can be made by anyone: also by a driver, or another program.
    std::shared_ptr<void> Done(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
    auto Tell = [Done, Event, IoStatusBlock, Pid = UnicornMem::Space()](bool Closed) {
        UnicornMem::InSpace Space(Pid);
        uint64_t Result[2] = { Closed ? kCleanup : kEnumerate, 0 };
        if (IoStatusBlock) UnicornMem::Write(CurrentEngine(), (uint64_t)IoStatusBlock, Result, sizeof(Result));
        if (Event) h_KeSetEvent((_KEVENT*)Event, 0, FALSE);
        SetEvent(Done.get());
    };
    if (!VirtualReg::Watch(KeyHandle, CompletionFilter, WatchTree, Tell)) return STATUS_INVALID_HANDLE;
    if (Asynchronous) return STATUS_PENDING;
    GuestClock::WaitUntil(GuestClock::kForever,
        [&](DWORD Ms) { return WaitForSingleObject(Done.get(), Ms) == WAIT_OBJECT_0 || (User::Current() && User::IsEnding()); });
    return (NTSTATUS)kEnumerate;
}

void Kernel::RegisterNtRegistry() {
    AddHandler("ZwOpenKey", h_ZwOpenKey);
    AddHandler("NtOpenKey", h_ZwOpenKey);
    AddHandler("ZwFlushKey", h_ZwFlushKey);
    AddHandler("NtFlushKey", h_ZwFlushKey);
    AddHandler("ZwQueryValueKey", h_ZwQueryValueKey);
    AddHandler("NtQueryValueKey", h_ZwQueryValueKey);
    AddHandler("ZwQueryKey", h_ZwQueryKey);
    AddHandler("NtQueryKey", h_ZwQueryKey);
    AddHandler("ZwSetValueKey", h_ZwSetValueKey);
    AddHandler("NtSetValueKey", h_ZwSetValueKey);
    AddHandler("ZwDeleteKey", h_ZwDeleteKey);
    AddHandler("NtDeleteKey", h_ZwDeleteKey);
    AddHandler("ZwQueryMultipleValueKey", h_ZwQueryMultipleValueKey);
    AddHandler("NtQueryMultipleValueKey", h_ZwQueryMultipleValueKey);
    AddHandler("ZwNotifyChangeKey", h_ZwNotifyChangeKey);
    AddHandler("NtNotifyChangeKey", h_ZwNotifyChangeKey);
    AddHandler("ZwEnumerateKey", h_ZwEnumerateKey);
    AddHandler("NtEnumerateKey", h_ZwEnumerateKey);
    AddHandler("ZwEnumerateValueKey", h_ZwEnumerateValueKey);
    AddHandler("NtEnumerateValueKey", h_ZwEnumerateValueKey);
    AddHandler("ZwDeleteValueKey", h_ZwDeleteValueKey);
    AddHandler("NtDeleteValueKey", h_ZwDeleteValueKey);
    AddHandler("ZwCreateKey", h_ZwCreateKey);
    AddHandler("NtCreateKey", h_ZwCreateKey);
    AddHandler("ZwOpenKeyEx", h_ZwOpenKeyEx);
    AddHandler("NtOpenKeyEx", h_ZwOpenKeyEx);
}
