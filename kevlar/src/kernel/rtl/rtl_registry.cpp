// The Rtl registry helpers (RtlQueryRegistryValues, RtlWriteRegistryValue, ...).
#include "kernel/handlers.h"
#include "engine/gaps.h"
#include "env/virtual_registry.h"

// Full NT path of a key named relative to one of the RTL_REGISTRY_* roots; empty if unknown.
static std::wstring TextOrEmpty(PCWSTR Guest) { return Guest ? std::wstring(UcString(Guest)) : std::wstring(); }

static std::wstring ReadRelativePath(ULONG RelativeTo, PCWSTR Path) {
    constexpr ULONG kHandle = 0x40000000, kOptional = 0x80000000;
    static const wchar_t* Roots[] = {
        L"", // RTL_REGISTRY_ABSOLUTE
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\",
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\",
        L"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\",
        L"\\Registry\\Machine\\Hardware\\DeviceMap\\",
        L"\\Registry\\User\\.Default\\",
    };
    if (RelativeTo & kHandle) return VirtualReg::GetPath((HANDLE)Path);
    RelativeTo &= ~kOptional;
    if (RelativeTo >= std::size(Roots)) return {};
    return Roots[RelativeTo] + TextOrEmpty(Path);
}

static NTSTATUS h_RtlWriteRegistryValue(ULONG RelativeTo, PCWSTR Path, PCWSTR ValueName, ULONG ValueType, PVOID ValueData, ULONG ValueLength) {
    auto Key = ReadRelativePath(RelativeTo, Path);
    auto Name = TextOrEmpty(ValueName);
    NTSTATUS Status = !VirtualReg::IsValidPath(Key)                                                                 ? STATUS_OBJECT_NAME_NOT_FOUND
                      : VirtualReg::WriteValue(Key, Name, ValueType, UcBuffer(ValueData, ValueLength), ValueLength) ? STATUS_SUCCESS
                                                                                                                    : STATUS_ACCESS_DENIED;
    Logger::Log("{CYN}\tRtlWriteRegistryValue: %ls\\%ls type=%u len=%u -> %08x{RESET}\n", Key.c_str(), Name.c_str(), ValueType, ValueLength, Status);
    return Status;
}

static NTSTATUS h_RtlDeleteRegistryValue(ULONG RelativeTo, PCWSTR Path, PCWSTR ValueName) {
    auto Key = ReadRelativePath(RelativeTo, Path);
    auto Name = TextOrEmpty(ValueName);
    NTSTATUS Status = VirtualReg::DeleteValue(Key, Name) ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND;
    Logger::Log("{CYN}\tRtlDeleteRegistryValue: %ls\\%ls -> %08x{RESET}\n", Key.c_str(), Name.c_str(), Status);
    return Status;
}

static NTSTATUS h_RtlQueryRegistryValues(ULONG RelativeTo, PCWSTR Path, PVOID /*QueryTable*/, PVOID /*Context*/, PVOID /*Environment*/) {
    Gaps::Report(Gaps::Kind::Unimplemented, "RtlQueryRegistryValues",
        Gaps::Text("%ls, returning STATUS_OBJECT_NAME_NOT_FOUND", ReadRelativePath(RelativeTo, Path).c_str()));
    return STATUS_OBJECT_NAME_NOT_FOUND;
}

void Kernel::RegisterRtlRegistry() {
    AddHandler("RtlWriteRegistryValue", h_RtlWriteRegistryValue);
    AddHandler("RtlDeleteRegistryValue", h_RtlDeleteRegistryValue);
    AddHandler("RtlQueryRegistryValues", h_RtlQueryRegistryValues);
}
