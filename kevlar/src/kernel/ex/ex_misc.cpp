#include "kernel/handlers.h"
#include "engine/gaps.h"
#include "kernel/callbacks.h"
#include "kernel/ex/ex_misc.h"

static NTSTATUS h_ExCreateCallback(void* Object, void* ObjectAttributes, bool /*Create*/, bool /*AllowMultipleCallbacks*/) {
    auto HostCo = UcPtr((CallbackObject**)Object);
    auto Name = ReadObjectName((OBJECT_ATTRIBUTES*)ObjectAttributes);
    Logger::Log("{CYN}\tCallback object : %llx{RESET}\n", Object);
    Logger::Log("{CYN}\tCallback name : %ls{RESET}\n", Name.empty() ? L"(null)" : Name.c_str());
    Gaps::Report(Gaps::Kind::Invented, "callback objects", Gaps::Text("%ls: nothing notifies it", Name.c_str()));
    *HostCo = (CallbackObject*)0x10e4e9c820;
    return 0;
}

static PVOID h_ExRegisterCallback(PVOID CallbackObject, PVOID CallbackFunction, PVOID CallbackContext) {
    Callbacks::Register({ .Type = Callbacks::Kind::Other,
        .Routine = (uint64_t)CallbackFunction,
        .Context = (uint64_t)CallbackContext,
        .Handle = (uint64_t)CallbackObject });
    return CallbackObject;
}

static void h_ExSystemTimeToLocalTime(PLARGE_INTEGER SystemTime, PLARGE_INTEGER LocalTime) {
    auto HostSys = UcPtr(SystemTime);
    auto HostLocal = UcPtr(LocalTime);
    HostLocal->QuadPart = HostSys->QuadPart; // the guest is in UTC
}

static NTSTATUS h_ExGetFirmwareEnvironmentVariable(
    PUNICODE_STRING VariableName, LPGUID VendorGuid, PVOID /*Value*/, PULONG ValueLength, PULONG /*Attributes*/) {
    auto Name = ReadUnicodeString(VariableName);
    GUID LocalGuid = {};
    auto HostGuid = UcPtrSafe(VendorGuid, LocalGuid);
    auto HostValLen = UcPtr(ValueLength);
    if (HostGuid)
        Logger::Log("{CYN}\tReading UEFI Var : %ls - GUID : %llx-%llx-%llx-%llx{RESET}\n", Name.c_str(), HostGuid->Data1, HostGuid->Data2,
            HostGuid->Data3, HostGuid->Data4);
    else Logger::Log("{CYN}\tReading UEFI Var : %ls - GUID : <untranslated>{RESET}\n", Name.c_str());
    if (HostValLen && *HostValLen) Logger::Log("{GRY}\tRequested length : %llx{RESET}\n", *HostValLen);
    Gaps::Report(Gaps::Kind::Invented, Gaps::Text("UEFI variable %ls", Name.c_str()), "returning success, but no data");

    return STATUS_SUCCESS;
}

static ULONG h_ExGetFirmwareType() { return 2; }

void Kernel::RegisterExMisc() {
    AddHandler("ExGetFirmwareEnvironmentVariable", h_ExGetFirmwareEnvironmentVariable);
    AddHandler("ExGetFirmwareType", h_ExGetFirmwareType);
    AddHandler("ExRegisterCallback", h_ExRegisterCallback);
    AddHandler("ExCreateCallback", h_ExCreateCallback);
    AddHandler("ExSystemTimeToLocalTime", h_ExSystemTimeToLocalTime);
}
