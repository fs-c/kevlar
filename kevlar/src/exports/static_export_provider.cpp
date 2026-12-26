
#include "exports/static_export_provider.h"
#include "exports/ntoskrnl_provider.h"
#include "exports/provider.h"
#include "env/environment.h"
#include "env/kuser_shared_data.h"
#include "engine/engine.h"
#include "engine/memory.h"
#include "base/logger.h"

namespace NtoskrnlExport {
void Initialize() { InitializeExport(); }

static uint64_t CreateObjectType(const char* Variable, const std::wstring& Name) {
    size_t Size = Name.size() * sizeof(wchar_t);
    uint64_t Address = UnicornMem::AllocateVariable(UnicornEmu::PrimaryEngine, sizeof(_OBJECT_TYPE) * 2, Variable);
    if (auto Host = (_OBJECT_TYPE*)UnicornMem::UcToHost(Address)) {
        Host->TypeList.Flink = Host->TypeList.Blink = (PLIST_ENTRY)Address;
        Host->Name = { (USHORT)Size, (USHORT)(Size + sizeof(wchar_t)), (PWSTR)(Address + sizeof(_OBJECT_TYPE)) };
        memcpy((void*)(Host + 1), Name.c_str(), Size + sizeof(wchar_t));
        Host->TotalNumberOfObjects = 1;
        Host->CallbackList.Flink = Host->CallbackList.Blink = (PLIST_ENTRY)(Address + offsetof(_OBJECT_TYPE, CallbackList));
    }
    return Address;
}

void InitializeObjectType() {
    PsProcessType = (_OBJECT_TYPE*)CreateObjectType("PsProcessType", L"Process");
    PsThreadType = (_OBJECT_TYPE*)CreateObjectType("PsThreadType", L"Thread");
    IoFileObjectType = CreateObjectType("IoFileObjectType", L"File");
    IoDriverObjectType = CreateObjectType("IoDriverObjectType", L"Driver");
    IoDeviceObjectType = CreateObjectType("IoDeviceObjectType", L"Device");
    ExEventObjectType = CreateObjectType("ExEventObjectType", L"Event");
}

void InitializeRuntimeValues() {
    NtBuildNumber = 0xF0000000u | Kusd::kBuildNumber; // free build

    MmSystemRangeStart = 0xFFFF800000000000ULL;
    MmUserProbeAddress = 0x7FFFFFFEFFFFULL;
    MmHighestUserAddress = 0x7FFFFFFEFFFFULL;

    KeNumberProcessors = (uint8_t)GuestProcessorCount();

    NlsAnsiCodePage = 1252;
    NlsOemCodePage = 437;
    NlsMbCodePageTag = 0; // neither code page is a multi-byte one
    NlsMbOemCodePageTag = 0;

    Mm64BitPhysicalAddress = 1;
    PsInitialSystemProcess = (uint64_t)EPROCESS_BASE_UC;

    Logger::Log("{CYN}RuntimeValues: NtBuildNumber=0x%x (%u) Processors=%u ACP=%u OEM=%u{RESET}\n", NtBuildNumber, Kusd::kBuildNumber,
        (uint32_t)KeNumberProcessors, (uint32_t)NlsAnsiCodePage, (uint32_t)NlsOemCodePage);
    Logger::Log("{CYN}RuntimeValues: MmSystemRangeStart=0x%llx MmUserProbeAddress=0x%llx MmHighestUserAddress=0x%llx{RESET}\n", MmSystemRangeStart,
        MmUserProbeAddress, MmHighestUserAddress);
}

void InitializeExport() {
    InitializeRuntimeValues();
    NtoskrnlExport::InitializeObjectType();

    Provider::AddDataImpl("SeExports", (PVOID)kSeExport, sizeof(kSeExport));
    Provider::AddDataImpl("KdDebuggerNotPresent", &KdDebuggerNotPresent, sizeof(KdDebuggerNotPresent));
    Provider::AddDataImpl("KiBugCheckData", &KiBugCheckData, sizeof(KiBugCheckData));
    Provider::AddDataImpl("KdDebuggerEnabled", &KdDebuggerEnabled, sizeof(KdDebuggerEnabled));
    Provider::AddDataImpl("KdEnteredDebugger", &KdEnteredDebugger, sizeof(KdEnteredDebugger));
    Provider::AddDataImpl("PsInitialSystemProcess", &PsInitialSystemProcess, sizeof(PsInitialSystemProcess));
    Provider::AddDataImpl("PsLoadedModuleList", &PsLoadedModuleList, sizeof(PsLoadedModuleList));
    // The object type exports are pointers to the object types.
    Provider::AddDataImpl("PsProcessType", &PsProcessType, sizeof(PVOID));
    Provider::AddDataImpl("PsThreadType", &PsThreadType, sizeof(PVOID));
    Provider::AddDataImpl("InitSafeBootMode", &InitSafeBootMode, sizeof(InitSafeBootMode));
    Provider::AddDataImpl("MmSystemRangeStart", &MmSystemRangeStart, sizeof(MmSystemRangeStart));
    Provider::AddDataImpl("MmUserProbeAddress", &MmUserProbeAddress, sizeof(MmUserProbeAddress));
    Provider::AddDataImpl("MmHighestUserAddress", &MmHighestUserAddress, sizeof(MmHighestUserAddress));
    Provider::AddDataImpl("NtBuildNumber", &NtBuildNumber, sizeof(NtBuildNumber));
    Provider::AddDataImpl("KeNumberProcessors", &KeNumberProcessors, sizeof(KeNumberProcessors));
    Provider::AddDataImpl("NtGlobalFlag", &NtGlobalFlag, sizeof(NtGlobalFlag));
    Provider::AddDataImpl("IoDriverObjectType", &IoDriverObjectType, sizeof(IoDriverObjectType));
    Provider::AddDataImpl("IoDeviceObjectType", &IoDeviceObjectType, sizeof(IoDeviceObjectType));
    Provider::AddDataImpl("IoFileObjectType", &IoFileObjectType, sizeof(IoFileObjectType));
    Provider::AddDataImpl("ExEventObjectType", &ExEventObjectType, sizeof(ExEventObjectType));
    Provider::AddDataImpl("PsLoadedModuleResource", PsLoadedModuleResource, sizeof(PsLoadedModuleResource));
    Provider::AddDataImpl("PsJobType", &PsJobType, sizeof(PsJobType));
    Provider::AddDataImpl("SeTokenObjectType", &SeTokenObjectType, sizeof(SeTokenObjectType));
    Provider::AddDataImpl("CmKeyObjectType", &CmKeyObjectType, sizeof(CmKeyObjectType));
    Provider::AddDataImpl("Mm64BitPhysicalAddress", &Mm64BitPhysicalAddress, sizeof(Mm64BitPhysicalAddress));
    Provider::AddDataImpl("NlsAnsiCodePage", &NlsAnsiCodePage, sizeof(NlsAnsiCodePage));
    Provider::AddDataImpl("NlsOemCodePage", &NlsOemCodePage, sizeof(NlsOemCodePage));
    Provider::AddDataImpl("NlsMbCodePageTag", &NlsMbCodePageTag, sizeof(NlsMbCodePageTag));
    Provider::AddDataImpl("NlsMbOemCodePageTag", &NlsMbOemCodePageTag, sizeof(NlsMbOemCodePageTag));
    Provider::AddDataImpl("__security_cookie", &SecurityCookieVal, sizeof(SecurityCookieVal));
}
} // namespace ntoskrnl_export
