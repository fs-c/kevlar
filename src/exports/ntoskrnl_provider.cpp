#include "exports/ntoskrnl_provider.h"
#include "exports/provider.h"
#include "engine/exceptions.h"

#include "kernel/ps/ps_process.h"
#include "kernel/ob/ob_object.h"
#include "kernel/ke/ke_event.h"
#include "kernel/ke/ke_timer.h"
#include "kernel/ke/ke_sync.h"
#include "kernel/ke/ke_misc.h"
#include "kernel/ex/ex_pool.h"
#include "kernel/ex/ex_sync.h"
#include "kernel/ex/ex_event.h"
#include "kernel/ex/ex_pushlock.h"
#include "kernel/ex/ex_misc.h"
#include "kernel/mm/mm_pool.h"
#include "kernel/mm/mm_mdl.h"
#include "kernel/mm/mm_virtual.h"
#include "kernel/io/driver_loader.h"
#include "kernel/io/io_device.h"
#include "kernel/io/io_irp.h"
#include "kernel/nt/nt_query.h"
#include "kernel/nt/nt_file.h"
#include "kernel/nt/nt_registry.h"
#include "kernel/nt/nt_memory.h"
#include "kernel/rtl/rtl_string.h"
#include "kernel/rtl/rtl_misc.h"
#include "kernel/rtl/rtl_registry.h"
#include "kernel/ps/se_token.h"
#include "kernel/ob/cm_callback.h"
#include "kernel/dbg/dbg_misc.h"
#include "kernel/dbg/dbg_bugcheck.h"
#include "kernel/io/flt_filter.h"
#include "kernel/ob/ob_directory.h"
#include "kernel/rtl/crt_string.h"
#include "kernel/dbg/dbg_print.h"
#include "engine/gaps.h"
#include "env/pci_bus.h"

// PCI_SLOT_NUMBER: the device in bits 0-4, the function in bits 5-7.
static constexpr uint32_t kPciConfiguration = 4;

static ULONG h_HalGetBusDataByOffset(ULONG BusDataType, ULONG BusNumber, ULONG SlotNumber, PVOID Buffer, ULONG Offset, ULONG Length) {
    auto Host = (uint8_t*)UcBuffer(Buffer, Length);
    if (BusDataType != kPciConfiguration || !Host) {
        Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("HalGetBusData bus type %u", BusDataType), "returning 0 bytes");
        return 0;
    }
    ULONG Count = PciBus::ReadConfig(BusNumber, SlotNumber & 0x1F, (SlotNumber >> 5) & 7, Offset, Host, Length);
    Logger::Log("{CYN}\tHalGetBusDataByOffset: %02x:%02x.%u offset 0x%x length %u -> %u{RESET}\n", BusNumber, SlotNumber & 0x1F,
        (SlotNumber >> 5) & 7, Offset, Length, Count);
    return Count;
}

static ULONG h_HalGetBusData(ULONG BusDataType, ULONG BusNumber, ULONG SlotNumber, PVOID Buffer, ULONG Length) {
    return h_HalGetBusDataByOffset(BusDataType, BusNumber, SlotNumber, Buffer, 0, Length);
}

static ULONG h_HalSetBusDataByOffset(ULONG BusDataType, ULONG BusNumber, ULONG SlotNumber, PVOID Buffer, ULONG Offset, ULONG Length) {
    auto Host = (uint8_t*)UcBuffer(Buffer, Length);
    if (BusDataType != kPciConfiguration || !Host) {
        Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("HalSetBusData bus type %u", BusDataType), "returning 0 bytes");
        return 0;
    }
    ULONG Count = PciBus::WriteConfig(BusNumber, SlotNumber & 0x1F, (SlotNumber >> 5) & 7, Offset, Host, Length);
    Logger::Log("{CYN}\tHalSetBusDataByOffset: %02x:%02x.%u offset 0x%x length %u -> %u{RESET}\n", BusNumber, SlotNumber & 0x1F,
        (SlotNumber >> 5) & 7, Offset, Length, Count);
    return Count;
}

static ULONG h_HalSetBusData(ULONG BusDataType, ULONG BusNumber, ULONG SlotNumber, PVOID Buffer, ULONG Length) {
    return h_HalSetBusDataByOffset(BusDataType, BusNumber, SlotNumber, Buffer, 0, Length);
}

static uint64_t h_HalAcpiGetTableEx(uint64_t Signature, uint64_t Instance, uint64_t /*OutTable*/, uint64_t /*OutSize*/) {
    Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("ACPI table %.4s", (const char*)&Signature), Gaps::Text("instance %llu: not found", Instance));
    return (uint32_t)STATUS_NOT_FOUND;
}

static uint64_t h_DbgSetDebugPrintCallback(uint64_t Callback, uint64_t Enable) {
    Logger::Log("{GRY}\tDbgSetDebugPrintCallback: callback=0x%llx enable=%llu{RESET}\n", Callback, Enable);
    if (Enable) Gaps::Report(Gaps::Kind::Undelivered, "debug print callbacks", "output of DbgPrint does not go there");
    return 0;
}

// The second number of the BASE_MCB, which drivers can fill in themselves. KeReadStateEvent and others are the same code.
static uint32_t h_FsRtlNumberOfRunsInBaseMcb(uint32_t* Mcb) { return UcPtr(Mcb)[1]; }

static void h_RtlGetDefaultCodePage(PUSHORT AnsiCodePage, PUSHORT OemCodePage) {
    auto HostAnsi = UcPtr(AnsiCodePage);
    auto HostOem = UcPtr(OemCodePage);
    if (HostAnsi) *HostAnsi = 1252;
    if (HostOem) *HostOem = 437;
}

static uint64_t h_PsReferenceProcessFilePointer(uint64_t Process, uint64_t OutFilePointer) {
    Gaps::Report(Gaps::Kind::Invented, "file objects of processes", Gaps::Text("process 0x%llx: one without a name", Process));
    auto HostOut = UcPtr((PVOID*)OutFilePointer);
    if (HostOut) {
        uint64_t FakeFileObj = UnicornMem::AllocateVariable(UnicornThread::GetCurrentEngine(), 0x100, "FakeFileObject");
        auto HostFile = (uint8_t*)UnicornMem::UcToHost(FakeFileObj);
        if (HostFile) {
            memset(HostFile, 0, 0x100);
            *(uint16_t*)(HostFile + 0) = 5;
            *(uint16_t*)(HostFile + 2) = 0xD8;
        }
        *HostOut = (PVOID)FakeFileObj;
    }
    return 0;
}

void NtoskrnlProvider::Initialize() {
    Provider::AddFuncImpl("ExAcquireSpinLockShared", h_ExAcquireSpinLockShared);
    Provider::AddFuncImpl("ExReleaseSpinLockShared", h_ExReleaseSpinLockShared);
    Provider::AddFuncImpl("ExAcquireSpinLockExclusive", h_ExAcquireSpinLockExclusive);
    Provider::AddFuncImpl("ExReleaseSpinLockExclusive", h_ExReleaseSpinLockExclusive);
    Provider::AddFuncImpl("MmMapIoSpaceEx", h_MmMapIoSpaceEx);
    Provider::AddFuncImpl("MmCopyMemory", h_MmCopyMemory);
    Provider::AddFuncImpl("IoGetDeviceInterfaces", h_IoGetDeviceInterfaces);
    Provider::AddFuncImpl("ZwDeviceIoControlFile", h_ZwDeviceIoControlFile);
    Provider::AddFuncImpl("NtDeviceIoControlFile", h_ZwDeviceIoControlFile);
    Provider::AddFuncImpl("ExGetFirmwareEnvironmentVariable", h_ExGetFirmwareEnvironmentVariable);
    Provider::AddFuncImpl("ExGetFirmwareType", h_ExGetFirmwareType);
    Provider::AddFuncImpl("KeReadStateTimer", h_KeReadStateTimer);
    Provider::AddFuncImpl("KeClearEvent", h_KeClearEvent);
    Provider::AddFuncImpl("KeWaitForMutexObject", h_KeWaitForSingleObject);
    Provider::AddFuncImpl("ExRegisterCallback", h_ExRegisterCallback);
    Provider::AddFuncImpl("KeWaitForMultipleObjects", h_KeWaitForMultipleObjects);
    Provider::AddFuncImpl("KeInitializeGuardedMutex", h_KeInitializeGuardedMutex);
    Provider::AddFuncImpl("IoAllocateMdl", h_IoAllocateMdl);
    Provider::AddFuncImpl("MmAllocateContiguousMemorySpecifyCache", h_MmAllocateContiguousMemorySpecifyCache);
    Provider::AddFuncImpl("MmAllocateContiguousMemory", h_MmAllocateContiguousMemory);
    Provider::AddFuncImpl("MmGetPhysicalMemoryRanges", h_MmGetPhysicalMemoryRanges);
    Provider::AddFuncImpl("MmGetPhysicalAddress", h_MmGetPhysicalAddress);
    Provider::AddFuncImpl("_vsnwprintf", h__vsnwprintf);
    Provider::AddFuncImpl("ZwOpenSection", h_ZwOpenSection);
    Provider::AddFuncImpl("MmGetSystemRoutineAddress", h_MmGetSystemRoutineAddress);
    Provider::AddFuncImpl("IoDeleteSymbolicLink", h_IoDeleteSymbolicLink);
    Provider::AddFuncImpl("PsRemoveLoadImageNotifyRoutine", h_PsRemoveLoadImageNotifyRoutine);
    Provider::AddFuncImpl("PsSetCreateProcessNotifyRoutineEx", h_PsSetCreateProcessNotifyRoutineEx);
    Provider::AddFuncImpl("PsSetCreateProcessNotifyRoutine", h_PsSetCreateProcessNotifyRoutine);
    Provider::AddFuncImpl("PsSetCreateThreadNotifyRoutineEx", h_PsSetCreateThreadNotifyRoutineEx);
    Provider::AddFuncImpl("KeAcquireSpinLockRaiseToDpc", h_KeAcquireSpinLockRaiseToDpc);
    Provider::AddFuncImpl("PsRemoveCreateThreadNotifyRoutine", h_PsRemoveCreateThreadNotifyRoutine);
    Provider::AddFuncImpl("KeReleaseSpinLock", h_KeReleaseSpinLock);
    Provider::AddFuncImpl("ExpInterlockedPopEntrySList", h_ExpInterlockedPopEntrySList);
    Provider::AddFuncImpl("KeDelayExecutionThread", h_KeDelayExecutionThread);
    Provider::AddFuncImpl("ExWaitForRundownProtectionRelease", h_ExWaitForRundownProtectionRelease);
    Provider::AddFuncImpl("KeCancelTimer", h_KeCancelTimer);
    Provider::AddFuncImpl("KeSetEvent", h_KeSetEvent);
    Provider::AddFuncImpl("KeSetTimer", h_KeSetTimer);
    Provider::AddFuncImpl("ExCreateCallback", h_ExCreateCallback);
    Provider::AddFuncImpl("IoCreateFileEx", h_IoCreateFileEx);
    Provider::AddFuncImpl("RtlDuplicateUnicodeString", h_RtlDuplicateUnicodeString);
    Provider::AddFuncImpl("SeQueryInformationToken", h_SeQueryInformationToken);
    Provider::AddFuncImpl("PsReferencePrimaryToken", h_PsReferencePrimaryToken);
    Provider::AddFuncImpl("PsIsProtectedProcess", h_PsIsProtectedProcess);
    Provider::AddFuncImpl("NtQueryInformationProcess", h_NtQueryInformationProcess);
    Provider::AddFuncImpl("PsGetCurrentThreadProcessId", h_PsGetCurrentThreadProcessId);
    Provider::AddFuncImpl("IoGetCurrentThreadProcessId", h_PsGetCurrentThreadProcessId);
    Provider::AddFuncImpl("PsGetCurrentThreadId", h_PsGetCurrentThreadId);
    Provider::AddFuncImpl("IoGetCurrentThreadId", h_PsGetCurrentThreadId);
    Provider::AddFuncImpl("PsGetCurrentProcess", h_PsGetCurrentProcess);
    Provider::AddFuncImpl("IoGetCurrentProcess", h_PsGetCurrentProcess);
    Provider::AddFuncImpl("PsGetProcessId", h_PsGetProcessId);
    Provider::AddFuncImpl("PsGetProcessWow64Process", h_PsGetProcessWow64Process);
    Provider::AddFuncImpl("PsLookupProcessByProcessId", h_PsLookupProcessByProcessId);
    Provider::AddFuncImpl("RtlCompareString", h_RtlCompareString);
    Provider::AddFuncImpl("PsGetProcessCreateTimeQuadPart", h_PsGetProcessCreateTimeQuadPart);
    Provider::AddFuncImpl("ObfReferenceObject", h_ObfReferenceObject);
    Provider::AddFuncImpl("ObReferenceObject", h_ObfReferenceObject);
    Provider::AddFuncImpl("ExAcquireFastMutex", h_ExAcquireFastMutex);
    Provider::AddFuncImpl("ExReleaseFastMutex", h_ExReleaseFastMutex);
    Provider::AddFuncImpl("ZwQueryFullAttributesFile", h_ZwQueryFullAttributesFile);
    Provider::AddFuncImpl("NtQueryFullAttributesFile", h_ZwQueryFullAttributesFile);
    Provider::AddFuncImpl("RtlWriteRegistryValue", h_RtlWriteRegistryValue);
    Provider::AddFuncImpl("RtlInitUnicodeString", h_RtlInitUnicodeString);
    Provider::AddFuncImpl("ZwOpenKey", h_ZwOpenKey);
    Provider::AddFuncImpl("NtOpenKey", h_ZwOpenKey);
    Provider::AddFuncImpl("ZwFlushKey", h_ZwFlushKey);
    Provider::AddFuncImpl("NtFlushKey", h_ZwFlushKey);
    Provider::AddFuncImpl("ZwClose", h_ZwClose);
    Provider::AddFuncImpl("NtClose", h_ZwClose);
    Provider::AddFuncImpl("ZwQueryDirectoryFile", h_NtQueryDirectoryFile);
    Provider::AddFuncImpl("NtQueryDirectoryFile", h_NtQueryDirectoryFile);
    Provider::AddFuncImpl("ZwQueryDirectoryFileEx", h_NtQueryDirectoryFileEx);
    Provider::AddFuncImpl("NtQueryDirectoryFileEx", h_NtQueryDirectoryFileEx);
    Provider::AddFuncImpl("ZwOpenDirectoryObject", h_NtOpenDirectoryObject);
    Provider::AddFuncImpl("NtOpenDirectoryObject", h_NtOpenDirectoryObject);
    Provider::AddFuncImpl("ZwQuerySystemInformation", h_NtQuerySystemInformation);
    Provider::AddFuncImpl("NtQuerySystemInformation", h_NtQuerySystemInformation);
    Provider::AddFuncImpl("ExAllocatePoolWithTag", h_ExAllocatePoolWithTag);
    Provider::AddFuncImpl("ExAllocatePool", h_ExAllocatePool);
    Provider::AddFuncImpl("ExFreePoolWithTag", h_ExFreePoolWithTag);
    Provider::AddFuncImpl("ExFreePool", h_ExFreePool);
    Provider::AddFuncImpl("RtlRandomEx", h_RtlRandomEx);
    Provider::AddFuncImpl("IoCreateDevice", h_IoCreateDevice);
    Provider::AddFuncImpl("IoCreateDeviceSecure", h_IoCreateDeviceSecure);
    Provider::AddFuncImpl("IoValidateDeviceIoControlAccess", h_IoValidateDeviceIoControlAccess);
    Provider::AddFuncImpl("IoIsSystemThread", h_IoIsSystemThread);
    Provider::AddFuncImpl("KeInitializeEvent", h_KeInitializeEvent);
    Provider::AddFuncImpl("RtlGetVersion", h_RtlGetVersion);
    Provider::AddFuncImpl("DbgPrintEx", h_DbgPrintEx);
    Provider::AddFuncImpl("DbgPrint", h_DbgPrint);
    Provider::AddFuncImpl("__C_specific_handler", Exceptions::CSpecificHandler);
    Provider::AddFuncImpl("RtlUnwindEx", Exceptions::UnwindEx);
    Provider::AddFuncImpl("RtlUnwind", Exceptions::Unwind);
    Provider::AddFuncImpl("RtlRestoreContext", Exceptions::RestoreContext);
    Provider::AddFuncImpl("RtlRaiseException", Exceptions::Raise);
    Provider::AddFuncImpl("ExRaiseStatus", h_ExRaiseStatus);
    Provider::AddFuncImpl("RtlRaiseStatus", h_ExRaiseStatus);
    Provider::AddFuncImpl("ExRaiseAccessViolation", h_ExRaiseAccessViolation);
    Provider::AddFuncImpl("ExRaiseDatatypeMisalignment", h_ExRaiseDatatypeMisalignment);
    Provider::AddFuncImpl("RtlMultiByteToUnicodeN", h_RtlMultiByteToUnicodeN);
    Provider::AddFuncImpl("KeAreAllApcsDisabled", h_KeAreAllApcsDisabled);
    Provider::AddFuncImpl("KeAreApcsDisabled", h_KeAreApcsDisabled);
    Provider::AddFuncImpl("ZwCreateFile", h_NtCreateFile);
    Provider::AddFuncImpl("NtCreateFile", h_NtCreateFile);
    Provider::AddFuncImpl("ZwQueryInformationFile", h_NtQueryInformationFile);
    Provider::AddFuncImpl("NtQueryInformationFile", h_NtQueryInformationFile);
    Provider::AddFuncImpl("ZwReadFile", h_NtReadFile);
    Provider::AddFuncImpl("NtReadFile", h_NtReadFile);
    Provider::AddFuncImpl("ZwWriteFile", h_NtWriteFile);
    Provider::AddFuncImpl("NtWriteFile", h_NtWriteFile);
    Provider::AddFuncImpl("ZwFlushBuffersFile", h_ZwFlushBuffersFile);
    Provider::AddFuncImpl("NtFlushBuffersFile", h_ZwFlushBuffersFile);
    Provider::AddFuncImpl("ZwQueryValueKey", h_ZwQueryValueKey);
    Provider::AddFuncImpl("NtQueryValueKey", h_ZwQueryValueKey);
    Provider::AddFuncImpl("ZwQueryKey", h_ZwQueryKey);
    Provider::AddFuncImpl("NtQueryKey", h_ZwQueryKey);
    Provider::AddFuncImpl("IoWMIOpenBlock", h_IoWMIOpenBlock);
    Provider::AddFuncImpl("IoWMIQueryAllData", h_IoWMIQueryAllData);
    Provider::AddFuncImpl("ObfDereferenceObject", h_ObfDereferenceObject);
    Provider::AddFuncImpl("ObDereferenceObject", h_ObfDereferenceObject);
    Provider::AddFuncImpl("IoDeleteController", h_ObfDereferenceObject);
    Provider::AddFuncImpl("PsDereferencePrimaryToken", h_ObfDereferenceObject);
    Provider::AddFuncImpl("PsLookupThreadByThreadId", h_PsLookupThreadByThreadId);
    Provider::AddFuncImpl("ExSystemTimeToLocalTime", h_ExSystemTimeToLocalTime);
    Provider::AddFuncImpl("ProbeForRead", h_ProbeForRead);
    Provider::AddFuncImpl("ProbeForWrite", h_ProbeForWrite);
    Provider::AddFuncImpl("RtlTimeToTimeFields", h_RtlTimeToTimeFields);
    Provider::AddFuncImpl("RtlTimeFieldsToTime", h_RtlTimeFieldsToTime);
    Provider::AddFuncImpl("KeInitializeMutex", h_KeInitializeMutex);
    Provider::AddFuncImpl("RtlInitAnsiString", h_RtlInitAnsiString);
    Provider::AddFuncImpl("RtlFreeAnsiString", h_RtlFreeAnsiString);
    Provider::AddFuncImpl("KeReleaseMutex", h_KeReleaseMutex);
    Provider::AddFuncImpl("KeWaitForSingleObject", h_KeWaitForSingleObject);
    Provider::AddFuncImpl("PsCreateSystemThread", h_PsCreateSystemThread);
    Provider::AddFuncImpl("PsTerminateSystemThread", h_PsTerminateSystemThread);
    Provider::AddFuncImpl("IofCompleteRequest", h_IofCompleteRequest);
    Provider::AddFuncImpl("IoCreateSymbolicLink", h_IoCreateSymbolicLink);
    Provider::AddFuncImpl("IopInvalidDeviceRequest", h_IopInvalidDeviceRequest);
    Provider::AddFuncImpl("IofCallDriver", h_IofCallDriver);
    Provider::AddFuncImpl("IoAllocateIrp", h_IoAllocateIrp);
    Provider::AddFuncImpl("IoAllocateIrpEx", h_IoAllocateIrpEx);
    Provider::AddFuncImpl("IoFreeIrp", h_IoFreeIrp);
    Provider::AddFuncImpl("IoInitializeIrp", h_IoInitializeIrp);
    Provider::AddFuncImpl("IoReuseIrp", h_IoReuseIrp);
    Provider::AddFuncImpl("IoCancelIrp", h_IoCancelIrp);
    Provider::AddFuncImpl("IoAcquireCancelSpinLock", h_IoAcquireCancelSpinLock);
    Provider::AddFuncImpl("IoReleaseCancelSpinLock", h_IoReleaseCancelSpinLock);
    Provider::AddFuncImpl("IoBuildDeviceIoControlRequest", h_IoBuildDeviceIoControlRequest);
    Provider::AddFuncImpl("IoBuildSynchronousFsdRequest", h_IoBuildSynchronousFsdRequest);
    Provider::AddFuncImpl("IoBuildAsynchronousFsdRequest", h_IoBuildAsynchronousFsdRequest);
    Provider::AddFuncImpl("IoSetCompletionRoutineEx", h_IoSetCompletionRoutineEx);
    Provider::AddFuncImpl("IoGetDeviceObjectPointer", h_IoGetDeviceObjectPointer);
    Provider::AddFuncImpl("IoGetRelatedDeviceObject", h_IoGetRelatedDeviceObject);
    Provider::AddFuncImpl("IoGetAttachedDevice", h_IoGetAttachedDevice);
    Provider::AddFuncImpl("IoGetLowerDeviceObject", h_IoGetLowerDeviceObject);
    Provider::AddFuncImpl("IoAttachDeviceToDeviceStack", h_IoAttachDeviceToDeviceStack);
    Provider::AddFuncImpl("IoAttachDeviceToDeviceStackSafe", h_IoAttachDeviceToDeviceStackSafe);
    Provider::AddFuncImpl("IoAttachDevice", h_IoAttachDevice);
    Provider::AddFuncImpl("IoDetachDevice", h_IoDetachDevice);
    Provider::AddFuncImpl("ZwLoadDriver", h_ZwLoadDriver);
    Provider::AddFuncImpl("ZwUnloadDriver", h_ZwUnloadDriver);
    Provider::AddFuncImpl("PoCallDriver", h_IofCallDriver);
    Provider::AddFuncImpl("IoDeleteDevice", h_IoDeleteDevice);
    Provider::AddFuncImpl("IoGetTopLevelIrp", h_IoGetTopLevelIrp);
    Provider::AddFuncImpl("ObReferenceObjectByHandle", h_ObReferenceObjectByHandle);
    Provider::AddFuncImpl("ObRegisterCallbacks", h_ObRegisterCallbacks);
    Provider::AddFuncImpl("ObUnRegisterCallbacks", h_ObUnRegisterCallbacks);
    Provider::AddFuncImpl("ObGetFilterVersion", h_ObGetFilterVersion); // undoc func
    Provider::AddFuncImpl("MmIsAddressValid", h_MmIsAddressValid);
    Provider::AddFuncImpl("PsSetCreateThreadNotifyRoutine", h_PsSetCreateThreadNotifyRoutine);
    Provider::AddFuncImpl("PsSetLoadImageNotifyRoutine", h_PsSetLoadImageNotifyRoutine);
    Provider::AddFuncImpl("PsSetLoadImageNotifyRoutineEx", h_PsSetLoadImageNotifyRoutine);
    Provider::AddFuncImpl("PsGetCurrentProcessId", h_PsGetCurrentThreadProcessId);
    Provider::AddFuncImpl("PsGetThreadId", h_PsGetThreadId);
    Provider::AddFuncImpl("PsGetThreadProcessId", h_PsGetThreadProcessId);
    Provider::AddFuncImpl("PsGetThreadProcess", h_PsGetThreadProcess);
    Provider::AddFuncImpl("PsAcquireProcessExitSynchronization", h_PsAcquireProcessExitSynchronization);
    Provider::AddFuncImpl("PsReleaseProcessExitSynchronization", h_PsReleaseProcessExitSynchronization);
    Provider::AddFuncImpl("IoQueryFileDosDeviceName", h_IoQueryFileDosDeviceName);
    Provider::AddFuncImpl("ObOpenObjectByPointer", h_ObOpenObjectByPointer);
    Provider::AddFuncImpl("ObQueryNameString", h_ObQueryNameString);
    Provider::AddFuncImpl("PsGetProcessInheritedFromUniqueProcessId", h_PsGetProcessInheritedFromUniqueProcessId);
    Provider::AddFuncImpl("PsGetProcessPeb", h_PsGetProcessPeb);
    Provider::AddFuncImpl("KeQueryTimeIncrement", h_KeQueryTimeIncrement);
    Provider::AddFuncImpl("ExAcquireResourceExclusiveLite", h_ExAcquireResourceExclusiveLite);
    Provider::AddFuncImpl("vswprintf_s", h_vswprintf_s);
    Provider::AddFuncImpl("swprintf_s", h_swprintf_s);
    Provider::AddFuncImpl("wcscpy_s", h_wcscpy_s);
    Provider::AddFuncImpl("wcscat_s", h_wcscat_s);
    Provider::AddFuncImpl("KeIpiGenericCall", h_KeIpiGenericCall);
    Provider::AddFuncImpl("KeInitializeTimer", h_KeInitializeTimer);
    Provider::AddFuncImpl("DbgPrompt", h_DbgPrompt);
    Provider::AddFuncImpl("FsRtlNumberOfRunsInBaseMcb", h_FsRtlNumberOfRunsInBaseMcb);
    Provider::AddFuncImpl("RtlGetDefaultCodePage", h_RtlGetDefaultCodePage);
    Provider::AddFuncImpl("PsReferenceProcessFilePointer", h_PsReferenceProcessFilePointer);
    Provider::AddFuncImpl("ObGetObjectType", h_ObGetObjectType);
    Provider::AddFuncImpl("KdChangeOption", h_KdChangeOption);
    Provider::AddFuncImpl("KdSystemDebugControl", h_KdSystemDebugControl);

    Provider::AddFuncImpl("FltRegisterFilter", h_FltRegisterFilter);
    Provider::AddFuncImpl("FltStartFiltering", h_FltStartFiltering);
    Provider::AddFuncImpl("FltUnregisterFilter", h_FltUnregisterFilter);
    Provider::AddFuncImpl("FltObjectReference", h_FltObjectReference);
    Provider::AddFuncImpl("FltObjectDereference", h_FltObjectDereference);
    Provider::AddFuncImpl("FltGetFilterInformation", h_FltGetFilterInformation);
    Provider::AddFuncImpl("FltGetRoutineAddress", h_FltGetRoutineAddress);
    Provider::AddFuncImpl("FltSetCallbackDataDirty", h_FltSetCallbackDataDirty);
    Provider::AddFuncImpl("FltClearCallbackDataDirty", h_FltClearCallbackDataDirty);
    Provider::AddFuncImpl("FltIsCallbackDataDirty", h_FltIsCallbackDataDirty);
    Provider::AddFuncImpl("FltIsOperationSynchronous", h_FltIsOperationSynchronous);
    Provider::AddFuncImpl("FltGetRequestorProcess", h_FltGetRequestorProcess);
    Provider::AddFuncImpl("FltGetRequestorProcessId", h_FltGetRequestorProcessId);
    Provider::AddFuncImpl("FltGetRequestorProcessIdEx", h_FltGetRequestorProcessIdEx);
    Provider::AddFuncImpl("FltCompletePendedPreOperation", h_FltCompletePendedPreOperation);
    Provider::AddFuncImpl("FltCompletePendedPostOperation", h_FltCompletePendedPostOperation);
    Provider::AddFuncImpl("FltAllocateCallbackData", h_FltAllocateCallbackData);
    Provider::AddFuncImpl("FltFreeCallbackData", h_FltFreeCallbackData);
    Provider::AddFuncImpl("FltPerformSynchronousIo", h_FltPerformSynchronousIo);
    Provider::AddFuncImpl("FltCancellableWaitForSingleObject", h_FltCancellableWaitForSingleObject);
    Provider::AddFuncImpl("FltCancellableWaitForMultipleObjects", h_FltCancellableWaitForMultipleObjects);
    Provider::AddFuncImpl("FltGetVolumeFromInstance", h_FltGetVolumeFromInstance);
    Provider::AddFuncImpl("FltGetFilterFromInstance", h_FltGetFilterFromInstance);
    Provider::AddFuncImpl("FltGetVolumeFromFileObject", h_FltGetVolumeFromFileObject);
    Provider::AddFuncImpl("FltGetVolumeInstanceFromName", h_FltGetVolumeInstanceFromName);
    Provider::AddFuncImpl("FltGetDiskDeviceObject", h_FltGetDiskDeviceObject);
    Provider::AddFuncImpl("FltGetDeviceObject", h_FltGetDeviceObject);
    Provider::AddFuncImpl("FltGetVolumeName", h_FltGetVolumeName);
    Provider::AddFuncImpl("FltGetVolumeProperties", h_FltGetVolumeProperties);
    Provider::AddFuncImpl("FltGetFileNameInformation", h_FltGetFileNameInformation);
    Provider::AddFuncImpl("FltGetFileNameInformationUnsafe", h_FltGetFileNameInformationUnsafe);
    Provider::AddFuncImpl("FltParseFileNameInformation", h_FltParseFileNameInformation);
    Provider::AddFuncImpl("FltReferenceFileNameInformation", h_FltReferenceFileNameInformation);
    Provider::AddFuncImpl("FltReleaseFileNameInformation", h_FltReleaseFileNameInformation);
    Provider::AddFuncImpl("FltAllocateContext", h_FltAllocateContext);
    Provider::AddFuncImpl("FltReferenceContext", h_FltReferenceContext);
    Provider::AddFuncImpl("FltReleaseContext", h_FltReleaseContext);
    Provider::AddFuncImpl("FltDeleteContext", h_FltDeleteContext);
    Provider::AddFuncImpl("FltSetVolumeContext", h_FltSetVolumeContext);
    Provider::AddFuncImpl("FltSetInstanceContext", h_FltSetInstanceContext);
    Provider::AddFuncImpl("FltSetFileContext", h_FltSetFileContext);
    Provider::AddFuncImpl("FltSetStreamContext", h_FltSetStreamContext);
    Provider::AddFuncImpl("FltSetStreamHandleContext", h_FltSetStreamHandleContext);
    Provider::AddFuncImpl("FltGetVolumeContext", h_FltGetVolumeContext);
    Provider::AddFuncImpl("FltGetInstanceContext", h_FltGetInstanceContext);
    Provider::AddFuncImpl("FltGetFileContext", h_FltGetFileContext);
    Provider::AddFuncImpl("FltGetStreamContext", h_FltGetStreamContext);
    Provider::AddFuncImpl("FltGetStreamHandleContext", h_FltGetStreamHandleContext);
    Provider::AddFuncImpl("FltDeleteVolumeContext", h_FltDeleteVolumeContext);
    Provider::AddFuncImpl("FltDeleteInstanceContext", h_FltDeleteInstanceContext);
    Provider::AddFuncImpl("FltDeleteFileContext", h_FltDeleteFileContext);
    Provider::AddFuncImpl("FltDeleteStreamContext", h_FltDeleteStreamContext);
    Provider::AddFuncImpl("FltDeleteStreamHandleContext", h_FltDeleteStreamHandleContext);
    Provider::AddFuncImpl("FltCreateFile", h_FltCreateFile);
    Provider::AddFuncImpl("FltCreateFileEx", h_FltCreateFileEx);
    Provider::AddFuncImpl("FltClose", h_FltClose);
    Provider::AddFuncImpl("FltReadFile", h_FltReadFile);
    Provider::AddFuncImpl("FltWriteFile", h_FltWriteFile);
    Provider::AddFuncImpl("FltQueryInformationFile", h_FltQueryInformationFile);
    Provider::AddFuncImpl("FltSetInformationFile", h_FltSetInformationFile);
    Provider::AddFuncImpl("FltQueryDirectoryFile", h_FltQueryDirectoryFile);
    Provider::AddFuncImpl("FltCreateFileEx2", h_FltCreateFileEx2);
    Provider::AddFuncImpl("FltReuseCallbackData", h_FltReuseCallbackData);
    Provider::AddFuncImpl("FltPerformAsynchronousIo", h_FltPerformAsynchronousIo);

    Provider::AddFuncImpl("KeEnterCriticalRegion", h_KeEnterCriticalRegion);
    Provider::AddFuncImpl("KeLeaveCriticalRegion", h_KeLeaveCriticalRegion);
    Provider::AddFuncImpl("KeEnterGuardedRegion", h_KeEnterGuardedRegion);
    Provider::AddFuncImpl("KeLeaveGuardedRegion", h_KeLeaveGuardedRegion);
    Provider::AddFuncImpl("KeGetCurrentIrql", h_KeGetCurrentIrql);
    Provider::AddFuncImpl("KeRaiseIrqlToDpcLevel", h_KeRaiseIrqlToDpcLevel);
    Provider::AddFuncImpl("KeBugCheckEx", h_KeBugCheckEx);
    Provider::AddFuncImpl("KeBugCheck", h_KeBugCheck);
    Provider::AddFuncImpl("__security_check_cookie", h___security_check_cookie);
    Provider::AddFuncImpl("__report_gsbufferoverrun", h___report_gsbufferoverrun);
    Provider::AddFuncImpl("KeRegisterBugCheckReasonCallback", h_KeRegisterBugCheckReasonCallback);
    Provider::AddFuncImpl("KeDeregisterBugCheckReasonCallback", h_KeDeregisterBugCheckReasonCallback);
    Provider::AddFuncImpl("KfRaiseIrql", h_KfRaiseIrql);
    Provider::AddFuncImpl("KeLowerIrql", h_KeLowerIrql);
    Provider::AddFuncImpl("KfLowerIrql", h_KfLowerIrql);
    Provider::AddFuncImpl("ExAllocatePool2", h_ExAllocatePool2);
    Provider::AddFuncImpl("ExAllocatePool3", h_ExAllocatePool3);
    Provider::AddFuncImpl("KeQueryPerformanceCounter", h_KeQueryPerformanceCounter);
    Provider::AddFuncImpl("RtlLookupFunctionEntry", h_RtlLookupFunctionEntry);
    Provider::AddFuncImpl("RtlVirtualUnwind", h_RtlVirtualUnwind);
    Provider::AddFuncImpl("RtlCaptureContext", h_RtlCaptureContext);
    Provider::AddFuncImpl("CmRegisterCallbackEx", h_CmRegisterCallbackEx);
    Provider::AddFuncImpl("CmUnRegisterCallback", h_CmUnRegisterCallback);
    Provider::AddFuncImpl("CmRegisterCallback", h_CmRegisterCallback);
    Provider::AddFuncImpl("RtlCopyUnicodeString", h_RtlCopyUnicodeString);
    Provider::AddFuncImpl("RtlAppendUnicodeToString", h_RtlAppendUnicodeToString);
    Provider::AddFuncImpl("RtlAppendUnicodeStringToString", h_RtlAppendUnicodeStringToString);
    Provider::AddFuncImpl("RtlEqualUnicodeString", h_RtlEqualUnicodeString);
    Provider::AddFuncImpl("RtlCompareUnicodeString", h_RtlCompareUnicodeString);
    Provider::AddFuncImpl("RtlFreeUnicodeString", h_RtlFreeUnicodeString);
    Provider::AddFuncImpl("RtlAnsiStringToUnicodeString", h_RtlAnsiStringToUnicodeString);
    Provider::AddFuncImpl("RtlUnicodeStringToAnsiString", h_RtlUnicodeStringToAnsiString);
    Provider::AddFuncImpl("ZwOpenFile", h_ZwOpenFile);
    Provider::AddFuncImpl("NtOpenFile", h_ZwOpenFile);
    Provider::AddFuncImpl("ZwSetInformationFile", h_ZwSetInformationFile);
    Provider::AddFuncImpl("NtSetInformationFile", h_ZwSetInformationFile);
    Provider::AddFuncImpl("PsGetProcessImageFileName", h_PsGetProcessImageFileName);
    Provider::AddFuncImpl("PsIsSystemThread", h_PsIsSystemThread);
    Provider::AddFuncImpl("KeInitializeSpinLock", h_KeInitializeSpinLock);
    Provider::AddFuncImpl("ExAcquireResourceSharedLite", h_ExAcquireResourceSharedLite);
    Provider::AddFuncImpl("ExReleaseResourceLite", h_ExReleaseResourceLite);
    Provider::AddFuncImpl("ExInitializeResourceLite", h_ExInitializeResourceLite);
    Provider::AddFuncImpl("ExDeleteResourceLite", h_ExDeleteResourceLite);
    Provider::AddFuncImpl("IoFreeMdl", h_IoFreeMdl);
    Provider::AddFuncImpl("MmProbeAndLockPages", h_MmProbeAndLockPages);
    Provider::AddFuncImpl("MmProtectMdlSystemAddress", h_MmProtectMdlSystemAddress);
    Provider::AddFuncImpl("MmUnlockPages", h_MmUnlockPages);
    Provider::AddFuncImpl("MmBuildMdlForNonPagedPool", h_MmBuildMdlForNonPagedPool);
    Provider::AddFuncImpl("RtlImageNtHeader", h_RtlImageNtHeader);
    Provider::AddFuncImpl("IoCreateNotificationEvent", h_IoCreateNotificationEvent);
    Provider::AddFuncImpl("IoCreateSynchronizationEvent", h_IoCreateSynchronizationEvent);
    Provider::AddFuncImpl("ZwCreateEvent", h_ZwCreateEvent);
    Provider::AddFuncImpl("NtCreateEvent", h_ZwCreateEvent);
    Provider::AddFuncImpl("ZwOpenEvent", h_ZwOpenEvent);
    Provider::AddFuncImpl("NtOpenEvent", h_ZwOpenEvent);
    Provider::AddFuncImpl("ZwSetEvent", h_ZwSetEvent);
    Provider::AddFuncImpl("NtSetEvent", h_ZwSetEvent);
    Provider::AddFuncImpl("ZwResetEvent", h_ZwResetEvent);
    Provider::AddFuncImpl("NtResetEvent", h_ZwResetEvent);
    Provider::AddFuncImpl("ZwClearEvent", h_ZwClearEvent);
    Provider::AddFuncImpl("NtClearEvent", h_ZwClearEvent);
    Provider::AddFuncImpl("ZwWaitForSingleObject", h_ZwWaitForSingleObject);
    Provider::AddFuncImpl("NtWaitForSingleObject", h_ZwWaitForSingleObject);
    Provider::AddFuncImpl("KeInitializeDpc", h_KeInitializeDpc);
    Provider::AddFuncImpl("KeFlushQueuedDpcs", h_KeFlushQueuedDpcs);
    Provider::AddFuncImpl("ObDereferenceObjectDeferDelete", h_ObDereferenceObjectDeferDelete);
    Provider::AddFuncImpl("MmMapLockedPagesSpecifyCache", h_MmMapLockedPagesSpecifyCache);
    Provider::AddFuncImpl("MmUnmapLockedPages", h_MmUnmapLockedPages);
    Provider::AddFuncImpl("KeInitializeTimerEx", h_KeInitializeTimerEx);
    Provider::AddFuncImpl("KeSetTimerEx", h_KeSetTimerEx);
    Provider::AddFuncImpl("MmGetSystemAddressForMdlSafe", h_MmGetSystemAddressForMdlSafe);
    Provider::AddFuncImpl("ZwSetValueKey", h_ZwSetValueKey);
    Provider::AddFuncImpl("NtSetValueKey", h_ZwSetValueKey);
    Provider::AddFuncImpl("ZwDeleteKey", h_ZwDeleteKey);
    Provider::AddFuncImpl("NtDeleteKey", h_ZwDeleteKey);
    Provider::AddFuncImpl("ZwQueryMultipleValueKey", h_ZwQueryMultipleValueKey);
    Provider::AddFuncImpl("NtQueryMultipleValueKey", h_ZwQueryMultipleValueKey);
    Provider::AddFuncImpl("ZwNotifyChangeKey", h_ZwNotifyChangeKey);
    Provider::AddFuncImpl("NtNotifyChangeKey", h_ZwNotifyChangeKey);
    Provider::AddFuncImpl("ZwEnumerateKey", h_ZwEnumerateKey);
    Provider::AddFuncImpl("NtEnumerateKey", h_ZwEnumerateKey);
    Provider::AddFuncImpl("ZwEnumerateValueKey", h_ZwEnumerateValueKey);
    Provider::AddFuncImpl("NtEnumerateValueKey", h_ZwEnumerateValueKey);
    Provider::AddFuncImpl("RtlDeleteRegistryValue", h_RtlDeleteRegistryValue);
    Provider::AddFuncImpl("ZwDeleteValueKey", h_ZwDeleteValueKey);
    Provider::AddFuncImpl("NtDeleteValueKey", h_ZwDeleteValueKey);
    Provider::AddFuncImpl("ZwCreateKey", h_ZwCreateKey);
    Provider::AddFuncImpl("NtCreateKey", h_ZwCreateKey);
    Provider::AddFuncImpl("ZwOpenKeyEx", h_ZwOpenKeyEx);
    Provider::AddFuncImpl("NtOpenKeyEx", h_ZwOpenKeyEx);
    Provider::AddFuncImpl("RtlQueryRegistryValues", h_RtlQueryRegistryValues);
    Provider::AddFuncImpl("IoGetAttachedDeviceReference", h_IoGetAttachedDeviceReference);
    Provider::AddFuncImpl("ObDereferenceObjectWithTag", h_ObDereferenceObjectWithTag);
    Provider::AddFuncImpl("PsSetCreateProcessNotifyRoutineEx2", h_PsSetCreateProcessNotifyRoutineEx2);
    Provider::AddFuncImpl("IoRegisterPlugPlayNotification", h_IoRegisterPlugPlayNotification);
    Provider::AddFuncImpl("IoRegisterShutdownNotification", h_IoRegisterShutdownNotification);
    Provider::AddFuncImpl("IoUnregisterPlugPlayNotificationEx", h_IoUnregisterPlugPlayNotificationEx);
    Provider::AddFuncImpl("ExIsResourceAcquiredSharedLite", h_ExIsResourceAcquiredSharedLite);
    Provider::AddFuncImpl("ExIsResourceAcquiredExclusiveLite", h_ExIsResourceAcquiredExclusiveLite);
    Provider::AddFuncImpl("RtlGUIDFromString", h_RtlGUIDFromString);
    Provider::AddFuncImpl("RtlStringFromGUID", h_RtlStringFromGUID);
    Provider::AddFuncImpl("ExInitializeRundownProtection", h_ExInitializeRundownProtection);
    Provider::AddFuncImpl("ExAcquireRundownProtection", h_ExAcquireRundownProtection);
    Provider::AddFuncImpl("ExReleaseRundownProtection", h_ExReleaseRundownProtection);
    Provider::AddFuncImpl("KeAcquireSpinLockAtDpcLevel", h_KeAcquireSpinLockAtDpcLevel);
    Provider::AddFuncImpl("KeReleaseSpinLockFromDpcLevel", h_KeReleaseSpinLockFromDpcLevel);
    Provider::AddFuncImpl("ExAllocatePoolZero", h_ExAllocatePoolZero);
    Provider::AddFuncImpl("KeGetCurrentThread", h_KeGetCurrentThread);
    Provider::AddFuncImpl("PsGetCurrentThread", h_KeGetCurrentThread);
    Provider::AddFuncImpl("ExfUnblockPushLock", h_ExfUnblockPushLock);
    Provider::AddFuncImpl("ExpUnblockPushLock", h_ExpUnblockPushLock);
    Provider::AddFuncImpl("ExEnumHandleTable", h_ExEnumHandleTable);
    Provider::AddFuncImpl("KeLeaveCriticalRegionThread", h_KeLeaveCriticalRegionThread);
    Provider::AddFuncImpl("ObOpenObjectByName", h_ObOpenObjectByName);
    Provider::AddFuncImpl("ObReferenceObjectByName", h_ObReferenceObjectByName);
    Provider::AddFuncImpl("KeStackAttachProcess", h_KeStackAttachProcess);
    Provider::AddFuncImpl("KeUnstackDetachProcess", h_KeUnstackDetachProcess);
    Provider::AddFuncImpl("KeAttachProcess", h_KeAttachProcess);
    Provider::AddFuncImpl("KeDetachProcess", h_KeDetachProcess);
    Provider::AddFuncImpl("KeIsAttachedProcess", h_KeIsAttachedProcess);
    Provider::AddFuncImpl("ZwOpenProcess", h_ZwOpenProcess);
    Provider::AddFuncImpl("NtOpenProcess", h_ZwOpenProcess);
    Provider::AddFuncImpl("PsGetThreadTeb", h_PsGetThreadTeb);
    Provider::AddFuncImpl("PsGetCurrentThreadTeb", h_PsGetCurrentThreadTeb);
    Provider::AddFuncImpl("KeInitializeApc", h_KeInitializeApc);
    Provider::AddFuncImpl("KeInsertQueueApc", h_KeInsertQueueApc);
    Provider::AddFuncImpl("KeTestAlertThread", h_KeTestAlertThread);
    Provider::AddFuncImpl("MmUnmapViewOfSection", h_MmUnmapViewOfSection);
    Provider::AddFuncImpl("PsSuspendProcess", h_PsSuspendProcess);
    Provider::AddFuncImpl("PsResumeProcess", h_PsResumeProcess);
    Provider::AddFuncImpl("MmCopyVirtualMemory", h_MmCopyVirtualMemory);
    Provider::AddFuncImpl("MmGetVirtualForPhysical", h_MmGetVirtualForPhysical);
    Provider::AddFuncImpl("MmAllocateContiguousNodeMemory", h_MmAllocateContiguousNodeMemory);
    Provider::AddFuncImpl("PsGetProcessSectionBaseAddress", h_PsGetProcessSectionBaseAddress);
    Provider::AddFuncImpl("PsGetProcessExitStatus", h_PsGetProcessExitStatus);
    Provider::AddFuncImpl("KeAlertThread", h_KeAlertThread);
    Provider::AddFuncImpl("ObOpenObjectByPointerWithTag", h_ObOpenObjectByPointerWithTag);
    Provider::AddFuncImpl("PsGetProcessWin32Process", h_PsGetProcessWin32Process);
    Provider::AddFuncImpl("ZwQueryVirtualMemory", h_ZwQueryVirtualMemory);
    Provider::AddFuncImpl("KeQueryActiveProcessorCountEx", h_KeQueryActiveProcessorCountEx);
    Provider::AddFuncImpl("IoThreadToProcess", h_IoThreadToProcess);
    Provider::AddFuncImpl("ZwProtectVirtualMemory", h_ZwProtectVirtualMemory);
    Provider::AddFuncImpl("ZwLockVirtualMemory", h_ZwLockVirtualMemory);
    Provider::AddFuncImpl("ZwUnlockVirtualMemory", h_ZwUnlockVirtualMemory);
    Provider::AddFuncImpl("ZwFlushInstructionCache", h_ZwFlushInstructionCache);
    Provider::AddFuncImpl("ZwAllocateVirtualMemory", h_ZwAllocateVirtualMemory);
    Provider::AddFuncImpl("ZwFreeVirtualMemory", h_ZwFreeVirtualMemory);
    Provider::AddFuncImpl("ZwReadVirtualMemory", h_ZwReadVirtualMemory);
    Provider::AddFuncImpl("ZwWriteVirtualMemory", h_ZwWriteVirtualMemory);
    Provider::AddFuncImpl("ZwDuplicateObject", h_ZwDuplicateObject);
    Provider::AddFuncImpl("ZwMapViewOfSection", h_ZwMapViewOfSection);
    Provider::AddFuncImpl("NtMapViewOfSection", h_ZwMapViewOfSection);
    Provider::AddFuncImpl("ZwUnmapViewOfSection", h_ZwUnmapViewOfSection);
    Provider::AddFuncImpl("NtUnmapViewOfSection", h_ZwUnmapViewOfSection);
    Provider::AddFuncImpl("_wcsnicmp", h__wcsnicmp);
    Provider::AddFuncImpl("_wcsicmp", h__wcsicmp);
    Provider::AddFuncImpl("_stricmp", h__stricmp);
    Provider::AddFuncImpl("_strnicmp", h__strnicmp);
    Provider::AddFuncImpl("wcslen", h_wcslen);
    Provider::AddFuncImpl("strlen", h_strlen);
    Provider::AddFuncImpl("wcsrchr", h_wcsrchr);
    Provider::AddFuncImpl("wcschr", h_wcschr);
    Provider::AddFuncImpl("strrchr", h_strrchr);
    Provider::AddFuncImpl("wcscmp", h_wcscmp);
    Provider::AddFuncImpl("strcmp", h_strcmp);
    Provider::AddFuncImpl("wcsncmp", h_wcsncmp);
    Provider::AddFuncImpl("strncmp", h_strncmp);
    Provider::AddFuncImpl("wcsstr", h_wcsstr);
    Provider::AddFuncImpl("strstr", h_strstr);
    Provider::AddFuncImpl("towupper", h_towupper);
    Provider::AddFuncImpl("towlower", h_towlower);
    Provider::AddFuncImpl("toupper", h_toupper);
    Provider::AddFuncImpl("tolower", h_tolower);

    Provider::AddFuncImpl("MmAllocatePagesForMdl", h_MmAllocatePagesForMdl);
    Provider::AddFuncImpl("MmAllocatePagesForMdlEx", h_MmAllocatePagesForMdlEx);
    Provider::AddFuncImpl("MmFreePagesFromMdl", h_MmFreePagesFromMdl);
    Provider::AddFuncImpl("IoAllocateWorkItem", h_IoAllocateWorkItem);
    Provider::AddFuncImpl("IoFreeWorkItem", h_IoFreeWorkItem);
    Provider::AddFuncImpl("IoQueueWorkItem", h_IoQueueWorkItem);
    Provider::AddFuncImpl("IoInitializeWorkItem", h_IoInitializeWorkItem);
    Provider::AddFuncImpl("KeQuerySystemTimePrecise", h_KeQuerySystemTimePrecise);

    Provider::AddFuncImpl("KeInitializeSemaphore", h_KeInitializeSemaphore);
    Provider::AddFuncImpl("KeReleaseSemaphore", h_KeReleaseSemaphore);
    Provider::AddFuncImpl("KeCapturePersistentThreadState", h_KeCapturePersistentThreadState);
    Provider::AddFuncImpl("ExAcquireFastMutexUnsafe", h_ExAcquireFastMutexUnsafe);
    Provider::AddFuncImpl("ExReleaseFastMutexUnsafe", h_ExReleaseFastMutexUnsafe);
    Provider::AddFuncImpl("ExInitializePushLock", h_ExInitializePushLock);
    Provider::AddFuncImpl("ExAcquirePushLockExclusiveEx", h_ExAcquirePushLockExclusiveEx);
    Provider::AddFuncImpl("ExReleasePushLockExclusiveEx", h_ExReleasePushLockExclusiveEx);
    Provider::AddFuncImpl("ExAcquireSpinLockExclusiveAtDpcLevel", h_ExAcquireSpinLockExclusiveAtDpcLevel);
    Provider::AddFuncImpl("ExReleaseSpinLockExclusiveFromDpcLevel", h_ExReleaseSpinLockExclusiveFromDpcLevel);
    Provider::AddFuncImpl("MmFreeContiguousMemory", h_MmFreeContiguousMemory);
    Provider::AddFuncImpl("HalGetBusDataByOffset", h_HalGetBusDataByOffset);
    Provider::AddFuncImpl("HalGetBusData", h_HalGetBusData);
    Provider::AddFuncImpl("HalSetBusDataByOffset", h_HalSetBusDataByOffset);
    Provider::AddFuncImpl("HalSetBusData", h_HalSetBusData);
    Provider::AddFuncImpl("HalAcpiGetTableEx", h_HalAcpiGetTableEx);
    Provider::AddFuncImpl("DbgSetDebugPrintCallback", h_DbgSetDebugPrintCallback);
    Provider::AddFuncImpl("ZwCreateSection", h_ZwCreateSection);
    Provider::AddFuncImpl("NtCreateSection", h_ZwCreateSection);
    Provider::AddFuncImpl("ZwQueryInformationThread", h_ZwQueryInformationThread);
    Provider::AddFuncImpl("NtQueryInformationThread", h_ZwQueryInformationThread);
    Provider::AddFuncImpl("ZwOpenThread", h_ZwOpenThread);
    Provider::AddFuncImpl("NtOpenThread", h_ZwOpenThread);
    Provider::AddFuncImpl("ZwSuspendThread", h_ZwSuspendThread);
    Provider::AddFuncImpl("NtSuspendThread", h_ZwSuspendThread);
    Provider::AddFuncImpl("ZwResumeThread", h_ZwResumeThread);
    Provider::AddFuncImpl("NtResumeThread", h_ZwResumeThread);
    Provider::AddFuncImpl("ZwTerminateProcess", h_ZwTerminateProcess);
    Provider::AddFuncImpl("NtTerminateProcess", h_ZwTerminateProcess);
    Provider::AddFuncImpl("ZwQueryDirectoryObject", h_ZwQueryDirectoryObject);
    Provider::AddFuncImpl("NtQueryDirectoryObject", h_ZwQueryDirectoryObject);
    Provider::AddFuncImpl("ZwTraceControl", h_ZwTraceControl);
    Provider::AddFuncImpl("NtTraceControl", h_ZwTraceControl);
    Provider::AddFuncImpl("MmMapIoSpace", h_MmMapIoSpace);
    Provider::AddFuncImpl("MmUnmapIoSpace", h_MmUnmapIoSpace);
    Provider::AddFuncImpl("MmMapVideoDisplay", h_MmMapVideoDisplay);
    Provider::AddFuncImpl("MmUnmapVideoDisplay", h_MmUnmapVideoDisplay);
    Provider::AddFuncImpl("PsGetContextThread", h_PsGetContextThread);
    Provider::AddFuncImpl("PsGetProcessSessionId", h_PsGetProcessSessionId);
    Provider::AddFuncImpl("PsReferenceSiloContext", h_PsReferenceSiloContext);
    Provider::AddFuncImpl("RtlWalkFrameChain", h_RtlWalkFrameChain);
    Provider::AddFuncImpl("RtlPcToFileHeader", h_RtlPcToFileHeader);
    Provider::AddFuncImpl("KeRemoveQueueApc", h_KeRemoveQueueApc);
    Provider::AddFuncImpl("KeResetEvent", h_KeResetEvent);
    Provider::AddFuncImpl("KeReadStateEvent", h_KeReadStateEvent);
    Provider::AddFuncImpl("_wcslwr", h__wcslwr);
    Provider::AddFuncImpl("wcsncat", h_wcsncat);
    Provider::AddFuncImpl("RtlInitString", h_RtlInitAnsiString);
    Provider::AddFuncImpl("NtQueryVirtualMemory", h_ZwQueryVirtualMemory);
    Provider::AddFuncImpl("NtProtectVirtualMemory", h_ZwProtectVirtualMemory);
    Provider::AddFuncImpl("NtAllocateVirtualMemory", h_ZwAllocateVirtualMemory);
    Provider::AddFuncImpl("NtFreeVirtualMemory", h_ZwFreeVirtualMemory);
    Provider::AddFuncImpl("NtReadVirtualMemory", h_ZwReadVirtualMemory);
    Provider::AddFuncImpl("NtWriteVirtualMemory", h_ZwWriteVirtualMemory);
    Provider::AddFuncImpl("NtDuplicateObject", h_ZwDuplicateObject);
    Provider::AddFuncImpl("ZwMakeTemporaryObject", h_ZwMakeTemporaryObject);
    Provider::AddFuncImpl("ZwQueryInformationProcess", h_NtQueryInformationProcess);
}
