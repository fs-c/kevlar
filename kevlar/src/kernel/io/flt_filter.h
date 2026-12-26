#pragma once
// The filter manager's routines (Flt*). See kernel/io/flt_manager.h for what reaches filters.
#include "kernel/handlers.h"

NTSTATUS h_FltRegisterFilter(PVOID Driver, PVOID Registration, PVOID* RetFilter);
NTSTATUS h_FltStartFiltering(PVOID Filter);
void h_FltUnregisterFilter(PVOID Filter);
NTSTATUS h_FltObjectReference(PVOID Object);
void h_FltObjectDereference(PVOID Object);
NTSTATUS h_FltGetFilterInformation(PVOID Filter, uint32_t InfoClass, PVOID Buffer, ULONG BufSize, PULONG BytesReturned);
PVOID h_FltGetRoutineAddress(const char* FltRoutineName);
void h_FltSetCallbackDataDirty(PVOID Data);
void h_FltClearCallbackDataDirty(PVOID Data);
BOOLEAN h_FltIsCallbackDataDirty(PVOID Data);
BOOLEAN h_FltIsOperationSynchronous(PVOID Data);
PVOID h_FltGetRequestorProcess(PVOID Data);
ULONG h_FltGetRequestorProcessId(PVOID Data);
HANDLE h_FltGetRequestorProcessIdEx(PVOID Data);
void h_FltCompletePendedPreOperation(PVOID Data, ULONG CallbackStatus, PVOID Context);
void h_FltCompletePendedPostOperation(PVOID Data);
NTSTATUS h_FltAllocateCallbackData(PVOID Instance, PVOID FileObject, PVOID* RetNewCallbackData);
void h_FltFreeCallbackData(PVOID CallbackData);
void h_FltReuseCallbackData(PVOID CallbackData);
NTSTATUS h_FltPerformSynchronousIo(PVOID CallbackData);
NTSTATUS h_FltPerformAsynchronousIo(PVOID CallbackData, PVOID CallbackRoutine, PVOID CallbackContext);
NTSTATUS h_FltCancellableWaitForSingleObject(PVOID Object, PLARGE_INTEGER Timeout, PVOID CbdData);
NTSTATUS h_FltCancellableWaitForMultipleObjects(
    ULONG Count, PVOID* ObjectArray, uint32_t WaitType, PLARGE_INTEGER Timeout, PVOID WaitBlockArray, PVOID CbdData);
NTSTATUS h_FltGetVolumeFromInstance(PVOID Instance, PVOID* RetVolume);
NTSTATUS h_FltGetFilterFromInstance(PVOID Instance, PVOID* RetFilter);
NTSTATUS h_FltGetVolumeFromFileObject(PVOID Filter, PVOID FileObject, PVOID* RetVolume);
NTSTATUS h_FltGetVolumeInstanceFromName(PVOID Filter, PVOID Volume, PUNICODE_STRING InstanceName, PVOID* RetInstance);
NTSTATUS h_FltGetDiskDeviceObject(PVOID Volume, PVOID* DiskDevice);
NTSTATUS h_FltGetDeviceObject(PVOID Volume, PVOID* DeviceObject);
NTSTATUS h_FltGetVolumeName(PVOID Volume, PUNICODE_STRING VolumeName, PULONG BufferSizeNeeded);
NTSTATUS h_FltGetVolumeProperties(PVOID Volume, PVOID VolumeProperties, ULONG Length, PULONG LengthReturned);
NTSTATUS h_FltGetFileNameInformation(PVOID CallbackData, ULONG NameOptions, PVOID* FileNameInformation);
NTSTATUS h_FltGetFileNameInformationUnsafe(PVOID FileObject, PVOID Instance, ULONG NameOptions, PVOID* FileNameInformation);
NTSTATUS h_FltParseFileNameInformation(PVOID FileNameInformation);
void h_FltReferenceFileNameInformation(PVOID FileNameInformation);
void h_FltReleaseFileNameInformation(PVOID FileNameInformation);
NTSTATUS h_FltAllocateContext(PVOID Filter, USHORT ContextType, SIZE_T ContextSize, ULONG PoolType, PVOID* ReturnedContext);
void h_FltReferenceContext(PVOID Context);
void h_FltReleaseContext(PVOID Context);
void h_FltDeleteContext(PVOID Context);
NTSTATUS h_FltSetVolumeContext(PVOID Volume, ULONG Operation, PVOID NewContext, PVOID* OldContext);
NTSTATUS h_FltSetInstanceContext(PVOID Instance, ULONG Operation, PVOID NewContext, PVOID* OldContext);
NTSTATUS h_FltSetFileContext(PVOID Instance, PVOID FileObject, ULONG Operation, PVOID NewContext, PVOID* OldContext);
NTSTATUS h_FltSetStreamContext(PVOID Instance, PVOID FileObject, ULONG Operation, PVOID NewContext, PVOID* OldContext);
NTSTATUS h_FltSetStreamHandleContext(PVOID Instance, PVOID FileObject, ULONG Operation, PVOID NewContext, PVOID* OldContext);
NTSTATUS h_FltGetVolumeContext(PVOID Filter, PVOID Volume, PVOID* Context);
NTSTATUS h_FltGetInstanceContext(PVOID Instance, PVOID* Context);
NTSTATUS h_FltGetFileContext(PVOID Instance, PVOID FileObject, PVOID* Context);
NTSTATUS h_FltGetStreamContext(PVOID Instance, PVOID FileObject, PVOID* Context);
NTSTATUS h_FltGetStreamHandleContext(PVOID Instance, PVOID FileObject, PVOID* Context);
NTSTATUS h_FltDeleteVolumeContext(PVOID Filter, PVOID Volume, PVOID* OldContext);
NTSTATUS h_FltDeleteInstanceContext(PVOID Instance, PVOID* OldContext);
NTSTATUS h_FltDeleteFileContext(PVOID Instance, PVOID FileObject, PVOID* OldContext);
NTSTATUS h_FltDeleteStreamContext(PVOID Instance, PVOID FileObject, PVOID* OldContext);
NTSTATUS h_FltDeleteStreamHandleContext(PVOID Instance, PVOID FileObject, PVOID* OldContext);
NTSTATUS h_FltCreateFile(PVOID Filter, PVOID Instance, PHANDLE FileHandle, ACCESS_MASK DesiredAccess, PVOID ObjAttr, PVOID IoStatusBlock,
    PLARGE_INTEGER AllocSize, ULONG FileAttrs, ULONG ShareAccess, ULONG CreateDisp, ULONG CreateOpts, PVOID EaBuffer, ULONG EaLength, ULONG Flags);
NTSTATUS h_FltCreateFileEx(PVOID Filter, PVOID Instance, PHANDLE FileHandle, PVOID* FileObject, ACCESS_MASK DesiredAccess, PVOID ObjAttr,
    PVOID IoStatusBlock, PLARGE_INTEGER AllocSize, ULONG FileAttrs, ULONG ShareAccess, ULONG CreateDisp, ULONG CreateOpts, PVOID EaBuffer,
    ULONG EaLength, ULONG Flags);
NTSTATUS h_FltCreateFileEx2(PVOID Filter, PVOID Instance, PHANDLE FileHandle, PVOID* FileObject, ACCESS_MASK DesiredAccess, PVOID ObjAttr,
    PVOID IoStatusBlock, PLARGE_INTEGER AllocSize, ULONG FileAttrs, ULONG ShareAccess, ULONG CreateDisp, ULONG CreateOpts, PVOID EaBuffer,
    ULONG EaLength, ULONG Flags, PVOID DriverContext);
NTSTATUS h_FltClose(HANDLE FileHandle);
NTSTATUS h_FltReadFile(PVOID Instance, PVOID FileObject, PLARGE_INTEGER ByteOffset, ULONG Length, PVOID Buffer, ULONG Flags, PULONG BytesRead,
    PVOID CallbackRoutine, PVOID CallbackContext);
NTSTATUS h_FltWriteFile(PVOID Instance, PVOID FileObject, PLARGE_INTEGER ByteOffset, ULONG Length, PVOID Buffer, ULONG Flags, PULONG BytesWritten,
    PVOID CallbackRoutine, PVOID CallbackContext);
NTSTATUS h_FltQueryInformationFile(
    PVOID Instance, PVOID FileObject, PVOID FileInformation, ULONG Length, ULONG FileInformationClass, PULONG LengthReturned);
NTSTATUS h_FltSetInformationFile(PVOID Instance, PVOID FileObject, PVOID FileInformation, ULONG Length, ULONG FileInformationClass);
NTSTATUS h_FltQueryDirectoryFile(PVOID Instance, PVOID FileObject, PVOID FileInformation, ULONG Length, ULONG FileInformationClass,
    BOOLEAN ReturnSingleEntry, PUNICODE_STRING FileName, BOOLEAN RestartScan, PULONG LengthReturned);
