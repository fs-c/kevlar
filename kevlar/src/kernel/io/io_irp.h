#pragma once
// Requests that drivers make and pass on: IRPs of their own, calls to other drivers' devices,
// device stacks and completion routines.
#include "kernel/handlers.h"

namespace DriverIrps {

// Walks up the stack of an IRP that a driver completed and calls the completion routines, as
// IofCompleteRequest does. True if the request has ended; false if a routine keeps the IRP.
bool CallCompletionRoutines(uint64_t Address);
// Ends a request that a driver built with IoBuildDeviceIoControlRequest or
// IoBuildSynchronousFsdRequest. False if the IRP is not one of these.
bool Finish(uint64_t Address);

// Marks an IRP as cancelled. Its cancel routine, which the caller has to call with Device and the
// IRP; 0 if there is none.
uint64_t TakeCancelRoutine(uint64_t Address, uint64_t& Device);
// The device on top of the stack that Device is in.
uint64_t TopOf(uint64_t Device);

}

NTSTATUS h_IofCallDriver(_DEVICE_OBJECT* DeviceObject, _IRP* Irp);
NTSTATUS h_IopInvalidDeviceRequest(PVOID DeviceObject, PVOID Irp); // see UnicornEmu::InvalidDeviceRequest
PVOID h_IoAllocateIrp(CHAR StackSize, BOOLEAN ChargeQuota);
PVOID h_IoAllocateIrpEx(_DEVICE_OBJECT* DeviceObject, CHAR StackSize, BOOLEAN ChargeQuota);
void h_IoFreeIrp(_IRP* Irp);
void h_IoInitializeIrp(_IRP* Irp, USHORT PacketSize, CHAR StackSize);
void h_IoReuseIrp(_IRP* Irp, NTSTATUS Status);
BOOLEAN h_IoCancelIrp(_IRP* Irp);
void h_IoAcquireCancelSpinLock(UCHAR* Irql);
void h_IoReleaseCancelSpinLock(UCHAR Irql);
PVOID h_IoBuildDeviceIoControlRequest(ULONG IoControlCode, _DEVICE_OBJECT* DeviceObject, PVOID InputBuffer, ULONG InputBufferLength,
    PVOID OutputBuffer, ULONG OutputBufferLength, BOOLEAN InternalDeviceIoControl, _KEVENT* Event, _IO_STATUS_BLOCK* IoStatusBlock);
PVOID h_IoBuildSynchronousFsdRequest(ULONG MajorFunction, _DEVICE_OBJECT* DeviceObject, PVOID Buffer, ULONG Length, PLARGE_INTEGER StartingOffset,
    _KEVENT* Event, _IO_STATUS_BLOCK* IoStatusBlock);
PVOID h_IoBuildAsynchronousFsdRequest(
    ULONG MajorFunction, _DEVICE_OBJECT* DeviceObject, PVOID Buffer, ULONG Length, PLARGE_INTEGER StartingOffset, _IO_STATUS_BLOCK* IoStatusBlock);
NTSTATUS h_IoSetCompletionRoutineEx(
    _DEVICE_OBJECT* DeviceObject, _IRP* Irp, PVOID CompletionRoutine, PVOID Context, BOOLEAN OnSuccess, BOOLEAN OnError, BOOLEAN OnCancel);

NTSTATUS h_IoGetDeviceObjectPointer(PUNICODE_STRING ObjectName, ACCESS_MASK DesiredAccess, PVOID* FileObject, PVOID* DeviceObject);
PVOID h_IoGetRelatedDeviceObject(_FILE_OBJECT* FileObject);
PVOID h_IoGetAttachedDevice(_DEVICE_OBJECT* DeviceObject);
PVOID h_IoGetLowerDeviceObject(_DEVICE_OBJECT* DeviceObject);
PVOID h_IoAttachDeviceToDeviceStack(_DEVICE_OBJECT* SourceDevice, _DEVICE_OBJECT* TargetDevice);
NTSTATUS h_IoAttachDeviceToDeviceStackSafe(_DEVICE_OBJECT* SourceDevice, _DEVICE_OBJECT* TargetDevice, PVOID* AttachedToDeviceObject);
NTSTATUS h_IoAttachDevice(_DEVICE_OBJECT* SourceDevice, PUNICODE_STRING TargetDevice, PVOID* AttachedDevice);
void h_IoDetachDevice(_DEVICE_OBJECT* TargetDevice);
