#pragma once
// The object manager: references, handles, names and object callbacks.
#include "kernel/handlers.h"

uint64_t h_ObfDereferenceObject(PVOID Obj);
LONG_PTR h_ObfReferenceObject(PVOID Object);
NTSTATUS h_ObOpenObjectByPointer(PVOID Object, ULONG HandleAttributes, PVOID PassedAccessState, ACCESS_MASK DesiredAccess, uint64_t ObjectType,
    uint64_t AccessMode, PHANDLE Handle);
// The object of a handle that ObOpenObjectByPointer or ObOpenObjectByName opened, or of a handle to
// a process, thread, file, device or event that the current program has. 0 if there is none.
uint64_t ObjectFromHandle(HANDLE Handle);
// A handle for drivers, in any process.
HANDLE AddDriverHandle(uint64_t Object);
// Asks the object callbacks about a handle that a driver opens, or duplicates to the process ToPid. Returns the access
// that they leave.
uint32_t AskCallbacks(uint64_t Object, uint32_t Access, bool KernelHandle, uint64_t FromPid = 0, uint64_t ToPid = 0);
// The OBJECT_TYPE of a process, thread, file, driver or device; 0 for others.
uint64_t ObjectTypeOf(uint64_t Object);
bool CloseObjectHandle(HANDLE Handle);
uint64_t h_ObGetObjectType(uint64_t Object);
NTSTATUS h_ObQueryNameString(PVOID Object, PVOID ObjectNameInfo, ULONG Length, PULONG ReturnLength);
NTSTATUS h_ObReferenceObjectByHandle(
    HANDLE Handle, ACCESS_MASK DesiredAccess, _OBJECT_TYPE* ObjectType, uint64_t AccessMode, PVOID* Object, void* HandleInformation);
NTSTATUS h_ObRegisterCallbacks(PVOID CallbackRegistration, PVOID* RegistrationHandle);
void h_ObUnRegisterCallbacks(PVOID RegistrationHandle);
USHORT h_ObGetFilterVersion();
NTSTATUS h_ObDereferenceObjectDeferDelete(PVOID Object);
void h_ObDereferenceObjectWithTag(PVOID Object, ULONG Tag);
NTSTATUS h_ObOpenObjectByName(OBJECT_ATTRIBUTES* ObjectAttributes, void* ObjectType, uint8_t AccessMode, void* AccessState, ACCESS_MASK DesiredAccess,
    void* ParseContext, PHANDLE Handle);
NTSTATUS h_ObReferenceObjectByName(PUNICODE_STRING ObjectName, ULONG Attributes, void* AccessState, ACCESS_MASK DesiredAccess, void* ObjectType,
    uint8_t AccessMode, void* ParseContext, PVOID* Object);
NTSTATUS h_ObOpenObjectByPointerWithTag(PVOID Object, ULONG HandleAttributes, PVOID PassedAccessState, ACCESS_MASK DesiredAccess, uint64_t ObjectType,
    uint8_t AccessMode, ULONG Tag, PHANDLE Handle);
NTSTATUS h_ZwMakeTemporaryObject(HANDLE Handle);
