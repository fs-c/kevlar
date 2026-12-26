#pragma once
// Events that have handles and names. Drivers and programs share them: a name stands for the same event in both.
#include "kernel/handlers.h"

// The KEVENT for an event of the host: always the same one, however many handles there are to the event.
// 0 if the handle is not one to an event.
uint64_t EventObjectOf(HANDLE Handle);

NTSTATUS h_ZwCreateEvent(PHANDLE Handle, ACCESS_MASK Access, OBJECT_ATTRIBUTES* Attributes, uint32_t Type, BOOLEAN InitialState);
NTSTATUS h_ZwOpenEvent(PHANDLE Handle, ACCESS_MASK Access, OBJECT_ATTRIBUTES* Attributes);
NTSTATUS h_ZwSetEvent(HANDLE Handle, PLONG PreviousState);
NTSTATUS h_ZwResetEvent(HANDLE Handle, PLONG PreviousState);
NTSTATUS h_ZwClearEvent(HANDLE Handle);
NTSTATUS h_ZwWaitForSingleObject(HANDLE Handle, BOOLEAN Alertable, PLARGE_INTEGER Timeout);
PVOID h_IoCreateNotificationEvent(PUNICODE_STRING Name, PHANDLE Handle);
PVOID h_IoCreateSynchronizationEvent(PUNICODE_STRING Name, PHANDLE Handle);
