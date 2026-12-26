#pragma once
// Kernel events and waits (KeInitializeEvent, KeSetEvent, KeWaitFor*), on host events.
#include "kernel/handlers.h"

#include <span>

LONG h_KeSetEvent(_KEVENT* Event, LONG Increment, BOOLEAN Wait);
void h_KeClearEvent(_KEVENT* Event);
LONG h_KeResetEvent(_KEVENT* Event);
NTSTATUS h_KeWaitForSingleObject(PVOID Object, void* WaitReason, void* WaitMode, BOOLEAN Alertable, PLARGE_INTEGER Timeout);
// The same for all or any of several, for a function of that name.
NTSTATUS WaitForObjects(const char* Api, std::span<const PVOID> Objects, bool All, PLARGE_INTEGER Timeout);
