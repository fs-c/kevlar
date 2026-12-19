#pragma once
#include "nt/common.h"

LONG h_KeSetEvent(_KEVENT* Event, LONG Increment, BOOLEAN Wait);
NTSTATUS h_KeWaitForSingleObject(PVOID Object, void* WaitReason, void* WaitMode, BOOLEAN Alertable, PLARGE_INTEGER Timeout);

NTSTATUS h_ExpUnblockPushLock(volatile uint64_t* PushLock, PVOID WaitBlock, BOOLEAN Wait);
NTSTATUS h_ExfUnblockPushLock(volatile uint64_t* PushLock, PVOID WaitBlock);
BOOLEAN h_ExEnumHandleTable(PVOID HandleTable, PVOID EnumHandleProcedure, PVOID EnumParameter, PHANDLE Handle);
