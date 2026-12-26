#pragma once
// Push lock wake-ups and handle table enumeration.
#include "kernel/handlers.h"
#include "kernel/ke/ke_event.h"

NTSTATUS h_ExpUnblockPushLock(volatile uint64_t* PushLock, PVOID WaitBlock, BOOLEAN Wait);
NTSTATUS h_ExfUnblockPushLock(volatile uint64_t* PushLock, PVOID WaitBlock);
BOOLEAN h_ExEnumHandleTable(PVOID HandleTable, PVOID EnumHandleProcedure, PVOID EnumParameter, PHANDLE Handle);
