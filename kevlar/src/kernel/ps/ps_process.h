#pragma once
#include "kernel/handlers.h"

// The EPROCESS of a process and the ETHREAD of a thread, created on first use; 0 if there is
// no such process or thread (any longer).
uint64_t GetProcessObject(uint64_t Pid);
uint64_t GetThreadObject(uint64_t Tid);
// The process that a handle names; 0 if it names none.
uint64_t ProcessIdFromHandle(HANDLE Handle);

_EPROCESS* h_PsGetCurrentProcess();
