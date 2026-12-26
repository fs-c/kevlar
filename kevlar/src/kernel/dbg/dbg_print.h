#pragma once
// DbgPrint and DbgPrintEx, written to the log.
#include "kernel/handlers.h"

NTSTATUS h_DbgPrintEx(ULONG ComponentId, ULONG Level, PCSTR Format, ...);

NTSTATUS h_DbgPrint(PCSTR Format, ...);
