#pragma once
// Bug checks: KeBugCheckEx stops the run with a report; bug check callbacks are recorded.
#include "kernel/handlers.h"

void h_KeBugCheckEx(ULONG BugCheckCode, ULONG_PTR P1, ULONG_PTR P2, ULONG_PTR P3, ULONG_PTR P4);
void h_KeBugCheck(ULONG BugCheckCode);
void h___security_check_cookie(uint64_t StackCookie);
void h___report_gsbufferoverrun();
BOOLEAN h_KeRegisterBugCheckReasonCallback(PVOID CallbackRecord, PVOID CallbackRoutine, ULONG Component, PUCHAR ComponentId);
BOOLEAN h_KeDeregisterBugCheckReasonCallback(PVOID CallbackRecord);
