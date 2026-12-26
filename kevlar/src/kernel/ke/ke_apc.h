#pragma once
// Asynchronous procedure calls. A kernel-mode APC to a thread of a process in the process table,
// which has no emulated code, is delivered at once, as another processor would interrupt that
// thread: its kernel routine and then its normal routine run in the thread's context (see
// UnicornThread::RunAsThread). APCs to emulated threads and user-mode APCs stay queued; they are
// gaps.
#include "kernel/handlers.h"

#include <string>

void h_KeInitializeApc(_KAPC* Apc, _KTHREAD* Thread, uint8_t Environment, void* KernelRoutine, void* RundownRoutine, void* NormalRoutine,
    uint8_t ApcMode, void* NormalContext);
BOOLEAN h_KeInsertQueueApc(_KAPC* Apc, void* SystemArgument1, void* SystemArgument2, uint8_t Increment);
BOOLEAN h_KeRemoveQueueApc(_KAPC* Apc);

namespace Apcs {

// The thread ends: APCs still queued to it are run down (their rundown routine is called).
void ThreadEnding(uint64_t Ethread);
int Delivering();   // deliveries that have not finished
std::string Json(); // by kernel routine: queued, delivered, removed, run down, for summary.json

}
