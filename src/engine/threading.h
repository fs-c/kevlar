#pragma once

#include <unicorn/unicorn.h>
#include "win32/win32.h"
#include <array>
#include <atomic>
#include <cstdint>

struct _ETHREAD;

#define THREAD_STACK_SIZE_UC 0x40000ULL

// A guest thread: its own engine, stack and KPCR, run by a host thread.
struct ThreadContext {
    uc_engine* Engine = nullptr;
    HANDLE HostThread = nullptr;
    uint64_t ThreadId = 0;
    uint64_t StackBase = 0;
    uint64_t StackSize = 0;
    uint64_t EthreadUcAddr = 0;
    _ETHREAD* EthreadHostPtr = nullptr;
    std::atomic<bool> Running = false; // true from creation until the start routine returned
};

namespace UnicornThread {

// Starts a guest thread. The contexts live as long as the process. If OutHandle (a guest
// address) is given, the thread id is stored there as the handle.
ThreadContext* Create(uint64_t StartRoutine, const std::array<uint64_t, 4>& Args, PHANDLE OutHandle = nullptr);

// Asks a thread to stop and waits for it. False if it still runs after the timeout.
bool Terminate(ThreadContext* Ctx, DWORD TimeoutMs = 5000);
void TerminateAll();

ThreadContext* FindById(uint64_t ThreadId);
struct Counts { int Total = 0, Running = 0; };
Counts Count();

// The thread that calls; null on the one that runs DriverEntry.
ThreadContext* GetCurrent();
_ETHREAD* GetCurrentEthread();
uc_engine* GetCurrentEngine();

}
