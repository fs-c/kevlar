#pragma once
// Guest threads: each runs in its own Unicorn engine on its own host thread.

#include <unicorn/unicorn.h>
#include "engine/engine.h"
#include "engine/memory.h"
#include "win32/win32.h"
#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

struct _ETHREAD;
namespace User {
struct Process; // NOLINT(bugprone-forward-declaration-namespace): user/process.h has it
}

#define THREAD_STACK_SIZE_UC 0x40000ULL

// A guest thread: its own engine, stack and KPCR, run by a host thread.
struct ThreadContext {
    uc_engine* Engine = nullptr;
    HANDLE HostThread = nullptr;
    uint64_t ThreadId = 0;
    uint64_t ProcessId = 4; // the process it belongs to
    uint64_t StartRoutine = 0;
    std::string StartName; // of a program's thread, whose process can be gone later
    uint64_t StackBase = 0;
    uint64_t StackSize = 0;
    uint64_t KpcrAddr = 0;
    uint8_t* KpcrHost = nullptr;
    uc_context* InitialState = nullptr; // of the engine, which goes to the next thread once this one returned
    uint64_t EthreadUcAddr = 0;
    _ETHREAD* EthreadHostPtr = nullptr;
    std::atomic<bool> Running = false;          // true from creation until the start routine returned
    std::atomic<const char*> Outcome = nullptr; // once it ended: "returned" or "stopped"
    std::atomic<uint64_t> Result = 0;           // RAX once it ended, or what it passed to ExitThread
    std::optional<uint32_t> ExitCode;           // from ExitThread
    std::atomic<bool> StopRequested = false;
    std::atomic<int> SuspendCount = 0;      // it does not run before this is 0
    std::atomic<bool> WasSuspended = false; // while it ran: its engine can have stopped for that
    std::atomic<bool> Parked = false;       // it stands still for that, with its registers in the engine
    std::atomic<bool> Waits = false;        // in a handler, see GuestClock::WaitUntil
    std::atomic<bool> Started = false;      // its start routine runs, or did
    std::unique_ptr<CONTEXT> StartContext;  // from SetContext before that
    uint64_t StartArgument = 0;
    bool User = false;       // a thread of a program (--program): KpcrAddr is its TEB
    bool Borrowed = false;   // runs code for another thread, with its ETHREAD (see RunAsThread)
    bool ForProgram = false; // it is one of a program, or runs kernel code that such a thread waits for
    int Origin = 0;          // what led to the thread, see Coverage
    int CallDepth = 0;       // see UnicornThread::CallDepth
    HandlerState Handlers;
    ThreadContext* CalledBy = nullptr; // the thread whose kernel stack this one's is on: it waits for this one, or is interrupted
    bool IsApc = false;                // it interrupts the thread that it runs as
    std::function<void()> AtEnd;       // on the thread, unless the run ends before it
};

namespace UnicornThread {

// Starts a system thread. The contexts live as long as the process. If OutHandle (a guest
// address) is given, the thread id is stored there as the handle. A suspended one waits for Resume.
ThreadContext* Create(uint64_t StartRoutine, const std::array<uint64_t, 4>& Args, PHANDLE OutHandle = nullptr, bool Suspended = false);

// Starts a thread of a program (--program), with a TEB and a user-mode stack, in the process of
// the caller's AsProcess scope.
struct UserStart {
    uint64_t Routine = 0, First = 0, Second = 0;
    uint64_t ThreadId = 0;        // 0: a free one
    bool Suspended = false;       // until Resume
    std::function<void()> Before; // called on the thread before its start routine
};
ThreadContext* CreateUser(UserStart Request);
int Resume(ThreadContext* Ctx);  // returns the suspend count before
int Suspend(ThreadContext* Ctx); // the same; a program's thread stands still then, or once its handler returns
// Of another thread, which should be suspended. False if it does not stand still.
bool GetContext(ThreadContext* Ctx, CONTEXT& Out);
bool SetContext(ThreadContext* Ctx, const CONTEXT& Context);
// The calling thread waits while it is suspended.
void ParkIfSuspended();

// Starts kernel code that the calling thread asked for, such as a dispatch routine or a
// callback: it runs as that thread if it is one of a program, also from other such code, and
// otherwise on a new thread in the process of the caller's AsProcess scope.
ThreadContext* CreateForCaller(uint64_t Routine, const std::array<uint64_t, 4>& Args);

// While an instance exists, the threads that the calling host thread creates belong to the
// given process instead of System, as the threads that run callbacks and requests from user
// mode do on Windows. The calling thread sees the user-mode memory of that process.
class AsProcess {
public:
    AsProcess(uint64_t Pid, uint64_t Eprocess);
    ~AsProcess();
    AsProcess(const AsProcess&) = delete;
    AsProcess& operator=(const AsProcess&) = delete;

private:
    uint64_t OuterPid_, OuterEprocess_;
    UnicornMem::InSpace Space_;
};

// Calls Poll, which blocks for at most the given number of milliseconds, until it returns true.
// Gives up after TimeoutMs of real time and returns false then. A thread of a program, and kernel
// code that runs as one, waits for as long as it takes, though: a driver can hold it until another
// program answers. Its time only starts once it is asked to stop.
bool WaitUntil(const std::function<bool(DWORD Ms)>& Poll, DWORD TimeoutMs);

// How many callbacks the calling code is in that wait for each other: a thread that is created
// starts with the number of the one that creates it.
int& CallDepth();

// Runs a guest routine as CreateForCaller does, as the system does with callbacks, and waits
// until it returns, as WaitUntil does. Its result, or nothing if it did not start or return.
std::optional<uint64_t> RunAndWait(uint64_t Routine, const std::array<uint64_t, 4>& Args, DWORD TimeoutMs = 30000);

// Runs a guest routine as the thread whose ETHREAD is given, which has no emulated code of its
// own (a thread of a process in the process table) or is suspended: the routine finds that thread and
// its process current, as code does that Windows runs in another thread's context, such as APCs.
// The thread gets a fresh kernel stack, which its KTHREAD then names. Args may be more than
// four; the rest go on the stack. Waits like RunAndWait.
std::optional<uint64_t> RunAsThread(uint64_t Ethread, uint64_t Routine, const std::vector<uint64_t>& Args, DWORD TimeoutMs = 30000);
std::optional<uint64_t> RunAsApc(uint64_t Ethread, uint64_t Routine, const std::vector<uint64_t>& Args);

// Asks a thread to stop. Again, if it is about to run code at this moment and misses it.
void RequestStop(ThreadContext* Ctx);
// The same, and waits for it. False if it still runs after the timeout.
bool Terminate(ThreadContext* Ctx, DWORD TimeoutMs = 5000);
void TerminateAll();

ThreadContext* FindById(uint64_t ThreadId); // also threads that finished
ThreadContext* FindByObject(uint64_t Ethread);
std::vector<ThreadContext*> List();
struct Counts {
    int Total = 0, Running = 0;
};
Counts Count();

// The thread that calls; null on the one that runs DriverEntry.
ThreadContext* GetCurrent();
_ETHREAD* GetCurrentEthread();
uint64_t GetCurrentEthreadAddress(); // the guest address of the same
uc_engine* GetCurrentEngine();

}
