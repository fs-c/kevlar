#include "kernel/handlers.h"
#include "engine/gaps.h"
#include "kernel/ke/ke_misc.h"
#include "kernel/ke/ke_event.h"
#include "engine/clock.h"

#include <mutex>
#include <unordered_map>

PVOID h_KeGetCurrentThread() { return (PVOID)UnicornThread::GetCurrentEthreadAddress(); }

static std::mutex IrqlLock;
static auto& RaisedIrqls = *new std::unordered_map<uint64_t, uint8_t>; // by ETHREAD

uint8_t IrqlOf(uint64_t Ethread) {
    std::lock_guard Guard(IrqlLock);
    auto It = RaisedIrqls.find(Ethread);
    return It == RaisedIrqls.end() ? 0 : It->second;
}

uint8_t ChangeIrql(uint8_t Irql) {
    uint64_t Ethread = UnicornThread::GetCurrentEthreadAddress();
    uint8_t Before = IrqlOf(Ethread);
    std::lock_guard Guard(IrqlLock);
    if (Irql) RaisedIrqls[Ethread] = Irql;
    else RaisedIrqls.erase(Ethread);
    return Before;
}

static uint64_t h_KeGetCurrentIrql() { return IrqlOf(UnicornThread::GetCurrentEthreadAddress()); }

// In a guarded region, or at APC_LEVEL.
static BOOLEAN h_KeAreAllApcsDisabled() { return UnicornThread::GetCurrentEthread()->Tcb.SpecialApcDisable != 0 || h_KeGetCurrentIrql(); }
// In a guarded region or a critical one.
static BOOLEAN h_KeAreApcsDisabled() { return UnicornThread::GetCurrentEthread()->Tcb.CombinedApcDisable != 0; }

static ULONG h_KeQueryTimeIncrement() { return GuestClock::kTimeIncrement; }

static NTSTATUS h_KeDelayExecutionThread(char /*WaitMode*/, BOOLEAN /*Alertable*/, PLARGE_INTEGER Interval) {
    GuestClock::SleepUntil(GuestClock::Deadline(UcPtr(Interval)));
    return STATUS_SUCCESS;
}

static ULONG_PTR h_KeIpiGenericCall(PVOID BroadcastFunction, ULONG_PTR Context) {
    uint64_t FuncAddr = (uint64_t)BroadcastFunction;
    Gaps::Report(Gaps::Kind::Ignored, "other processors in KeIpiGenericCall", "the function runs on the calling one only");
    Logger::Log("{CYN}\tKeIpiGenericCall: func=%llx ctx=%llx -> executing callback{RESET}\n", FuncAddr, Context);

    uint64_t Result = UnicornEmu::CallGuest(FuncAddr, { Context });
    Logger::Log("{CYN}\tKeIpiGenericCall: callback returned %llx{RESET}\n", Result);
    return (ULONG_PTR)Result;
}

static void RaiseIrql(UCHAR Irql) {
    Gaps::Report(Gaps::Kind::Ignored, "raised IRQLs", Gaps::Text("not to %u: it stays as it is, and others go on", Irql));
}
static uint64_t h_KeRaiseIrqlToDpcLevel() {
    RaiseIrql(2);
    return 0;
}
static void h_KfRaiseIrql(UCHAR NewIrql) { RaiseIrql(NewIrql); }
static void h_KeLowerIrql(UCHAR /*NewIrql*/) {}
static void h_KfLowerIrql(UCHAR /*NewIrql*/) {}

static LARGE_INTEGER h_KeQueryPerformanceCounter(PLARGE_INTEGER PerformanceFrequency) {
    LARGE_INTEGER Result;

    Result.QuadPart = GuestClock::Qpc();
    if (auto HostFrequency = UcPtr(PerformanceFrequency)) HostFrequency->QuadPart = GuestClock::kQpcFrequency;
    return Result;
}

// ---- threads in other processes ----

// From here on the thread is in this process: its engine has the user-mode memory of it.
static void GoToProcess(_KPROCESS* Process) {
    UnicornThread::GetCurrentEthread()->Tcb.ApcState.Process = Process;
    UnicornMem::SwitchSpace(CurrentEngine(), (uint64_t)UcPtr((_EPROCESS*)Process)->UniqueProcessId);
}

// The state's process says what detaching has to do, as on Windows: 1: nothing, the thread was
// there already; null: the thread goes home; else it goes to that process, to which it was attached.
static void h_KeStackAttachProcess(void* Process, void* ApcState) {
    auto& Thread = UnicornThread::GetCurrentEthread()->Tcb;
    auto State = UcPtr((_KAPC_STATE*)ApcState);
    auto Target = UcPtr((_EPROCESS*)Process);
    if (!State || !Target) throw GuestFault(0);
    auto Now = Thread.ApcState.Process;
    Logger::Log("{CYN}\tKeStackAttachProcess: process %llu{RESET}\n", (uint64_t)Target->UniqueProcessId);
    if (Now == Process) {
        State->Process = (_KPROCESS*)1;
        return;
    }
    State->Process = Thread.ApcStateIndex ? Now : nullptr;
    if (!Thread.ApcStateIndex) Thread.SavedApcState.Process = Now;
    Thread.ApcStateIndex = 1;
    GoToProcess((_KPROCESS*)Process);
}

static void h_KeUnstackDetachProcess(void* ApcState) {
    auto& Thread = UnicornThread::GetCurrentEthread()->Tcb;
    auto State = UcPtr((_KAPC_STATE*)ApcState);
    if (!State) throw GuestFault(0);
    if (State->Process != (_KPROCESS*)1 && Thread.ApcStateIndex) {
        auto Back = State->Process ? State->Process : Thread.SavedApcState.Process;
        if (!State->Process) Thread.ApcStateIndex = 0;
        GoToProcess(Back);
    }
    Logger::Log("{CYN}\tKeUnstackDetachProcess{RESET}\n");
}

// The older functions, which allow only one level.
static void h_KeAttachProcess(void* Process) {
    auto& Thread = UnicornThread::GetCurrentEthread()->Tcb;
    Logger::Log("{CYN}\tKeAttachProcess: process=%p{RESET}\n", Process);
    if (Thread.ApcState.Process == Process) return;
    if (!Thread.ApcStateIndex) Thread.SavedApcState.Process = Thread.ApcState.Process;
    Thread.ApcStateIndex = 1;
    GoToProcess((_KPROCESS*)Process);
}

static void h_KeDetachProcess() {
    auto& Thread = UnicornThread::GetCurrentEthread()->Tcb;
    Logger::Log("{CYN}\tKeDetachProcess{RESET}\n");
    if (!Thread.ApcStateIndex) return;
    Thread.ApcStateIndex = 0;
    GoToProcess(Thread.SavedApcState.Process);
}

static BOOLEAN h_KeIsAttachedProcess() { return UnicornThread::GetCurrentEthread()->Tcb.ApcStateIndex != 0; }

static BOOLEAN h_KeTestAlertThread(uint8_t AlertMode) {
    Logger::Log("{CYN}\tKeTestAlertThread: mode=%u{RESET}\n", AlertMode);
    if (AlertMode) Gaps::Report(Gaps::Kind::Ignored, "KeTestAlertThread", "user APCs that wait are not delivered for it");
    return FALSE;
}

static BOOLEAN h_KeAlertThread(void* Thread, uint8_t AlertMode) {
    Gaps::Report(Gaps::Kind::Undelivered, "alerts of threads", Gaps::Text("thread=%p mode=%u: its waits go on", Thread, AlertMode));
    return FALSE;
}

static uint64_t h_KeQueryActiveProcessorCountEx(uint16_t GroupNumber) {
    uint64_t Count = GuestProcessorCount();
    Logger::Log("{CYN}\tKeQueryActiveProcessorCountEx: group=%u returning %llu{RESET}\n", GroupNumber, Count);
    return Count;
}

static void h_KeQuerySystemTimePrecise(PLARGE_INTEGER CurrentTime) {
    if (auto HostTime = UcPtr(CurrentTime)) HostTime->QuadPart = GuestClock::SystemTime();
}

void Kernel::RegisterKeMisc() {
    AddHandler("KeDelayExecutionThread", h_KeDelayExecutionThread);
    AddHandler("KeAreAllApcsDisabled", h_KeAreAllApcsDisabled);
    AddHandler("KeAreApcsDisabled", h_KeAreApcsDisabled);
    AddHandler("KeQueryTimeIncrement", h_KeQueryTimeIncrement);
    AddHandler("KeIpiGenericCall", h_KeIpiGenericCall);
    AddHandler("KeGetCurrentIrql", h_KeGetCurrentIrql);
    AddHandler("KeRaiseIrqlToDpcLevel", h_KeRaiseIrqlToDpcLevel);
    AddHandler("KfRaiseIrql", h_KfRaiseIrql);
    AddHandler("KeLowerIrql", h_KeLowerIrql);
    AddHandler("KfLowerIrql", h_KfLowerIrql);
    AddHandler("KeQueryPerformanceCounter", h_KeQueryPerformanceCounter);
    AddHandler("KeGetCurrentThread", h_KeGetCurrentThread);
    AddHandler("PsGetCurrentThread", h_KeGetCurrentThread);
    AddHandler("KeStackAttachProcess", h_KeStackAttachProcess);
    AddHandler("KeUnstackDetachProcess", h_KeUnstackDetachProcess);
    AddHandler("KeAttachProcess", h_KeAttachProcess);
    AddHandler("KeDetachProcess", h_KeDetachProcess);
    AddHandler("KeIsAttachedProcess", h_KeIsAttachedProcess);
    AddHandler("KeTestAlertThread", h_KeTestAlertThread);
    AddHandler("KeAlertThread", h_KeAlertThread);
    AddHandler("KeQueryActiveProcessorCountEx", h_KeQueryActiveProcessorCountEx);
    AddHandler("KeQuerySystemTimePrecise", h_KeQuerySystemTimePrecise);
}
