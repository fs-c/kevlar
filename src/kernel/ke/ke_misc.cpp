#include "nt/common.h"
#include "kernel/ke/ke_misc.h"
#include "kernel/ke/ke_event.h"
#include "engine/timing_spoof.h"

_ETHREAD* h_KeGetCurrentThread() { return UnicornThread::GetCurrentEthread(); }

uint64_t h_KeAreAllApcsDisabled() {
    return 0;
}

uint64_t h_KeAreApcsDisabled() { return 0; }

ULONG h_KeQueryTimeIncrement() {
    return KTIME_INCREMENT; // without a hypervisor
}

NTSTATUS h_KeDelayExecutionThread(char WaitMode, BOOLEAN Alertable, PLARGE_INTEGER Interval) {
    DWORD SleepMs = GuestTimeoutMs(UcPtr(Interval));
    LARGE_INTEGER PreSleep;
    QueryPerformanceCounter(&PreSleep);
    Sleep(SleepMs);
    LARGE_INTEGER PostSleep;
    QueryPerformanceCounter(&PostSleep);
    AddHandlerTime(-(PostSleep.QuadPart - PreSleep.QuadPart));
    return STATUS_SUCCESS;
}

ULONG_PTR h_KeIpiGenericCall(PVOID BroadcastFunction, ULONG_PTR Context) {
    uint64_t FuncAddr = (uint64_t)BroadcastFunction;
    Logger::Log("{CYN}\tKeIpiGenericCall: func=%llx ctx=%llx -> executing callback{RESET}\n", FuncAddr, Context);

    uint64_t Result = UnicornEmu::CallGuest(FuncAddr, { Context });
    Logger::Log("{CYN}\tKeIpiGenericCall: callback returned %llx{RESET}\n", Result);
    return (ULONG_PTR)Result;
}

uint64_t h_KeGetCurrentIrql() { return 0; }
uint64_t h_KeRaiseIrqlToDpcLevel() { return 0; }
void h_KfRaiseIrql(UCHAR NewIrql) {}
void h_KeLowerIrql(UCHAR NewIrql) {}
void h_KfLowerIrql(UCHAR NewIrql) {}

LARGE_INTEGER h_KeQueryPerformanceCounter(PLARGE_INTEGER PerformanceFrequency) {
    LARGE_INTEGER Result;

    Result.QuadPart = GetEmulatedQpc();

    if (PerformanceFrequency) {
        auto HostFreq = UcPtr(PerformanceFrequency);
        QueryPerformanceFrequency(HostFreq);
    }
    return Result;
}

void h_KeStackAttachProcess(void* Process, void* ApcState) {
    Logger::Log("{CYN}\tKeStackAttachProcess: process=%p{RESET}\n", Process);
}

void h_KeUnstackDetachProcess(void* ApcState) {
    Logger::Log("{CYN}\tKeUnstackDetachProcess{RESET}\n");
}

void h_KeInitializeApc(
    _KAPC* Apc,
    _KTHREAD* Thread,
    uint8_t Environment,
    void* KernelRoutine,
    void* RundownRoutine,
    void* NormalRoutine,
    uint8_t ApcMode,
    void* NormalContext)
{
    Logger::Log("{CYN}\tKeInitializeApc: apc=%p thread=%p env=%u mode=%u{RESET}\n",
        Apc, Thread, Environment, ApcMode);
    auto HostApc = UcPtr(Apc);
    if (!HostApc) return;
    memset(HostApc, 0, sizeof(_KAPC));
    HostApc->Type = 0x12;
    HostApc->Size = sizeof(_KAPC);
    HostApc->Thread = Thread;
    HostApc->ApcStateIndex = (CHAR)Environment;
    HostApc->Reserved[0] = KernelRoutine;
    HostApc->Reserved[1] = RundownRoutine;
    HostApc->Reserved[2] = NormalRoutine;
    HostApc->ApcMode = (CHAR)ApcMode;
    HostApc->NormalContext = NormalContext;
}

BOOLEAN h_KeInsertQueueApc(
    _KAPC* Apc,
    void* SystemArgument1,
    void* SystemArgument2,
    uint8_t Increment)
{
    Logger::Log("{CYN}\tKeInsertQueueApc: apc=%p{RESET}\n", Apc);
    return TRUE;
}

BOOLEAN h_KeTestAlertThread(uint8_t AlertMode) {
    Logger::Log("{CYN}\tKeTestAlertThread: mode=%u{RESET}\n", AlertMode);
    return FALSE;
}

BOOLEAN h_KeAlertThread(void* Thread, uint8_t AlertMode) {
    Logger::Log("{MAG}\tKeAlertThread: thread=%p mode=%u{RESET}\n", Thread, AlertMode);
    return FALSE;
}

uint64_t h_KeQueryActiveProcessorCountEx(uint16_t GroupNumber) {
    uint64_t Count = GuestProcessorCount();
    Logger::Log("{CYN}\tKeQueryActiveProcessorCountEx: group=%u returning %llu{RESET}\n", GroupNumber, Count);
    return Count;
}

void h_KeQuerySystemTimePrecise(PLARGE_INTEGER CurrentTime) {
    if (auto HostTime = UcPtr(CurrentTime)) HostTime->QuadPart = GetEmulatedSystemTime();
}

BOOLEAN h_KeRemoveQueueApc(_KAPC* Apc) { return FALSE; } // nothing is ever queued
