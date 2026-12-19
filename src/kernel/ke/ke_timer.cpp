#include "kernel/ke/ke_timer.h"
#include "kernel/ke/ke_event.h"
#include "engine/threading.h"

#include <atomic>

// A timer is armed while it has an entry here. Arming it again or cancelling it replaces or
// removes the entry, which tells the host thread that waits for it to give up.
static std::mutex TimerLock;
static auto& ArmedTimers = *new std::unordered_map<_KTIMER*, uint64_t>; // timer -> generation
static uint64_t NextGeneration = 1;
static std::atomic<int> PendingDpcCount = 0;

int TimerManager::PendingDpcs() { return PendingDpcCount; }

struct ArmedTimer {
    _KTIMER* Timer;
    _KDPC* Dpc;
    uint64_t Generation;
    DWORD DueMs;
    DWORD PeriodMs;
};

static void FireTimer(const ArmedTimer& Info) {
    if (auto HostTimer = UcPtr(Info.Timer)) HostTimer->Header.SignalState = 1;
    if (auto Handle = HandleManager::GetHandle((uintptr_t)Info.Timer)) SetEvent((HANDLE)Handle);
    if (!Info.Dpc) return;
    auto HostDpc = UcPtr(Info.Dpc);
    auto Routine = (uint64_t)HostDpc->DeferredRoutine, Context = (uint64_t)HostDpc->DeferredContext;
    Logger::Log("{CYN}\tTimer %p expired, DPC routine=0x%llx context=0x%llx{RESET}\n", Info.Timer, Routine, Context);
    if (Routine) UnicornThread::Create(Routine, { (uint64_t)Info.Dpc, Context, 0, 0 });
}

static DWORD WINAPI RunTimer(LPVOID Param) {
    std::unique_ptr<ArmedTimer> Info((ArmedTimer*)Param);
    for (DWORD DelayMs = Info->DueMs;; DelayMs = Info->PeriodMs) {
        // Sleep in slices, so that a cancelled timer does not count as pending for long.
        for (DWORD Slept = 0;;) {
            DWORD Slice = std::min<DWORD>(DelayMs - Slept, 100);
            Sleep(Slice);
            Slept += Slice;
            std::lock_guard Guard(TimerLock);
            auto It = ArmedTimers.find(Info->Timer);
            if (It == ArmedTimers.end() || It->second != Info->Generation) {
                if (Info->Dpc) PendingDpcCount--;
                return 0;
            }
            if (Slept < DelayMs) continue;
            if (!Info->PeriodMs) ArmedTimers.erase(It);
            break;
        }
        FireTimer(*Info);
        if (!Info->PeriodMs) break;
    }
    if (Info->Dpc) PendingDpcCount--;
    return 0;
}

void h_KeInitializeTimerEx(_KTIMER* Timer, uint32_t Type) {
    auto HostTimer = UcPtr(Timer);
    if (!HostTimer) return;
    h_KeCancelTimer(Timer);
    memset((void*)HostTimer, 0, sizeof(_KTIMER));
    HostTimer->Header.Type = (UCHAR)(8 + Type); // TimerNotificationObject, TimerSynchronizationObject
    uint64_t WaitList = (uint64_t)Timer + offsetof(_KTIMER, Header.WaitListHead);
    HostTimer->Header.WaitListHead.Flink = HostTimer->Header.WaitListHead.Blink = (PLIST_ENTRY)WaitList;
    uint64_t TimerList = (uint64_t)Timer + offsetof(_KTIMER, TimerListEntry);
    HostTimer->TimerListEntry.Flink = HostTimer->TimerListEntry.Blink = (PLIST_ENTRY)TimerList;
    HandleManager::Replace((uintptr_t)Timer, (uintptr_t)CreateEventW(NULL, Type == 0, FALSE, NULL));
}

void h_KeInitializeTimer(_KTIMER* Timer) { h_KeInitializeTimerEx(Timer, 0); }

BOOLEAN h_KeSetTimerEx(_KTIMER* Timer, LARGE_INTEGER DueTime, LONG Period, _KDPC* Dpc) {
    auto HostTimer = UcPtr(Timer);
    if (!HostTimer) return FALSE;
    memcpy(&HostTimer->DueTime, &DueTime, sizeof(DueTime));
    HostTimer->Header.SignalState = 0;
    if (auto Handle = HandleManager::GetHandle((uintptr_t)Timer)) ResetEvent((HANDLE)Handle);

    auto Info = new ArmedTimer{ Timer, Dpc, 0, GuestTimeoutMs(&DueTime), Period > 0 ? (DWORD)Period : 0 };
    bool WasArmed;
    {
        std::lock_guard Guard(TimerLock);
        Info->Generation = NextGeneration++;
        WasArmed = ArmedTimers.count(Timer) != 0;
        ArmedTimers[Timer] = Info->Generation;
    }
    if (Dpc) PendingDpcCount++;
    Logger::Log("{CYN}\tKeSetTimer: timer=%p dpc=%p due in %ums period=%ums{RESET}\n", Timer, Dpc, Info->DueMs, Info->PeriodMs);
    CloseHandle(CreateThread(nullptr, 0, RunTimer, Info, 0, nullptr));
    return WasArmed;
}

BOOLEAN h_KeSetTimer(_KTIMER* Timer, LARGE_INTEGER DueTime, _KDPC* Dpc) { return h_KeSetTimerEx(Timer, DueTime, 0, Dpc); }

BOOLEAN h_KeCancelTimer(_KTIMER* Timer) {
    std::lock_guard Guard(TimerLock);
    return ArmedTimers.erase(Timer) != 0;
}

BOOLEAN h_KeReadStateTimer(_KTIMER* Timer) {
    auto HostTimer = UcPtr(Timer);
    return HostTimer && HostTimer->Header.SignalState != 0;
}

void h_KeInitializeDpc(PVOID Dpc, PVOID DeferredRoutine, PVOID DeferredContext) {
    auto HostDpc = UcPtr((_KDPC*)Dpc);
    if (!HostDpc) return;
    memset((void*)HostDpc, 0, sizeof(_KDPC));
    HostDpc->Type = 0x13; // DpcObject
    HostDpc->Importance = 1;
    HostDpc->DeferredRoutine = (decltype(HostDpc->DeferredRoutine))DeferredRoutine;
    HostDpc->DeferredContext = DeferredContext;
}

void h_KeFlushQueuedDpcs() {}
