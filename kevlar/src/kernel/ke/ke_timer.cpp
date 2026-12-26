#include "kernel/ke/ke_timer.h"
#include "engine/gaps.h"
#include "kernel/ke/ke_event.h"
#include "engine/clock.h"
#include "engine/coverage.h"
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
    int64_t Due;    // interrupt time
    int64_t Period; // 100 ns units, 0 if the timer fires once
    int Origin;     // of the thread that set the timer
};

static void FireTimer(const ArmedTimer& Info) {
    GuestClock::Working Working; // the DPC runs before a longer wait for it can expire
    if (auto HostTimer = (_KTIMER*)UnicornMem::UcToHost((uint64_t)Info.Timer)) HostTimer->Header.SignalState = 1;
    if (auto Handle = HandleManager::GetHandle((uintptr_t)Info.Timer)) SetEvent((HANDLE)Handle);
    auto HostDpc = (_KDPC*)UnicornMem::UcToHost((uint64_t)Info.Dpc);
    if (!HostDpc) return;
    auto Routine = (uint64_t)HostDpc->DeferredRoutine, Context = (uint64_t)HostDpc->DeferredContext;
    Logger::Log("{CYN}\tTimer %p expired, DPC routine=0x%llx context=0x%llx{RESET}\n", Info.Timer, Routine, Context);
    if (Routine) UnicornThread::Create(Routine, { (uint64_t)Info.Dpc, Context, 0, 0 });
}

// Whether the timer is still armed as Info describes; not if it was cancelled or set again.
static bool IsCurrent(const ArmedTimer& Info) {
    std::lock_guard Guard(TimerLock);
    auto It = ArmedTimers.find(Info.Timer);
    return It != ArmedTimers.end() && It->second == Info.Generation;
}

static DWORD WINAPI RunTimer(LPVOID Param) {
    std::unique_ptr<ArmedTimer> Info((ArmedTimer*)Param);
    Coverage::SetCurrentOrigin(Info->Origin);
    for (int64_t Due = Info->Due;; Due += Info->Period) {
        bool Cancelled = GuestClock::WaitUntil(Due, [&](DWORD Ms) {
            if (Ms) Sleep(Ms);
            return !IsCurrent(*Info);
        });
        {
            std::lock_guard Guard(TimerLock);
            auto It = ArmedTimers.find(Info->Timer);
            Cancelled = It == ArmedTimers.end() || It->second != Info->Generation;
            if (!Cancelled && !Info->Period) ArmedTimers.erase(It);
        }
        if (Cancelled) break;
        FireTimer(*Info);
        if (!Info->Period) break;
    }
    if (Info->Dpc) PendingDpcCount--;
    return 0;
}

static BOOLEAN h_KeCancelTimer(_KTIMER* Timer) {
    std::lock_guard Guard(TimerLock);
    return ArmedTimers.erase(Timer) != 0;
}

static void h_KeInitializeTimerEx(_KTIMER* Timer, uint32_t Type) {
    auto HostTimer = UcPtr(Timer);
    if (!HostTimer) return;
    h_KeCancelTimer(Timer);
    memset((void*)HostTimer, 0, sizeof(_KTIMER));
    HostTimer->Header.Type = (UCHAR)(8 + Type); // TimerNotificationObject, TimerSynchronizationObject
    uint64_t WaitList = (uint64_t)Timer + offsetof(_KTIMER, Header.WaitListHead);
    HostTimer->Header.WaitListHead.Flink = HostTimer->Header.WaitListHead.Blink = (PLIST_ENTRY)WaitList;
    uint64_t TimerList = (uint64_t)Timer + offsetof(_KTIMER, TimerListEntry);
    HostTimer->TimerListEntry.Flink = HostTimer->TimerListEntry.Blink = (PLIST_ENTRY)TimerList;
    HandleManager::Replace((uintptr_t)Timer, (uintptr_t)CreateEventW(nullptr, Type == 0, FALSE, nullptr));
}

static void h_KeInitializeTimer(_KTIMER* Timer) { h_KeInitializeTimerEx(Timer, 0); }

static BOOLEAN h_KeSetTimerEx(_KTIMER* Timer, LARGE_INTEGER DueTime, LONG Period, _KDPC* Dpc) {
    auto HostTimer = UcPtr(Timer);
    if (!HostTimer) return FALSE;
    memcpy(&HostTimer->DueTime, &DueTime, sizeof(DueTime));
    HostTimer->Header.SignalState = 0;
    if (auto Handle = HandleManager::GetHandle((uintptr_t)Timer)) ResetEvent((HANDLE)Handle);

    auto Info =
        new ArmedTimer{ Timer, Dpc, 0, GuestClock::Deadline(&DueTime), Period > 0 ? Period * 10000LL : 0, Coverage::CurrentOrigin() }; // Period in ms
    bool WasArmed;
    {
        std::lock_guard Guard(TimerLock);
        Info->Generation = NextGeneration++;
        WasArmed = ArmedTimers.count(Timer) != 0;
        ArmedTimers[Timer] = Info->Generation;
    }
    if (Dpc) PendingDpcCount++;
    Logger::Log("{CYN}\tKeSetTimer: timer=%p dpc=%p due in %lldms period=%ldms{RESET}\n", Timer, Dpc,
        (long long)((Info->Due - GuestClock::InterruptTime()) / 10000), (long)std::max<LONG>(Period, 0));
    CloseHandle(CreateThread(nullptr, 0, RunTimer, Info, 0, nullptr));
    return WasArmed;
}

static BOOLEAN h_KeSetTimer(_KTIMER* Timer, LARGE_INTEGER DueTime, _KDPC* Dpc) { return h_KeSetTimerEx(Timer, DueTime, 0, Dpc); }

static BOOLEAN h_KeReadStateTimer(_KTIMER* Timer) {
    auto HostTimer = UcPtr(Timer);
    return HostTimer && HostTimer->Header.SignalState != 0;
}

static void h_KeInitializeDpc(PVOID Dpc, PVOID DeferredRoutine, PVOID DeferredContext) {
    auto HostDpc = UcPtr((_KDPC*)Dpc);
    if (!HostDpc) return;
    memset((void*)HostDpc, 0, sizeof(_KDPC));
    HostDpc->Type = 0x13; // DpcObject
    HostDpc->Importance = 1;
    HostDpc->DeferredRoutine = (decltype(HostDpc->DeferredRoutine))DeferredRoutine;
    HostDpc->DeferredContext = DeferredContext;
}

static void h_KeFlushQueuedDpcs() { Gaps::Report(Gaps::Kind::Ignored, "KeFlushQueuedDpcs", "DPCs that run now can go on after it"); }

void Kernel::RegisterKeTimer() {
    AddHandler("KeReadStateTimer", h_KeReadStateTimer);
    AddHandler("KeCancelTimer", h_KeCancelTimer);
    AddHandler("KeSetTimer", h_KeSetTimer);
    AddHandler("KeInitializeTimer", h_KeInitializeTimer);
    AddHandler("KeInitializeDpc", h_KeInitializeDpc);
    AddHandler("KeFlushQueuedDpcs", h_KeFlushQueuedDpcs);
    AddHandler("KeInitializeTimerEx", h_KeInitializeTimerEx);
    AddHandler("KeSetTimerEx", h_KeSetTimerEx);
}
