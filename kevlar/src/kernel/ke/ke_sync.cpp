#include "kernel/handlers.h"
#include "engine/clock.h"
#include "engine/gaps.h"
#include "kernel/ex/ex_sync.h"
#include "kernel/ke/ke_sync.h"

static UCHAR h_KeAcquireSpinLockRaiseToDpc(PKSPIN_LOCK SpinLock) {
    auto HostLock = UcPtr(SpinLock);
    GuestClock::SpinUntil([&] { return _InterlockedCompareExchange64((volatile LONG64*)HostLock, 1, 0) == 0; });
    return (UCHAR)0x00;
}

static void h_KeReleaseSpinLock(PKSPIN_LOCK SpinLock, UCHAR /*NewIrql*/) {
    auto HostLock = UcPtr(SpinLock);
    _InterlockedExchange64((volatile LONG64*)HostLock, 0);
}

static void h_KeInitializeSpinLock(PKSPIN_LOCK SpinLock) {
    auto HostLock = UcPtr(SpinLock);
    *HostLock = 0;
}

static UCHAR h_KeAcquireSpinLockAtDpcLevel(PKSPIN_LOCK SpinLock) {
    auto HostLock = UcPtr(SpinLock);
    GuestClock::SpinUntil([&] { return _InterlockedCompareExchange64((volatile LONG64*)HostLock, 1, 0) == 0; });
    return 0;
}

static void h_KeReleaseSpinLockFromDpcLevel(PKSPIN_LOCK SpinLock) {
    auto HostLock = UcPtr(SpinLock);
    _InterlockedExchange64((volatile LONG64*)HostLock, 0);
}

static void h_KeInitializeMutex(PVOID Mutex, ULONG Level) {
    Logger::Log("{MAG}\tKeInitializeMutex: mutex=%p level=%u{RESET}\n", Mutex, Level);

    auto HostObj = UcPtr((_DISPATCHER_HEADER*)Mutex);
    if (HostObj) {
        memset(HostObj, 0, sizeof(_DISPATCHER_HEADER));
        HostObj->Type = 2;
        HostObj->SignalState = 1;
        uint64_t WlhUcAddr = (uint64_t)Mutex + offsetof(_DISPATCHER_HEADER, WaitListHead);
        HostObj->WaitListHead.Flink = (PLIST_ENTRY)WlhUcAddr;
        HostObj->WaitListHead.Blink = (PLIST_ENTRY)WlhUcAddr;
    }

    HandleManager::Replace((uintptr_t)Mutex, (uintptr_t)CreateMutexW(nullptr, FALSE, nullptr));
}

static LONG h_KeReleaseMutex(PVOID Mutex, BOOLEAN Wait) {
    Logger::Log("{MAG}\tKeReleaseMutex: mutex=%p wait=%u{RESET}\n", Mutex, Wait);
    if (auto Handle = HandleManager::GetHandle((uintptr_t)Mutex)) ReleaseMutex((HANDLE)Handle);
    return 0;
}

static void h_KeInitializeGuardedMutex(_KGUARDED_MUTEX* Mutex) {
    auto HostMutex = UcPtr(Mutex);
    HostMutex->Owner = nullptr;
    HostMutex->Count = 1;
    HostMutex->Contention = 0;
    Logger::Log("{MAG}\tMutex gate : %llx{RESET}\n", &Mutex->Gate);
    HostMutex->Gate.Header.Type = 1;
    HostMutex->Gate.Header.Size = 6;
    HostMutex->Gate.Header.Signalling = 0;
    HostMutex->Gate.Header.SignalState = 0;
    uint64_t GateWlhUcAddr = (uint64_t)Mutex + offsetof(_KGUARDED_MUTEX, Gate.Header.WaitListHead);
    HostMutex->Gate.Header.WaitListHead.Flink = (PLIST_ENTRY)GateWlhUcAddr;
    HostMutex->Gate.Header.WaitListHead.Blink = (PLIST_ENTRY)GateWlhUcAddr;
    HandleManager::Replace((uintptr_t)Mutex, (uintptr_t)CreateMutexW(nullptr, FALSE, nullptr));
}

// Critical and guarded regions only count; APC delivery does not wait for them (ke_apc.cpp).
void h_KeEnterCriticalRegion() { UnicornThread::GetCurrentEthread()->Tcb.KernelApcDisable--; }
void h_KeLeaveCriticalRegion() { UnicornThread::GetCurrentEthread()->Tcb.KernelApcDisable++; }
static void h_KeEnterGuardedRegion() { UnicornThread::GetCurrentEthread()->Tcb.SpecialApcDisable--; }
static void h_KeLeaveGuardedRegion() { UnicornThread::GetCurrentEthread()->Tcb.SpecialApcDisable++; }

// A guarded mutex is a fast one that is taken in a guarded region.
static void h_KeAcquireGuardedMutex(PFAST_MUTEX Mutex) {
    h_KeEnterGuardedRegion();
    h_ExAcquireFastMutexUnsafe(Mutex);
}
static void h_KeReleaseGuardedMutex(PFAST_MUTEX Mutex) {
    h_ExReleaseFastMutexUnsafe(Mutex);
    h_KeLeaveGuardedRegion();
}

static void h_KeInitializeSemaphore(PVOID Semaphore, LONG Count, LONG Limit) {
    Logger::Log("{MAG}\tKeInitializeSemaphore: sem=%p count=%d limit=%d{RESET}\n", Semaphore, Count, Limit);

    auto HostObj = UcPtr((_KSEMAPHORE*)Semaphore);
    if (HostObj) {
        memset(HostObj, 0, sizeof(_KSEMAPHORE));
        HostObj->Header.Type = 5;
        HostObj->Header.SignalState = Count;
        HostObj->Limit = Limit;
        uint64_t WlhUcAddr = (uint64_t)Semaphore + offsetof(_KSEMAPHORE, Header.WaitListHead);
        HostObj->Header.WaitListHead.Flink = (PLIST_ENTRY)WlhUcAddr;
        HostObj->Header.WaitListHead.Blink = (PLIST_ENTRY)WlhUcAddr;
    }

    HandleManager::Replace((uintptr_t)Semaphore, (uintptr_t)CreateSemaphoreW(nullptr, Count, Limit, nullptr));
}

static LONG h_KeReleaseSemaphore(PVOID Semaphore, LONG /*Increment*/, LONG Adjustment, BOOLEAN /*Wait*/) {
    Logger::Log("{MAG}\tKeReleaseSemaphore: sem=%p adj=%d{RESET}\n", Semaphore, Adjustment);
    LONG PreviousCount = 0;
    if (auto Handle = HandleManager::GetHandle((uintptr_t)Semaphore))
        ReleaseSemaphore((HANDLE)Handle, Adjustment > 0 ? Adjustment : 1, &PreviousCount);
    return PreviousCount;
}

static void h_KeCapturePersistentThreadState(PVOID Thread, ULONG BugCheckCode, ULONG /*BugCheckParameter1*/, ULONG /*BugCheckParameter2*/,
    ULONG /*BugCheckParameter3*/, ULONG /*BugCheckParameter4*/, PVOID /*Context*/) {
    Gaps::Report(Gaps::Kind::Unimplemented, "KeCapturePersistentThreadState",
        Gaps::Text("thread=%p bugcheck=0x%x: the header of the dump stays as it was", Thread, BugCheckCode));
}

static void h_KeLeaveCriticalRegionThread(_KTHREAD* Thread) {
    if (auto Host = UcPtr(Thread)) Host->KernelApcDisable++;
}

void Kernel::RegisterKeSync() {
    AddHandler("KeInitializeGuardedMutex", h_KeInitializeGuardedMutex);
    AddHandler("KeAcquireGuardedMutex", h_KeAcquireGuardedMutex);
    AddHandler("KeReleaseGuardedMutex", h_KeReleaseGuardedMutex);
    AddHandler("KeAcquireSpinLockRaiseToDpc", h_KeAcquireSpinLockRaiseToDpc);
    AddHandler("KeReleaseSpinLock", h_KeReleaseSpinLock);
    AddHandler("KeInitializeMutex", h_KeInitializeMutex);
    AddHandler("KeReleaseMutex", h_KeReleaseMutex);
    AddHandler("KeEnterCriticalRegion", h_KeEnterCriticalRegion);
    AddHandler("KeLeaveCriticalRegion", h_KeLeaveCriticalRegion);
    AddHandler("KeEnterGuardedRegion", h_KeEnterGuardedRegion);
    AddHandler("KeLeaveGuardedRegion", h_KeLeaveGuardedRegion);
    AddHandler("KeInitializeSpinLock", h_KeInitializeSpinLock);
    AddHandler("KeAcquireSpinLockAtDpcLevel", h_KeAcquireSpinLockAtDpcLevel);
    AddHandler("KeReleaseSpinLockFromDpcLevel", h_KeReleaseSpinLockFromDpcLevel);
    AddHandler("KeLeaveCriticalRegionThread", h_KeLeaveCriticalRegionThread);
    AddHandler("KeInitializeSemaphore", h_KeInitializeSemaphore);
    AddHandler("KeReleaseSemaphore", h_KeReleaseSemaphore);
    AddHandler("KeCapturePersistentThreadState", h_KeCapturePersistentThreadState);
}
