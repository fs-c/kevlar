#include "nt/common.h"
#include "kernel/ex/ex_sync.h"

#include <atomic>
#include <immintrin.h>
#include <optional>

#define EX_SPIN_LOCK volatile LONG

_ETHREAD* h_KeGetCurrentThread();

// ExInitializeFastMutex is inlined into drivers, so the host mutex is created on first use.
static HANDLE FastMutexHandle(PFAST_MUTEX FastMutex) {
    return HandleManager::GetOrCreate((uintptr_t)FastMutex, [] { return CreateMutexW(NULL, FALSE, NULL); });
}

void h_ExAcquireFastMutexUnsafe(PFAST_MUTEX FastMutex) {
    while (WaitForSingleObject(FastMutexHandle(FastMutex), 30000) == WAIT_TIMEOUT)
        Logger::Log("{YEL}\tExAcquireFastMutex: still waiting for %p{RESET}\n", FastMutex);
    if (auto Host = UcPtr(FastMutex)) {
        Host->Owner = (_KTHREAD*)h_KeGetCurrentThread();
        Host->Count--;
    }
}

void h_ExReleaseFastMutexUnsafe(PFAST_MUTEX FastMutex) {
    if (auto Host = UcPtr(FastMutex)) {
        Host->Owner = 0;
        Host->Count++;
    }
    ReleaseMutex(FastMutexHandle(FastMutex));
}

void h_ExAcquireFastMutex(PFAST_MUTEX FastMutex) {
    h_ExAcquireFastMutexUnsafe(FastMutex);
    if (auto Host = UcPtr(FastMutex)) Host->OldIrql = 0;
}

void h_ExReleaseFastMutex(PFAST_MUTEX FastMutex) { h_ExReleaseFastMutexUnsafe(FastMutex); }

_SLIST_ENTRY* h_ExpInterlockedPopEntrySList(PSLIST_HEADER SListHead) { return 0; }

void h_ExInitializePushLock(volatile uint64_t* PushLock) {
    auto HostLock = UcPtr((uint64_t*)PushLock);
    *HostLock = 0;
}

void h_ExAcquirePushLockExclusiveEx(volatile uint64_t* PushLock, uint32_t Flags) {
    auto HostLock = (volatile LONG64*)UcPtr((uint64_t*)PushLock);
    while (_InterlockedCompareExchange64(HostLock, 1, 0) != 0)
        _mm_pause();
}

void h_ExReleasePushLockExclusiveEx(volatile uint64_t* PushLock, uint32_t Flags) {
    auto HostLock = (volatile LONG64*)UcPtr((uint64_t*)PushLock);
    _InterlockedExchange64(HostLock, 0);
}

void h_ExAcquireSpinLockExclusiveAtDpcLevel(volatile LONG* SpinLock) {
    auto HostLock = UcPtr(SpinLock);
    while (_InterlockedCompareExchange(HostLock, 1, 0) != 0)
        _mm_pause();
}

void h_ExReleaseSpinLockExclusiveFromDpcLevel(volatile LONG* SpinLock) {
    auto HostLock = UcPtr(SpinLock);
    _InterlockedExchange(HostLock, 0);
}

// Resources are not tracked: every acquisition succeeds at once.
BOOLEAN h_ExAcquireResourceExclusiveLite(_ERESOURCE* Resource, BOOLEAN Wait) { return TRUE; }

BOOLEAN h_ExAcquireResourceSharedLite(_ERESOURCE* Resource, BOOLEAN Wait) {
    return TRUE;
}

void h_ExReleaseResourceLite(_ERESOURCE* Resource) {}

NTSTATUS h_ExInitializeResourceLite(_ERESOURCE* Resource) {
    auto HostRes = UcPtr(Resource);
    memset(HostRes, 0, sizeof(_ERESOURCE));
    return STATUS_SUCCESS;
}

NTSTATUS h_ExDeleteResourceLite(_ERESOURCE* Resource) {
    return STATUS_SUCCESS;
}

BOOLEAN h_ExIsResourceAcquiredSharedLite(_ERESOURCE* Resource) { return FALSE; }
BOOLEAN h_ExIsResourceAcquiredExclusiveLite(_ERESOURCE* Resource) { return FALSE; }

// EX_SPIN_LOCK: bit 31 is set while a thread holds the lock exclusively, bit 30 while a thread
// waits for the shared holders to leave, and the low bits count the shared holders. There are
// no IRQLs, so the functions return 0 as the old IRQL.
static constexpr uint32_t kSpinLockExclusive = 0x80000000, kSpinLockWaiting = 0x40000000;

static std::optional<std::atomic_ref<uint32_t>> SpinLockOf(EX_SPIN_LOCK* SpinLock) {
    auto Host = (uint32_t*)UcPtr((LONG*)SpinLock);
    if (!Host) return std::nullopt;
    return std::atomic_ref<uint32_t>(*Host);
}

uint64_t h_ExAcquireSpinLockExclusive(EX_SPIN_LOCK* SpinLock) {
    auto Lock = SpinLockOf(SpinLock);
    if (!Lock) return 0;
    while (Lock->fetch_or(kSpinLockExclusive) & kSpinLockExclusive)
        _mm_pause();
    while ((Lock->load() & ~kSpinLockWaiting) != kSpinLockExclusive) {
        Lock->fetch_or(kSpinLockWaiting);
        _mm_pause();
    }
    return 0;
}

uint64_t h_ExAcquireSpinLockShared(EX_SPIN_LOCK* SpinLock) {
    auto Lock = SpinLockOf(SpinLock);
    if (!Lock) return 0;
    for (uint32_t Old = Lock->load();; Old = Lock->load()) {
        if (!(Old & kSpinLockExclusive) && Lock->compare_exchange_weak(Old, (Old + 1) & ~kSpinLockWaiting)) break;
        _mm_pause();
    }
    return 0;
}

void h_ExReleaseSpinLockShared(EX_SPIN_LOCK* SpinLock, uint32_t OldIrql) {
    if (auto Lock = SpinLockOf(SpinLock)) {
        Lock->fetch_and(~kSpinLockWaiting);
        Lock->fetch_sub(1);
    }
}

void h_ExReleaseSpinLockExclusive(EX_SPIN_LOCK* SpinLock, uint32_t OldIrql) {
    if (auto Lock = SpinLockOf(SpinLock)) Lock->store(0);
}

static BOOLEAN ExfAcquireRundownProtectionImpl(volatile LONG64* Count) {
    LONG64 cur = *Count;
    if (cur & 1)
        return FALSE;

    while (true) {
        LONG64 prev = _InterlockedCompareExchange64(Count, cur + 2, cur);
        if (prev == cur)
            return TRUE;
        cur = prev;
        if (cur & 1)
            return FALSE;
    }
}

static BOOLEAN ExAcquireRundownProtectionImpl(volatile LONG64* Count) {
    _mm_prefetch((const char*)Count, _MM_HINT_T0);

    LONG64 expected = *Count & ~1LL;
    if (_InterlockedCompareExchange64(Count, expected + 2, expected) == expected)
        return TRUE;

    return ExfAcquireRundownProtectionImpl(Count);
}

static void ExReleaseRundownProtectionImpl(volatile LONG64* Count) {
    LONG64 cur = *Count;
    while (true) {
        LONG64 prev = _InterlockedCompareExchange64(Count, cur - 2, cur);
        if (prev == cur)
            break;
        cur = prev;
    }
}

void h_ExInitializeRundownProtection(_EX_RUNDOWN_REF* RunRef) {
    auto HostRef = UcPtr(RunRef);
    if (HostRef)
        _InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&HostRef->Count), 0);
}

BOOLEAN h_ExAcquireRundownProtection(_EX_RUNDOWN_REF* RunRef) {
    auto HostRef = UcPtr(RunRef);
    if (!HostRef)
        return FALSE;
    return ExAcquireRundownProtectionImpl(reinterpret_cast<volatile LONG64*>(&HostRef->Count));
}

void h_ExReleaseRundownProtection(_EX_RUNDOWN_REF* RunRef) {
    auto HostRef = UcPtr(RunRef);
    if (!HostRef)
        return;
    ExReleaseRundownProtectionImpl(reinterpret_cast<volatile LONG64*>(&HostRef->Count));
}

void h_ExWaitForRundownProtectionRelease(_EX_RUNDOWN_REF* RunRef) {
    auto HostRef = UcPtr(RunRef);
    if (!HostRef)
        return;

    auto Count = reinterpret_cast<volatile LONG64*>(&HostRef->Count);
    LONG64 cur = *Count;
    while (!(cur & 1)) {
        LONG64 prev = _InterlockedCompareExchange64(Count, cur | 1, cur);
        if (prev == cur)
            break;
        cur = prev;
    }

    while ((*Count & ~1LL) != 0)
        _mm_pause();
}
