// Executive synchronization: fast mutexes, resources, push locks, spin locks and rundown protection.
#include "kernel/handlers.h"
#include "engine/clock.h"
#include "engine/gaps.h"
#include "kernel/ex/ex_sync.h"
#include "kernel/ke/ke_misc.h"

#include <atomic>
#include <immintrin.h>
#include <optional>
#include <utility>

#define EX_SPIN_LOCK volatile LONG

// ExInitializeFastMutex is inlined into drivers, so the host mutex is created on first use.
static HANDLE FastMutexHandle(PFAST_MUTEX FastMutex) {
    return HandleManager::GetOrCreate((uintptr_t)FastMutex, [] { return CreateMutexW(nullptr, FALSE, nullptr); });
}

void h_ExAcquireFastMutexUnsafe(PFAST_MUTEX FastMutex) {
    using Clock = std::chrono::steady_clock;
    constexpr auto kReportInterval = std::chrono::seconds(30);
    auto NextReport = Clock::now() + kReportInterval;
    GuestClock::WaitUntil(GuestClock::kForever, [&](DWORD Ms) {
        if (WaitForSingleObject(FastMutexHandle(FastMutex), Ms) != WAIT_TIMEOUT) return true;
        if (Clock::now() < NextReport) return false;
        NextReport += kReportInterval;
        Logger::Log("{YEL}\tExAcquireFastMutex: still waiting for %p{RESET}\n", FastMutex);
        return false;
    });
    if (auto Host = UcPtr(FastMutex)) {
        Host->Owner = (_KTHREAD*)h_KeGetCurrentThread(); // as the guest sees it
        Host->Count--;
    }
}

void h_ExReleaseFastMutexUnsafe(PFAST_MUTEX FastMutex) {
    if (auto Host = UcPtr(FastMutex)) {
        Host->Owner = nullptr;
        Host->Count++;
    }
    ReleaseMutex(FastMutexHandle(FastMutex));
}

static void h_ExAcquireFastMutex(PFAST_MUTEX FastMutex) {
    h_ExAcquireFastMutexUnsafe(FastMutex);
    if (auto Host = UcPtr(FastMutex)) Host->OldIrql = std::exchange(CurrentIrql, 1);
}

static void h_ExReleaseFastMutex(PFAST_MUTEX FastMutex) {
    if (auto Host = UcPtr(FastMutex)) CurrentIrql = (uint8_t)Host->OldIrql;
    h_ExReleaseFastMutexUnsafe(FastMutex);
}

static _SLIST_ENTRY* h_ExpInterlockedPopEntrySList(PSLIST_HEADER SListHead) {
    if (auto Head = (const uint64_t*)UcPtr(SListHead); Head && (Head[1] & ~0xFULL)) // Next
        Gaps::Report(Gaps::Kind::Unimplemented, "ExpInterlockedPopEntrySList", "returning null, although the list has entries");
    return nullptr;
}

static void h_ExInitializePushLock(volatile uint64_t* PushLock) {
    auto HostLock = UcPtr((uint64_t*)PushLock);
    *HostLock = 0;
}

static void h_ExAcquirePushLockExclusiveEx(volatile uint64_t* PushLock, uint32_t /*Flags*/) {
    auto HostLock = (volatile LONG64*)UcPtr((uint64_t*)PushLock);
    GuestClock::SpinUntil([&] { return _InterlockedCompareExchange64(HostLock, 1, 0) == 0; });
}

static void h_ExReleasePushLockExclusiveEx(volatile uint64_t* PushLock, uint32_t /*Flags*/) {
    auto HostLock = (volatile LONG64*)UcPtr((uint64_t*)PushLock);
    _InterlockedExchange64(HostLock, 0);
}

static void h_ExAcquireSpinLockExclusiveAtDpcLevel(volatile LONG* SpinLock) {
    volatile LONG* HostLock = UcPtr(SpinLock);
    GuestClock::SpinUntil([&] { return _InterlockedCompareExchange(HostLock, 1, 0) == 0; });
}

static void h_ExReleaseSpinLockExclusiveFromDpcLevel(volatile LONG* SpinLock) {
    volatile LONG* HostLock = UcPtr(SpinLock);
    _InterlockedExchange(HostLock, 0);
}

// Resources are not tracked: every acquisition succeeds at once.
static BOOLEAN AcquireResource() {
    Gaps::Report(Gaps::Kind::Ignored, "locks of resources (ERESOURCE)", "a thread gets one at once, also if another one has it");
    return TRUE;
}

static BOOLEAN h_ExAcquireResourceExclusiveLite(_ERESOURCE* /*Resource*/, BOOLEAN /*Wait*/) { return AcquireResource(); }

static BOOLEAN h_ExAcquireResourceSharedLite(_ERESOURCE* /*Resource*/, BOOLEAN /*Wait*/) { return AcquireResource(); }

static void h_ExReleaseResourceLite(_ERESOURCE* /*Resource*/) {}

static NTSTATUS h_ExInitializeResourceLite(_ERESOURCE* Resource) {
    auto HostRes = UcPtr(Resource);
    memset(HostRes, 0, sizeof(_ERESOURCE));
    return STATUS_SUCCESS;
}

static NTSTATUS h_ExDeleteResourceLite(_ERESOURCE* /*Resource*/) { return STATUS_SUCCESS; }

static BOOLEAN IsResourceAcquired() {
    Gaps::Report(Gaps::Kind::Invented, "whether a thread has a resource (ERESOURCE)", "never");
    return FALSE;
}
static BOOLEAN h_ExIsResourceAcquiredSharedLite(_ERESOURCE* /*Resource*/) { return IsResourceAcquired(); }
static BOOLEAN h_ExIsResourceAcquiredExclusiveLite(_ERESOURCE* /*Resource*/) { return IsResourceAcquired(); }

// EX_SPIN_LOCK: bit 31 is set while a thread holds the lock exclusively, bit 30 while a thread
// waits for the shared holders to leave, and the low bits count the shared holders. There are
// no IRQLs, so the functions return 0 as the old IRQL.
static constexpr uint32_t kSpinLockExclusive = 0x80000000, kSpinLockWaiting = 0x40000000;

static std::optional<std::atomic_ref<uint32_t>> SpinLockOf(EX_SPIN_LOCK* SpinLock) {
    auto Host = (uint32_t*)UcPtr((LONG*)SpinLock);
    if (!Host) return std::nullopt;
    return std::atomic_ref<uint32_t>(*Host);
}

static uint64_t h_ExAcquireSpinLockExclusive(EX_SPIN_LOCK* SpinLock) {
    auto Lock = SpinLockOf(SpinLock);
    if (!Lock) return 0;
    GuestClock::SpinUntil([&] { return !(Lock->fetch_or(kSpinLockExclusive) & kSpinLockExclusive); });
    GuestClock::SpinUntil([&] {
        if ((Lock->load() & ~kSpinLockWaiting) == kSpinLockExclusive) return true;
        Lock->fetch_or(kSpinLockWaiting);
        return false;
    });
    return 0;
}

static uint64_t h_ExAcquireSpinLockShared(EX_SPIN_LOCK* SpinLock) {
    auto Lock = SpinLockOf(SpinLock);
    if (!Lock) return 0;
    GuestClock::SpinUntil([&] {
        uint32_t Old = Lock->load();
        return !(Old & kSpinLockExclusive) && Lock->compare_exchange_strong(Old, (Old + 1) & ~kSpinLockWaiting);
    });
    return 0;
}

static void h_ExReleaseSpinLockShared(EX_SPIN_LOCK* SpinLock, uint32_t /*OldIrql*/) {
    if (auto Lock = SpinLockOf(SpinLock)) {
        Lock->fetch_and(~kSpinLockWaiting);
        Lock->fetch_sub(1);
    }
}

static void h_ExReleaseSpinLockExclusive(EX_SPIN_LOCK* SpinLock, uint32_t /*OldIrql*/) {
    if (auto Lock = SpinLockOf(SpinLock)) Lock->store(0);
}

static BOOLEAN ExfAcquireRundownProtectionImpl(volatile LONG64* Count) {
    LONG64 Cur = *Count;
    if (Cur & 1) return FALSE;

    while (true) {
        LONG64 Prev = _InterlockedCompareExchange64(Count, Cur + 2, Cur);
        if (Prev == Cur) return TRUE;
        Cur = Prev;
        if (Cur & 1) return FALSE;
    }
}

static BOOLEAN ExAcquireRundownProtectionImpl(volatile LONG64* Count) {
    _mm_prefetch((const char*)Count, _MM_HINT_T0);

    LONG64 Expected = *Count & ~1LL;
    if (_InterlockedCompareExchange64(Count, Expected + 2, Expected) == Expected) return TRUE;

    return ExfAcquireRundownProtectionImpl(Count);
}

static void ExReleaseRundownProtectionImpl(volatile LONG64* Count) {
    LONG64 Cur = *Count;
    while (true) {
        LONG64 Prev = _InterlockedCompareExchange64(Count, Cur - 2, Cur);
        if (Prev == Cur) break;
        Cur = Prev;
    }
}

static void h_ExInitializeRundownProtection(_EX_RUNDOWN_REF* RunRef) {
    auto HostRef = UcPtr(RunRef);
    if (HostRef) _InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&HostRef->Count), 0);
}

static BOOLEAN h_ExAcquireRundownProtection(_EX_RUNDOWN_REF* RunRef) {
    auto HostRef = UcPtr(RunRef);
    if (!HostRef) return FALSE;
    return ExAcquireRundownProtectionImpl(reinterpret_cast<volatile LONG64*>(&HostRef->Count));
}

static void h_ExReleaseRundownProtection(_EX_RUNDOWN_REF* RunRef) {
    auto HostRef = UcPtr(RunRef);
    if (!HostRef) return;
    ExReleaseRundownProtectionImpl(reinterpret_cast<volatile LONG64*>(&HostRef->Count));
}

static void h_ExWaitForRundownProtectionRelease(_EX_RUNDOWN_REF* RunRef) {
    auto HostRef = UcPtr(RunRef);
    if (!HostRef) return;

    auto Count = reinterpret_cast<volatile LONG64*>(&HostRef->Count);
    LONG64 Cur = *Count;
    while (!(Cur & 1)) {
        LONG64 Prev = _InterlockedCompareExchange64(Count, Cur | 1, Cur);
        if (Prev == Cur) break;
        Cur = Prev;
    }

    GuestClock::SpinUntil([&] { return (*Count & ~1LL) == 0; });
}

void Kernel::RegisterExSync() {
    AddHandler("ExAcquireSpinLockShared", h_ExAcquireSpinLockShared);
    AddHandler("ExReleaseSpinLockShared", h_ExReleaseSpinLockShared);
    AddHandler("ExAcquireSpinLockExclusive", h_ExAcquireSpinLockExclusive);
    AddHandler("ExReleaseSpinLockExclusive", h_ExReleaseSpinLockExclusive);
    AddHandler("ExpInterlockedPopEntrySList", h_ExpInterlockedPopEntrySList);
    AddHandler("ExWaitForRundownProtectionRelease", h_ExWaitForRundownProtectionRelease);
    AddHandler("ExAcquireFastMutex", h_ExAcquireFastMutex);
    AddHandler("ExReleaseFastMutex", h_ExReleaseFastMutex);
    AddHandler("ExAcquireResourceExclusiveLite", h_ExAcquireResourceExclusiveLite);
    AddHandler("ExAcquireResourceSharedLite", h_ExAcquireResourceSharedLite);
    AddHandler("ExReleaseResourceLite", h_ExReleaseResourceLite);
    AddHandler("ExInitializeResourceLite", h_ExInitializeResourceLite);
    AddHandler("ExDeleteResourceLite", h_ExDeleteResourceLite);
    AddHandler("ExIsResourceAcquiredSharedLite", h_ExIsResourceAcquiredSharedLite);
    AddHandler("ExIsResourceAcquiredExclusiveLite", h_ExIsResourceAcquiredExclusiveLite);
    AddHandler("ExInitializeRundownProtection", h_ExInitializeRundownProtection);
    AddHandler("ExAcquireRundownProtection", h_ExAcquireRundownProtection);
    AddHandler("ExReleaseRundownProtection", h_ExReleaseRundownProtection);
    AddHandler("ExAcquireFastMutexUnsafe", h_ExAcquireFastMutexUnsafe);
    AddHandler("ExReleaseFastMutexUnsafe", h_ExReleaseFastMutexUnsafe);
    AddHandler("ExInitializePushLock", h_ExInitializePushLock);
    AddHandler("ExAcquirePushLockExclusiveEx", h_ExAcquirePushLockExclusiveEx);
    AddHandler("ExReleasePushLockExclusiveEx", h_ExReleasePushLockExclusiveEx);
    AddHandler("ExAcquireSpinLockExclusiveAtDpcLevel", h_ExAcquireSpinLockExclusiveAtDpcLevel);
    AddHandler("ExReleaseSpinLockExclusiveFromDpcLevel", h_ExReleaseSpinLockExclusiveFromDpcLevel);
}
