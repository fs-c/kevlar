#include "nt/common.h"
#include "kernel/ex/ex_pushlock.h"

#include <atomic>
#include <immintrin.h>

_ETHREAD* h_KeGetCurrentThread();
void h_KeLeaveCriticalRegionThread(_KTHREAD* Thread);

// A push lock's wait block starts with the KEVENT its waiter sleeps on; the next wait block is
// at 0x18 and the flags at 0x34. Bit 1 of the flags is set while the waiter spins rather than
// sleeps.
static constexpr uint64_t kWaitBlockNext = 0x18, kWaitBlockFlags = 0x34;
static constexpr uint32_t kWaitBlockSpinning = 2;

// Clears the spinning flag; true if it was set.
static bool StopSpinning(uint64_t WaitBlock) {
    auto Flags = (uint32_t*)UnicornMem::UcToHost(WaitBlock + kWaitBlockFlags);
    return Flags && (std::atomic_ref<uint32_t>(*Flags).fetch_and(~kWaitBlockSpinning) & kWaitBlockSpinning);
}

// Prepares the wait block's event and waits on it, unless the waker got there first.
static NTSTATUS WaitForUnblock(volatile uint64_t* PushLock, uint64_t WaitBlock, PLARGE_INTEGER Timeout) {
    auto Event = (_KEVENT*)UnicornMem::UcToHost(WaitBlock);
    if (!Event) return STATUS_INVALID_PARAMETER;
    Event->Header.Type = 0; // NotificationEvent
    Event->Header.Size = 6;
    Event->Header.SignalState = 0;
    uint64_t WaitList = WaitBlock + offsetof(_KEVENT, Header.WaitListHead);
    Event->Header.WaitListHead.Flink = Event->Header.WaitListHead.Blink = (PLIST_ENTRY)WaitList;
    if (!StopSpinning(WaitBlock)) return STATUS_SUCCESS;
    NTSTATUS Status = h_KeWaitForSingleObject((PVOID)WaitBlock, (void*)31 /* WrPushLock */, nullptr, FALSE, Timeout);
    if (Status != STATUS_SUCCESS) h_ExpUnblockPushLock(PushLock, (PVOID)WaitBlock, TRUE);
    return Status;
}

// Wakes every thread waiting on the push lock. If WaitBlock is the caller's own and was not among
// them, the caller waits for whoever took the list to wake it.
NTSTATUS h_ExpUnblockPushLock(volatile uint64_t* PushLock, PVOID WaitBlock, BOOLEAN Wait) {
    auto Host = (uint64_t*)UcPtr((uint64_t*)PushLock);
    if (!Host) return STATUS_INVALID_PARAMETER;
    NTSTATUS Status = STATUS_SUCCESS;
    bool FoundOwn = false;
    for (uint64_t Block = std::atomic_ref<uint64_t>(*Host).exchange(0); Block;) {
        auto Next = (uint64_t*)UnicornMem::UcToHost(Block + kWaitBlockNext);
        FoundOwn |= Block == (uint64_t)WaitBlock;
        if (!StopSpinning(Block)) Status = h_KeSetEvent((_KEVENT*)Block, 1, FALSE);
        Block = Next ? *Next : 0;
    }
    if (!WaitBlock || FoundOwn) return Status;
    if (Wait) return h_KeWaitForSingleObject(WaitBlock, (void*)31 /* WrPushLock */, nullptr, FALSE, nullptr);
    return WaitForUnblock(PushLock, (uint64_t)WaitBlock, nullptr);
}

NTSTATUS h_ExfUnblockPushLock(volatile uint64_t* PushLock, PVOID WaitBlock) { return h_ExpUnblockPushLock(PushLock, WaitBlock, FALSE); }

// HANDLE_TABLE: the first handle beyond the table at 0, TableCode at 8. The low two bits of
// TableCode count the levels of pointer pages above the pages of 16-byte HANDLE_TABLE_ENTRY
// structures. Handles are multiples of 4, so a page of 256 entries covers 0x400 handle values,
// and the entry of handle H in a page is at 4 * H.
static uint64_t LookupHandleTableEntry(uint64_t Table, uint64_t Handle) {
    auto Header = (uint8_t*)UnicornMem::UcToHost(Table);
    if (!Header) return 0;
    Handle &= ~3ULL;
    uint32_t Limit;
    uint64_t TableCode;
    memcpy(&Limit, Header, sizeof(Limit));
    memcpy(&TableCode, Header + 8, sizeof(TableCode));
    if (Handle >= Limit) return 0;
    auto ReadPointer = [](uint64_t Address) {
        auto Host = (uint64_t*)UnicornMem::UcToHost(Address);
        return Host ? *Host : 0;
    };
    uint64_t Base = TableCode & ~3ULL, Page;
    switch (TableCode & 3) {
    case 0: return Base + 4 * Handle;
    case 1: Page = ReadPointer(Base + 8 * (Handle >> 10)); break;
    default: {
        uint64_t Middle = ReadPointer(Base + 8 * (Handle >> 19));
        Page = Middle ? ReadPointer(Middle + 8 * ((Handle >> 10) & 0x1FF)) : 0;
    }
    }
    return Page ? Page + 4 * (Handle & 0x3FF) : 0;
}

// Calls EnumHandleProcedure(HandleTable, Entry, Handle, EnumParameter) for each handle in use,
// with the entry locked, until it returns TRUE. Bit 0 of an entry is set while it is in use and
// not locked; the procedure unlocks it.
BOOLEAN h_ExEnumHandleTable(PVOID HandleTable, PVOID EnumHandleProcedure, PVOID EnumParameter, PHANDLE Handle) {
    auto Thread = h_KeGetCurrentThread();
    Thread->Tcb.KernelApcDisable--;
    BOOLEAN Found = FALSE;
    for (uint64_t Value = 4; !Found; Value += 4) {
        uint64_t Entry = LookupHandleTableEntry((uint64_t)HandleTable, Value);
        auto Host = Entry ? (uint64_t*)UnicornMem::UcToHost(Entry) : nullptr;
        if (!Host) break;
        std::atomic_ref<uint64_t> Lock(*Host);
        uint64_t Old = Lock.load();
        while (Old && !((Old & 1) && Lock.compare_exchange_weak(Old, Old - 1))) {
            _mm_pause(); // locked by someone else
            Old = Lock.load();
        }
        if (!Old) continue; // free
        Found = (UnicornEmu::CallGuest((uint64_t)EnumHandleProcedure, { (uint64_t)HandleTable, Entry, Value, (uint64_t)EnumParameter }) & 0xFF) != 0;
        if (Found && Handle)
            if (auto HostHandle = UcPtr(Handle)) *HostHandle = (HANDLE)Value;
    }
    h_KeLeaveCriticalRegionThread(&Thread->Tcb);
    return Found;
}
