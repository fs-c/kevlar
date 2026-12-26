// Push lock wake-ups and handle table enumeration.
#include "engine/clock.h"
#include "kernel/ke/ke_event.h"
#include "kernel/handlers.h"
#include "kernel/ke/ke_misc.h"
#include "kernel/ke/ke_sync.h"
#include "kernel/ob/ob_object.h"
#include "kernel/ps/ps_process.h"
#include "user/handlers.h"
#include "user/process.h"

#include <atomic>
#include <immintrin.h>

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

static NTSTATUS h_ExpUnblockPushLock(volatile uint64_t* PushLock, PVOID WaitBlock, BOOLEAN Wait);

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
static NTSTATUS h_ExpUnblockPushLock(volatile uint64_t* PushLock, PVOID WaitBlock, BOOLEAN Wait) {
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

static NTSTATUS h_ExfUnblockPushLock(volatile uint64_t* PushLock, PVOID WaitBlock) { return h_ExpUnblockPushLock(PushLock, WaitBlock, FALSE); }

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

// The handles of a program are not in guest memory: each is put into an entry for the procedure, which can
// take away access. Bits 20 to 63 of an entry are bits 4 to 47 of the object header's address.
static bool EnumerateProgram(uint64_t Pid, uint64_t HandleTable, uint64_t Procedure, uint64_t Parameter, HANDLE& Found) {
    constexpr uint64_t kHeaderSize = 0x30, kAccessBits = 0x1FFFFFF;
    uint64_t Entry = UnicornMem::AllocatePool(CurrentEngine(), 0x10);
    auto Host = (uint64_t*)UnicornMem::UcToHost(Entry);
    bool Stopped = false;
    for (HANDLE Handle : User::HandlesOf(Pid)) {
        uint32_t Access;
        {
            UnicornMem::InSpace Space(Pid);
            uint64_t Object = ObjectFromHandle(Handle);
            if (!Object || !Host) continue; // only KEVLAR has the object
            Access = User::AccessOf(Handle).value_or(0);
            Host[0] = (Object - kHeaderSize) << 16;
            Host[1] = Access;
        }
        Stopped = (UnicornEmu::CallGuest(Procedure, { HandleTable, Entry, (uint64_t)Handle, Parameter }) & 0xFF) != 0;
        if (auto Left = (uint32_t)(Host[1] & kAccessBits); Left != Access) {
            Logger::Log(
                "{MAG}\tExEnumHandleTable: the access of handle %p of process %llu goes from 0x%x to 0x%x{RESET}\n", Handle, Pid, Access, Left);
            UnicornMem::InSpace Space(Pid);
            User::SetAccess(Handle, Left);
        }
        if (Stopped) Found = Handle;
        if (Stopped || UnicornEmu::IsLeaving()) break;
    }
    UnicornMem::FreePool(CurrentEngine(), Entry);
    return Stopped;
}

// Calls EnumHandleProcedure(HandleTable, Entry, Handle, EnumParameter) for each handle in use,
// with the entry locked, until it returns TRUE. Bit 0 of an entry is set while it is in use and
// not locked; the procedure unlocks it.
static BOOLEAN h_ExEnumHandleTable(PVOID HandleTable, PVOID EnumHandleProcedure, PVOID EnumParameter, PHANDLE Handle) {
    h_KeEnterCriticalRegion();
    BOOLEAN Found = FALSE;
    for (auto Program : User::Processes()) {
        auto Process = (_EPROCESS*)UnicornMem::UcToHost(Program->Ended ? 0 : GetProcessObject(Program->Pid));
        if (!Process || !HandleTable || (PVOID)Process->ObjectTable != HandleTable) continue;
        HANDLE Last = nullptr;
        Found = EnumerateProgram(Program->Pid, (uint64_t)HandleTable, (uint64_t)EnumHandleProcedure, (uint64_t)EnumParameter, Last);
        if (Found && Handle)
            if (auto HostHandle = UcPtr(Handle)) *HostHandle = Last;
        h_KeLeaveCriticalRegion();
        return Found;
    }
    for (uint64_t Value = 4; !Found; Value += 4) {
        uint64_t Entry = LookupHandleTableEntry((uint64_t)HandleTable, Value);
        auto Host = Entry ? (uint64_t*)UnicornMem::UcToHost(Entry) : nullptr;
        if (!Host) break;
        std::atomic_ref<uint64_t> Lock(*Host);
        uint64_t Old = 0;
        GuestClock::SpinUntil([&] { // until nobody else has it locked
            Old = Lock.load();
            return !Old || ((Old & 1) && Lock.compare_exchange_strong(Old, Old - 1));
        });
        if (!Old) continue; // free
        Found = (UnicornEmu::CallGuest((uint64_t)EnumHandleProcedure, { (uint64_t)HandleTable, Entry, Value, (uint64_t)EnumParameter }) & 0xFF) != 0;
        if (Found && Handle)
            if (auto HostHandle = UcPtr(Handle)) *HostHandle = (HANDLE)Value;
    }
    h_KeLeaveCriticalRegion();
    return Found;
}

void Kernel::RegisterExPushlock() {
    AddHandler("ExfUnblockPushLock", h_ExfUnblockPushLock);
    AddHandler("ExpUnblockPushLock", h_ExpUnblockPushLock);
    AddHandler("ExEnumHandleTable", h_ExEnumHandleTable);
}
