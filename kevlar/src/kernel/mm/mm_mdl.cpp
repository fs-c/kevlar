#include "kernel/handlers.h"
#include "engine/gaps.h"
#include "kernel/mm/mm_mdl.h"
#include "kernel/mm/physical_memory.h"
#include "kernel/ps/ps_process.h"

#define ADDRESS_AND_SIZE_TO_SPAN_PAGES(_Va, _Size) ((ULONG)((((ULONG_PTR)(_Va) & (PAGE_SIZE - 1)) + (_Size) + (PAGE_SIZE - 1)) >> PAGE_SHIFT))

typedef ULONG_PTR PfnNumber, *PpfnNumber; // PFN_NUMBER

#define MDL_MAPPED_TO_SYSTEM_VA 0x0001
#define MDL_ALLOCATED_FIXED_SIZE 0x0008
#define MDL_PAGES_LOCKED 0x0002
#define MDL_SOURCE_IS_NONPAGED_POOL 0x0004
#define MDL_DESCRIBES_AWE 0x0400
#define MDL_ALLOCATED_MUST_SUCCEED 0x2000

#define PAGE_SHIFT 12
#define PAGE_SIZE 0x1000ULL

#define BYTE_OFFSET(Va) ((ULONG)((ULONG_PTR)(Va) & (PAGE_SIZE - 1)))

#define PAGE_ALIGN(Va) ((PVOID)((ULONG_PTR)(Va) & ~(PAGE_SIZE - 1)))

static constexpr uint32_t kMdlPagesTag = 'MdPg'; // of the pages from MmAllocatePagesForMdl

static std::unordered_map<uint64_t, uint64_t> UsermodeMappings;
static std::mutex UsermodeMappingLock;

void MmInitializeMdl(PMDL MemoryDescriptorList, PVOID BaseVa, SIZE_T Length) {
    MemoryDescriptorList->Next = (PMDL) nullptr;
    MemoryDescriptorList->Size = (USHORT)(sizeof(MDL) + (sizeof(PfnNumber) * ADDRESS_AND_SIZE_TO_SPAN_PAGES(BaseVa, Length)));
    MemoryDescriptorList->MdlFlags = 0;
    MemoryDescriptorList->StartVa = (PVOID)PAGE_ALIGN(BaseVa);
    MemoryDescriptorList->ByteOffset = BYTE_OFFSET(BaseVa);
    MemoryDescriptorList->ByteCount = (ULONG)Length;
}

static PMDL NTAPI h_IoAllocateMdl(IN PVOID VirtualAddress, IN ULONG Length, IN BOOLEAN SecondaryBuffer, IN BOOLEAN /*ChargeQuota*/, IN _IRP* Irp) {
    PMDL Mdl = nullptr;
    ULONG Flags = 0;
    ULONG Size;

    if (Length & 0x80000000) return nullptr;
    Size = ADDRESS_AND_SIZE_TO_SPAN_PAGES(VirtualAddress, Length);
    if (Size > 23) {
        Size *= sizeof(PfnNumber);
        Size += sizeof(MDL);
        if (Size > 0xFFFF) return nullptr;
    } else {
        Size = (23 * sizeof(PfnNumber)) + sizeof(MDL);
        Flags |= MDL_ALLOCATED_FIXED_SIZE;
    }

    if (!Mdl) {
        uint64_t UcMdl = UnicornMem::AllocatePoolWithTag(CurrentEngine(), Size, 'MdlT');
        if (!UcMdl) return nullptr;
        Mdl = (PMDL)UcMdl;
    }

    auto HostMdl = (PMDL)UnicornMem::UcToHost((uint64_t)Mdl);
    if (HostMdl) {
        MmInitializeMdl(HostMdl, VirtualAddress, Length);
        HostMdl->MdlFlags |= Flags;
    }

    if (Irp) {
        auto HostIrp = UcPtr(Irp);
        if (SecondaryBuffer) {
            auto MdlAddr = HostIrp->MdlAddress;
            auto HostP = UcPtr(MdlAddr);
            while (HostP->Next) {
                MdlAddr = HostP->Next;
                HostP = UcPtr(MdlAddr);
            }
            HostP->Next = Mdl;
        } else {
            HostIrp->MdlAddress = Mdl;
        }
    }

    return Mdl;
}

static void h_IoFreeMdl(PMDL Mdl) { UnicornMem::FreePool(CurrentEngine(), (uint64_t)Mdl); }

// The page frame numbers of the memory an MDL describes, which follow the MDL.
static void FillPfnArray(MDL* HostMdl) {
    auto Pfns = (PpfnNumber)(HostMdl + 1);
    ULONG Count = ADDRESS_AND_SIZE_TO_SPAN_PAGES(HostMdl->ByteOffset, HostMdl->ByteCount);
    for (ULONG I = 0; I < Count && sizeof(MDL) + (I + 1) * sizeof(PfnNumber) <= HostMdl->Size; I++)
        Pfns[I] = PhysicalMemory::FromVirtual((uint64_t)HostMdl->StartVa + I * PAGE_SIZE) >> PAGE_SHIFT;
}

// False if part of the memory is not there. User-mode memory is that of the current process, which
// the MDL keeps.
static bool LockPages(MDL* HostMdl) {
    for (uint64_t Page = (uint64_t)HostMdl->StartVa; Page < (uint64_t)HostMdl->StartVa + HostMdl->ByteOffset + HostMdl->ByteCount; Page += PAGE_SIZE)
        if (!PhysicalMemory::FromVirtual(Page)) return false;
    FillPfnArray(HostMdl);
    HostMdl->MdlFlags |= MDL_PAGES_LOCKED;
    if (UnicornMem::IsUserAddress((uint64_t)HostMdl->StartVa)) HostMdl->Process = (_EPROCESS*)GetProcessObject(UnicornMem::Space());
    return true;
}

static void h_MmProbeAndLockPages(PMDL Mdl, uint32_t /*AccessMode*/, uint32_t Operation) {
    auto HostMdl = UcPtr(Mdl);
    bool Writes = Operation != 0; // IoReadAccess
    uint64_t Start = (uint64_t)HostMdl->StartVa + HostMdl->ByteOffset;
    uint64_t Allowed = UnicornMem::Allowed(Start, HostMdl->ByteCount, Writes ? UnicornMem::Access::Write : UnicornMem::Access::Read);
    if (Allowed < HostMdl->ByteCount) throw GuestFault(Start + Allowed, Writes);
    if (!LockPages(HostMdl)) UnicornEmu::RaiseFromHandler((uint32_t)STATUS_ACCESS_VIOLATION);
}

static void h_MmUnmapLockedPages(PVOID BaseAddress, PMDL Mdl);

static void h_MmUnlockPages(PMDL Mdl) {
    auto HostMdl = UcPtr(Mdl);
    if (HostMdl->MdlFlags & MDL_MAPPED_TO_SYSTEM_VA) h_MmUnmapLockedPages(HostMdl->MappedSystemVa, Mdl);
    HostMdl->MdlFlags &= ~MDL_PAGES_LOCKED;
    HostMdl->Process = nullptr;
}

uint64_t CreateLockedMdl(uint64_t Va, uint32_t Length) {
    auto Mdl = h_IoAllocateMdl((PVOID)Va, Length, FALSE, FALSE, nullptr);
    if (Mdl && LockPages(UcPtr(Mdl))) return (uint64_t)Mdl;
    if (Mdl) h_IoFreeMdl(Mdl);
    return 0;
}

void ReleaseMdl(uint64_t Mdl) {
    h_MmUnlockPages((PMDL)Mdl);
    h_IoFreeMdl((PMDL)Mdl);
}

static void h_MmBuildMdlForNonPagedPool(PMDL Mdl) {
    auto HostMdl = UcPtr(Mdl);
    FillPfnArray(HostMdl);
    HostMdl->MappedSystemVa = (PVOID)((uint64_t)HostMdl->StartVa + HostMdl->ByteOffset);
    HostMdl->MdlFlags |= MDL_SOURCE_IS_NONPAGED_POOL;
}

// Kernel-mode mappings of kernel memory are its own addresses, which have the same physical pages
// and let Unicorn notice changes to code. Those of a program's memory are new addresses, as its own
// ones mean something else in other processes. User-mode mappings map the same host memory in user space.
static PVOID h_MmMapLockedPagesSpecifyCache(
    PMDL Mdl, uint32_t AccessMode, uint32_t /*CacheType*/, PVOID RequestedAddress, ULONG /*BugCheckOnFailure*/, uint32_t /*Priority*/) {
    auto HostMdl = UcPtr(Mdl);
    uint64_t KernelVa = (uint64_t)HostMdl->StartVa + HostMdl->ByteOffset;

    if (AccessMode == 1) {
        if (RequestedAddress) Gaps::Report(Gaps::Kind::Ignored, "addresses for mappings in user memory", Gaps::Text("%p", RequestedAddress));
        uint64_t Base, Size, Offset;
        void* HostBuf = nullptr;
        if (UnicornMem::FindAllocation((uint64_t)HostMdl->StartVa, Base, HostBuf, Size)) {
            Offset = (uint64_t)HostMdl->StartVa - Base;
            HostBuf = HostMdl->ByteOffset + (uint64_t)HostMdl->ByteCount <= Size - Offset ? (uint8_t*)HostBuf + Offset : nullptr;
        }
        if (!HostBuf) {
            Logger::Log("{RED}MmMapLockedPagesSpecifyCache: cannot resolve host ptr for StartVa=0x%llx{RESET}\n", (uint64_t)HostMdl->StartVa);
            return nullptr;
        }

        uint64_t UsermodeAddr = UnicornMem::AllocateUsermode(HostMdl->ByteOffset + HostMdl->ByteCount, HostBuf);
        if (!UsermodeAddr) {
            Logger::Log("{RED}MmMapLockedPagesSpecifyCache: usermode alloc failed{RESET}\n");
            return nullptr;
        }

        {
            std::lock_guard<std::mutex> Guard(UsermodeMappingLock);
            UsermodeMappings[(uint64_t)Mdl] = UsermodeAddr;
        }

        Logger::Log("{GRN}MmMapLockedPagesSpecifyCache: UserMode mapping kernel 0x%llx -> usermode 0x%llx (size=0x%x){RESET}\n", KernelVa,
            UsermodeAddr + HostMdl->ByteOffset, HostMdl->ByteCount);
        return (PVOID)(UsermodeAddr + HostMdl->ByteOffset);
    }

    if (HostMdl->MdlFlags & MDL_MAPPED_TO_SYSTEM_VA) return HostMdl->MappedSystemVa;
    if (UnicornMem::IsUserAddress(KernelVa)) {
        if (!(HostMdl->MdlFlags & MDL_PAGES_LOCKED)) FillPfnArray(HostMdl);
        std::vector<uint64_t> Pages(ADDRESS_AND_SIZE_TO_SPAN_PAGES(HostMdl->ByteOffset, HostMdl->ByteCount));
        auto Pfns = UcBuffer((PpfnNumber)(Mdl + 1), Pages.size() * sizeof(PfnNumber));
        for (size_t I = 0; I < Pages.size(); I++) Pages[I] = Pfns[I] << PAGE_SHIFT;
        uint64_t Base = PhysicalMemory::MapPages(CurrentEngine(), Pages, "MmMapLockedPagesSpecifyCache");
        if (!Base) return nullptr;
        KernelVa = Base + HostMdl->ByteOffset;
    }
    HostMdl->MappedSystemVa = (PVOID)KernelVa;
    HostMdl->MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA;
    return (PVOID)KernelVa;
}

// Whether the mapping of an MDL is at addresses that nothing else uses.
static bool HasOwnMapping(const MDL& Mdl) {
    uint64_t Mapped = (uint64_t)Mdl.MappedSystemVa;
    char Name[5] = {};
    memcpy(Name, &kMdlPagesTag, 4);
    return Mapped != (uint64_t)Mdl.StartVa + Mdl.ByteOffset || UnicornMem::GetName(Mapped) == Name;
}

static void ProtectRange(uint64_t Start, uint64_t Size, uint32_t Protection) {
    UnicornMem::Pages Pages;
    for (uint64_t At = Start & ~(PAGE_SIZE - 1); At < Start + Size; At = Pages.Base + Pages.Size) {
        if (!UnicornMem::FindPages(At, Pages)) Pages = { At, PAGE_SIZE, 0, 0, 0 }; // of a device
        else UnicornMem::Protect(At, std::min<uint64_t>(Pages.Size, PAGE_ALIGN_UP(Start + Size) - At), Protection);
    }
}

static NTSTATUS h_MmProtectMdlSystemAddress(PMDL Mdl, ULONG NewProtect) {
    constexpr uint32_t kNotWritable = PAGE_NOACCESS | PAGE_READONLY | PAGE_EXECUTE | PAGE_EXECUTE_READ;
    constexpr uint32_t kValid = kNotWritable | PAGE_READWRITE | PAGE_EXECUTE_READWRITE;
    auto HostMdl = UcPtr(Mdl);
    NTSTATUS Status = STATUS_SUCCESS;
    if (!(HostMdl->MdlFlags & MDL_MAPPED_TO_SYSTEM_VA)) Status = STATUS_NOT_MAPPED_VIEW;
    else if (!std::has_single_bit(NewProtect) || !(NewProtect & kValid)) Status = STATUS_INVALID_PAGE_PROTECTION;
    else if (HasOwnMapping(*HostMdl)) ProtectRange((uint64_t)HostMdl->MappedSystemVa, HostMdl->ByteCount, NewProtect);
    else if (NewProtect & kNotWritable)
        Gaps::Report(Gaps::Kind::Invented, "MmProtectMdlSystemAddress for mapped kernel memory",
            Gaps::Text("0x%llx stays writable, as the memory itself has this address too", (uint64_t)HostMdl->MappedSystemVa));
    Logger::Log("{BLU}\tMmProtectMdlSystemAddress: 0x%llx, size=0x%x protect=%08x -> %08x{RESET}\n", (uint64_t)HostMdl->MappedSystemVa,
        HostMdl->ByteCount, NewProtect, Status);
    return Status;
}

static void h_MmUnmapLockedPages(PVOID BaseAddress, PMDL Mdl) {
    uint64_t Addr = (uint64_t)BaseAddress;

    if (UnicornMem::IsUserAddress(Addr)) {
        UnicornMem::FreeUsermode(CurrentEngine(), Addr);

        {
            std::lock_guard<std::mutex> Guard(UsermodeMappingLock);
            UsermodeMappings.erase((uint64_t)Mdl);
        }

        Logger::Log("{GRN}MmUnmapLockedPages: unmapped usermode 0x%llx{RESET}\n", Addr);
    } else if (auto HostMdl = UcPtr(Mdl)) {
        if (HasOwnMapping(*HostMdl)) ProtectRange(Addr, HostMdl->ByteCount, PAGE_EXECUTE_READWRITE); // the next mapping starts anew
        if (PhysicalMemory::UnmapView(CurrentEngine(), Addr)) HostMdl->MappedSystemVa = nullptr;
        HostMdl->MdlFlags &= ~MDL_MAPPED_TO_SYSTEM_VA;
    }
}

static PVOID h_MmGetSystemAddressForMdlSafe(PMDL Mdl, ULONG Priority) {
    auto HostMdl = UcPtr(Mdl);
    if (HostMdl->MappedSystemVa) return HostMdl->MappedSystemVa;
    return h_MmMapLockedPagesSpecifyCache(Mdl, 0, 1, nullptr, 0, Priority);
}

static PMDL h_MmAllocatePagesForMdlEx(
    uint64_t LowAddress, uint64_t HighAddress, uint64_t SkipBytes, SIZE_T TotalBytes, uint32_t CacheType, ULONG Flags) {
    Logger::Log("{BLU}MmAllocatePagesForMdlEx: Low=0x%llx High=0x%llx Skip=0x%llx Size=0x%llx Cache=%u Flags=0x%x{RESET}\n", LowAddress, HighAddress,
        SkipBytes, TotalBytes, CacheType, Flags);

    if (TotalBytes == 0) return nullptr;

    uint64_t PagePoolAddr = UnicornMem::AllocatePoolWithTag(CurrentEngine(), TotalBytes, kMdlPagesTag);
    if (!PagePoolAddr) {
        Logger::Log("{RED}MmAllocatePagesForMdlEx: page allocation failed{RESET}\n");
        return nullptr;
    }

    ULONG PageCount = ADDRESS_AND_SIZE_TO_SPAN_PAGES((PVOID)PagePoolAddr, TotalBytes);
    ULONG MdlSize = sizeof(MDL) + (PageCount * sizeof(PfnNumber));

    uint64_t UcMdl = UnicornMem::AllocatePoolWithTag(CurrentEngine(), MdlSize, 'MdlA');
    if (!UcMdl) {
        UnicornMem::FreePool(CurrentEngine(), PagePoolAddr);
        Logger::Log("{RED}MmAllocatePagesForMdlEx: MDL allocation failed{RESET}\n");
        return nullptr;
    }

    auto HostMdl = (PMDL)UnicornMem::UcToHost(UcMdl);
    if (!HostMdl) {
        UnicornMem::FreePool(CurrentEngine(), PagePoolAddr);
        UnicornMem::FreePool(CurrentEngine(), UcMdl);
        return nullptr;
    }

    // The pages come from the requested physical range if they can, one after the other.
    PhysicalMemory::AssignContiguous(PagePoolAddr, TotalBytes, LowAddress, HighAddress, 0);
    MmInitializeMdl(HostMdl, (PVOID)PagePoolAddr, TotalBytes);
    HostMdl->Size = (USHORT)MdlSize;
    HostMdl->MdlFlags |= MDL_PAGES_LOCKED;
    FillPfnArray(HostMdl);

    Logger::Log("{GRN}MmAllocatePagesForMdlEx: MDL=0x%llx StartVa=0x%llx ByteCount=0x%x Pages=%u{RESET}\n", UcMdl, (uint64_t)HostMdl->StartVa,
        HostMdl->ByteCount, PageCount);

    return (PMDL)UcMdl;
}

static PMDL h_MmAllocatePagesForMdl(uint64_t LowAddress, uint64_t HighAddress, uint64_t SkipBytes, SIZE_T TotalBytes) {
    return h_MmAllocatePagesForMdlEx(LowAddress, HighAddress, SkipBytes, TotalBytes, 0, 0);
}

static void h_MmFreePagesFromMdl(PMDL Mdl) {
    auto HostMdl = UcPtr(Mdl);
    if (!HostMdl) return;

    uint64_t PageAddr = (uint64_t)HostMdl->StartVa;
    Logger::Log("{BLU}MmFreePagesFromMdl: MDL=0x%llx StartVa=0x%llx ByteCount=0x%x{RESET}\n", (uint64_t)Mdl, PageAddr, HostMdl->ByteCount);

    if (PageAddr) {
        UnicornMem::FreePool(CurrentEngine(), PageAddr);
    }

    HostMdl->MdlFlags &= ~MDL_PAGES_LOCKED;
    HostMdl->StartVa = nullptr;
    HostMdl->MappedSystemVa = nullptr;
    HostMdl->ByteCount = 0;
}

void Kernel::RegisterMmMdl() {
    AddHandler("IoAllocateMdl", h_IoAllocateMdl);
    AddHandler("IoFreeMdl", h_IoFreeMdl);
    AddHandler("MmProbeAndLockPages", h_MmProbeAndLockPages);
    AddHandler("MmProtectMdlSystemAddress", h_MmProtectMdlSystemAddress);
    AddHandler("MmUnlockPages", h_MmUnlockPages);
    AddHandler("MmBuildMdlForNonPagedPool", h_MmBuildMdlForNonPagedPool);
    AddHandler("MmMapLockedPagesSpecifyCache", h_MmMapLockedPagesSpecifyCache);
    AddHandler("MmUnmapLockedPages", h_MmUnmapLockedPages);
    AddHandler("MmGetSystemAddressForMdlSafe", h_MmGetSystemAddressForMdlSafe);
    AddHandler("MmAllocatePagesForMdl", h_MmAllocatePagesForMdl);
    AddHandler("MmAllocatePagesForMdlEx", h_MmAllocatePagesForMdlEx);
    AddHandler("MmFreePagesFromMdl", h_MmFreePagesFromMdl);
}
