#include "kernel/mm/process_memory.h"
#include "engine/engine.h"
#include "kernel/mm/shared_section.h"
#include "user/process.h"

#include <algorithm>

static constexpr NTSTATUS kConflictingAddresses = 0xC0000018, kNotAtBase = 0xC000009F, kNotAllocated = 0xC00000A0, kPartialCopy = 0x8000000D;

NTSTATUS ProcessMemory::Allocate(uint64_t& Address, uint64_t& Size, uint32_t Type) {
    if (!Size || Size > UnicornMem::kUserEnd || Address >= UnicornMem::kUserEnd || !(Type & (MEM_COMMIT | MEM_RESERVE)))
        return STATUS_INVALID_PARAMETER;
    uint64_t Base, Length;
    void* Host;
    if (Address && UnicornMem::FindAllocation(Address, Base, Host, Length)) {
        if (Type & MEM_RESERVE) return kConflictingAddresses;
        uint64_t End = PAGE_ALIGN_UP(Address + Size); // commits pages that are accessible already
        if (End > Base + Length) return kConflictingAddresses;
        Address &= ~0xFFFULL;
        Size = End - Address;
        return STATUS_SUCCESS;
    }
    if (User::Current()) {
        uint64_t Wanted = Address;
        Address = User::AllocatePages(Wanted, Size);
        if (!Address) {
            Address = Wanted;
            return Wanted ? kConflictingAddresses : STATUS_NO_MEMORY;
        }
        Size = PAGE_ALIGN_UP((Wanted ? Wanted - Address : 0) + Size);
        return STATUS_SUCCESS;
    }
    if (Size > 0x40000000) return STATUS_NO_MEMORY;
    Size = PAGE_ALIGN_UP((Address & 0xFFF) + Size);
    Address &= ~0xFFFULL;
    if (Address && !UnicornMem::IsFree(Address, Size)) return kConflictingAddresses;
    void* Memory = _aligned_malloc(Size, 0x1000);
    if (!Memory) return STATUS_NO_MEMORY;
    memset(Memory, 0, Size);
    if (Address) UnicornMem::TrackExisting(Address, Memory, Size, "UsermodeMapping");
    else Address = UnicornMem::AllocateUsermode(CurrentEngine(), Size, Memory);
    if (Address) return STATUS_SUCCESS;
    _aligned_free(Memory);
    return STATUS_NO_MEMORY;
}

NTSTATUS ProcessMemory::Free(uint64_t& Address, uint64_t& Size, uint32_t Type) {
    uint64_t Base, Length;
    void* Host;
    if (!UnicornMem::IsUserAddress(Address) || !UnicornMem::FindAllocation(Address, Base, Host, Length)) return kNotAllocated;
    if (Type & MEM_DECOMMIT) { // the pages stay accessible, but their contents are gone
        uint64_t Start = Address & ~0xFFFULL, End = Size ? PAGE_ALIGN_UP(Address + Size) : Base + Length;
        if (End < Start || End > Base + Length) return kNotAllocated;
        memset((uint8_t*)Host + (Start - Base), 0, End - Start);
        Address = Start;
        Size = End - Start;
        return STATUS_SUCCESS;
    }
    if ((Address & ~0xFFFULL) != Base) return kNotAtBase;
    if (User::Current()) {
        if (!User::ReleasePages(Base)) return kNotAllocated;
    } else {
        UnicornMem::FreeUsermode(CurrentEngine(), Base);
    }
    Address = Base;
    Size = Length;
    return STATUS_SUCCESS;
}

MEMORY_BASIC_INFORMATION ProcessMemory::Query(uint64_t Address) {
    MEMORY_BASIC_INFORMATION Info = {};
    uint64_t Page = Address & ~0xFFFULL, Base, Length;
    void* Host;
    Info.BaseAddress = (void*)Page;
    if (UnicornMem::FindAllocation(Address, Base, Host, Length)) {
        Info.AllocationBase = (void*)Base;
        Info.AllocationProtect = Info.Protect = PAGE_EXECUTE_READWRITE;
        Info.RegionSize = Base + Length - Page;
        Info.State = MEM_COMMIT;
        Info.Type = SharedSections::IsView(Base) ? MEM_MAPPED : MEM_PRIVATE;
        for (auto Module : User::Current() ? User::Modules() : std::vector<const User::Library*>())
            if (Module->Base == Base) Info.Type = MEM_IMAGE;
    } else {
        Info.RegionSize = UnicornMem::FreeAfter(Page) - Page;
        Info.State = MEM_FREE;
        Info.Protect = PAGE_NOACCESS;
    }
    return Info;
}

NTSTATUS ProcessMemory::Copy(uint64_t SourcePid, uint64_t Source, uint64_t TargetPid, uint64_t Target, uint64_t Size, uint64_t& Copied) {
    auto Uc = CurrentEngine();
    std::vector<uint8_t> Part(std::min<uint64_t>(Size, 0x100000));
    for (Copied = 0; Copied < Size;) {
        uint64_t Count = std::min<uint64_t>(Size - Copied, Part.size());
        {
            UnicornMem::InSpace Space(SourcePid);
            if (!UnicornMem::Read(Uc, Source + Copied, Part.data(), Count)) return kPartialCopy;
        }
        UnicornMem::InSpace Space(TargetPid);
        if (!UnicornMem::Write(Uc, Target + Copied, Part.data(), Count)) return kPartialCopy;
        Copied += Count;
    }
    return STATUS_SUCCESS;
}
