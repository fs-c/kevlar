#include "kernel/mm/process_memory.h"
#include "engine/engine.h"
#include "kernel/mm/shared_section.h"
#include "user/process.h"
#include "win32/pe_image.h"

#include <algorithm>
#include <bit>

static constexpr NTSTATUS kConflictingAddresses = 0xC0000018, kNotAtBase = 0xC000009F, kNotAllocated = 0xC00000A0, kPartialCopy = 0x8000000D,
                          kSectionProtection = 0xC000004E;
static constexpr uint32_t kWriteCopy = PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY, kWritable = kWriteCopy | PAGE_READWRITE | PAGE_EXECUTE_READWRITE,
                          kExecutable = 0xF0;

bool ProcessMemory::IsProtection(uint32_t Protection) {
    constexpr uint32_t kModifiers = PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE;
    uint32_t Modifiers = Protection & ~0xFFu;
    if (!std::has_single_bit(Protection & 0xFF) || Modifiers & ~kModifiers) return false;
    return !Modifiers || (std::has_single_bit(Modifiers) && !(Protection & PAGE_NOACCESS));
}

static bool IsImage(uint64_t Base) {
    for (auto Module : User::Current() ? User::Modules() : std::vector<const User::Library*>())
        if (Module->Base == Base) return true;
    return false;
}

NTSTATUS ProcessMemory::Allocate(uint64_t& Address, uint64_t& Size, uint32_t Type, uint32_t Protection) {
    if (!Size || Size > UnicornMem::kUserEnd || Address >= UnicornMem::kUserEnd || !(Type & (MEM_COMMIT | MEM_RESERVE)))
        return STATUS_INVALID_PARAMETER;
    if (!IsProtection(Protection) || Protection & kWriteCopy) return STATUS_INVALID_PAGE_PROTECTION;
    uint64_t Base, Length;
    void* Host;
    if (Address && UnicornMem::FindAllocation(Address, Base, Host, Length)) {
        if (Type & MEM_RESERVE) return kConflictingAddresses;
        uint64_t End = PAGE_ALIGN_UP(Address + Size);
        if (End > Base + Length) return kConflictingAddresses;
        Address &= ~0xFFFULL;
        Size = End - Address;
        if (!SharedSections::IsView(Base) && !IsImage(Base)) UnicornMem::Protect(Address, Size, Protection);
        return STATUS_SUCCESS;
    }
    if (Address && !(Type & MEM_RESERVE)) return kConflictingAddresses;
    bool Reserves = !(Type & MEM_COMMIT);
    if (User::Current()) {
        uint64_t Wanted = Address;
        Address = User::AllocatePages(Wanted, Size, Protection);
        if (!Address) {
            Address = Wanted;
            return Wanted ? kConflictingAddresses : STATUS_NO_MEMORY;
        }
        Size = PAGE_ALIGN_UP((Wanted ? Wanted - Address : 0) + Size);
        if (Reserves) UnicornMem::Protect(Address, Size, UnicornMem::kReserved);
        return STATUS_SUCCESS;
    }
    if (Size > 0x40000000) return STATUS_NO_MEMORY;
    Size = PAGE_ALIGN_UP((Address & 0xFFF) + Size);
    Address &= ~0xFFFULL;
    if (Address && !UnicornMem::IsFree(Address, Size)) return kConflictingAddresses;
    void* Memory = _aligned_malloc(Size, 0x1000);
    if (!Memory) return STATUS_NO_MEMORY;
    memset(Memory, 0, Size);
    if (Address) UnicornMem::TrackExisting(Address, Memory, Size, "UsermodeMapping", Protection);
    else Address = UnicornMem::AllocateUsermode(Size, Memory, Protection);
    if (!Address) {
        _aligned_free(Memory);
        return STATUS_NO_MEMORY;
    }
    if (Reserves) UnicornMem::Protect(Address, Size, UnicornMem::kReserved);
    return STATUS_SUCCESS;
}

NTSTATUS ProcessMemory::Free(uint64_t& Address, uint64_t& Size, uint32_t Type) {
    uint64_t Base, Length;
    void* Host;
    if (!UnicornMem::IsUserAddress(Address) || !UnicornMem::FindAllocation(Address, Base, Host, Length)) return kNotAllocated;
    if (Type & MEM_DECOMMIT) {
        uint64_t Start = Address & ~0xFFFULL, End = Size ? PAGE_ALIGN_UP(Address + Size) : Base + Length;
        if (End < Start || End > Base + Length) return kNotAllocated;
        UnicornMem::Protect(Start, End - Start, UnicornMem::kReserved);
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

NTSTATUS ProcessMemory::Protect(uint64_t& Address, uint64_t& Size, uint32_t Protection, uint32_t& Old) {
    if (!IsProtection(Protection)) return STATUS_INVALID_PAGE_PROTECTION;
    if (!Size || Address >= UnicornMem::kUserEnd || Size > UnicornMem::kUserEnd - Address) return STATUS_INVALID_PARAMETER;
    uint64_t Start = Address & ~0xFFFULL, End = PAGE_ALIGN_UP(Address + Size), Base, Length;
    void* Host;
    if (!UnicornMem::FindAllocation(Start, Base, Host, Length) || End > Base + Length) return kConflictingAddresses;
    UnicornMem::Pages Pages;
    for (uint64_t At = Start; At < End; At = Pages.Base + Pages.Size) {
        if (!UnicornMem::FindPages(At, Pages) || Pages.Protection == UnicornMem::kReserved) return STATUS_NOT_COMMITTED;
        if (At == Start) Old = Pages.Protection;
    }
    // A view allows no more than what it was mapped for, and only views and images have pages to copy.
    if (SharedSections::IsView(Base)) {
        for (uint32_t Right : { kWritable, kExecutable })
            if (Protection & Right && !(Pages.AllocationProtection & Right)) return kSectionProtection;
    } else if (Protection & kWriteCopy && !IsImage(Base)) {
        return STATUS_INVALID_PAGE_PROTECTION;
    }
    if (!UnicornMem::Protect(Start, End - Start, Protection)) return kConflictingAddresses;
    Address = Start;
    Size = End - Start;
    return STATUS_SUCCESS;
}

void ProcessMemory::ProtectImage(uint64_t Base) {
    uint64_t Start, Size;
    void* Found;
    if (!UnicornMem::FindAllocation(Base, Start, Found, Size) || Start != Base) return;
    auto Host = (const uint8_t*)Found;
    auto Headers = (const IMAGE_NT_HEADERS*)(Host + ((const IMAGE_DOS_HEADER*)Host)->e_lfanew); // checked by PEFile
    if (Headers->OptionalHeader.SectionAlignment < 0x1000) return;
    UnicornMem::Protect(Base, Size, PAGE_READONLY);
    auto Section = IMAGE_FIRST_SECTION(Headers);
    for (int I = 0; I < Headers->FileHeader.NumberOfSections; I++, Section++) {
        uint64_t Length = Section->Misc.VirtualSize ? Section->Misc.VirtualSize : Section->SizeOfRawData;
        if (!Length || Section->VirtualAddress >= Size || Section->VirtualAddress % 0x1000) continue;
        Length = std::min(Length, Size - Section->VirtualAddress);
        bool Runs = Section->Characteristics & IMAGE_SCN_MEM_EXECUTE;
        uint32_t Protection = Section->Characteristics & IMAGE_SCN_MEM_WRITE  ? (Runs ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE)
                              : Section->Characteristics & IMAGE_SCN_MEM_READ ? (Runs ? PAGE_EXECUTE_READ : PAGE_READONLY)
                                                                              : (Runs ? PAGE_EXECUTE : PAGE_NOACCESS);
        UnicornMem::Protect(Base + Section->VirtualAddress, Length, Protection);
    }
}

MEMORY_BASIC_INFORMATION ProcessMemory::Query(uint64_t Address) {
    MEMORY_BASIC_INFORMATION Info = {};
    uint64_t Page = Address & ~0xFFFULL;
    Info.BaseAddress = (void*)Page;
    if (UnicornMem::Pages Pages; UnicornMem::FindPages(Address, Pages)) {
        Info.AllocationBase = (void*)Pages.AllocationBase;
        Info.AllocationProtect = Pages.AllocationProtection;
        Info.Protect = Pages.Protection;
        Info.RegionSize = Pages.Size;
        Info.State = Pages.Protection == UnicornMem::kReserved ? MEM_RESERVE : MEM_COMMIT;
        Info.Type = SharedSections::IsView(Pages.AllocationBase) ? MEM_MAPPED : IsImage(Pages.AllocationBase) ? MEM_IMAGE : MEM_PRIVATE;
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
    // False if the first page is protected. A guard page fails the call that touches it, not the next one.
    auto Permitted = [](uint64_t Address, uint64_t& Count, UnicornMem::Access Type) {
        Count = UnicornMem::Allowed(Address, Count, Type);
        if (!Count) UnicornMem::TakeGuard(Address);
        return Count != 0;
    };
    for (Copied = 0; Copied < Size;) {
        uint64_t Count = std::min<uint64_t>(Size - Copied, Part.size());
        {
            UnicornMem::InSpace Space(SourcePid);
            if (!Permitted(Source + Copied, Count, UnicornMem::Access::Read)) return kPartialCopy;
            if (!UnicornMem::Read(Uc, Source + Copied, Part.data(), Count)) return kPartialCopy;
        }
        UnicornMem::InSpace Space(TargetPid);
        if (!Permitted(Target + Copied, Count, UnicornMem::Access::Write)) return kPartialCopy;
        if (!UnicornMem::Write(Uc, Target + Copied, Part.data(), Count)) return kPartialCopy;
        Copied += Count;
    }
    return STATUS_SUCCESS;
}
