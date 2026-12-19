#include "nt/common.h"
#include "engine/gaps.h"
#include "kernel/mm/mm_virtual.h"
#include "pe/pe_file.h"
#include <unordered_map>
#include <mutex>

#define MM_COPY_MEMORY_PHYSICAL             0x1
#define MM_COPY_MEMORY_VIRTUAL              0x2

BOOLEAN h_MmIsAddressValid(PVOID VirtualAddress) {
    if ((uintptr_t)VirtualAddress <= 0x10000)
        return false;
    return true;
}

static bool MmReadGuest(uc_engine* Uc, uint64_t Addr, void* Dst, size_t Len) {
    if (!Len) return true;
    if (Uc && uc_mem_read(Uc, Addr, Dst, Len) == UC_ERR_OK) return true;
    auto Host = UnicornMem::UcToHost(Addr);
    if (Host) { memcpy(Dst, Host, Len); return true; }
    return false;
}

static bool MmWriteGuest(uc_engine* Uc, uint64_t Addr, const void* Src, size_t Len) {
    if (!Len) return true;
    if (Uc && uc_mem_write(Uc, Addr, Src, Len) == UC_ERR_OK) return true;
    auto Host = UnicornMem::UcToHost(Addr);
    if (Host) { memcpy(Host, Src, Len); return true; }
    return false;
}

NTSTATUS h_MmCopyMemory(
    PVOID           TargetAddress,
    MM_COPY_ADDRESS SourceAddress,
    SIZE_T          NumberOfBytes,
    ULONG           Flags,
    PSIZE_T         NumberOfBytesTransferred
){
    auto Uc = CurrentEngine();
    auto HostBytesXfer = UcPtr(NumberOfBytesTransferred);
    if (HostBytesXfer) *HostBytesXfer = 0;

    uint64_t Src = (uint64_t)(uintptr_t)SourceAddress.VirtualAddress;
    if (Flags & MM_COPY_MEMORY_PHYSICAL) {
        uint64_t Candidate = Src * 0x1000ULL;
        if (UnicornMem::IsTracked(Candidate) || UnicornMem::UcToHost(Candidate))
            Src = Candidate;
    }

    if (!NumberOfBytes) return STATUS_SUCCESS;
    std::vector<uint8_t> Buf(NumberOfBytes);
    if (!MmReadGuest(Uc, Src, Buf.data(), NumberOfBytes)) {
        if (Flags & MM_COPY_MEMORY_PHYSICAL)
            Gaps::Report(Gaps::Kind::Unimplemented, "physical memory without a backing",
                Gaps::Text("MmCopyMemory of 0x%zx bytes at physical 0x%llx fails", NumberOfBytes, (uint64_t)SourceAddress.VirtualAddress));
        else
            Logger::Log("{RED}\tMmCopyMemory read failed: %zu bytes from 0x%llx (flags=0x%x){RESET}\n", NumberOfBytes, Src, Flags);
        return (NTSTATUS)0xC0000005;
    }
    if (!MmWriteGuest(Uc, (uint64_t)(uintptr_t)TargetAddress, Buf.data(), NumberOfBytes)) {
        Logger::Log("{RED}\tMmCopyMemory write failed: %zu bytes to 0x%llx (flags=0x%x){RESET}\n",
            NumberOfBytes, (uint64_t)(uintptr_t)TargetAddress, Flags);
        return (NTSTATUS)0xC0000005;
    }
    if (HostBytesXfer) *HostBytesXfer = NumberOfBytes;
    Logger::Log("{BLU}\tMmCopyMemory: copied %zu bytes from 0x%llx to 0x%llx flags=0x%x{RESET}\n",
        NumberOfBytes, Src, (uint64_t)(uintptr_t)TargetAddress, Flags);
    return STATUS_SUCCESS;
}

static uint64_t UnimplementedRoutine(uint64_t A1, uint64_t A2, uint64_t A3, uint64_t A4) {
    auto Name = UnicornEmu::CurrentHandler();
    Gaps::Report(Gaps::Kind::Unimplemented, Name ? Name : "routine from MmGetSystemRoutineAddress", Gaps::Text("a1=%llx a2=%llx a3=%llx a4=%llx, returning 0", A1, A2, A3, A4));
    return 0;
}

// Without the real kernel and HAL, every name could be one of their exports.
static bool MayExist(const std::string& Name) {
    for (auto File : { "ntoskrnl.exe", "hal.dll" }) {
        auto Module = PEFile::FindModule(File);
        if (!Module || Module->GetExport(Name)) return true;
    }
    return false;
}

PVOID h_MmGetSystemRoutineAddress(PUNICODE_STRING SystemRoutineName) {
    auto Name = Narrow(ReadUnicodeString(SystemRoutineName));
    if (auto Data = Provider::FindData(Name)) {
        Logger::Log("{CYN}\tMmGetSystemRoutineAddress: %s -> data 0x%llx{RESET}\n", Name.c_str(), Data);
        return (PVOID)Data;
    }
    PVOID Function = Provider::FindFunction(Name);
    if (!Function && !MayExist(Name)) {
        Logger::Log("{YEL}\tMmGetSystemRoutineAddress: %s does not exist{RESET}\n", Name.c_str());
        return nullptr;
    }
    uint64_t Address = UnicornEmu::AllocateSentinel(Name.c_str(), Function ? Function : (PVOID)UnimplementedRoutine);
    Logger::Log("{CYN}\tMmGetSystemRoutineAddress: %s -> 0x%llx%s{RESET}\n", Name.c_str(), Address, Function ? "" : " {YEL}(no handler)");
    return (PVOID)Address;
}

NTSTATUS h_MmUnmapViewOfSection(void* Process, void* BaseAddress) {
    Logger::Log("{BLU}\tMmUnmapViewOfSection: process=%p base=%p{RESET}\n", Process, BaseAddress);
    return 0;
}

NTSTATUS h_MmCopyVirtualMemory(
    void* SourceProcess, void* SourceAddress,
    void* TargetProcess, void* TargetAddress,
    uint64_t BufferSize, uint8_t PreviousMode,
    uint64_t* ReturnSize)
{
    Logger::Log("{BLU}\tMmCopyVirtualMemory: src=%p dst=%p size=%llu{RESET}\n",
        SourceAddress, TargetAddress, BufferSize);
    if (ReturnSize) {
        auto HostRet = UcPtr(ReturnSize);
        *HostRet = 0;
    }
    return 0xC0000005;
}

PVOID h_MmGetVirtualForPhysical(uint64_t PhysicalAddress) {
    Logger::Log("{BLU}\tMmGetVirtualForPhysical: PA=0x%llx{RESET}\n", PhysicalAddress);

    static std::unordered_map<uint64_t, uint64_t> PhysToVirtCache;
    static std::mutex CacheLock;

    uint64_t PagePA = PhysicalAddress & ~0xFFFULL;
    uint64_t PageOffset = PhysicalAddress & 0xFFF;

    {
        std::lock_guard<std::mutex> Guard(CacheLock);
        auto It = PhysToVirtCache.find(PagePA);
        if (It != PhysToVirtCache.end()) {
            uint64_t Result = It->second + PageOffset;
            Logger::Log("{GRN}\t-> cached VA 0x%llx{RESET}\n", Result);
            return (PVOID)Result;
        }
    }

    {
        std::shared_lock<std::shared_mutex> Guard(UnicornEmu::RegionsLock);
        for (auto& Region : UnicornEmu::MappedRegions) {
            if (!Region.HostPtr) continue;
            if (PhysicalAddress >= Region.UcBase && PhysicalAddress < Region.UcBase + Region.Size) {
                Logger::Log("{GRN}\t-> found in region '%s' -> VA 0x%llx{RESET}\n",
                    Region.Name.c_str(), PhysicalAddress);
                return (PVOID)PhysicalAddress;
            }
        }
    }

    for (auto& Mod : UnicornEmu::MappedSysMods) {
        if (PhysicalAddress >= Mod.UcBase && PhysicalAddress < Mod.UcBase + Mod.Size) {
            Logger::Log("{GRN}\t-> found in sysmod '%s' -> VA 0x%llx{RESET}\n",
                Mod.Name.c_str(), PhysicalAddress);
            return (PVOID)PhysicalAddress;
        }
    }

    uint64_t UcPage = UnicornMem::AllocatePoolWithTag(CurrentEngine(), 0x1000, 'PhMm');
    if (UcPage) {
        {
            std::lock_guard<std::mutex> Guard(CacheLock);
            PhysToVirtCache[PagePA] = UcPage;
        }
        uint64_t Result = UcPage + PageOffset;
        Logger::Log("{GRN}\t-> allocated pool page VA 0x%llx for PA 0x%llx{RESET}\n", Result, PhysicalAddress);
        return (PVOID)Result;
    }

    Logger::Log("{RED}\t-> failed to allocate backing page for PA 0x%llx{RESET}\n", PhysicalAddress);
    return nullptr;
}

PVOID h_MmAllocateContiguousNodeMemory(uint64_t NumberOfBytes, uint64_t LowestPA, uint64_t HighestPA, uint64_t BoundaryPA) {
    Logger::Log("{BLU}\tMmAllocateContiguousNodeMemory: size=0x%llx lowest=0x%llx highest=0x%llx boundary=0x%llx{RESET}\n",
        NumberOfBytes, LowestPA, HighestPA, BoundaryPA);
    uint64_t UcAddr = UnicornMem::AllocatePoolWithTag(CurrentEngine(), NumberOfBytes, 'CnMm');
    if (UcAddr) {
        Logger::Log("{GRN}\t-> allocated at VA 0x%llx{RESET}\n", UcAddr);
    } else {
        Logger::Log("{RED}\t-> allocation failed{RESET}\n");
    }
    return (PVOID)UcAddr;
}

void h_MmFreeContiguousMemory(PVOID BaseAddress) {
    Logger::Log("{BLU}\tMmFreeContiguousMemory: base=%p{RESET}\n", BaseAddress);
}

// Physical addresses are made up: h_MmGetPhysicalAddress() returns the virtual address
// divided by the page size. A mapping is a copy of the memory, written back when unmapped, so
// that drivers that patch read-only pages this way succeed.
struct IoMapping {
    uint8_t* Source;
    uint64_t SourceUc; // the guest address of Source
    uint64_t Size;
};
static std::mutex IoMappingLock;
static std::unordered_map<uint64_t, IoMapping> IoMappings;

PVOID h_MmMapIoSpace(uint64_t PhysicalAddress, SIZE_T NumberOfBytes, ULONG Protect) {
    if (!PhysicalAddress) return nullptr;
    uint64_t Size = NumberOfBytes ? NumberOfBytes : 0x1000;
    uint64_t View = UnicornMem::AllocatePool(CurrentEngine(), Size);
    uint64_t Source = PhysicalAddress * 0x1000, Base = 0, RegionSize = 0;
    void* Host = nullptr;
    if (UnicornMem::FindAllocation(Source, Base, Host, RegionSize) && Host) {
        IoMapping Mapping = { (uint8_t*)Host + (Source - Base), Source, std::min(Size, RegionSize - (Source - Base)) };
        if (auto HostView = UnicornMem::UcToHost(View)) memcpy(HostView, Mapping.Source, Mapping.Size);
        std::lock_guard Guard(IoMappingLock);
        IoMappings[View] = Mapping;
    } else {
        Gaps::Report(Gaps::Kind::Invented, "physical memory without a backing",
            Gaps::Text("MmMapIoSpace of 0x%llx bytes at physical 0x%llx maps zeroes", Size, PhysicalAddress));
    }
    Logger::Log("{BLU}\tMmMapIoSpace: pa=0x%llx size=0x%llx protect=0x%x -> 0x%llx caller=drv+0x%llx{RESET}\n",
        PhysicalAddress, Size, Protect, View, CallerRva());
    return (PVOID)View;
}

void h_MmUnmapIoSpace(PVOID BaseAddress, SIZE_T NumberOfBytes) {
    auto View = (uint64_t)BaseAddress;
    Logger::Log("{BLU}\tMmUnmapIoSpace: va=0x%llx size=0x%llx caller=drv+0x%llx{RESET}\n", View, NumberOfBytes, CallerRva());
    {
        std::lock_guard Guard(IoMappingLock);
        auto It = IoMappings.find(View);
        if (It != IoMappings.end()) {
            if (auto HostView = UnicornMem::UcToHost(View)) {
                memcpy(It->second.Source, HostView, It->second.Size);
                // Unicorn does not see writes by the host: code it translated from the source
                // must be translated again. Other engines can still run the old code.
                uc_ctl_remove_cache(CurrentEngine(), It->second.SourceUc, It->second.SourceUc + It->second.Size);
            }
            IoMappings.erase(It);
        }
    }
    if (UnicornMem::IsTracked(View)) UnicornMem::FreePool(CurrentEngine(), View);
}

PVOID h_MmMapVideoDisplay(uint64_t PhysicalAddress, SIZE_T NumberOfBytes, uint32_t CacheType) {
    return (PVOID)UnicornMem::AllocatePool(CurrentEngine(), NumberOfBytes ? NumberOfBytes : 0x1000);
}
void h_MmUnmapVideoDisplay(PVOID BaseAddress, SIZE_T NumberOfBytes) {}
