#include "kernel/handlers.h"
#include "engine/gaps.h"
#include "kernel/mm/mm_virtual.h"
#include "kernel/mm/mm_pool.h"
#include "kernel/mm/physical_memory.h"
#include "kernel/mm/process_memory.h"
#include "pe/pe_file.h"
#include <unordered_map>
#include <mutex>

#define MM_COPY_MEMORY_PHYSICAL 0x1
#define MM_COPY_MEMORY_VIRTUAL 0x2

// Valid means a read would not fault: the address is mapped in this engine or tracked, which
// any engine maps on first use.
static BOOLEAN h_MmIsAddressValid(PVOID VirtualAddress) {
    uint8_t Byte;
    auto Address = (uint64_t)VirtualAddress;
    if (Address < 0x10000) return false;
    return UnicornMem::IsTracked(Address) ? UnicornMem::Reach(Address, UnicornMem::Access::Read) != 0
                                          : UnicornMem::Read(CurrentEngine(), Address, &Byte, 1);
}

static bool MmReadGuest(uc_engine* Uc, uint64_t Addr, void* Dst, size_t Len) {
    return UnicornMem::Allowed(Addr, Len, UnicornMem::Access::Read) == Len && (!Len || UnicornMem::Read(Uc, Addr, Dst, Len));
}

static bool MmWriteGuest(uc_engine* Uc, uint64_t Addr, const void* Src, size_t Len) {
    return UnicornMem::Allowed(Addr, Len, UnicornMem::Access::Write) == Len && (!Len || UnicornMem::Write(Uc, Addr, Src, Len));
}

static NTSTATUS h_MmCopyMemory(
    PVOID TargetAddress, MmCopyAddress SourceAddress, SIZE_T NumberOfBytes, ULONG Flags, PSIZE_T NumberOfBytesTransferred) {
    auto Uc = CurrentEngine();
    auto HostBytesXfer = UcPtr(NumberOfBytesTransferred);
    if (HostBytesXfer) *HostBytesXfer = 0;
    if (!NumberOfBytes) return STATUS_SUCCESS;

    uint64_t Src = (uint64_t)(uintptr_t)SourceAddress.VirtualAddress;
    std::vector<uint8_t> Buf(NumberOfBytes);
    if (Flags & MM_COPY_MEMORY_PHYSICAL) {
        if (!PhysicalMemory::Read(Src, Buf.data(), NumberOfBytes, "MmCopyMemory")) {
            Logger::Log("{YEL}\tMmCopyMemory: physical 0x%llx (0x%zx bytes) is not RAM{RESET}\n", Src, NumberOfBytes);
            return STATUS_INVALID_ADDRESS;
        }
    } else if (!MmReadGuest(Uc, Src, Buf.data(), NumberOfBytes)) {
        Logger::Log("{YEL}\tMmCopyMemory: cannot read 0x%zx bytes at 0x%llx{RESET}\n", NumberOfBytes, Src);
        return STATUS_INVALID_ADDRESS;
    }
    if (!MmWriteGuest(Uc, (uint64_t)(uintptr_t)TargetAddress, Buf.data(), NumberOfBytes)) {
        Logger::Log(
            "{RED}\tMmCopyMemory write failed: %zu bytes to 0x%llx (flags=0x%x){RESET}\n", NumberOfBytes, (uint64_t)(uintptr_t)TargetAddress, Flags);
        return STATUS_ACCESS_VIOLATION;
    }
    if (HostBytesXfer) *HostBytesXfer = NumberOfBytes;
    Logger::Log("{BLU}\tMmCopyMemory: copied %zu bytes from %s 0x%llx to 0x%llx{RESET}\n", NumberOfBytes,
        Flags & MM_COPY_MEMORY_PHYSICAL ? "physical" : "virtual", Src, (uint64_t)(uintptr_t)TargetAddress);
    return STATUS_SUCCESS;
}

// The module that exports a function: of the kernel and the HAL, or one of them that the run lacks, which could have every
// name. Null if there is none.
static const char* ExporterOf(const std::string& Name) {
    const char* Missing = nullptr;
    for (auto File : { "ntoskrnl.exe", "hal.dll" }) {
        auto Module = PEFile::FindModule(File);
        if (Module && Module->GetExport(Name)) return File;
        if (!Module && !Missing) Missing = File;
    }
    return Missing;
}

static PVOID h_MmGetSystemRoutineAddress(PUNICODE_STRING SystemRoutineName) {
    auto Name = Narrow(ReadUnicodeString(SystemRoutineName));
    if (auto Data = Provider::FindData(Name)) {
        Logger::Log("{CYN}\tMmGetSystemRoutineAddress: %s -> data 0x%llx{RESET}\n", Name.c_str(), Data);
        return (PVOID)Data;
    }
    PVOID Function = Provider::FindFunction(Name);
    auto Module = ExporterOf(Name);
    if (!Module) {
        Logger::Log("{YEL}\tMmGetSystemRoutineAddress: %s does not exist{RESET}\n", Name.c_str());
        return nullptr;
    }
    if (!PEFile::FindModule(Module)) Gaps::Report(Gaps::Kind::Missing, Module, "whether it has " + Name + " is not known");
    uint64_t Address = UnicornEmu::AddressOf(Module, Name, Function);
    Logger::Log("{CYN}\tMmGetSystemRoutineAddress: %s -> 0x%llx%s{RESET}\n", Name.c_str(), Address, Function ? "" : " {YEL}(no handler)");
    return (PVOID)Address;
}

static NTSTATUS h_MmUnmapViewOfSection(void* Process, void* BaseAddress) {
    Gaps::Report(Gaps::Kind::Unimplemented, "MmUnmapViewOfSection", Gaps::Text("process=%p base=%p stays, returning success", Process, BaseAddress));
    return 0;
}

static NTSTATUS h_MmCopyVirtualMemory(void* SourceProcess, void* SourceAddress, void* TargetProcess, void* TargetAddress, uint64_t BufferSize,
    uint8_t PreviousMode, uint64_t* ReturnSize) {
    auto IdOf = [](void* Process) { return (uint64_t)UcPtr((_EPROCESS*)Process)->UniqueProcessId; };
    uint64_t From = IdOf(SourceProcess), To = IdOf(TargetProcess), Copied = 0;
    bool Kernel = !UnicornMem::IsUserAddress((uint64_t)SourceAddress) || !UnicornMem::IsUserAddress((uint64_t)TargetAddress);
    NTSTATUS Status = PreviousMode && Kernel ? STATUS_ACCESS_VIOLATION
                                             : ProcessMemory::Copy(From, (uint64_t)SourceAddress, To, (uint64_t)TargetAddress, BufferSize, Copied);
    if (auto Host = UcPtr(ReturnSize)) *Host = Copied;
    Logger::Log("{BLU}\tMmCopyVirtualMemory: process %llu %p -> process %llu %p, size=%llu -> %08x{RESET}\n", From, SourceAddress, To, TargetAddress,
        BufferSize, Status);
    return Status;
}

static PVOID h_MmGetVirtualForPhysical(uint64_t PhysicalAddress) {
    uint64_t Va = PhysicalMemory::ToVirtual(PhysicalAddress, "MmGetVirtualForPhysical");
    Logger::Log("{BLU}\tMmGetVirtualForPhysical: 0x%llx -> 0x%llx{RESET}\n", PhysicalAddress, Va);
    return (PVOID)Va;
}

static PVOID h_MmAllocateContiguousNodeMemory(uint64_t NumberOfBytes, uint64_t LowestPA, uint64_t HighestPA, uint64_t BoundaryPA) {
    return h_MmAllocateContiguousMemorySpecifyCache(NumberOfBytes, LowestPA, HighestPA, BoundaryPA, 1 /* MmCached */);
}

static void h_MmFreeContiguousMemory(PVOID BaseAddress) {
    // The physical pages stay with the memory, which is not used again.
    if (UnicornMem::IsTracked((uint64_t)BaseAddress)) UnicornMem::FreePool(CurrentEngine(), (uint64_t)BaseAddress);
}

static PVOID h_MmMapIoSpace(uint64_t PhysicalAddress, SIZE_T NumberOfBytes, ULONG Protect) {
    if (!NumberOfBytes) return nullptr;
    uint64_t View = PhysicalMemory::MapView(CurrentEngine(), PhysicalAddress, NumberOfBytes, "MmMapIoSpace");
    Logger::Log("{BLU}\tMmMapIoSpace: pa=0x%llx size=0x%zx protect=0x%x -> 0x%llx caller=%s{RESET}\n", PhysicalAddress, NumberOfBytes, Protect, View,
        DescribeCaller().c_str());
    return (PVOID)View;
}

static void h_MmUnmapIoSpace(PVOID BaseAddress, SIZE_T NumberOfBytes) {
    bool Unmapped = PhysicalMemory::UnmapView(CurrentEngine(), (uint64_t)BaseAddress);
    Logger::Log("{BLU}\tMmUnmapIoSpace: va=0x%llx size=0x%zx%s caller=%s{RESET}\n", (uint64_t)BaseAddress, NumberOfBytes,
        Unmapped ? "" : " (not mapped)", DescribeCaller().c_str());
}

static PVOID h_MmMapVideoDisplay(uint64_t PhysicalAddress, SIZE_T NumberOfBytes, uint32_t /*CacheType*/) {
    return (PVOID)PhysicalMemory::MapView(CurrentEngine(), PhysicalAddress, NumberOfBytes ? NumberOfBytes : 0x1000, "MmMapVideoDisplay");
}

static void h_MmUnmapVideoDisplay(PVOID BaseAddress, SIZE_T /*NumberOfBytes*/) { PhysicalMemory::UnmapView(CurrentEngine(), (uint64_t)BaseAddress); }

void Kernel::RegisterMmVirtual() {
    AddHandler("MmCopyMemory", h_MmCopyMemory);
    AddHandler("MmGetSystemRoutineAddress", h_MmGetSystemRoutineAddress);
    AddHandler("MmIsAddressValid", h_MmIsAddressValid);
    AddHandler("MmUnmapViewOfSection", h_MmUnmapViewOfSection);
    AddHandler("MmCopyVirtualMemory", h_MmCopyVirtualMemory);
    AddHandler("MmGetVirtualForPhysical", h_MmGetVirtualForPhysical);
    AddHandler("MmAllocateContiguousNodeMemory", h_MmAllocateContiguousNodeMemory);
    AddHandler("MmFreeContiguousMemory", h_MmFreeContiguousMemory);
    AddHandler("MmMapIoSpace", h_MmMapIoSpace);
    AddHandler("MmUnmapIoSpace", h_MmUnmapIoSpace);
    AddHandler("MmMapVideoDisplay", h_MmMapVideoDisplay);
    AddHandler("MmUnmapVideoDisplay", h_MmUnmapVideoDisplay);
}
