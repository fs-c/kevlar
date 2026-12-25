#include "engine/memory.h"
#include "kernel/nt/nt_memory.h"
#include "engine/gaps.h"
#include "kernel/mm/physical_memory.h"

#include <algorithm>
#include <map>
#include <set>

static std::mutex SectionLock;
static std::map<uint64_t, std::vector<uint8_t>> Sections;
static std::set<uint64_t> PhysicalMemorySections;
static uint64_t NextSectionHandle = 0xBEEF0001;
static std::set<uint64_t> MappedViews;

HANDLE SectionHandleManager::AllocateHandle(std::vector<uint8_t> Contents) {
    std::lock_guard Guard(SectionLock);
    uint64_t Handle = NextSectionHandle++;
    Sections[Handle] = std::move(Contents);
    return (HANDLE)Handle;
}
HANDLE SectionHandleManager::AllocatePhysicalMemoryHandle() {
    auto Handle = AllocateHandle();
    std::lock_guard Guard(SectionLock);
    PhysicalMemorySections.insert((uint64_t)Handle);
    return Handle;
}
bool SectionHandleManager::IsPhysicalMemory(HANDLE Handle) {
    std::lock_guard Guard(SectionLock);
    return PhysicalMemorySections.contains((uint64_t)Handle);
}
bool SectionHandleManager::IsSectionHandle(HANDLE Handle) {
    std::lock_guard Guard(SectionLock);
    return Sections.count((uint64_t)Handle) != 0;
}
std::vector<uint8_t> SectionHandleManager::GetContents(HANDLE Handle) {
    std::lock_guard Guard(SectionLock);
    auto It = Sections.find((uint64_t)Handle);
    return It == Sections.end() ? std::vector<uint8_t>() : It->second;
}
void SectionHandleManager::FreeHandle(HANDLE Handle) {
    std::lock_guard Guard(SectionLock);
    Sections.erase((uint64_t)Handle);
    PhysicalMemorySections.erase((uint64_t)Handle);
}

NTSTATUS h_ZwOpenSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes) {
    auto Name = ReadObjectName(ObjectAttributes);
    bool Found = _wcsicmp(Name.c_str(), L"\\Device\\PhysicalMemory") == 0;
    if (auto HostHandle = UcPtr(SectionHandle)) *HostHandle = Found ? SectionHandleManager::AllocatePhysicalMemoryHandle() : nullptr;
    NTSTATUS Status = Found ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND;
    Logger::Log("{CYN}\tZwOpenSection: %ls -> %08x{RESET}\n", Name.c_str(), Status);
    return Status;
}

static NTSTATUS ReadSectionContents(HANDLE FileHandle, bool AsImage, std::vector<uint8_t>& Contents) {
    int64_t Size = 0, Start = 0;
    if (!GetFileSizeEx(FileHandle, &Size)) return STATUS_INVALID_HANDLE;
    int64_t Position = 0;
    GetFilePosition(FileHandle, &Position);
    Contents.resize(Size);
    DWORD Read = 0;
    bool Ok = ReadFile(FileHandle, Contents.data(), (DWORD)Size, &Read, &Start) && Read == Size;
    SetFilePosition(FileHandle, Position); // mapping a file does not move its position
    if (!Ok) return STATUS_ACCESS_DENIED;
    if (AsImage) {
        auto Image = PEFile::Parse(Contents, "section");
        if (!Image) return STATUS_INVALID_IMAGE_FORMAT;
        Contents.assign(Image->Image(), Image->Image() + Image->GetVirtualSize());
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwCreateSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, PLARGE_INTEGER MaximumSize,
    ULONG SectionPageProtection, ULONG AllocationAttributes, HANDLE FileHandle) {
    constexpr ULONG kSecImage = 0x1000000;
    auto HostHandle = UcPtr(SectionHandle);
    auto HostSize = UcPtr(MaximumSize);
    if (!HostHandle) return STATUS_ACCESS_VIOLATION;
    std::vector<uint8_t> Contents;
    NTSTATUS Status = STATUS_SUCCESS;
    if (FileHandle) Status = ReadSectionContents(FileHandle, AllocationAttributes & kSecImage, Contents);
    else if (HostSize && HostSize->QuadPart > 0 && HostSize->QuadPart <= 0x40000000) Contents.resize(HostSize->QuadPart);
    size_t Size = Contents.size();
    *HostHandle = Status == STATUS_SUCCESS ? SectionHandleManager::AllocateHandle(std::move(Contents)) : nullptr;
    Logger::Log("{BLU}\tZwCreateSection: file=%p attributes=0x%x -> %08x section=%p size=0x%zx{RESET}\n", FileHandle, AllocationAttributes, Status,
        *HostHandle, Size);
    return Status;
}

NTSTATUS h_ZwMapViewOfSection(HANDLE SectionHandle, HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t ZeroBits, uint64_t CommitSize,
    PLARGE_INTEGER SectionOffset, uint64_t* ViewSize, uint32_t InheritDisposition, ULONG AllocationType, ULONG Win32Protect) {
    auto HostBaseAddress = UcPtr(BaseAddress);
    auto HostViewSize = UcPtr(ViewSize);
    auto HostOffset = UcPtr(SectionOffset);
    if (!SectionHandleManager::IsSectionHandle(SectionHandle)) {
        Logger::Log("{RED}\tZwMapViewOfSection: %p is not a section{RESET}\n", SectionHandle);
        return STATUS_INVALID_HANDLE;
    }

    uint64_t Offset = HostOffset ? HostOffset->QuadPart : 0;
    if (SectionHandleManager::IsPhysicalMemory(SectionHandle)) {
        // Views of physical memory start at a page; the offset and size say what was mapped.
        uint64_t Size = HostViewSize && *HostViewSize ? *HostViewSize : 0x1000;
        Size = PAGE_ALIGN_UP((Offset & 0xFFF) + Size);
        Offset &= ~0xFFFULL;
        uint64_t View = PhysicalMemory::MapView(CurrentEngine(), Offset, Size, "ZwMapViewOfSection(\\Device\\PhysicalMemory)");
        if (!View) return STATUS_INVALID_PARAMETER;
        {
            std::lock_guard Guard(SectionLock);
            MappedViews.insert(View);
        }
        if (HostBaseAddress) *HostBaseAddress = (PVOID)View;
        if (HostViewSize) *HostViewSize = Size;
        if (HostOffset) HostOffset->QuadPart = Offset;
        Logger::Log("{BLU}\tZwMapViewOfSection: physical memory 0x%llx size=0x%llx -> 0x%llx{RESET}\n", Offset, Size, View);
        return STATUS_SUCCESS;
    }

    auto Contents = SectionHandleManager::GetContents(SectionHandle);
    uint64_t Size = HostViewSize ? *HostViewSize : 0;
    if (!Contents.empty()) {
        if (Offset >= Contents.size()) return STATUS_INVALID_PARAMETER;
        if (!Size || Size > Contents.size() - Offset) Size = Contents.size() - Offset;
    } else {
        Size = std::clamp<uint64_t>(Size, 0x1000, 0x100000);
    }

    uint64_t View = UnicornMem::AllocatePoolWithTag(CurrentEngine(), Size, 'PmVw');
    auto HostView = UnicornMem::UcToHost(View);
    if (!HostView) return STATUS_NO_MEMORY;
    if (!Contents.empty()) memcpy(HostView, Contents.data() + Offset, Size);
    {
        std::lock_guard Guard(SectionLock);
        MappedViews.insert(View);
    }
    if (HostBaseAddress) *HostBaseAddress = (PVOID)View;
    if (HostViewSize) *HostViewSize = Size;
    Logger::Log("{BLU}\tZwMapViewOfSection: section=%p offset=0x%llx size=0x%llx -> 0x%llx{RESET}\n", SectionHandle, Offset, Size, View);
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwUnmapViewOfSection(HANDLE ProcessHandle, PVOID BaseAddress) {
    {
        std::lock_guard Guard(SectionLock);
        if (!MappedViews.erase((uint64_t)BaseAddress)) return STATUS_NOT_MAPPED_VIEW;
    }
    if (!PhysicalMemory::UnmapView(CurrentEngine(), (uint64_t)BaseAddress)) UnicornMem::FreePool(CurrentEngine(), (uint64_t)BaseAddress);
    Logger::Log("{BLU}\tZwUnmapViewOfSection: base=%p{RESET}\n", BaseAddress);
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwProtectVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize, ULONG NewProtect, PULONG OldProtect) {
    Logger::Log("{BLU}\tZwProtectVirtualMemory: handle=%p protect=%08x{RESET}\n", ProcessHandle, NewProtect);
    if (auto Host = UcPtr(OldProtect)) *Host = PAGE_READWRITE;
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwLockVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize, ULONG MapType) {
    Logger::Log("{BLU}\tZwLockVirtualMemory: handle=%p{RESET}\n", ProcessHandle);
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwUnlockVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize, ULONG MapType) {
    Logger::Log("{BLU}\tZwUnlockVirtualMemory: handle=%p{RESET}\n", ProcessHandle);
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwFlushInstructionCache(HANDLE ProcessHandle, void* BaseAddress, uint64_t Length) {
    Logger::Log("{BLU}\tZwFlushInstructionCache: handle=%p base=%p{RESET}\n", ProcessHandle, BaseAddress);
    return STATUS_SUCCESS;
}

// There is one address space. Memory allocated in any process is mapped in user space there.
NTSTATUS h_ZwAllocateVirtualMemory(
    HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t ZeroBits, uint64_t* RegionSize, ULONG AllocationType, ULONG Protect) {
    auto HostBase = UcPtr(BaseAddress);
    auto HostSize = UcPtr(RegionSize);
    if (!HostBase || !HostSize || !*HostSize || *HostSize > 0x40000000) return STATUS_INVALID_PARAMETER;
    if (*HostBase && UnicornMem::IsTracked((uint64_t)*HostBase)) return STATUS_SUCCESS; // commits a reserved region

    uint64_t Size = PAGE_ALIGN_UP(*HostSize);
    void* Memory = _aligned_malloc(Size, 0x1000);
    if (!Memory) return STATUS_NO_MEMORY;
    memset(Memory, 0, Size);
    uint64_t Address = UnicornMem::AllocateUsermode(CurrentEngine(), Size, Memory);
    if (!Address) {
        _aligned_free(Memory);
        return STATUS_NO_MEMORY;
    }
    if (*HostBase) Gaps::Report(Gaps::Kind::Ignored, "ZwAllocateVirtualMemory base address", Gaps::Text("requested %p", *HostBase));
    *HostBase = (PVOID)Address;
    *HostSize = Size;
    Logger::Log("{BLU}\tZwAllocateVirtualMemory: handle=%p size=0x%llx type=%08x protect=%08x -> 0x%llx{RESET}\n", ProcessHandle, Size,
        AllocationType, Protect, Address);
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwFreeVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize, ULONG FreeType) {
    auto HostBase = UcPtr(BaseAddress);
    Logger::Log("{BLU}\tZwFreeVirtualMemory: handle=%p base=%p type=%08x{RESET}\n", ProcessHandle, HostBase ? *HostBase : nullptr, FreeType);
    return STATUS_SUCCESS;
}

static NTSTATUS CopyGuestMemory(void* Target, void* Source, uint64_t Size, uint64_t* Copied) {
    constexpr NTSTATUS kPartialCopy = (NTSTATUS)0x8000000D;
    std::vector<uint8_t> Data(std::min<uint64_t>(Size, 0x10000000));
    auto Uc = CurrentEngine();
    bool Ok = Data.size() == Size && UnicornMem::Read(Uc, (uint64_t)Source, Data.data(), Size) &&
              UnicornMem::Write(Uc, (uint64_t)Target, Data.data(), Size);
    if (auto Host = UcPtr(Copied)) *Host = Ok ? Size : 0;
    return Ok ? STATUS_SUCCESS : kPartialCopy;
}

NTSTATUS h_ZwReadVirtualMemory(HANDLE ProcessHandle, void* BaseAddress, void* Buffer, uint64_t BufferSize, uint64_t* NumberOfBytesRead) {
    NTSTATUS Status = CopyGuestMemory(Buffer, BaseAddress, BufferSize, NumberOfBytesRead);
    Logger::Log("{BLU}\tZwReadVirtualMemory: handle=%p base=%p size=%llu -> %08x{RESET}\n", ProcessHandle, BaseAddress, BufferSize, Status);
    return Status;
}

NTSTATUS h_ZwWriteVirtualMemory(HANDLE ProcessHandle, void* BaseAddress, void* Buffer, uint64_t BufferSize, uint64_t* NumberOfBytesWritten) {
    NTSTATUS Status = CopyGuestMemory(BaseAddress, Buffer, BufferSize, NumberOfBytesWritten);
    Logger::Log("{BLU}\tZwWriteVirtualMemory: handle=%p base=%p size=%llu -> %08x{RESET}\n", ProcessHandle, BaseAddress, BufferSize, Status);
    return Status;
}

NTSTATUS h_ZwDuplicateObject(HANDLE SourceProcessHandle, HANDLE SourceHandle, HANDLE TargetProcessHandle, PHANDLE TargetHandle,
    ACCESS_MASK DesiredAccess, ULONG HandleAttributes, ULONG Options) {
    Gaps::Report(
        Gaps::Kind::Invented, "ZwDuplicateObject", Gaps::Text("src=%p dst=%p, returning a placeholder handle", SourceHandle, TargetProcessHandle));
    if (auto Host = UcPtr(TargetHandle)) *Host = (HANDLE)0x3000;
    return STATUS_SUCCESS;
}
