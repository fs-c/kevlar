#include "engine/memory.h"
#include "kernel/nt/nt_file.h"
#include "kernel/nt/nt_memory.h"
#include "engine/gaps.h"
#include "kernel/mm/physical_memory.h"
#include "kernel/mm/process_memory.h"
#include "kernel/mm/shared_section.h"
#include "kernel/ob/ob_object.h"
#include "kernel/ps/ps_process.h"
#include "user/handlers.h"

#include <algorithm>
#include <map>
#include <set>

static std::mutex SectionLock;
static std::map<uint64_t, std::vector<uint8_t>> Sections;
static std::set<uint64_t> PhysicalMemorySections;
static uint64_t NextSectionHandle = 0xBEEF0004;
static std::set<uint64_t> MappedViews;

HANDLE SectionHandleManager::AllocateHandle(std::vector<uint8_t> Contents) {
    std::lock_guard Guard(SectionLock);
    uint64_t Handle = NextSectionHandle;
    NextSectionHandle += 4;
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

// Sections with a name are for programs and other drivers too.
static HANDLE HandleTo(std::shared_ptr<SharedSections::Section> Section) {
    return User::AddKernelObject({ .Type = User::Object::Kind::Section, .Section = std::move(Section) });
}

static std::shared_ptr<SharedSections::Section> SharedSectionOf(HANDLE Handle) {
    auto Object = User::FindObject(Handle);
    return Object ? Object->Section : nullptr;
}

static NTSTATUS CreateShared(PHANDLE Out, const std::wstring& Name, uint64_t Size, ULONG Protection, ULONG Attributes, HANDLE File) {
    std::shared_ptr<SharedSections::Section> Section;
    NTSTATUS Status = SharedSections::Create(
        { .Name = User::ObjectName(Name), .File = File, .Size = Size, .Protection = Protection, .Attributes = Attributes }, Section);
    *Out = Section ? HandleTo(std::move(Section)) : nullptr;
    Logger::Log("{BLU}\tZwCreateSection: %ls, size=0x%llx file=%p -> %08x section=%p{RESET}\n", Name.c_str(), Size, File, Status, *Out);
    return Status;
}

// In the process of the handle, or at a kernel address if that runs no program.
static NTSTATUS MapShared(
    const std::shared_ptr<SharedSections::Section>& Section, HANDLE Process, uint64_t* Base, uint64_t Offset, uint64_t* ViewSize, ULONG Protection) {
    uint64_t Pid = ProcessIdFromHandle(Process), Address = Base ? *Base : 0, Size = ViewSize ? *ViewSize : 0;
    if (!Pid) return STATUS_INVALID_HANDLE;
    UnicornMem::InSpace Space(Pid);
    NTSTATUS Status = SharedSections::Map(Section, Address, Offset, Size, Protection);
    Logger::Log(
        "{BLU}\tZwMapViewOfSection: %ls into process %llu -> %08x, 0x%llx, size 0x%llx{RESET}\n", Section->Name.c_str(), Pid, Status, Address, Size);
    if (Status != STATUS_SUCCESS) return Status;
    if (Base) *Base = Address;
    if (ViewSize) *ViewSize = Size;
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwOpenSection(PHANDLE SectionHandle, ACCESS_MASK /*DesiredAccess*/, OBJECT_ATTRIBUTES* ObjectAttributes) {
    auto Name = ReadObjectName(ObjectAttributes);
    if (auto Section = SharedSections::Find(User::ObjectName(Name))) {
        HANDLE Handle = HandleTo(std::move(Section));
        if (auto HostHandle = UcPtr(SectionHandle)) *HostHandle = Handle;
        Logger::Log("{CYN}\tZwOpenSection: %ls, which is there already -> %p{RESET}\n", Name.c_str(), Handle);
        return STATUS_SUCCESS;
    }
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

static NTSTATUS h_ZwCreateSection(PHANDLE SectionHandle, ACCESS_MASK /*DesiredAccess*/, OBJECT_ATTRIBUTES* ObjectAttributes,
    PLARGE_INTEGER MaximumSize, ULONG SectionPageProtection, ULONG AllocationAttributes, HANDLE FileHandle) {
    constexpr ULONG kSecImage = 0x1000000;
    auto HostHandle = UcPtr(SectionHandle);
    auto HostSize = UcPtr(MaximumSize);
    if (!HostHandle) return STATUS_ACCESS_VIOLATION;
    if (NTSTATUS Refused = FileHandle ? GuestFile::CreateSection(FileHandle, SectionPageProtection, AllocationAttributes & kSecImage) : 0;
        Refused < 0)
        return Refused; // by a filter
    if (auto Name = ReadObjectName(ObjectAttributes); !Name.empty())
        return CreateShared(HostHandle, Name, HostSize ? HostSize->QuadPart : 0, SectionPageProtection, AllocationAttributes, FileHandle);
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

static NTSTATUS h_ZwMapViewOfSection(HANDLE SectionHandle, HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t /*ZeroBits*/, uint64_t /*CommitSize*/,
    PLARGE_INTEGER SectionOffset, uint64_t* ViewSize, uint32_t /*InheritDisposition*/, ULONG /*AllocationType*/, ULONG Win32Protect) {
    auto HostBaseAddress = UcPtr(BaseAddress);
    auto HostViewSize = UcPtr(ViewSize);
    auto HostOffset = UcPtr(SectionOffset);
    if (auto Section = SharedSectionOf(SectionHandle))
        return MapShared(Section, ProcessHandle, (uint64_t*)HostBaseAddress, HostOffset ? HostOffset->QuadPart : 0, HostViewSize, Win32Protect);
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

static NTSTATUS h_ZwUnmapViewOfSection(HANDLE ProcessHandle, PVOID BaseAddress) {
    if (uint64_t Pid = ProcessIdFromHandle(ProcessHandle)) {
        UnicornMem::InSpace Space(Pid);
        if (SharedSections::Unmap((uint64_t)BaseAddress)) {
            Logger::Log("{BLU}\tZwUnmapViewOfSection: process %llu, base=%p{RESET}\n", Pid, BaseAddress);
            return STATUS_SUCCESS;
        }
    }
    {
        std::lock_guard Guard(SectionLock);
        if (!MappedViews.erase((uint64_t)BaseAddress)) return STATUS_NOT_MAPPED_VIEW;
    }
    if (!PhysicalMemory::UnmapView(CurrentEngine(), (uint64_t)BaseAddress)) UnicornMem::FreePool(CurrentEngine(), (uint64_t)BaseAddress);
    Logger::Log("{BLU}\tZwUnmapViewOfSection: base=%p{RESET}\n", BaseAddress);
    return STATUS_SUCCESS;
}

static NTSTATUS h_ZwProtectVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize, ULONG NewProtect, PULONG OldProtect) {
    auto HostBase = UcPtr((uint64_t*)BaseAddress);
    auto HostSize = UcPtr(RegionSize);
    uint64_t Pid = ProcessIdFromHandle(ProcessHandle), Base = HostBase ? *HostBase : 0, Size = HostSize ? *HostSize : 0;
    if (!HostBase || !HostSize || !OldProtect) return STATUS_ACCESS_VIOLATION;
    auto HostOld = UcOutput(OldProtect, sizeof(*OldProtect));
    if (!Pid) return STATUS_INVALID_HANDLE;
    NTSTATUS Status;
    uint32_t Old = 0;
    {
        UnicornMem::InSpace Space(Pid);
        Status = ProcessMemory::Protect(Base, Size, NewProtect, Old);
    }
    if (Status == STATUS_SUCCESS) {
        *HostBase = Base;
        *HostSize = Size;
        *HostOld = Old;
    }
    Logger::Log("{BLU}\tZwProtectVirtualMemory: process %llu, base=0x%llx size=0x%llx protect=%08x, before %08x -> %08x{RESET}\n", Pid, Base, Size,
        NewProtect, Old, Status);
    return Status;
}

static NTSTATUS h_ZwLockVirtualMemory(HANDLE ProcessHandle, PVOID* /*BaseAddress*/, uint64_t* /*RegionSize*/, ULONG /*MapType*/) {
    Logger::Log("{BLU}\tZwLockVirtualMemory: handle=%p{RESET}\n", ProcessHandle);
    return STATUS_SUCCESS;
}

static NTSTATUS h_ZwUnlockVirtualMemory(HANDLE ProcessHandle, PVOID* /*BaseAddress*/, uint64_t* /*RegionSize*/, ULONG /*MapType*/) {
    Logger::Log("{BLU}\tZwUnlockVirtualMemory: handle=%p{RESET}\n", ProcessHandle);
    return STATUS_SUCCESS;
}

static NTSTATUS h_ZwFlushInstructionCache(HANDLE ProcessHandle, void* BaseAddress, uint64_t /*Length*/) {
    Logger::Log("{BLU}\tZwFlushInstructionCache: handle=%p base=%p{RESET}\n", ProcessHandle, BaseAddress);
    return STATUS_SUCCESS;
}

static NTSTATUS h_ZwAllocateVirtualMemory(
    HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t /*ZeroBits*/, uint64_t* RegionSize, ULONG AllocationType, ULONG Protect) {
    auto HostBase = UcPtr((uint64_t*)BaseAddress);
    auto HostSize = UcPtr(RegionSize);
    uint64_t Pid = ProcessIdFromHandle(ProcessHandle), Base = HostBase ? *HostBase : 0, Size = HostSize ? *HostSize : 0;
    if (!HostBase || !HostSize) return STATUS_ACCESS_VIOLATION;
    if (!Pid) return STATUS_INVALID_HANDLE;
    NTSTATUS Status;
    {
        UnicornMem::InSpace Space(Pid);
        Status = ProcessMemory::Allocate(Base, Size, AllocationType, Protect);
    }
    if (Status == STATUS_SUCCESS) {
        *HostBase = Base;
        *HostSize = Size;
    }
    Logger::Log("{BLU}\tZwAllocateVirtualMemory: process %llu, size=0x%llx type=%08x protect=%08x -> %08x, 0x%llx{RESET}\n", Pid, Size,
        AllocationType, Protect, Status, Base);
    return Status;
}

static NTSTATUS h_ZwFreeVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize, ULONG FreeType) {
    auto HostBase = UcPtr((uint64_t*)BaseAddress);
    auto HostSize = UcPtr(RegionSize);
    uint64_t Pid = ProcessIdFromHandle(ProcessHandle), Base = HostBase ? *HostBase : 0, Size = HostSize ? *HostSize : 0;
    if (!HostBase || !HostSize) return STATUS_ACCESS_VIOLATION;
    if (!Pid) return STATUS_INVALID_HANDLE;
    NTSTATUS Status;
    {
        UnicornMem::InSpace Space(Pid);
        Status = ProcessMemory::Free(Base, Size, FreeType);
    }
    if (Status == STATUS_SUCCESS) {
        *HostBase = Base;
        *HostSize = Size;
    }
    Logger::Log("{BLU}\tZwFreeVirtualMemory: process %llu, base=0x%llx type=%08x -> %08x{RESET}\n", Pid, Base, FreeType, Status);
    return Status;
}

static NTSTATUS h_ZwReadVirtualMemory(HANDLE ProcessHandle, void* BaseAddress, void* Buffer, uint64_t BufferSize, uint64_t* NumberOfBytesRead) {
    uint64_t Pid = ProcessIdFromHandle(ProcessHandle), Copied = 0;
    NTSTATUS Status =
        Pid ? ProcessMemory::Copy(Pid, (uint64_t)BaseAddress, UnicornMem::Space(), (uint64_t)Buffer, BufferSize, Copied) : STATUS_INVALID_HANDLE;
    if (auto Host = UcPtr(NumberOfBytesRead)) *Host = Copied;
    Logger::Log("{BLU}\tZwReadVirtualMemory: process %llu, base=%p size=%llu -> %08x{RESET}\n", Pid, BaseAddress, BufferSize, Status);
    return Status;
}

static NTSTATUS h_ZwWriteVirtualMemory(HANDLE ProcessHandle, void* BaseAddress, void* Buffer, uint64_t BufferSize, uint64_t* NumberOfBytesWritten) {
    uint64_t Pid = ProcessIdFromHandle(ProcessHandle), Copied = 0;
    NTSTATUS Status =
        Pid ? ProcessMemory::Copy(UnicornMem::Space(), (uint64_t)Buffer, Pid, (uint64_t)BaseAddress, BufferSize, Copied) : STATUS_INVALID_HANDLE;
    if (auto Host = UcPtr(NumberOfBytesWritten)) *Host = Copied;
    Logger::Log("{BLU}\tZwWriteVirtualMemory: process %llu, base=%p size=%llu -> %08x{RESET}\n", Pid, BaseAddress, BufferSize, Status);
    return Status;
}

static NTSTATUS h_ZwDuplicateObject(HANDLE SourceProcessHandle, HANDLE SourceHandle, HANDLE TargetProcessHandle, PHANDLE TargetHandle,
    ACCESS_MASK DesiredAccess, ULONG HandleAttributes, ULONG Options) {
    constexpr ULONG kInherit = 0x2, kKernelHandle = 0x200, kCloseSource = 1, kSameAccess = 2;
    uint64_t From = ProcessIdFromHandle(SourceProcessHandle), To = TargetProcessHandle ? ProcessIdFromHandle(TargetProcessHandle) : 0;
    if (!From || (TargetProcessHandle && !To)) return STATUS_INVALID_HANDLE;
    HANDLE New = nullptr;
    uint64_t ForDriver = 0;
    {
        UnicornMem::InSpace Space(From);
        uint64_t Object = To ? ObjectFromHandle(SourceHandle) : 0;
        if (To && User::Find(To) && !(HandleAttributes & kKernelHandle) && User::AccessOf(SourceHandle))
            New = User::Duplicate(
                SourceHandle, To, Options & kSameAccess ? std::nullopt : std::optional<uint32_t>(DesiredAccess), (HandleAttributes & kInherit) != 0);
        else if (Object) New = AddDriverHandle(ForDriver = Object);
        else if (To && !User::AccessOf(SourceHandle)) return STATUS_INVALID_HANDLE;
        if (Options & kCloseSource && !User::CloseObject(SourceHandle)) CloseObjectHandle(SourceHandle);
    }
    if (ForDriver) AskCallbacks(ForDriver, Options & kSameAccess ? User::kAllAccess : DesiredAccess, HandleAttributes & kKernelHandle, From, To);
    Logger::Log("{CYN}\tZwDuplicateObject: %p of process %llu -> %p in process %llu{RESET}\n", SourceHandle, From, New, To);
    if (To && !New) {
        Gaps::Report(Gaps::Kind::Missing, "ZwDuplicateObject", Gaps::Text("handle %p is to an object that drivers cannot have here", SourceHandle));
        return STATUS_NOT_SUPPORTED;
    }
    if (auto Host = UcPtr(TargetHandle)) *Host = New;
    return STATUS_SUCCESS;
}

void Kernel::RegisterNtMemory() {
    AddHandler("ZwOpenSection", h_ZwOpenSection);
    AddHandler("ZwProtectVirtualMemory", h_ZwProtectVirtualMemory);
    AddHandler("ZwLockVirtualMemory", h_ZwLockVirtualMemory);
    AddHandler("ZwUnlockVirtualMemory", h_ZwUnlockVirtualMemory);
    AddHandler("ZwFlushInstructionCache", h_ZwFlushInstructionCache);
    AddHandler("ZwAllocateVirtualMemory", h_ZwAllocateVirtualMemory);
    AddHandler("ZwFreeVirtualMemory", h_ZwFreeVirtualMemory);
    AddHandler("ZwReadVirtualMemory", h_ZwReadVirtualMemory);
    AddHandler("ZwWriteVirtualMemory", h_ZwWriteVirtualMemory);
    AddHandler("ZwDuplicateObject", h_ZwDuplicateObject);
    AddHandler("ZwMapViewOfSection", h_ZwMapViewOfSection);
    AddHandler("NtMapViewOfSection", h_ZwMapViewOfSection);
    AddHandler("ZwUnmapViewOfSection", h_ZwUnmapViewOfSection);
    AddHandler("NtUnmapViewOfSection", h_ZwUnmapViewOfSection);
    AddHandler("ZwCreateSection", h_ZwCreateSection);
    AddHandler("NtCreateSection", h_ZwCreateSection);
    AddHandler("NtProtectVirtualMemory", h_ZwProtectVirtualMemory);
    AddHandler("NtAllocateVirtualMemory", h_ZwAllocateVirtualMemory);
    AddHandler("NtFreeVirtualMemory", h_ZwFreeVirtualMemory);
    AddHandler("NtReadVirtualMemory", h_ZwReadVirtualMemory);
    AddHandler("NtWriteVirtualMemory", h_ZwWriteVirtualMemory);
    AddHandler("NtDuplicateObject", h_ZwDuplicateObject);
}
