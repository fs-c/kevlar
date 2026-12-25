// Sections of programs (file mappings): memory that several processes and drivers share, files, images.
#include "engine/engine.h"
#include "engine/gaps.h"
#include "kernel/mm/shared_section.h"
#include "kernel/nt/nt_file.h"
#include "user/handlers.h"
#include "user/library.h"

using User::Object;
using User::Store;

static constexpr uint32_t kInvalidHandle = 0xC0000008, kTypeMismatch = 0xC0000024, kNotMapped = 0xC0000019;

static std::shared_ptr<SharedSections::Section> SectionOf(HANDLE Handle, uint32_t& Status) {
    auto Object = User::FindObject(Handle);
    Status = !Object ? kInvalidHandle : Object->Type != Object::Kind::Section ? kTypeMismatch : 0;
    return Status ? nullptr : Object->Section;
}

static HANDLE HandleTo(std::shared_ptr<SharedSections::Section> Section, bool Inherit) {
    return User::AddObject({ .Type = Object::Kind::Section, .Section = std::move(Section) }, Inherit);
}

static uint32_t Create(const SharedSections::Request& Request, bool Inherit, HANDLE& Out) {
    std::shared_ptr<SharedSections::Section> Section;
    if (Request.File && Request.File != INVALID_HANDLE_VALUE) {
        constexpr uint32_t kSecImage = 0x1000000;
        NTSTATUS Refused = GuestFile::CreateSection(Request.File, Request.Protection, Request.Attributes & kSecImage);
        if (Refused < 0) return (uint32_t)Refused;
    }
    auto Status = (uint32_t)SharedSections::Create(Request, Section);
    if (Section) Out = HandleTo(std::move(Section), Inherit);
    return Status;
}

static HANDLE CreateMapping(HANDLE File, const void* Security, uint32_t Protection, uint64_t Size, const std::wstring& Name) {
    HANDLE Handle = nullptr;
    constexpr uint32_t kProtections = 0xFF;
    auto Status = Create({ .Name = User::ObjectName(Name),
                             .File = File,
                             .Size = Size,
                             .Protection = Protection & kProtections,
                             .Attributes = Protection & ~kProtections },
        User::Inherits(Security), Handle);
    if ((int32_t)Status < 0) return User::Fail(Status == 0xC000011E ? 1006 : User::ErrorOf((NTSTATUS)Status), (HANDLE) nullptr);
    User::SetLastError(Status == (uint32_t)SharedSections::kNameExists ? 183 : 0);
    return Handle;
}

static HANDLE OpenMapping(int Inherit, const std::wstring& Name) {
    auto Section = SharedSections::Find(User::ObjectName(Name));
    return Section ? HandleTo(std::move(Section), Inherit) : User::Fail(2, (HANDLE) nullptr);
}

static uint64_t MapMapping(HANDLE Handle, uint32_t Access, uint64_t Offset, uint64_t Size, uint64_t Address) {
    uint32_t Status;
    auto Section = SectionOf(Handle, Status);
    if (!Section) return User::Fail(6, 0ULL);
    constexpr uint32_t kCopy = 1, kWrite = 2, kExecute = 0x20;
    uint32_t Protection = Access & kWrite ? PAGE_READWRITE : Access & kCopy ? PAGE_WRITECOPY : PAGE_READONLY;
    if (Access & kExecute) Protection <<= 4; // the same with PAGE_EXECUTE_
    Status = (uint32_t)SharedSections::Map(Section, Address, Offset, Size, Protection);
    return Status ? User::Fail(User::ErrorOf((NTSTATUS)Status), 0ULL) : Address;
}

// ---- system services ----

static uint32_t CreateSection(
    HANDLE* Out, uint32_t, OBJECT_ATTRIBUTES* Attributes, const uint64_t* Size, uint32_t Protection, uint32_t Allocation, HANDLE File) {
    HANDLE Handle = nullptr;
    auto Status = Create({ .Name = User::ObjectName(ReadObjectName(Attributes)),
                             .File = File,
                             .Size = Size ? *UcPtr(Size) : 0,
                             .Protection = Protection,
                             .Attributes = Allocation },
        Attributes && UcPtr(Attributes)->Attributes & 2, Handle);
    if (Handle) Store(Out, Handle);
    return Status;
}

// "\KnownDlls\X" is the image of a DLL of the DLL directory.
static uint32_t OpenSection(HANDLE* Out, uint32_t, OBJECT_ATTRIBUTES* Attributes) {
    static constexpr std::wstring_view kKnown = L"\\KnownDlls\\";
    auto Name = ReadObjectName(Attributes);
    HANDLE Handle = nullptr;
    if (Name.size() > kKnown.size() && _wcsnicmp(Name.c_str(), kKnown.data(), kKnown.size()) == 0) {
        auto Path = User::SystemFile(Narrow(std::wstring_view(Name).substr(kKnown.size())));
        auto Status = Path.empty() ? 0xC0000034u : Create({ .ImagePath = Widen(Path) }, false, Handle);
        if (Handle) Store(Out, Handle);
        return Status;
    }
    auto Section = SharedSections::Find(User::ObjectName(Name));
    if (!Section) return 0xC0000034;
    Store(Out, HandleTo(std::move(Section), Attributes && UcPtr(Attributes)->Attributes & 2));
    return 0;
}

static uint32_t MapView(HANDLE Handle, HANDLE Process, uint64_t* Address, const uint64_t* Offset, uint64_t* Size, uint32_t Protection) {
    uint32_t Status;
    auto Section = SectionOf(Handle, Status);
    if (!Section) return Status;
    uint64_t Pid = User::ProcessOf(Process, 8), At = *UcPtr(Address), Length = *UcPtr(Size), From = Offset ? *UcPtr(Offset) : 0;
    if (!Pid) return kInvalidHandle;
    {
        UnicornMem::InSpace Space(Pid);
        Status = (uint32_t)SharedSections::Map(Section, At, From, Length, Protection);
    }
    Logger::Log("{BLU}\tMap a view of section %ls%ls into process %llu -> 0x%x, 0x%llx, size 0x%llx{RESET}\n", Section->Name.c_str(),
        Section->File.c_str(), Pid, Status, At, Length);
    if (Status) return Status;
    *UcPtr(Address) = At;
    *UcPtr(Size) = Length;
    return Section->Image ? 0x40000003 : 0; // STATUS_IMAGE_NOT_AT_BASE
}

static uint32_t UnmapView(HANDLE Process, uint64_t Address) {
    uint64_t Pid = User::ProcessOf(Process, 8);
    if (!Pid) return kInvalidHandle;
    UnicornMem::InSpace Space(Pid);
    return SharedSections::Unmap(Address) ? 0 : kNotMapped;
}

void User::RegisterSections() {
    AddHandler("CreateFileMappingW", [](HANDLE File, void* Security, uint32_t Protection, uint32_t High, uint32_t Low, const wchar_t* Name) {
        return CreateMapping(File, Security, Protection, (uint64_t)High << 32 | Low, TextOf(Name));
    });
    AddHandler("CreateFileMappingA", [](HANDLE File, void* Security, uint32_t Protection, uint32_t High, uint32_t Low, const char* Name) {
        return CreateMapping(File, Security, Protection, (uint64_t)High << 32 | Low, TextOf(Name));
    });
    AddHandler("OpenFileMappingW", [](uint32_t, int Inherit, const wchar_t* Name) { return OpenMapping(Inherit, TextOf(Name)); });
    AddHandler("OpenFileMappingA", [](uint32_t, int Inherit, const char* Name) { return OpenMapping(Inherit, TextOf(Name)); });

    AddHandler("MapViewOfFile", [](HANDLE Handle, uint32_t Access, uint32_t High, uint32_t Low, uint64_t Size) {
        return MapMapping(Handle, Access, (uint64_t)High << 32 | Low, Size, 0);
    });
    AddHandler("MapViewOfFileEx", [](HANDLE Handle, uint32_t Access, uint32_t High, uint32_t Low, uint64_t Size, uint64_t Address) {
        return MapMapping(Handle, Access, (uint64_t)High << 32 | Low, Size, Address);
    });
    AddHandler("UnmapViewOfFile", [](uint64_t Address) { return SharedSections::Unmap(Address) ? 1 : Fail(487, 0); });
    AddHandler("FlushViewOfFile", [](uint64_t Address, uint64_t) { return SharedSections::Flush(Address) ? 1 : Fail(487, 0); });

    AddHandler("ntdll.dll!NtCreateSection", CreateSection);
    AddHandler("ntdll.dll!NtCreateSectionEx", CreateSection);
    AddHandler("ntdll.dll!NtOpenSection", OpenSection);
    AddHandler("ntdll.dll!NtMapViewOfSection",
        [](HANDLE Section, HANDLE Process, uint64_t* Address, uint64_t, uint64_t, const uint64_t* Offset, uint64_t* Size, uint32_t, uint32_t,
            uint32_t Protection) { return MapView(Section, Process, Address, Offset, Size, Protection); });
    AddHandler(
        "ntdll.dll!NtMapViewOfSectionEx", [](HANDLE Section, HANDLE Process, uint64_t* Address, const uint64_t* Offset, uint64_t* Size, uint32_t,
                                              uint32_t Protection) { return MapView(Section, Process, Address, Offset, Size, Protection); });
    AddHandler("ntdll.dll!NtUnmapViewOfSection", UnmapView);
    AddHandler("ntdll.dll!NtUnmapViewOfSectionEx", [](HANDLE Process, uint64_t Address, uint32_t) { return UnmapView(Process, Address); });
    AddHandler("ntdll.dll!NtFlushVirtualMemory", [](HANDLE Process, const uint64_t* Address, uint64_t*, void* Io) {
        uint64_t Pid = ProcessOf(Process, 8), At = *UcPtr(Address);
        if (!Pid) return kInvalidHandle;
        UnicornMem::InSpace Space(Pid);
        if (!SharedSections::Flush(At)) return 0xC0000088u; // STATUS_NOT_MAPPED_DATA
        WriteIoStatus(Io, 0, 0);
        return 0u;
    });
    AddHandler("ntdll.dll!NtQuerySection", [](HANDLE Handle, uint32_t Class, void* Out, uint64_t Room, uint64_t* Length) {
        uint32_t Status;
        auto Section = SectionOf(Handle, Status);
        if (!Section) return Status;
        if (Class) {
            Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("NtQuerySection class %u", Class), "returns STATUS_INVALID_INFO_CLASS");
            return 0xC0000003u;
        }
        uint32_t Attributes = Section->Image ? 0x1000000 : Section->File.empty() ? 0x8000000 : 0x800000;
        uint64_t Fields[] = { 0, Attributes, Section->FileSize };
        if (Room < sizeof(Fields)) return 0xC0000004u;
        memcpy(UcBuffer(Out, sizeof(Fields)), Fields, sizeof(Fields));
        Store(Length, (uint64_t)sizeof(Fields));
        return 0u;
    });
}
