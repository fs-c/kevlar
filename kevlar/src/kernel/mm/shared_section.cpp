#include "kernel/mm/shared_section.h"

#include "engine/engine.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "env/virtual_fs.h"
#include "kernel/mm/process_memory.h"
#include "pe/pe_file.h"
#include "user/process.h"

#include <algorithm>
#include <map>
#include <mutex>
#include <sys/mman.h>

using SharedSections::Section;

namespace {

constexpr NTSTATUS kInvalidViewSize = 0xC000001F, kMappedAlignment = 0xC0000220, kEmptyFile = 0xC000011E, kConflictingAddresses = 0xC0000018;
constexpr uint32_t kSecImage = 0x1000000;
constexpr uint64_t kUnit = 0x10000, kMaxSize = 0x100000000;

struct View {
    std::shared_ptr<Section> Of;
    uint64_t Size = 0;
    bool Private = false; // a copy, for images and for copy-on-write
    bool Writable = false;
};

std::mutex Lock;
auto& Named = *new std::map<std::wstring, std::weak_ptr<Section>,
    decltype([](const std::wstring& A, const std::wstring& B) { return _wcsicmp(A.c_str(), B.c_str()) < 0; })>;
auto& Views = *new std::map<std::pair<uint64_t, uint64_t>, View>; // by process and address

uint64_t ViewSpace() { return User::Current() ? UnicornMem::Space() : UnicornMem::kSystemSpace; }

bool IsWritable(uint32_t Protection) { return Protection & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE); }

// Programs write into views without KEVLAR noticing, so the file gets the whole contents, if they differ.
void WriteBack(const Section& Section) {
    if (Section.File.empty() || Section.Image || !Section.Writable || !Section.FileSize) return;
    HANDLE File = nullptr;
    ULONG Information = 0;
    constexpr uint32_t kReadWrite = 0xC0000000, kSynchronousFile = 0x60;
    if (VirtualFs::Open({ .Path = L"\\??\\" + Section.File, .Access = kReadWrite, .Options = kSynchronousFile }, &File, &Information) < 0) return;
    std::vector<uint8_t> Before(Section.FileSize);
    DWORD Count = 0;
    int64_t Start = 0;
    bool Same = ReadFile(File, Before.data(), (DWORD)Before.size(), &Count, &Start) && Count == Before.size() &&
                !memcmp(Before.data(), Section.Host, Before.size());
    if (!Same) WriteFile(File, Section.Host, (DWORD)Section.FileSize, &Count, &Start);
    VirtualFs::Close(File);
    if (!Same) Logger::Log("{CYN}\tThe view of %ls changed the file{RESET}\n", Section.File.c_str());
}

NTSTATUS ReadContents(HANDLE File, const SharedSections::Request& Request, Section& Out, std::vector<uint8_t>& Contents) {
    int64_t Size = 0, Start = 0;
    if (!IsFileHandle(File) || !GetFileSizeEx(File, &Size)) return STATUS_INVALID_HANDLE;
    if (!Size && !Request.Size) return kEmptyFile;
    if ((uint64_t)Size > kMaxSize) return STATUS_NO_MEMORY;
    int64_t Position = 0;
    GetFilePosition(File, &Position);
    Contents.resize(Size);
    DWORD Count = 0;
    bool Ok = !Size || (ReadFile(File, Contents.data(), (DWORD)Size, &Count, &Start) && Count == Size);
    if (Ok && Request.Size > (uint64_t)Size && IsWritable(Request.Protection)) SetFileLength(File, (int64_t)Request.Size); // the file grows
    SetFilePosition(File, Position); // mapping a file does not move its position
    Out.File = VirtualFs::GetPath(File);
    return Ok ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
}

// Requires the lock.
std::shared_ptr<Section> FindNamed(const std::wstring& Name) {
    auto It = Name.empty() ? Named.end() : Named.find(Name);
    return It == Named.end() ? nullptr : It->second.lock();
}

// Image views and copy-on-write views are copies, as nobody else sees their changes.
NTSTATUS MapCopy(const Section& Section, uint64_t& Address, uint64_t Offset, uint64_t Size, uint32_t Protection) {
    uint64_t Base = User::Current() ? User::AllocatePages(Address, Size, Section.Image ? PAGE_EXECUTE_WRITECOPY : Protection)
                                    : (Address ? 0 : UnicornMem::AllocatePoolWithTag(UnicornThread::GetCurrentEngine(), Size, 'weiV'));
    auto Host = (uint8_t*)UnicornMem::UcToHost(Base);
    if (!Base || !Host) return Address ? kConflictingAddresses : STATUS_NO_MEMORY;
    memcpy(Host, Section.Host + Offset, Size);
    if (Section.Image) UnicornEmu::RelocateImage(Host, Size, Base);
    if (Section.Image && User::Current() && !Offset) ProcessMemory::ProtectImage(Base);
    Address = Base;
    return STATUS_SUCCESS;
}

void Remove(uint64_t Pid, uint64_t Address, const View& View) {
    if (View.Writable) WriteBack(*View.Of);
    if (View.Private && Pid == UnicornMem::kSystemSpace) UnicornMem::FreePool(UnicornThread::GetCurrentEngine(), Address);
    else if (View.Private) User::ReleasePages(Address);
    else if (Pid == UnicornMem::kSystemSpace) UnicornMem::UnmapAlias(UnicornThread::GetCurrentEngine(), Address, View.Size);
    else UnicornMem::Untrack(UnicornThread::GetCurrentEngine(), Address);
}

// Requires the lock. The view that has the address.
auto FindView(uint64_t Address) {
    auto It = Views.upper_bound({ ViewSpace(), Address });
    if (It == Views.begin()) return Views.end();
    --It;
    return It->first.first == ViewSpace() && Address - It->first.second < It->second.Size ? It : Views.end();
}

}

// Engines of other threads may still have the pages, so only their contents go away.
Section::~Section() {
    if (Host) madvise(Host, Size, MADV_DONTNEED);
}

NTSTATUS SharedSections::Create(const Request& Request, std::shared_ptr<Section>& Out) {
    {
        std::lock_guard Guard(Lock);
        Out = FindNamed(Request.Name);
        if (Out) return kNameExists;
    }
    auto New = std::make_shared<Section>();
    New->Name = Request.Name;
    New->Image = Request.Attributes & kSecImage;
    New->Writable = IsWritable(Request.Protection);
    std::vector<uint8_t> Contents;
    if (!Request.ImagePath.empty()) {
        std::unique_ptr<PEFile> Image(PEFile::Open(Narrow(std::wstring_view(Request.ImagePath)), "section"));
        if (!Image) return STATUS_OBJECT_NAME_NOT_FOUND;
        New->Image = true;
        Contents.assign(Image->Image(), Image->Image() + Image->GetVirtualSize());
    } else if (Request.File && Request.File != INVALID_HANDLE_VALUE) {
        NTSTATUS Status = ReadContents(Request.File, Request, *New, Contents);
        if (Status != STATUS_SUCCESS) return Status;
        if (New->Image) {
            auto Image = PEFile::Parse(Contents, "section");
            if (!Image) return STATUS_INVALID_IMAGE_FORMAT;
            Contents.assign(Image->Image(), Image->Image() + Image->GetVirtualSize());
        }
    }
    New->FileSize = Request.Size && !New->Image ? Request.Size : Contents.size();
    New->Size = PAGE_ALIGN_UP(New->FileSize);
    if (!New->Size || New->Size > kMaxSize) return New->Size ? STATUS_NO_MEMORY : STATUS_INVALID_PARAMETER;
    auto Host = mmap(nullptr, New->Size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (Host == MAP_FAILED) return STATUS_NO_MEMORY;
    New->Host = (uint8_t*)Host;
    memcpy(New->Host, Contents.data(), std::min<uint64_t>(Contents.size(), New->FileSize));

    std::lock_guard Guard(Lock);
    Out = FindNamed(Request.Name); // another thread can have been faster
    if (Out) return kNameExists;
    if (!Request.Name.empty()) Named[Request.Name] = New;
    Out = std::move(New);
    return STATUS_SUCCESS;
}

std::shared_ptr<Section> SharedSections::Find(const std::wstring& Name) {
    std::lock_guard Guard(Lock);
    return FindNamed(Name);
}

NTSTATUS SharedSections::Map(const std::shared_ptr<Section>& Section, uint64_t& Address, uint64_t Offset, uint64_t& Size, uint32_t Protection) {
    if (!ProcessMemory::IsProtection(Protection)) return STATUS_INVALID_PAGE_PROTECTION;
    if (Offset % kUnit || Address % kUnit) return kMappedAlignment;
    if (Offset >= Section->Size || Size > Section->Size - Offset) return kInvalidViewSize;
    uint64_t Total = Size && !Section->Image ? PAGE_ALIGN_UP(Size) : Section->Size - Offset;
    bool Copies = Section->Image || (Protection & (PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY));
    if (Copies) {
        NTSTATUS Status = MapCopy(*Section, Address, Offset, Total, Protection);
        if (Status != STATUS_SUCCESS) return Status;
    } else if (User::Current()) {
        uint64_t Base = User::MapPages(Address, Total, Section->Host + Offset, Protection);
        if (!Base) return Address ? kConflictingAddresses : STATUS_NO_MEMORY;
        Address = Base;
    } else {
        if (!UnicornMem::IsUserAddress(Address)) return kConflictingAddresses;
        Address = UnicornMem::Reserve(Total);
        if (!Address || !UnicornMem::MapAlias(UnicornThread::GetCurrentEngine(), Address, Section->Host + Offset, Total, "section view"))
            return STATUS_NO_MEMORY;
    }
    Size = Total;
    std::lock_guard Guard(Lock);
    Views[{ ViewSpace(), Address }] = { Section, Total, Copies, !Copies && IsWritable(Protection) };
    return STATUS_SUCCESS;
}

bool SharedSections::Unmap(uint64_t Address) {
    decltype(Views.extract(Views.begin())) Found;
    {
        std::lock_guard Guard(Lock);
        auto It = FindView(Address);
        if (It == Views.end()) return false;
        Found = Views.extract(It);
    }
    Remove(Found.key().first, Found.key().second, Found.mapped());
    return true;
}

bool SharedSections::Flush(uint64_t Address) {
    View Found;
    {
        std::lock_guard Guard(Lock);
        auto It = FindView(Address);
        if (It == Views.end()) return false;
        Found = It->second;
    }
    if (Found.Writable) WriteBack(*Found.Of);
    return true;
}

bool SharedSections::IsView(uint64_t Base) {
    std::lock_guard Guard(Lock);
    return Views.contains({ ViewSpace(), Base });
}

// The memory goes away with the process; only files are left to be written.
void SharedSections::ProcessEnded(uint64_t Pid) {
    std::vector<View> Mine;
    {
        std::lock_guard Guard(Lock);
        for (auto It = Views.lower_bound({ Pid, 0 }); It != Views.end() && It->first.first == Pid;) {
            Mine.push_back(std::move(It->second));
            It = Views.erase(It);
        }
    }
    for (auto& View : Mine)
        if (View.Writable) WriteBack(*View.Of);
}
