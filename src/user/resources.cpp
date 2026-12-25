// Resources of modules: in the module itself, or in its language file ("en-US\<module>.mui").
#include "engine/memory.h"
#include "user/handlers.h"
#include "win32/pe_image.h"

#include <algorithm>
#include <fstream>
#include <iterator>
#include <optional>

using User::Store;

static constexpr uint64_t kStringTable = 6, kMessageTable = 11;
static constexpr NTSTATUS kNoResources = 0xC0000089, kNoType = 0xC000008A, kNoName = 0xC000008B, kNoMessage = 0xC0000109;

static uint32_t ErrorFor(NTSTATUS Status) { return Status == kNoType ? 1813 : Status == kNoName ? 1814 : 1812; }

// Language files are data: they are in memory once for each process and are not among its modules.
struct LanguageFile {
    uint64_t Base = 0, Size = 0;
};
static std::mutex LanguageLock;
static std::map<std::pair<uint64_t, const User::Library*>, LanguageFile> LanguageFiles; // by process and module

// The sections of an image at their addresses. Language files can be 32-bit images, which PEFile does not take.
static std::vector<char> ReadImage(const std::string& Path) {
    std::ifstream Stream(Path, std::ios::binary);
    std::vector<char> File((std::istreambuf_iterator<char>(Stream)), {});
    auto Read = [&]<typename T>(uint64_t At, T Value) {
        if (At + sizeof(T) <= File.size()) memcpy(&Value, File.data() + At, sizeof(T));
        return Value;
    };
    constexpr uint32_t kMaxSize = 0x4000000;
    uint64_t Header = Read(0x3C, 0u), Section = Header + 24 + Read(Header + 20, uint16_t(0));
    uint32_t Size = Read(Header + 0x50, 0u), Headers = Read(Header + 0x54, 0u);
    if (Read(Header, 0u) != 0x4550 || Size > kMaxSize) return {};
    std::vector<char> Image(Size);
    auto Copy = [&](uint64_t To, uint64_t From, uint64_t Bytes) {
        if (To < Size && From < File.size()) memcpy(Image.data() + To, File.data() + From, std::min({ Bytes, Size - To, File.size() - From }));
    };
    Copy(0, 0, Headers);
    for (int I = Read(Header + 6, uint16_t(0)); I > 0; I--, Section += 40)
        Copy(Read(Section + 12, 0u), Read(Section + 20, 0u), Read(Section + 16, 0u));
    return Image;
}

static LanguageFile LanguageFileOf(const User::Library& Module) {
    std::lock_guard Guard(LanguageLock);
    auto [It, New] = LanguageFiles.try_emplace({ User::Current()->Pid, &Module });
    if (!New) return It->second;
    auto Path = User::LanguageFile(Module);
    auto Image = Path.empty() ? std::vector<char>() : ReadImage(Path);
    if (uint64_t Base = Image.empty() ? 0 : User::AllocatePages(0, Image.size(), PAGE_READONLY)) {
        memcpy(UnicornMem::UcToHost(Base), Image.data(), Image.size());
        It->second = { Base, Image.size() };
    }
    return It->second;
}

// Handles of modules that are loaded as data have low bits set. 0 stands for the program.
static const User::Library* ModuleOf(uint64_t Base) { return Base ? User::ModuleAt(Base & ~3ULL) : User::Current()->Program; }

// The guest address of the data entry of a resource in one image. Name and Type are numbers or
// strings. The directory is the program's own data, so every read is checked.
static uint64_t FindIn(uint64_t Base, uint64_t Type, uint64_t Name, bool Wide, NTSTATUS& Status) {
    auto Header = Base + *UcPtr((uint32_t*)(Base + 0x3C));
    uint32_t Directories = *UcPtr((uint16_t*)(Header + 24)) == 0x10B ? 0x78 : 0x88; // in a 32-bit image, a 64-bit one
    uint32_t Rva = *UcPtr((uint32_t*)(Header + Directories + 8 * IMAGE_DIRECTORY_ENTRY_RESOURCE)), At = 0;
    Status = kNoResources;
    if (!Rva) return 0;
    uint64_t Root = Base + Rva, Wanted[3] = { Type, Name, 0 };
    for (int Level = 0; Level < 3; Level++) {
        int Named = *UcPtr((uint16_t*)(Root + At + 12)), Numbered = *UcPtr((uint16_t*)(Root + At + 14));
        std::optional<uint32_t> Next;
        for (int I = 0; I < Named + Numbered && !Next; I++) {
            auto Entry = UcBuffer((uint32_t*)(Root + At + 16 + I * 8), 8);
            uint32_t Id = Entry[0], Offset = Entry[1];
            if (Level == 2) {
                Next = Offset; // the first language
            } else if (Id & 0x80000000) {
                if (Wanted[Level] < 0x10000) continue;
                uint64_t Text = Root + (Id & 0x7FFFFFFF);
                uint16_t Length = *UcPtr((uint16_t*)Text);
                std::wstring Known(UcBuffer((wchar_t*)(Text + 2), 2 * Length), Length);
                auto Asked = Wide ? User::TextOf((wchar_t*)Wanted[Level]) : User::TextOf((char*)Wanted[Level]);
                if (_wcsicmp(Known.c_str(), Asked.c_str()) == 0) Next = Offset;
            } else if (Id == Wanted[Level]) {
                Next = Offset;
            }
        }
        Status = Level ? kNoName : kNoType;
        if (!Next) return 0;
        At = *Next & 0x7FFFFFFF;
    }
    Status = STATUS_SUCCESS;
    return Root + At;
}

// What the entries of a resource say: where its data is.
struct Resource {
    uint64_t Entry = 0, Data = 0;
    uint32_t Size = 0;
};
static Resource Describe(uint64_t Base, uint64_t Entry) {
    auto Host = UcBuffer((uint32_t*)Entry, 8);
    return { Entry, Base + Host[0], Host[1] };
}

static std::vector<Resource> FindAll(uint64_t Module, uint64_t Type, uint64_t Name, bool Wide, NTSTATUS& Status) {
    std::vector<Resource> Result;
    auto Library = ModuleOf(Module);
    Status = STATUS_INVALID_HANDLE;
    if (!Library) return Result;
    if (uint64_t Entry = FindIn(Library->Base, Type, Name, Wide, Status)) Result.push_back(Describe(Library->Base, Entry));
    NTSTATUS Other;
    if (auto File = LanguageFileOf(*Library); File.Base)
        if (uint64_t Entry = FindIn(File.Base, Type, Name, Wide, Other)) Result.push_back(Describe(File.Base, Entry));
    if (!Result.empty()) Status = STATUS_SUCCESS;
    return Result;
}

static uint64_t FindResource(uint64_t Module, uint64_t Type, uint64_t Name, bool Wide) {
    NTSTATUS Status;
    auto Found = FindAll(Module, Type, Name, Wide, Status);
    return Found.empty() ? User::Fail<uint64_t>(ErrorFor(Status), 0) : Found.front().Entry;
}

// The data that an entry of the module or its language file describes.
static Resource Load(uint64_t Module, uint64_t Entry) {
    auto Library = ModuleOf(Module);
    if (!Library || !Entry) return {};
    auto File = LanguageFileOf(*Library);
    return Describe(Entry - File.Base < File.Size ? File.Base : Library->Base, Entry);
}

// Strings come in blocks of 16, each with its length.
static uint64_t FindString(uint64_t Module, uint32_t Id, uint32_t& Length) {
    NTSTATUS Status;
    for (auto& Block : FindAll(Module, kStringTable, ((Id & 0xFFFF) >> 4) + 1, true, Status)) {
        uint64_t At = Block.Data;
        for (uint32_t I = 0; I < (Id & 15); I++) At += 2 + 2 * *UcPtr((uint16_t*)At);
        Length = *UcPtr((uint16_t*)At);
        if (Length) return At + 2;
    }
    return 0;
}

template <typename Char> static uint32_t LoadText(uint64_t Module, uint32_t Id, Char* Out, int32_t Room) {
    uint32_t Length = 0;
    uint64_t At = FindString(Module, Id, Length);
    if (!At) return User::Fail(1814, 0u);
    if (!Room) { // where the string is, instead of a copy
        Store(Out, At);
        return Length;
    }
    std::wstring Text(UcBuffer((wchar_t*)At, 2 * Length), Length);
    std::basic_string<Char> Result;
    if constexpr (sizeof(Char) == 1) Result = Narrow(std::wstring_view(Text));
    else Result = std::move(Text);
    Result.resize(std::min<size_t>(Result.size(), Room - 1));
    User::CopyText(Out, Result);
    return (uint32_t)Result.size();
}

// Messages come in blocks of consecutive ids.
static NTSTATUS FindMessage(uint64_t Module, uint32_t, uint32_t, uint32_t Id, uint64_t* Out) {
    NTSTATUS Status;
    auto Tables = FindAll(Module, kMessageTable, 1, true, Status);
    for (auto& Table : Tables) {
        uint32_t Blocks = *UcPtr((uint32_t*)Table.Data);
        for (uint32_t I = 0; I < Blocks; I++) {
            auto Block = UcBuffer((uint32_t*)(Table.Data + 4 + 12 * I), 12); // the first id, the last, where the entries are
            if (Id < Block[0] || Id > Block[1]) continue;
            uint64_t At = Table.Data + Block[2];
            for (uint32_t Skip = Id - Block[0]; Skip; Skip--) At += *UcPtr((uint16_t*)At);
            Store(Out, At);
            return STATUS_SUCCESS;
        }
    }
    return Tables.empty() ? Status : kNoMessage;
}

static NTSTATUS FindEntry(uint64_t Module, const uint64_t* Path, uint32_t Levels, uint64_t* Out) {
    auto Ids = UcBuffer(Path, Levels * 8ULL);
    if (Levels < 2 || Levels > 3) return STATUS_INVALID_PARAMETER;
    NTSTATUS Status;
    auto Found = FindAll(Module, Ids[0], Ids[1], true, Status);
    if (!Found.empty()) Store(Out, Found.front().Entry);
    return Status;
}

// Of winbrand.dll: a text with the names that differ between the editions of Windows filled in. The caller frees it.
static uint64_t FormatBranding(const wchar_t* Format) {
    static constexpr std::pair<std::wstring_view, std::wstring_view> kNames[] = {
        { L"%WINDOWS_COPYRIGHT%", L"\u00A9 Microsoft Corporation. All rights reserved." },
        { L"%WINDOWS_GENERIC%", L"Windows" },
        { L"%MICROSOFT_COMPANYNAME%", L"Microsoft" },
    };
    std::wstring Text(UcString(Format));
    for (auto [Name, Value] : kNames)
        for (size_t At; (At = Text.find(Name)) != std::wstring::npos;) Text.replace(At, Name.size(), Value);
    return User::CopyString(Text);
}

void User::RegisterResources() {
    AddHandler("BrandingFormatString", FormatBranding);
    AddHandler("FindResourceA", [](uint64_t Module, uint64_t Name, uint64_t Type) { return FindResource(Module, Type, Name, false); });
    AddHandler("FindResourceW", [](uint64_t Module, uint64_t Name, uint64_t Type) { return FindResource(Module, Type, Name, true); });
    AddHandler("FindResourceExA", [](uint64_t Module, uint64_t Type, uint64_t Name, uint16_t) { return FindResource(Module, Type, Name, false); });
    AddHandler("FindResourceExW", [](uint64_t Module, uint64_t Type, uint64_t Name, uint16_t) { return FindResource(Module, Type, Name, true); });
    AddHandler("LoadResource", [](uint64_t Module, uint64_t Entry) { return Load(Module, Entry).Data; });
    AddHandler("SizeofResource", [](uint64_t Module, uint64_t Entry) { return Load(Module, Entry).Size; });
    AddHandler("LockResource", [](uint64_t Data) { return Data; });
    AddHandler("LoadStringW", LoadText<wchar_t>);
    AddHandler("LoadStringA", LoadText<char>);
    AddHandler("RtlFindMessage", FindMessage);
    AddHandler("LdrFindResource_U", FindEntry);
    AddHandler("LdrFindResourceEx_U",
        [](uint32_t, uint64_t Module, const uint64_t* Path, uint32_t Levels, uint64_t* Out) { return FindEntry(Module, Path, Levels, Out); });
    AddHandler("LdrAccessResource", [](uint64_t Module, uint64_t Entry, uint64_t* Data, uint32_t* Size) {
        auto Found = Load(Module, Entry);
        Store(Data, Found.Data);
        Store(Size, Found.Size);
        return Found.Entry ? STATUS_SUCCESS : kNoResources;
    });
}
