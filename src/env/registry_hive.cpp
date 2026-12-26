#include "env/registry_hive.h"

#include <algorithm>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

// The file starts with a header of 4 KB. Everything after it is in cells: a size, which is negative for cells in use, and
// the data, which starts with two letters that say what it is.
static constexpr size_t kHeaderSize = 0x1000;
static constexpr uint32_t kNone = 0xFFFFFFFF;

template <typename T> T RegistryHive::Cell::At(size_t Offset) const {
    T Value{};
    if (Offset + sizeof(T) <= Size) memcpy(&Value, Bytes + Offset, sizeof(T));
    return Value;
}

bool RegistryHive::Cell::Is(const char* Signature) const { return Size >= 2 && !memcmp(Bytes, Signature, 2); }

std::wstring RegistryHive::Cell::Text(size_t Offset, size_t Length, bool OneByteEach) const {
    std::wstring Out;
    if (Offset > Size) return Out;
    Length = std::min(Length, Size - Offset);
    for (size_t I = 0; I < Length; I += OneByteEach ? 1 : 2)
        Out += OneByteEach ? (wchar_t)At<uint8_t>(Offset + I) : (wchar_t)At<uint16_t>(Offset + I);
    return Out;
}

std::unique_ptr<RegistryHive> RegistryHive::Open(const std::string& HostPath, std::string& Error) {
    int File = open(HostPath.c_str(), O_RDONLY | O_CLOEXEC);
    struct stat Info{};
    void* Bytes = MAP_FAILED;
    if (File >= 0 && fstat(File, &Info) == 0 && Info.st_size > (off_t)kHeaderSize)
        Bytes = mmap(nullptr, (size_t)Info.st_size, PROT_READ, MAP_PRIVATE, File, 0);
    if (File >= 0) close(File);
    if (Bytes == MAP_FAILED) {
        Error = "cannot be read";
        return nullptr;
    }
    auto Hive = std::unique_ptr<RegistryHive>(new RegistryHive((const uint8_t*)Bytes, (size_t)Info.st_size));
    if (memcmp(Bytes, "regf", 4) != 0 || !Hive->Find({})) {
        Error = "is not a registry file";
        return nullptr;
    }
    return Hive;
}

RegistryHive::~RegistryHive() { munmap((void*)File_, Size_); }

bool RegistryHive::IsComplete() const {
    Cell Header{ File_, kHeaderSize };
    return Header.At<uint32_t>(4) == Header.At<uint32_t>(8); // counted up before and after a change
}

RegistryHive::Cell RegistryHive::CellAt(uint32_t Offset) const {
    size_t Start = kHeaderSize + (size_t)Offset;
    if (Offset == kNone || Start + 4 > Size_) return {};
    int32_t Size;
    memcpy(&Size, File_ + Start, 4);
    size_t Length = Size < 0 ? (size_t)-(int64_t)Size : 0;
    if (Length < 4 || Start + Length > Size_) return {};
    return { File_ + Start + 4, Length - 4 };
}

template <typename F> bool RegistryHive::ForSubkeys(uint32_t List, const F& Do, int Depth) const {
    auto Cell = CellAt(List);
    bool WithHints = Cell.Is("lf") || Cell.Is("lh"), OfLists = Cell.Is("ri");
    if (Depth > 2 || (!WithHints && !OfLists && !Cell.Is("li"))) return false;
    for (size_t I = 0; I < Cell.At<uint16_t>(2); I++) {
        size_t At = 4 + I * (WithHints ? 8 : 4);
        auto Entry = Cell.At<uint32_t>(At);
        if (OfLists ? ForSubkeys(Entry, Do, Depth + 1) : Do(Entry, Cell.Is("lh") ? Cell.At<uint32_t>(At + 4) : 0)) return true;
    }
    return false;
}

template <typename F> void RegistryHive::ForValues(Key Of, const F& Do) const {
    auto Key = CellAt(Of);
    auto List = CellAt(Key.At<uint32_t>(0x28));
    for (size_t I = 0; I < std::min<size_t>(Key.At<uint32_t>(0x24), List.Size / 4); I++)
        if (auto Value = CellAt(List.At<uint32_t>(I * 4)); Value.Is("vk") && Do(Value)) return;
}

std::wstring RegistryHive::NameOf(Key Of) const {
    constexpr uint16_t kOneByteEach = 0x20;
    auto Key = CellAt(Of);
    return Key.Is("nk") ? Key.Text(0x4C, Key.At<uint16_t>(0x48), Key.At<uint16_t>(2) & kOneByteEach) : L"";
}

// As the lists have it, so that not every name has to be read. 0 for names that would need Windows' tables.
static uint32_t HashOf(const std::wstring& Name) {
    uint32_t Hash = 0;
    for (wchar_t C : Name) {
        if (C > 0x7F) return 0;
        Hash = Hash * 37 + (uint32_t)toupper(C);
    }
    return Hash;
}

RegistryHive::Key RegistryHive::Find(const std::vector<std::wstring>& Path) const {
    uint32_t Key = Cell{ File_, kHeaderSize }.At<uint32_t>(0x24);
    if (!CellAt(Key).Is("nk")) return 0;
    for (auto& Name : Path) {
        uint32_t Next = 0, Wanted = HashOf(Name);
        ForSubkeys(CellAt(Key).At<uint32_t>(0x1C), [&](uint32_t Subkey, uint32_t Hash) {
            if (Hash && Wanted && Hash != Wanted) return false;
            if (_wcsicmp(NameOf(Subkey).c_str(), Name.c_str()) == 0) Next = Subkey;
            return Next != 0;
        });
        if (!Next) return 0;
        Key = Next;
    }
    return Key;
}

std::vector<std::wstring> RegistryHive::ListKeys(Key Of) const {
    std::vector<std::wstring> Names;
    ForSubkeys(CellAt(Of).At<uint32_t>(0x1C), [&](uint32_t Subkey, uint32_t) {
        if (auto Name = NameOf(Subkey); !Name.empty()) Names.push_back(Name);
        return false;
    });
    return Names;
}

static constexpr uint16_t kOneByteEachInValues = 1;

std::vector<std::wstring> RegistryHive::ListValues(Key Of) const {
    std::vector<std::wstring> Names;
    ForValues(Of, [&](const Cell& Value) {
        Names.push_back(Value.Text(0x14, Value.At<uint16_t>(2), Value.At<uint16_t>(0x10) & kOneByteEachInValues));
        return false;
    });
    return Names;
}

std::vector<uint8_t> RegistryHive::DataAt(uint32_t Offset, size_t Size) const {
    constexpr size_t kPart = 16344; // larger data is in parts of this size, unless the file is of an old version
    auto Cell = CellAt(Offset);
    if (Size <= kPart || !Cell.Is("db")) return { Cell.Bytes, Cell.Bytes + std::min(Size, Cell.Size) };
    std::vector<uint8_t> Data;
    auto List = CellAt(Cell.At<uint32_t>(4));
    for (size_t I = 0; I < Cell.At<uint16_t>(2) && Data.size() < Size; I++) {
        auto Part = CellAt(List.At<uint32_t>(I * 4));
        Data.insert(Data.end(), Part.Bytes, Part.Bytes + std::min({ Part.Size, kPart, Size - Data.size() }));
    }
    return Data;
}

std::optional<VirtualReg::Value> RegistryHive::ReadValue(Key Of, std::wstring_view Name) const {
    constexpr uint32_t kInPlace = 0x80000000; // up to 4 bytes are where the offset would be
    std::optional<VirtualReg::Value> Found;
    ForValues(Of, [&](const Cell& Value) {
        auto Its = Value.Text(0x14, Value.At<uint16_t>(2), Value.At<uint16_t>(0x10) & kOneByteEachInValues);
        if (Its.size() != Name.size() || _wcsnicmp(Its.c_str(), Name.data(), Name.size()) != 0) return false;
        auto Size = Value.At<uint32_t>(4), Offset = Value.At<uint32_t>(8);
        Found.emplace();
        Found->Type = Value.At<uint32_t>(0xC);
        if (Size & kInPlace) Found->Data.assign((uint8_t*)&Offset, (uint8_t*)&Offset + std::min(Size & ~kInPlace, 4u));
        else if (Size) Found->Data = DataAt(Offset, Size);
        return true;
    });
    return Found;
}
