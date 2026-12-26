#include "engine/image_dump.h"

#include "engine/engine.h"
#include "engine/memory.h"
#include "pe/pe_file.h"
#include "user/library.h"

#include <cstring>
#include <filesystem>
#include <map>
#include <vector>

namespace {

template <typename T> T Get(const std::vector<uint8_t>& Data, uint64_t Offset) {
    T Value{};
    if (Offset + sizeof(T) <= Data.size()) memcpy(&Value, &Data[Offset], sizeof(T));
    return Value;
}

template <typename T> void Put(std::vector<uint8_t>& Data, uint64_t Offset, T Value) {
    if (Offset + sizeof(T) <= Data.size()) memcpy(&Data[Offset], &Value, sizeof(T));
}

// The modules that the driver imports functions from, by the functions' names.
std::map<std::string, std::string> ImportedFrom(const std::vector<uint8_t>& File) {
    std::map<std::string, std::string> Result;
    for (auto& Import : User::ImportsOf(File.data(), File.size())) Result.try_emplace(Import.Name, Import.Dll);
    return Result;
}

// The kernel function or data export a value points to, as "module!name", or "".
std::string Target(uint64_t Value, const std::map<std::string, std::string>& Modules) {
    if (Value - SYSMOD_BASE_UC < SYSMOD_RANGE_SIZE) return UnicornEmu::ExportNear(Value, 0);
    auto Name = Value - SENTINEL_BASE_UC < SENTINEL_RANGE_SIZE ? UnicornEmu::GetSentinelName(Value) : "";
    if (Name.empty() || Name.find('!') != std::string::npos) return Name;
    // A function of a module without a file only has its name. What the driver does not import, it asked for at run time.
    auto Module = Modules.find(Name);
    return (Module != Modules.end() ? Module->second : Name.starts_with("Flt") ? "fltMgr.sys" : "ntoskrnl.exe") + "!" + Name;
}

bool WriteFile(const std::string& Path, const void* Data, size_t Size) {
    FILE* File = fopen(Path.c_str(), "wb");
    if (!File) return false;
    bool Written = fwrite(Data, 1, Size, File) == Size;
    return fclose(File) == 0 && Written;
}

}

bool ImageDump::Write(const PEFile* Driver, const std::string& Name, uint64_t Base, const std::string& Directory) {
    uint64_t Size = (Driver->GetVirtualSize() + 0xFFF) & ~0xFFFull;
    auto Host = (const uint8_t*)UnicornMem::UcToHost(Base);
    if (!Host) return false;
    std::vector<uint8_t> Image(Host, Host + Size);
    std::vector<uint8_t> File(Driver->Image(), Driver->Image() + Driver->GetVirtualSize());
    File.resize(Size);

    std::string Pointers;
    auto Modules = ImportedFrom(File);
    for (uint64_t Offset = 0; Offset + 8 <= Size; Offset += 8) {
        auto Export = Target(Get<uint64_t>(Image, Offset), Modules);
        if (Export.empty()) continue;
        char Rva[24];
        snprintf(Rva, sizeof(Rva), "0x%llx\t", (unsigned long long)Offset);
        Pointers += Rva + Export + "\n";
    }

    // The headers of the file, which the driver may have wiped in memory.
    uint32_t Nt = Get<uint32_t>(File, 0x3C), Optional = Nt + 0x18;
    uint32_t HeaderSize = Get<uint32_t>(File, Optional + 0x3C);
    if (Get<uint16_t>(File, Optional) != 0x20B || HeaderSize > Size) return false; // PE32+
    memcpy(Image.data(), File.data(), HeaderSize);
    Put<uint64_t>(Image, Optional + 0x18, Base);                                 // ImageBase
    Put<uint32_t>(Image, Optional + 0x24, Get<uint32_t>(File, Optional + 0x20)); // FileAlignment = SectionAlignment
    Put<uint32_t>(Image, Optional + 0x40, 0);                                    // CheckSum
    uint32_t Sections = Optional + Get<uint16_t>(File, Nt + 0x14);
    for (uint16_t I = 0; I < Get<uint16_t>(File, Nt + 6); I++) {
        uint32_t Header = Sections + I * 40, Rva = Get<uint32_t>(File, Header + 12);
        uint32_t Length = std::max(Get<uint32_t>(File, Header + 8), Get<uint32_t>(File, Header + 16));
        if (Rva >= Size) continue;
        Put<uint32_t>(Image, Header + 16, (uint32_t)std::min<uint64_t>((Length + 0xFFFull) & ~0xFFFull, Size - Rva)); // SizeOfRawData
        Put<uint32_t>(Image, Header + 20, Rva);                                                                       // PointerToRawData
    }

    // The import address tables as in the file: the names the tools read, not the handlers'
    // addresses.
    uint32_t Imports = Get<uint32_t>(File, Optional + 0x70 + 8);
    for (uint32_t Descriptor = Imports; Imports && Descriptor + 20 <= Size && Get<uint32_t>(File, Descriptor + 12); Descriptor += 20) {
        for (uint64_t Thunk = Get<uint32_t>(File, Descriptor + 16); Thunk && Thunk + 8 <= Size; Thunk += 8) {
            uint64_t Value = Get<uint64_t>(File, Thunk);
            if (!Value) break;
            Put<uint64_t>(Image, Thunk, Value);
        }
    }

    std::error_code Error;
    std::filesystem::create_directories(Directory, Error);
    auto Path = Directory + "/" + Name;
    return WriteFile(Path, Image.data(), Image.size()) && WriteFile(Path + ".pointers.tsv", Pointers.data(), Pointers.size());
}
