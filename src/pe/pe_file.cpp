#include "base/files.h"
#include "pe/pe_file.h"

#include "base/logger.h"
#include "win32/win32.h"

#include <algorithm>
#include <mutex>

static constexpr uint64_t kMaxImageSize = 1ULL << 30;

void PEFile::AlignedFree::operator()(uint8_t* P) const { _aligned_free(P); }

std::unique_ptr<PEFile> PEFile::Parse(const std::vector<uint8_t>& File, const std::string& Name, std::string* Error) {
    auto Fail = [&](const char* Reason) {
        if (Error) *Error = Reason;
        return nullptr;
    };

    if (File.size() < sizeof(IMAGE_DOS_HEADER)) return Fail("file too small");
    auto Dos = (const IMAGE_DOS_HEADER*)File.data();
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE) return Fail("missing MZ signature");
    if (Dos->e_lfanew < 0 || (uint64_t)Dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > File.size()) return Fail("bad e_lfanew");
    auto Nt = (const IMAGE_NT_HEADERS*)(File.data() + Dos->e_lfanew);
    if (Nt->Signature != IMAGE_NT_SIGNATURE) return Fail("missing PE signature");
    if (Nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 || Nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return Fail("not an x64 image");

    uint64_t Size = Nt->OptionalHeader.SizeOfImage;
    uint64_t Headers = std::min<uint64_t>(Nt->OptionalHeader.SizeOfHeaders, File.size());
    uint64_t SectionTable = (uint64_t)Dos->e_lfanew + offsetof(IMAGE_NT_HEADERS, OptionalHeader) + Nt->FileHeader.SizeOfOptionalHeader;
    uint64_t SectionTableSize = (uint64_t)Nt->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
    if (!Size || Size > kMaxImageSize) return Fail("bad SizeOfImage");
    if (Headers > Size || Headers < (uint64_t)Dos->e_lfanew + sizeof(IMAGE_NT_HEADERS)) return Fail("bad SizeOfHeaders");
    if (SectionTable + SectionTableSize > Headers) return Fail("section table outside the headers");
    if (Nt->OptionalHeader.AddressOfEntryPoint >= Size) return Fail("entry point outside the image");

    std::unique_ptr<PEFile> Pe(new PEFile);
    Pe->Image_.reset((uint8_t*)_aligned_malloc(Size, 0x1000));
    if (!Pe->Image_) return Fail("out of memory");
    Pe->Name_ = Name;
    Pe->Size_ = Size;
    Pe->ImageBase_ = Nt->OptionalHeader.ImageBase;
    Pe->EntryPoint_ = Nt->OptionalHeader.AddressOfEntryPoint;

    memset(Pe->Image_.get(), 0, Size);
    memcpy(Pe->Image_.get(), File.data(), Headers);
    auto Section = (const IMAGE_SECTION_HEADER*)(File.data() + SectionTable);
    for (int I = 0; I < Nt->FileHeader.NumberOfSections; I++, Section++) {
        uint64_t Rva = Section->VirtualAddress, Raw = Section->PointerToRawData, RawSize = Section->SizeOfRawData;
        if (Rva >= Size) return Fail("section outside the image");
        if (Raw >= File.size()) continue;
        uint64_t N = std::min({ RawSize, (uint64_t)File.size() - Raw, Size - Rva });
        memcpy(Pe->Image_.get() + Rva, File.data() + Raw, N);
    }
    Pe->ParseExports();
    return Pe;
}

void PEFile::ParseExports() {
    auto Image = Image_.get();
    auto Nt = (const IMAGE_NT_HEADERS*)(Image + ((const IMAGE_DOS_HEADER*)Image)->e_lfanew);
    auto& Directory = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!Directory.VirtualAddress || Directory.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) return;
    if (!IsInImage(Directory.VirtualAddress, Directory.Size)) return;

    auto Exports = (const IMAGE_EXPORT_DIRECTORY*)(Image + Directory.VirtualAddress);
    uint64_t Names = Exports->NumberOfNames, Functions = Exports->NumberOfFunctions;
    if (!Names || !IsInImage(Exports->AddressOfNames, Names * 4) || !IsInImage(Exports->AddressOfNameOrdinals, Names * 2) ||
        !IsInImage(Exports->AddressOfFunctions, Functions * 4))
        return;
    auto NameRvas = (const DWORD*)(Image + Exports->AddressOfNames);
    auto Ordinals = (const WORD*)(Image + Exports->AddressOfNameOrdinals);
    auto FunctionRvas = (const DWORD*)(Image + Exports->AddressOfFunctions);

    for (uint64_t I = 0; I < Names; I++) {
        if (Ordinals[I] >= Functions || !IsInImage(NameRvas[I], 1)) continue;
        auto Text = (const char*)(Image + NameRvas[I]);
        std::string Name(Text, strnlen(Text, Size_ - NameRvas[I]));
        uint64_t Rva = FunctionRvas[Ordinals[I]];
        NameByOrdinal_.emplace(Exports->Base + Ordinals[I], Name);
        bool Forwarder = Rva >= Directory.VirtualAddress && Rva < (uint64_t)Directory.VirtualAddress + Directory.Size;
        if (Forwarder || Rva >= Size_) continue;
        RvaByName_.emplace(Name, Rva);
        NameByRva_.emplace(Rva, Name);
    }
}

static std::mutex ModulesLock;
static std::unordered_map<std::string, std::unique_ptr<PEFile>> LoadedModules;

static std::string ModuleKey(std::string Name) {
    for (auto& C : Name) C = (char)tolower((unsigned char)C);
    return Name;
}

PEFile* PEFile::Open(const std::string& Path, const std::string& Name) {
    if (auto Loaded = FindModule(Name)) return Loaded;

    auto File = ReadWholeFile(Path);
    if (!File) {
        Logger::Log("{RED}Cannot open %s{RESET}\n", Path.c_str());
        return nullptr;
    }
    std::string Error;
    auto Pe = Parse(*File, Name, &Error);
    if (!Pe) {
        Logger::Log("{RED}Cannot load %s: %s{RESET}\n", Path.c_str(), Error.c_str());
        return nullptr;
    }
    std::lock_guard Guard(ModulesLock);
    return LoadedModules.try_emplace(ModuleKey(Name), std::move(Pe)).first->second.get(); // another thread can have been faster
}

PEFile* PEFile::FindModule(const std::string& Name) {
    std::lock_guard Guard(ModulesLock);
    auto It = LoadedModules.find(ModuleKey(Name));
    return It == LoadedModules.end() ? nullptr : It->second.get();
}

uint64_t PEFile::GetExport(const std::string& Name) const {
    auto It = RvaByName_.find(Name);
    return It == RvaByName_.end() ? 0 : It->second;
}
const char* PEFile::GetExport(uint64_t Rva) const {
    auto It = NameByRva_.find(Rva);
    return It == NameByRva_.end() ? nullptr : It->second.c_str();
}
const char* PEFile::GetExportByOrdinal(uint32_t Ordinal) const {
    auto It = NameByOrdinal_.find(Ordinal);
    return It == NameByOrdinal_.end() ? nullptr : It->second.c_str();
}
