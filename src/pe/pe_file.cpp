#include "pe/pe_file.h"

#include "base/logger.h"
#include "win32/win32.h"

#include <algorithm>
#include <fstream>
#include <iterator>

static constexpr uint64_t kMaxImageSize = 1ULL << 30;

void PEFile::AlignedFree::operator()(uint8_t* p) const { _aligned_free(p); }

std::unique_ptr<PEFile> PEFile::Parse(const std::vector<uint8_t>& file, const std::string& name, std::string* error) {
    auto fail = [&](const char* reason) {
        if (error) *error = reason;
        return nullptr;
    };

    if (file.size() < sizeof(IMAGE_DOS_HEADER)) return fail("file too small");
    auto dos = (const IMAGE_DOS_HEADER*)file.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return fail("missing MZ signature");
    if (dos->e_lfanew < 0 || (uint64_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > file.size()) return fail("bad e_lfanew");
    auto nt = (const IMAGE_NT_HEADERS*)(file.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return fail("missing PE signature");
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return fail("not an x64 image");

    uint64_t size = nt->OptionalHeader.SizeOfImage;
    uint64_t headers = std::min<uint64_t>(nt->OptionalHeader.SizeOfHeaders, file.size());
    uint64_t sectionTable = (uint64_t)dos->e_lfanew + offsetof(IMAGE_NT_HEADERS, OptionalHeader) + nt->FileHeader.SizeOfOptionalHeader;
    uint64_t sectionTableSize = (uint64_t)nt->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
    if (!size || size > kMaxImageSize) return fail("bad SizeOfImage");
    if (headers > size || headers < (uint64_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS)) return fail("bad SizeOfHeaders");
    if (sectionTable + sectionTableSize > headers) return fail("section table outside the headers");
    if (nt->OptionalHeader.AddressOfEntryPoint >= size) return fail("entry point outside the image");

    std::unique_ptr<PEFile> pe(new PEFile);
    pe->Image_.reset((uint8_t*)_aligned_malloc(size, 0x1000));
    if (!pe->Image_) return fail("out of memory");
    pe->Name_ = name;
    pe->Size_ = size;
    pe->ImageBase_ = nt->OptionalHeader.ImageBase;
    pe->EntryPoint_ = nt->OptionalHeader.AddressOfEntryPoint;

    memset(pe->Image_.get(), 0, size);
    memcpy(pe->Image_.get(), file.data(), headers);
    auto section = (const IMAGE_SECTION_HEADER*)(file.data() + sectionTable);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++, section++) {
        uint64_t rva = section->VirtualAddress, raw = section->PointerToRawData, rawSize = section->SizeOfRawData;
        if (rva >= size) return fail("section outside the image");
        if (raw >= file.size()) continue;
        uint64_t n = std::min({ rawSize, (uint64_t)file.size() - raw, size - rva });
        memcpy(pe->Image_.get() + rva, file.data() + raw, n);
    }
    pe->ParseExports();
    return pe;
}

void PEFile::ParseExports() {
    auto image = Image_.get();
    auto nt = (const IMAGE_NT_HEADERS*)(image + ((const IMAGE_DOS_HEADER*)image)->e_lfanew);
    auto& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!directory.VirtualAddress || directory.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) return;
    if (!IsInImage(directory.VirtualAddress, directory.Size)) return;

    auto exports = (const IMAGE_EXPORT_DIRECTORY*)(image + directory.VirtualAddress);
    uint64_t names = exports->NumberOfNames, functions = exports->NumberOfFunctions;
    if (!names || !IsInImage(exports->AddressOfNames, names * 4) || !IsInImage(exports->AddressOfNameOrdinals, names * 2)
        || !IsInImage(exports->AddressOfFunctions, functions * 4))
        return;
    auto nameRvas = (const DWORD*)(image + exports->AddressOfNames);
    auto ordinals = (const WORD*)(image + exports->AddressOfNameOrdinals);
    auto functionRvas = (const DWORD*)(image + exports->AddressOfFunctions);

    for (uint64_t i = 0; i < names; i++) {
        if (ordinals[i] >= functions || !IsInImage(nameRvas[i], 1)) continue;
        auto text = (const char*)(image + nameRvas[i]);
        std::string name(text, strnlen(text, Size_ - nameRvas[i]));
        uint64_t rva = functionRvas[ordinals[i]];
        NameByOrdinal_.emplace(exports->Base + ordinals[i], name);
        bool forwarder = rva >= directory.VirtualAddress && rva < (uint64_t)directory.VirtualAddress + directory.Size;
        if (forwarder || rva >= Size_) continue;
        RvaByName_.emplace(name, rva);
        NameByRva_.emplace(rva, name);
    }
}

static std::unordered_map<std::string, std::unique_ptr<PEFile>> LoadedModules;

static std::string ModuleKey(std::string name) {
    for (auto& c : name) c = (char)tolower((unsigned char)c);
    return name;
}

PEFile* PEFile::Open(const std::string& path, const std::string& name) {
    if (auto loaded = FindModule(name)) return loaded;

    std::ifstream in(path, std::ios::binary);
    if (!in) {
        Logger::Log("{RED}Cannot open %s{RESET}\n", path.c_str());
        return nullptr;
    }
    std::vector<uint8_t> file((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::string error;
    auto pe = Parse(file, name, &error);
    if (!pe) {
        Logger::Log("{RED}Cannot load %s: %s{RESET}\n", path.c_str(), error.c_str());
        return nullptr;
    }
    return (LoadedModules[ModuleKey(name)] = std::move(pe)).get();
}

PEFile* PEFile::FindModule(const std::string& name) {
    auto it = LoadedModules.find(ModuleKey(name));
    return it == LoadedModules.end() ? nullptr : it->second.get();
}

uint64_t PEFile::GetExport(const std::string& name) const {
    auto it = RvaByName_.find(name);
    return it == RvaByName_.end() ? 0 : it->second;
}
const char* PEFile::GetExport(uint64_t rva) const {
    auto it = NameByRva_.find(rva);
    return it == NameByRva_.end() ? nullptr : it->second.c_str();
}
const char* PEFile::GetExportByOrdinal(uint32_t ordinal) const {
    auto it = NameByOrdinal_.find(ordinal);
    return it == NameByOrdinal_.end() ? nullptr : it->second.c_str();
}
