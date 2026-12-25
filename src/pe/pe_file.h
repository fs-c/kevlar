#pragma once
#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

// A 64-bit PE image laid out in host memory as the Windows loader would map it, without
// relocations or imports applied.
class PEFile {
public:
    // Parses an image. Returns null and sets *error if it is not a usable PE32+ x64 image.
    static std::unique_ptr<PEFile> Parse(const std::vector<uint8_t>& File, const std::string& Name, std::string* Error = nullptr);

    // Loads an image from disk and registers it under its (case-insensitive) module name.
    // Opening the same name again returns the registered image. Returns null and logs the
    // reason on failure.
    static PEFile* Open(const std::string& Path, const std::string& Name);
    static PEFile* FindModule(const std::string& Name);

    const std::string& Name() const { return Name_; }
    uint8_t* Image() const { return Image_.get(); }
    uint64_t GetVirtualSize() const { return Size_; }
    uint64_t GetImageBase() const { return ImageBase_; }
    uint64_t GetEP() const { return EntryPoint_; }

    uint64_t GetExport(const std::string& Name) const; // RVA, or 0
    const char* GetExport(uint64_t Rva) const;         // name, or null
    const char* GetExportByOrdinal(uint32_t Ordinal) const;
    const std::unordered_map<uint64_t, std::string>& GetAllExports() const { return NameByRva_; }
    // The same with every name: several can have one address.
    const std::unordered_map<std::string, uint64_t>& GetExportNames() const { return RvaByName_; }

private:
    struct AlignedFree {
        void operator()(uint8_t* P) const;
    };
    PEFile() = default;
    bool IsInImage(uint64_t Rva, uint64_t Size) const { return Rva <= Size_ && Size <= Size_ - Rva; }
    void ParseExports();

    std::string Name_;
    std::unique_ptr<uint8_t, AlignedFree> Image_;
    uint64_t Size_ = 0;
    uint64_t ImageBase_ = 0;
    uint64_t EntryPoint_ = 0;
    std::unordered_map<std::string, uint64_t> RvaByName_;
    std::unordered_map<uint64_t, std::string> NameByRva_;
    std::unordered_map<uint32_t, std::string> NameByOrdinal_;
};
