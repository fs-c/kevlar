#pragma once
// A file in which Windows keeps a part of its registry, such as System32\config\SOFTWARE. It is only read: what the guest
// changes stays in VirtualReg. The file is not trusted: what does not fit into it is as if it were not there.
#include "env/virtual_registry.h"

#include <memory>

class RegistryHive {
public:
    // Null, with a reason, if the file cannot be read or is none.
    static std::unique_ptr<RegistryHive> Open(const std::string& HostPath, std::string& Error);
    RegistryHive(const RegistryHive&) = delete;
    RegistryHive& operator=(const RegistryHive&) = delete;
    ~RegistryHive();

    // Whether all changes are in the file, instead of in the logs next to it.
    bool IsComplete() const;

    // A key by its path from the root of the file, ignoring case; 0 if there is none.
    using Key = uint32_t;
    Key Find(const std::vector<std::wstring>& Path) const;
    std::vector<std::wstring> ListKeys(Key Of) const;
    std::vector<std::wstring> ListValues(Key Of) const;
    std::optional<VirtualReg::Value> ReadValue(Key Of, std::wstring_view Name) const;

private:
    // The bytes of a cell, by its offset in the file's data.
    struct Cell {
        const uint8_t* Bytes = nullptr;
        size_t Size = 0;

        template <typename T> T At(size_t Offset) const; // 0 outside of the cell
        bool Is(const char* Signature) const;
        std::wstring Text(size_t Offset, size_t Length, bool OneByteEach) const;
    };

    RegistryHive(const uint8_t* File, size_t Size) : File_(File), Size_(Size) {}
    Cell CellAt(uint32_t Offset) const;
    std::vector<uint8_t> DataAt(uint32_t Offset, size_t Size) const;
    // Calls Do(offset of the key, hash of its name or 0) for the subkeys, until it returns true.
    template <typename F> bool ForSubkeys(uint32_t List, const F& Do, int Depth = 0) const;
    template <typename F> void ForValues(Key Of, const F& Do) const; // the same with the cell of a value
    std::wstring NameOf(Key Of) const;

    const uint8_t* File_;
    size_t Size_;
};
