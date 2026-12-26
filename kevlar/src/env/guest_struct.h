#pragma once
// Structures in guest memory that are followed by the texts they name.
#include "engine/engine.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "win32/win32.h"

#include <cstring>
#include <string>

inline size_t Bytes(const std::wstring& Text) { return (Text.size() + 1) * sizeof(wchar_t); }

// Allocates a structure followed by strings.
template <typename T> struct GuestStruct {
    uint64_t Uc;
    T* Host;
    size_t Used = (sizeof(T) + 0xF) & ~0xFULL;

    GuestStruct(const char* Name, size_t StringBytes) {
        Uc = UnicornMem::AllocateVariable(UnicornThread::GetCurrentEngine(), Used + StringBytes + 0x40, Name);
        Host = (T*)UnicornMem::UcToHost(Uc);
    }
    void SetString(UNICODE_STRING& Field, const std::wstring& Text) {
        Field.Length = (USHORT)(Text.size() * sizeof(wchar_t));
        Field.MaximumLength = Field.Length + sizeof(wchar_t);
        memcpy((uint8_t*)Host + Used, Text.c_str(), Field.MaximumLength);
        Field.Buffer = (WCHAR*)(Uc + Used);
        Used = (Used + Field.MaximumLength + 0xF) & ~0xFULL;
    }
};
