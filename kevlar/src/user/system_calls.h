#pragma once
// For the files that have system services: the functions of ntdll.dll below those of kernelbase.dll. They return a status.
#include "user/handlers.h"

namespace SystemCalls {

inline constexpr uint32_t kSuccess = 0, kTimeout = 0x102, kNameExists = 0x40000000, kInvalidHandle = 0xC0000008, kInvalidParameter = 0xC000000D,
                          kInvalidParameterMix = 0xC0000030, kNotFound = 0xC0000034, kTypeMismatch = 0xC0000024, kLengthMismatch = 0xC0000004,
                          kTooSmall = 0xC0000023, kNoToken = 0xC000007C, kNotSupported = 0xC00000BB, kInvalidClass = 0xC0000003;

// For ntdll.dll of programs only.
template <typename F> void AddService(const char* Name, F Handler) { AddHandler(("ntdll.dll!" + std::string(Name)).c_str(), Handler); }

// A structure of the guest that is put together here. Its pointers point into itself.
class Answer {
public:
    explicit Answer(void* Guest) : Guest_((uint64_t)Guest) {}
    template <typename T> Answer& Add(T Value) {
        Bytes_.insert(Bytes_.end(), (uint8_t*)&Value, (uint8_t*)&Value + sizeof(Value));
        return *this;
    }
    Answer& Add(const void* Data, size_t Size) {
        Bytes_.insert(Bytes_.end(), (const uint8_t*)Data, (const uint8_t*)Data + Size);
        return *this;
    }
    Answer& Fill(size_t Size) {
        Bytes_.resize(Size);
        return *this;
    }
    uint64_t Here() const { return Guest_ + Bytes_.size(); }

    uint32_t Finish(uint32_t Room, uint32_t* Length, uint32_t IfTooSmall) const {
        User::Store(Length, (uint32_t)Bytes_.size());
        if (Room < Bytes_.size()) return IfTooSmall;
        memcpy(UcBuffer((void*)Guest_, Bytes_.size()), Bytes_.data(), Bytes_.size());
        return kSuccess;
    }

private:
    uint64_t Guest_;
    std::vector<uint8_t> Bytes_;
};

}
