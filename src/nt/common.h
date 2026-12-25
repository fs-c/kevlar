#pragma once
// Included by the handlers in kernel/: guest memory access and the emulator's services.

#include "pe/pe_file.h"

#include "exports/ntoskrnl_provider.h"
#include "exports/provider.h"
#include "exports/static_export_provider.h"

#include "kernel/ob/handle_manager.h"
#include "nt/nt_define.h"
#include "base/logger.h"

#include "env/environment.h"
#include "engine/engine.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "win32/text.h"

#include <concepts>
#include <exception>
#include <string>
#include <string_view>
#include <type_traits>

// Every handler is called with this many arguments; unused ones are garbage.
inline constexpr size_t kMaxGuestArgs = 16;

// The calling guest thread's engine, or the primary one outside of a guest thread.
inline uc_engine* CurrentEngine() { return UnicornThread::GetCurrentEngine(); }

// Handlers are called with guest pointers, which can be anything. A pointer to memory that the
// guest does not have, null included, ends the handler where it is used: the caller gets the
// access violation that the real function would have caused (hooks_call.cpp, RunHandler).
struct GuestFault : std::exception {
    explicit GuestFault(uint64_t Address) : Address(Address) {}
    const char* what() const noexcept override { return "a pointer to memory that the guest does not have"; }
    uint64_t Address;
};

// The host address of the object that a guest pointer names. Null converts to null, but cannot
// be accessed; neither can elements outside the allocation.
template <typename T> class HostPtr {
    static constexpr uint64_t kSize = [] {
        if constexpr (std::is_void_v<T>) return 1;
        else return sizeof(T);
    }();

public:
    explicit HostPtr(T* Guest) : Guest_((uint64_t)Guest) {
        if (!Guest) return;
        uint64_t Base, Size;
        void* Host;
        if (!UnicornMem::FindAllocation(Guest_, Base, Host, Size)) throw GuestFault(Guest_);
        Left_ = Base + Size - Guest_;
        Host_ = (T*)((uint8_t*)Host + (Guest_ - Base));
        At(0);
    }
    HostPtr(const HostPtr& Other) : Guest_(Other.Guest_), Left_(Other.Left_), Host_(Other.Host_) {} // not for variadic functions
    HostPtr& operator=(const HostPtr&) = default;

    operator T*() const { return Host_; }
    template <typename U> explicit operator U*() const { return (U*)Host_; }
    T* operator->() const { return At(0); }
    std::add_lvalue_reference_t<T> operator*() const
        requires(!std::is_void_v<T>)
    {
        return *At(0);
    }
    template <std::integral I>
        requires(!std::is_void_v<T>)
    std::add_lvalue_reference_t<T> operator[](I Index) const {
        return *At((uint64_t)Index);
    }

private:
    T* At(uint64_t Index) const {
        if (Index >= Left_ / kSize) throw GuestFault(Guest_ + Index * kSize);
        return (T*)((uint8_t*)Host_ + Index * kSize);
    }
    uint64_t Guest_, Left_ = 0; // bytes to the end of the allocation
    T* Host_ = nullptr;
};
template <typename T> HostPtr<T> UcPtr(T* Guest) { return HostPtr<T>(Guest); }

// The host address of Bytes bytes, all of which are there. Null only for no bytes.
template <typename T> T* UcBuffer(T* Guest, uint64_t Bytes) {
    uint64_t Address = (uint64_t)Guest, Base, Size;
    void* Host;
    bool Found = UnicornMem::FindAllocation(Address, Base, Host, Size);
    if (!Bytes) return Found ? (T*)((uint8_t*)Host + (Address - Base)) : nullptr;
    if (!Found) throw GuestFault(Address);
    if (Bytes > Base + Size - Address) throw GuestFault(Base + Size);
    return (T*)((uint8_t*)Host + (Address - Base));
}

// A guest string up to its terminator, or up to Limit characters. The view shows guest memory,
// where the terminator follows it.
template <typename Char> std::basic_string_view<std::remove_const_t<Char>> UcString(Char* Guest, uint64_t Limit = ~0ULL) {
    if (!Limit) return {};
    uint64_t Address = (uint64_t)Guest, Base, Size;
    void* Start;
    if (!UnicornMem::FindAllocation(Address, Base, Start, Size)) throw GuestFault(Address);
    auto Host = (const std::remove_const_t<Char>*)((uint8_t*)Start + (Address - Base));
    uint64_t Room = (Base + Size - Address) / sizeof(Char), Length = 0;
    while (Length < Limit && Length < Room && Host[Length]) Length++;
    if (Length == Room && Length < Limit) throw GuestFault(Base + Size);
    return { Host, Length };
}

// Like UcPtr(), but copies memory that only the engine can read to LocalBuf. Returns null if
// the address is not readable at all.
template <typename T> static T* UcPtrSafe(T* MaybeUcPtr, T& LocalBuf) {
    if (!MaybeUcPtr) return nullptr;
    auto Host = (T*)UnicornMem::UcToHost((uint64_t)MaybeUcPtr);
    if (Host) return Host;
    if (uc_mem_read(CurrentEngine(), (uint64_t)MaybeUcPtr, &LocalBuf, sizeof(T)) == UC_ERR_OK) return &LocalBuf;
    return nullptr;
}

// The text of a guest UNICODE_STRING; empty if any pointer is null.
inline std::wstring ReadUnicodeString(UNICODE_STRING* GuestString) {
    auto Host = UcPtr(GuestString);
    if (!Host || !Host->Buffer || !Host->Length) return {};
    return std::wstring(UcBuffer(Host->Buffer, Host->Length), Host->Length / sizeof(wchar_t));
}

// The object name in guest OBJECT_ATTRIBUTES.
inline std::wstring ReadObjectName(OBJECT_ATTRIBUTES* GuestAttributes) {
    auto Host = UcPtr(GuestAttributes);
    return Host ? ReadUnicodeString(Host->ObjectName) : std::wstring();
}
inline HANDLE ReadObjectRoot(OBJECT_ATTRIBUTES* GuestAttributes) {
    auto Host = UcPtr(GuestAttributes);
    return Host ? Host->RootDirectory : nullptr;
}

inline void WriteIoStatus(PVOID GuestIoStatusBlock, NTSTATUS Status, uint64_t Information) {
    auto Host = (_IO_STATUS_BLOCK*)UcPtr(GuestIoStatusBlock);
    if (!Host) return;
    Host->Status = Status;
    Host->Information = Information;
}

// Return address of the current handler call; relative to the driver if it is inside it.
inline uint64_t CallerRva() {
    uint64_t Rsp = 0, Ret = 0;
    auto Uc = CurrentEngine();
    if (!Uc || uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp) != UC_ERR_OK || !Rsp) return 0;
    if (uc_mem_read(Uc, Rsp, &Ret, sizeof(Ret)) != UC_ERR_OK) return 0;
    return UnicornEmu::IsDriverAddress(Ret) ? Ret - DRIVER_BASE_UC : Ret;
}
