#pragma once
// Shared by the handlers of kernel and Win32 functions: guest memory access and the emulator's services.

#include "pe/pe_file.h"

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
// guest does not have or cannot read, null included, ends the handler where it is used: the caller gets the
// access violation that the real function would have caused (hooks_call.cpp, RunHandler).
struct GuestFault : std::exception {
    explicit GuestFault(uint64_t Address, bool Write = false) : Address(Address), Write(Write) {}
    const char* what() const noexcept override { return "a pointer to memory that the guest does not have"; }
    uint64_t Address;
    bool Write;
};

// The host address of the object that a guest pointer names. Null converts to null, but cannot
// be accessed; neither can elements outside the allocation, or on pages that cannot be read.
template <typename T> class HostPtr {
    static constexpr uint64_t kSize = [] {
        if constexpr (std::is_void_v<T>) return 1;
        else return sizeof(T);
    }();

public:
    explicit HostPtr(T* Guest) : Guest_((uint64_t)Guest) {
        if (!Guest) return;
        void* Host;
        Left_ = UnicornMem::Reach(Guest_, UnicornMem::Access::Read, &Host);
        if (!Left_) throw GuestFault(Guest_);
        Host_ = (T*)Host;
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
    uint64_t Guest_, Left_ = 0; // bytes to the end of what can be read
    T* Host_ = nullptr;
};
template <typename T> HostPtr<T> UcPtr(T* Guest) { return HostPtr<T>(Guest); }

// The host address of Bytes bytes, all of which are there and allow the access. Null only for no bytes.
template <typename T> T* UcBuffer(T* Guest, uint64_t Bytes, UnicornMem::Access Type = UnicornMem::Access::Read) {
    uint64_t Address = (uint64_t)Guest;
    void* Host = nullptr;
    uint64_t Left = UnicornMem::Reach(Address, Type, &Host);
    if (Bytes > Left) throw GuestFault(Address + Left, Type == UnicornMem::Access::Write);
    return (T*)Host;
}
// For handlers that write there: read-only memory is not enough.
template <typename T> T* UcOutput(T* Guest, uint64_t Bytes) { return UcBuffer(Guest, Bytes, UnicornMem::Access::Write); }

// A guest string up to its terminator, or up to Limit characters. The view shows guest memory,
// where the terminator follows it.
template <typename Char> std::basic_string_view<std::remove_const_t<Char>> UcString(Char* Guest, uint64_t Limit = ~0ULL) {
    if (!Limit) return {};
    uint64_t Address = (uint64_t)Guest;
    void* Start;
    uint64_t Left = UnicornMem::Reach(Address, UnicornMem::Access::Read, &Start);
    if (!Left) throw GuestFault(Address);
    auto Host = (const std::remove_const_t<Char>*)Start;
    uint64_t Room = Left / sizeof(Char), Length = 0;
    while (Length < Limit && Length < Room && Host[Length]) Length++;
    if (Length == Room && Length < Limit) throw GuestFault(Address + Left);
    return { Host, Length };
}

// Like UcPtr(), but copies memory that only the engine can read to LocalBuf. Returns null if
// the address is not readable at all.
template <typename T> static T* UcPtrSafe(T* MaybeUcPtr, T& LocalBuf) {
    if (!MaybeUcPtr) return nullptr;
    auto Host = (T*)UnicornMem::UcToHost((uint64_t)MaybeUcPtr);
    if (Host) return Host;
    if (UnicornMem::Read(CurrentEngine(), (uint64_t)MaybeUcPtr, &LocalBuf, sizeof(T))) return &LocalBuf;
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

// Where the current handler was called from ("drv+0x1234").
inline std::string DescribeCaller() {
    uint64_t Rsp = 0, Ret = 0;
    auto Uc = CurrentEngine();
    if (!Uc || uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp) != UC_ERR_OK || !Rsp) return "?";
    if (!UnicornMem::Read(Uc, Rsp, &Ret, sizeof(Ret))) return "?";
    return UnicornEmu::DescribeAddress(Ret);
}

template <typename F> void AddHandler(const char* Name, F Handler) { Provider::AddFuncImpl(Name, +Handler); }

namespace Kernel {

void RegisterHandlers(); // calls the functions below, which are in the files that they are named after
void RegisterDbgBugcheck();
void RegisterDbgMisc();
void RegisterDbgPrint();
void RegisterExEvent();
void RegisterExMisc();
void RegisterExPool();
void RegisterExPushlock();
void RegisterExSync();
void RegisterDriverLoader();
void RegisterFltFilter();
void RegisterHal();
void RegisterIoDevice();
void RegisterIoIrp();
void RegisterKeApc();
void RegisterKeEvent();
void RegisterKeMisc();
void RegisterKeSync();
void RegisterKeTimer();
void RegisterMmMdl();
void RegisterMmPool();
void RegisterMmVirtual();
void RegisterNtFile();
void RegisterNtMemory();
void RegisterNtQuery();
void RegisterNtRegistry();
void RegisterCmCallback();
void RegisterObDirectory();
void RegisterObObject();
void RegisterPsProcess();
void RegisterSeToken();
void RegisterCrtString();
void RegisterRtlMisc();
void RegisterRtlRegistry();
void RegisterRtlString();

}
