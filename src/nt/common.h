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

// Every handler is called with this many arguments; unused ones are garbage.
inline constexpr size_t kMaxGuestArgs = 16;

// The calling guest thread's engine, or the primary one outside of a guest thread.
inline uc_engine* CurrentEngine() { return UnicornThread::GetCurrentEngine(); }

// Handlers are called with guest pointers. UcPtr() gives the host address of tracked guest
// memory; anything else (a pointer that is a host pointer already) is returned unchanged.
template<typename T>
static T* UcPtr(T* MaybeUcPtr) {
    if (!MaybeUcPtr) return nullptr;
    auto Host = (T*)UnicornMem::UcToHost((uint64_t)MaybeUcPtr);
    return Host ? Host : MaybeUcPtr;
}

// Like UcPtr(), but copies memory that only the engine can read to LocalBuf. Returns null if
// the address is not readable at all.
template<typename T>
static T* UcPtrSafe(T* MaybeUcPtr, T& LocalBuf) {
    if (!MaybeUcPtr) return nullptr;
    auto Host = (T*)UnicornMem::UcToHost((uint64_t)MaybeUcPtr);
    if (Host) return Host;
    if (uc_mem_read(CurrentEngine(), (uint64_t)MaybeUcPtr, &LocalBuf, sizeof(T)) == UC_ERR_OK)
        return &LocalBuf;
    return nullptr;
}

// The text of a guest UNICODE_STRING; empty if any pointer is null.
inline std::wstring ReadUnicodeString(UNICODE_STRING* GuestString) {
    auto Host = UcPtr(GuestString);
    if (!Host || !Host->Buffer || !Host->Length) return {};
    return std::wstring(UcPtr(Host->Buffer), Host->Length / sizeof(wchar_t));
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
