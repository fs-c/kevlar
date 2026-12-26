#include "kernel/ex/ex_event.h"

#include "base/logger.h"
#include "engine/engine.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "exports/static_export_provider.h"
#include "kernel/ke/ke_event.h"
#include "kernel/ob/handle_manager.h"
#include "kernel/ob/ob_object.h"
#include "user/handlers.h"
#include "win32/handles.h"

#include <mutex>
#include <set>
#include <unordered_map>
#include <vector>

constexpr NTSTATUS kTypeMismatch = (NTSTATUS)0xC0000024, kNameCollision = (NTSTATUS)0xC0000035, kNameExists = 0x40000000;

uint64_t EventObjectOf(HANDLE Handle) {
    auto Host = FindHandle(Handle);
    if (!Host || Host->Type != HandleType::Event) return 0;
    static std::mutex Lock;
    static std::unordered_map<HandleObject*, uint64_t> Events;
    std::lock_guard Guard(Lock);
    auto& Event = Events[Host.get()];
    if (Event) return Event;
    Event = UnicornMem::AllocateVariable(CurrentEngine(), sizeof(_KEVENT), "KEVENT");
    auto Kernel = (_KEVENT*)UnicornMem::UcToHost(Event);
    if (!Kernel) return 0;
    Kernel->Header.Type = Host->Manual ? 0 : 1;
    Kernel->Header.Size = sizeof(_KEVENT) / sizeof(ULONG);
    Kernel->Header.SignalState = Host->Signaled;
    // Kernel objects are never freed, so the event stays, with its name, when all handles are closed.
    HandleManager::AddMap(Event, (uintptr_t)DuplicateHandle(Handle));
    return Event;
}

// A new event, or the one that has the name already. Null if something else has it.
static HANDLE Create(const std::wstring& Name, bool Manual, bool Signaled, bool& Existed) {
    HANDLE New = CreateEventW(nullptr, Manual, Signaled, nullptr);
    Existed = false;
    return Name.empty() ? New : NameHandle(New, User::ObjectName(Name).c_str(), &Existed);
}

// Stores a handle: one of the program that runs, unless the driver wants one of the kernel. Host is used up.
static void Give(HANDLE Host, ULONG Attributes, PHANDLE Out) {
    constexpr ULONG kInherit = 0x2, kKernelHandle = 0x200;
    if (User::Current() && !(Attributes & kKernelHandle)) {
        *UcPtr(Out) = User::Own(Host, (Attributes & kInherit) != 0);
        return;
    }
    *UcPtr(Out) = AddDriverHandle(EventObjectOf(Host));
    CloseHandle(Host);
}

static NTSTATUS h_ZwCreateEvent(PHANDLE Handle, ACCESS_MASK /*Access*/, OBJECT_ATTRIBUTES* Attributes, uint32_t Type, BOOLEAN InitialState) {
    constexpr ULONG kOpenIf = 0x80;
    auto Name = Attributes ? ReadObjectName(Attributes) : std::wstring();
    ULONG Flags = Attributes ? UcPtr(Attributes)->Attributes : 0;
    bool Existed;
    HANDLE Host = Create(Name, Type == 0, InitialState, Existed);
    NTSTATUS Status = !Host ? kTypeMismatch : !Existed ? STATUS_SUCCESS : Flags & kOpenIf ? kNameExists : kNameCollision;
    if (Status >= 0) Give(Host, Flags, Handle);
    else if (Host) CloseHandle(Host);
    Logger::Log(
        "{CYN}\tZwCreateEvent: %ls -> %p (%08x){RESET}\n", Name.empty() ? L"no name" : Name.c_str(), Status >= 0 ? *UcPtr(Handle) : nullptr, Status);
    return Status;
}

static NTSTATUS h_ZwOpenEvent(PHANDLE Handle, ACCESS_MASK /*Access*/, OBJECT_ATTRIBUTES* Attributes) {
    auto Name = ReadObjectName(Attributes);
    bool Existed = false;
    HANDLE Kind = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    HANDLE Host = FindNamedHandle(Kind, User::ObjectName(Name).c_str(), &Existed);
    CloseHandle(Kind);
    NTSTATUS Status = Host ? STATUS_SUCCESS : Existed ? kTypeMismatch : STATUS_OBJECT_NAME_NOT_FOUND;
    if (Host) Give(Host, UcPtr(Attributes)->Attributes, Handle);
    Logger::Log("{CYN}\tZwOpenEvent: %ls -> %p (%08x){RESET}\n", Name.c_str(), Host ? *UcPtr(Handle) : nullptr, Status);
    return Status;
}

static NTSTATUS Change(HANDLE Handle, PLONG PreviousState, bool Set) {
    uint64_t Event = ObjectFromHandle(Handle);
    if (!Event) return STATUS_INVALID_HANDLE;
    if (ObjectTypeOf(Event) != ExEventObjectType) return kTypeMismatch;
    LONG Before = Set ? h_KeSetEvent((_KEVENT*)Event, 0, FALSE) : h_KeResetEvent((_KEVENT*)Event);
    if (auto Previous = UcPtr(PreviousState)) *Previous = Before;
    return STATUS_SUCCESS;
}

static NTSTATUS h_ZwSetEvent(HANDLE Handle, PLONG PreviousState) { return Change(Handle, PreviousState, true); }
static NTSTATUS h_ZwResetEvent(HANDLE Handle, PLONG PreviousState) { return Change(Handle, PreviousState, false); }
static NTSTATUS h_ZwClearEvent(HANDLE Handle) { return Change(Handle, nullptr, false); }

// What a wait for the handle waits for. Null if nothing knows it.
static PVOID WaitObject(HANDLE Handle) {
    uint64_t Object = ObjectFromHandle(Handle);
    if (auto Thread = Object ? nullptr : UnicornThread::FindById((uint64_t)Handle)) Object = Thread->EthreadUcAddr; // of PsCreateSystemThread
    return (PVOID)Object;
}

static NTSTATUS h_ZwWaitForSingleObject(HANDLE Handle, BOOLEAN Alertable, PLARGE_INTEGER Timeout) {
    auto Object = WaitObject(Handle);
    return Object ? h_KeWaitForSingleObject(Object, nullptr, nullptr, Alertable, Timeout) : STATUS_INVALID_HANDLE;
}

// Unlike KeWaitForMultipleObjects, it does not wait for all if an object is there twice, by whichever handles.
static NTSTATUS h_ZwWaitForMultipleObjects(ULONG Count, const HANDLE* Handles, uint32_t WaitType, BOOLEAN /*Alertable*/, PLARGE_INTEGER Timeout) {
    constexpr uint32_t kWaitAll = 0, kWaitAny = 1;
    if (!Count || Count > 64) return STATUS_INVALID_PARAMETER_1;
    if (WaitType > kWaitAny) return STATUS_INVALID_PARAMETER_2;
    std::vector<PVOID> Objects;
    for (HANDLE Handle : std::span(UcBuffer(Handles, Count * sizeof(HANDLE)), Count)) {
        Objects.push_back(WaitObject(Handle));
        if (!Objects.back()) return STATUS_INVALID_HANDLE;
    }
    if (WaitType == kWaitAll && std::set(Objects.begin(), Objects.end()).size() < Count) return STATUS_INVALID_PARAMETER_MIX;
    return WaitForObjects("ZwWaitForMultipleObjects", Objects, WaitType == kWaitAll, Timeout);
}

// A new event is signaled.
static PVOID CreateFor(const char* Api, PUNICODE_STRING Name, bool Manual, PHANDLE Handle) {
    auto Text = ReadUnicodeString(Name);
    bool Existed;
    HANDLE Host = Create(Text, Manual, true, Existed);
    if (!Host) return nullptr;
    uint64_t Event = EventObjectOf(Host);
    *UcPtr(Handle) = AddDriverHandle(Event);
    CloseHandle(Host);
    Logger::Log("{CYN}\t%s: %ls, %s -> 0x%llx{RESET}\n", Api, Text.c_str(), Existed ? "which exists" : "new", Event);
    return (PVOID)Event;
}

static PVOID h_IoCreateNotificationEvent(PUNICODE_STRING Name, PHANDLE Handle) { return CreateFor("IoCreateNotificationEvent", Name, true, Handle); }
static PVOID h_IoCreateSynchronizationEvent(PUNICODE_STRING Name, PHANDLE Handle) {
    return CreateFor("IoCreateSynchronizationEvent", Name, false, Handle);
}

void Kernel::RegisterExEvent() {
    AddHandler("IoCreateNotificationEvent", h_IoCreateNotificationEvent);
    AddHandler("IoCreateSynchronizationEvent", h_IoCreateSynchronizationEvent);
    AddHandler("ZwCreateEvent", h_ZwCreateEvent);
    AddHandler("NtCreateEvent", h_ZwCreateEvent);
    AddHandler("ZwOpenEvent", h_ZwOpenEvent);
    AddHandler("NtOpenEvent", h_ZwOpenEvent);
    AddHandler("ZwSetEvent", h_ZwSetEvent);
    AddHandler("NtSetEvent", h_ZwSetEvent);
    AddHandler("ZwResetEvent", h_ZwResetEvent);
    AddHandler("NtResetEvent", h_ZwResetEvent);
    AddHandler("ZwClearEvent", h_ZwClearEvent);
    AddHandler("NtClearEvent", h_ZwClearEvent);
    AddHandler("ZwWaitForSingleObject", h_ZwWaitForSingleObject);
    AddHandler("NtWaitForSingleObject", h_ZwWaitForSingleObject);
    AddHandler("ZwWaitForMultipleObjects", h_ZwWaitForMultipleObjects);
}
