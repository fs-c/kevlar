// The handles of programs. All processes share the table, and every handle says whose it is: a
// handle that a process inherits has the same value there, as on Windows.
#include "engine/engine.h"
#include "engine/gaps.h"
#include "engine/threading.h"
#include "env/virtual_fs.h"
#include "kernel/callbacks.h"
#include "kernel/io/flt_manager.h"
#include "kernel/io/io_manager.h"
#include "kernel/nt/nt_file.h"
#include "kernel/ps/ps_process.h"
#include "user/handlers.h"
#include "user/pipes.h"

#include <algorithm>

using User::Object;

namespace {

struct Owner {
    uint64_t Pid;
    uint32_t Access = User::kAllAccess;
};

struct Entry {
    std::shared_ptr<Object> Object; // null: the value is a handle of the host's table (win32/handles.h)
    std::vector<Owner> Owners;      // the processes that have it
    bool Everywhere = false;        // a driver opened it
    bool Inherit = false;           // processes that this one creates get it too

    auto OwnerWith(uint64_t Pid) {
        return std::find_if(Owners.begin(), Owners.end(), [&](auto& O) { return O.Pid == Pid; });
    }
    bool IsFor(uint64_t Pid) { return Everywhere || OwnerWith(Pid) != Owners.end(); }
};

std::mutex Lock;
auto& Table = *new std::map<uint64_t, Entry>;
uint64_t NextHandle = 0x40000;

// Requires the lock. The two lowest bits of a handle are for its owner; the system ignores them.
auto Lookup(uint64_t Handle) {
    auto It = Table.find(Handle);
    return It == Table.end() && (int64_t)Handle > 0 ? Table.find(Handle & ~3ULL) : It;
}

HANDLE Add(std::shared_ptr<Object> Object, Owner By, bool Everywhere, bool Inherit) {
    std::lock_guard Guard(Lock);
    Object->Handles++;
    NextHandle += 4;
    Table[NextHandle] = { std::move(Object), { By }, Everywhere, Inherit };
    return (HANDLE)NextHandle;
}

// The last handle to an object was closed.
void Release(Object& Object) {
    if (Object.Type == Object::Kind::Device) {
        IoManager::Send({ .Device = Object.Device, .File = Object.File, .Major = IoManager::kCleanup });
        IoManager::Send({ .Device = Object.Device, .File = Object.File, .Major = IoManager::kClose });
    } else if (Object.Type == Object::Kind::Pipe) {
        Pipes::Close(*Object.Pipe);
    }
}

bool IsThread(HANDLE Host) {
    for (auto Thread : UnicornThread::List())
        if (Thread->HostThread == Host) return true;
    return false;
}

// Takes the handle away from a process.
bool Close(uint64_t Handle, uint64_t Pid) {
    std::shared_ptr<Object> Object;
    {
        std::lock_guard Guard(Lock);
        auto It = Lookup(Handle);
        if (It == Table.end() || !It->second.IsFor(Pid)) return false;
        auto& Of = It->second.Owners;
        std::erase_if(Of, [&](auto& O) { return O.Pid == Pid; });
        if (!Of.empty() && !It->second.Everywhere) return true;
        Object = std::move(It->second.Object);
        Handle = It->first;
        Table.erase(It);
        if (Object && --Object->Handles) return true;
    }
    if (Object) Release(*Object);
    else if (!IsThread((HANDLE)Handle)) h_ZwClose((HANDLE)Handle); // KEVLAR still needs those of threads
    return true;
}

}

HANDLE User::AddObject(Object Value, bool Inherit, uint32_t Access) {
    return Add(std::make_shared<Object>(std::move(Value)), { UnicornMem::Space(), Access }, false, Inherit);
}
HANDLE User::AddKernelObject(Object Value) { return Add(std::make_shared<Object>(std::move(Value)), { UnicornMem::kSystemSpace }, true, false); }

HANDLE User::Own(HANDLE Host, bool Inherit) {
    if (!Host || Host == INVALID_HANDLE_VALUE) return Host;
    std::lock_guard Guard(Lock);
    auto& Entry = Table[(uint64_t)Host];
    if (!Entry.IsFor(UnicornMem::Space())) Entry.Owners.push_back({ UnicornMem::Space() });
    Entry.Inherit |= Inherit;
    return Host;
}

bool User::IsOwn(HANDLE Handle) {
    std::lock_guard Guard(Lock);
    auto It = Lookup((uint64_t)Handle);
    return It == Table.end() || It->second.IsFor(UnicornMem::Space());
}

std::shared_ptr<Object> User::FindObject(HANDLE Handle) {
    std::lock_guard Guard(Lock);
    auto It = Lookup((uint64_t)Handle);
    return It == Table.end() || !It->second.IsFor(UnicornMem::Space()) ? nullptr : It->second.Object;
}

std::optional<uint32_t> User::AccessOf(HANDLE Handle) {
    std::lock_guard Guard(Lock);
    auto It = Lookup((uint64_t)Handle);
    if (It == Table.end()) return std::nullopt;
    auto Owner = It->second.OwnerWith(UnicornMem::Space());
    if (Owner != It->second.Owners.end()) return Owner->Access;
    return It->second.Everywhere ? std::optional(kAllAccess) : std::nullopt;
}

void User::SetAccess(HANDLE Handle, uint32_t Access) {
    std::lock_guard Guard(Lock);
    auto It = Lookup((uint64_t)Handle);
    if (It == Table.end()) return;
    auto Owner = It->second.OwnerWith(UnicornMem::Space());
    if (Owner != It->second.Owners.end()) Owner->Access = Access;
}

std::vector<HANDLE> User::HandlesOf(uint64_t Pid) {
    std::lock_guard Guard(Lock);
    std::vector<HANDLE> Result;
    for (auto& [Handle, Entry] : Table)
        if (!Entry.Everywhere && Entry.IsFor(Pid)) Result.push_back((HANDLE)Handle);
    return Result;
}

bool User::CloseObject(HANDLE Handle) { return Close((uint64_t)Handle, UnicornMem::Space()); }

void User::CloseHandles(uint64_t Pid) {
    for (auto Handle : HandlesOf(Pid)) Close((uint64_t)Handle, Pid);
}

void User::InheritHandles(uint64_t From, uint64_t To) {
    std::lock_guard Guard(Lock);
    for (auto& [Handle, Entry] : Table)
        if (Entry.Inherit && !Entry.Everywhere && Entry.IsFor(From)) Entry.Owners.push_back({ To, Entry.OwnerWith(From)->Access });
}

bool User::SetInherit(HANDLE Handle, bool Inherit) {
    std::lock_guard Guard(Lock);
    auto It = Lookup((uint64_t)Handle);
    if (It == Table.end() || !It->second.IsFor(UnicornMem::Space())) return false;
    It->second.Inherit = Inherit;
    return true;
}

bool User::GetInherit(HANDLE Handle) {
    std::lock_guard Guard(Lock);
    auto It = Lookup((uint64_t)Handle);
    return It != Table.end() && It->second.Inherit;
}

HANDLE User::Duplicate(HANDLE Handle, uint64_t Pid, std::optional<uint32_t> Access, bool Inherit) {
    auto Object = FindObject(Handle);
    uint32_t Granted = AccessOf(Handle).value_or(kAllAccess);
    if (Handle == (HANDLE)-1) {
        Object = std::make_shared<User::Object>(User::Object{ .Type = Object::Kind::Process, .Pid = UnicornMem::Space(), .Target = Current() });
    } else if (auto Thread = Object ? nullptr : ThreadOf(Handle)) { // the current one, or one that this process created
        Object = std::make_shared<User::Object>(User::Object{ .Type = Object::Kind::Thread, .Tid = Thread->ThreadId, .Thread = Thread });
    }
    if (Object) {
        if (Access) Granted = *Access;
        bool IsThread = Object->Type == Object::Kind::Thread;
        if (IsThread || Object->Type == Object::Kind::Process) {
            uint64_t Target = IsThread ? GetThreadObject(Object->Tid) : GetProcessObject(Object->Pid);
            Granted = AskDrivers(Target, IsThread, Granted, UnicornMem::Space(), Pid);
        }
        return Add(Object, { Pid, Granted }, false, Inherit);
    }
    if (!IsOwn(Handle)) return nullptr;
    HANDLE New = IsFileHandle(Handle) ? VirtualFs::Duplicate(Handle) : DuplicateHandle(Handle);
    if (!New) return nullptr;
    FilterManager::Duplicated(Handle, New);
    std::lock_guard Guard(Lock);
    Table[(uint64_t)New] = { nullptr, { { Pid } }, false, Inherit };
    return New;
}

uint32_t User::AskDrivers(uint64_t Object, bool Thread, uint32_t Access, uint64_t FromPid, uint64_t ToPid) {
    constexpr uint32_t kMaximumAllowed = 0x02000000, kGenericAll = 0x10000000;
    Callbacks::HandleOpen Open{ .TargetObject = Object, .Thread = Thread, .FromPid = FromPid, .ToPid = ToPid };
    Open.DesiredAccess = Access & (kMaximumAllowed | kGenericAll) ? kAllAccess : Access;
    if (!Object) return Open.DesiredAccess; // a thread that ended
    Callbacks::HandleOpened(Open);
    return Open.GrantedAccess;
}

uint64_t User::ProcessOf(HANDLE Handle, uint32_t Access) {
    if (Handle == (HANDLE)-1) return Current()->Pid;
    auto Object = FindObject(Handle);
    if (!Object || Object->Type != Object::Kind::Process) return Fail(6, 0ULL);
    if (Access & ~AccessOf(Handle).value_or(0)) return Fail(5, 0ULL); // not asked for, or a driver took it away
    if (Object->Target) return Object->Target->Ended ? Fail(5, 0ULL) : Object->Pid;
    Gaps::Report(Gaps::Kind::Missing, "process " + std::to_string(Object->Pid), "it is only known by name, and has no memory");
    return Fail(299, 0ULL);
}

bool User::Inherits(const void* SecurityAttributes) {
    return SecurityAttributes && UcPtr((const uint32_t*)SecurityAttributes + 4)[0]; // SECURITY_ATTRIBUTES.bInheritHandle
}

// ---- objects with names ----

// "Global\X" and "Local\X" are the same X: there is one session.
std::wstring User::ObjectName(const std::wstring& Path) {
    for (std::wstring Prefix : { L"Global\\", L"Local\\", L"\\BaseNamedObjects\\", L"\\Sessions\\0\\BaseNamedObjects\\" })
        if (Path.size() > Prefix.size() && _wcsnicmp(Path.c_str(), Prefix.c_str(), Prefix.size()) == 0) return ObjectName(Path.substr(Prefix.size()));
    return Path;
}

HANDLE User::CreateNamed(const std::wstring& Path, const void* SecurityAttributes, HANDLE New) {
    bool Inherit = Inherits(SecurityAttributes), Existed = false;
    HANDLE Result = Path.empty() ? New : NameHandle(New, ObjectName(Path).c_str(), &Existed);
    if (!Result) return Fail(6, (HANDLE) nullptr); // another kind of object has the name
    Own(Result, Inherit);
    if (!Existed) Security::Describe(Result, SecurityAttributes);
    SetLastError(Existed ? 183 : 0);
    return Result;
}

HANDLE User::OpenNamed(const std::wstring& Path, HANDLE Kind, bool Inherit) {
    bool Existed = false;
    HANDLE Result = FindNamedHandle(Kind, ObjectName(Path).c_str(), &Existed);
    CloseHandle(Kind);
    if (!Result) return Fail(Existed ? 6 : 2, (HANDLE) nullptr);
    return Own(Result, Inherit);
}
