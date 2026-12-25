// System services that programs use and drivers do not: the ones below the functions of kernelbase.dll, which run their
// own code. What drivers use too has its handlers in kernel/.
#include "engine/clock.h"
#include "engine/engine.h"
#include "engine/exceptions.h"
#include "engine/gaps.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "env/virtual_fs.h"
#include "env/virtual_registry.h"
#include "kernel/io/flt_manager.h"
#include "kernel/nt/nt_file.h"
#include "kernel/nt/nt_memory.h"
#include "user/handlers.h"
#include "win32/handles.h"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <iterator>
#include <optional>

using User::Object;
using User::Store;

static constexpr uint32_t kSuccess = 0, kTimeout = 0x102, kNameExists = 0x40000000, kInvalidHandle = 0xC0000008, kInvalidParameter = 0xC000000D,
                          kNotFound = 0xC0000034, kTypeMismatch = 0xC0000024, kLengthMismatch = 0xC0000004, kTooSmall = 0xC0000023,
                          kNoToken = 0xC000007C, kNotSupported = 0xC00000BB, kInvalidClass = 0xC0000003;
static constexpr uint16_t kLanguage = 0x409; // English (United States), as the locale and the code pages

// For ntdll.dll of programs only.
template <typename F> static void AddService(const char* Name, F Handler) { AddHandler(("ntdll.dll!" + std::string(Name)).c_str(), Handler); }

// ---- answers with a length ----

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
        Store(Length, (uint32_t)Bytes_.size());
        if (Room < Bytes_.size()) return IfTooSmall;
        memcpy(UcBuffer((void*)Guest_, Bytes_.size()), Bytes_.data(), Bytes_.size());
        return kSuccess;
    }

private:
    uint64_t Guest_;
    std::vector<uint8_t> Bytes_;
};

// ---- waiting ----

// Milliseconds for the timeout of a system service: relative if it is negative, without end if there is none.
static uint32_t Milliseconds(const int64_t* Guest) {
    if (!Guest) return INFINITE;
    int64_t Ticks = *UcPtr(Guest);
    Ticks = Ticks < 0 ? -Ticks : std::max<int64_t>(Ticks - GuestClock::SystemTime(), 0);
    return (uint32_t)std::min<int64_t>((Ticks + 9999) / 10000, INFINITE - 1);
}

// Calls something that sets the last error, which system services do not do.
template <typename F> static auto Quietly(uint32_t* Error, F Call) {
    uint32_t Before = User::GetLastError();
    auto Result = Call();
    if (Error) *Error = User::GetLastError();
    User::SetLastError(Before);
    return Result;
}

static uint32_t Wait(uint32_t Count, const HANDLE* Handles, bool All, const int64_t* Timeout, bool Alertable = false) {
    uint32_t Ms = Milliseconds(Timeout);
    uint32_t Result =
        Quietly(nullptr, [&] { return Alertable ? User::WaitAlertably(Count, Handles, All, Ms) : User::WaitFor(Count, Handles, All, Ms); });
    return Result == 0xFFFFFFFF ? kInvalidHandle : Result;
}

// The events that threads wait for by their ids: what locks and condition variables of ntdll use.
static HANDLE AlertOf(uint64_t ThreadId) {
    static std::mutex Lock;
    static std::map<uint64_t, HANDLE> Alerts;
    std::lock_guard Guard(Lock);
    auto& Event = Alerts[ThreadId];
    if (!Event) Event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    return Event;
}

static void RegisterWaits() {
    AddService("NtWaitForSingleObject",
        [](HANDLE Handle, uint8_t Alertable, const int64_t* Timeout) { return Wait(1, &Handle, false, Timeout, Alertable); });
    AddService("NtWaitForMultipleObjects", [](uint32_t Count, const HANDLE* Handles, uint32_t Any, uint8_t Alertable, const int64_t* Timeout) {
        if (!Count || Count > 64) return kInvalidParameter;
        return Wait(Count, UcBuffer(Handles, Count * sizeof(HANDLE)), !Any, Timeout, Alertable);
    });
    AddService("NtDelayExecution", [](uint8_t Alertable, const int64_t* Timeout) {
        if (Alertable) return Wait(0, nullptr, false, Timeout, true) == User::kUserApc ? User::kUserApc : kSuccess;
        uint32_t Ms = Milliseconds(Timeout);
        int64_t Deadline = Ms == INFINITE ? GuestClock::kForever : GuestClock::InterruptTime() + Ms * 10000LL;
        GuestClock::WaitUntil(Deadline, [](DWORD Host) {
            if (Host) Sleep(Host);
            return User::IsEnding();
        });
        return kSuccess;
    });
    AddService("NtYieldExecution", [] {
        Sleep(0);
        return kSuccess;
    });
    AddService("NtWaitForAlertByThreadId", [](void*, const int64_t* Timeout) {
        HANDLE Event = AlertOf(UnicornThread::GetCurrent()->ThreadId);
        return Wait(1, &Event, false, Timeout) == kTimeout ? kTimeout : 0x101u; // STATUS_ALERTED
    });
    AddService("NtAlertThreadByThreadId", [](uint64_t ThreadId) { return SetEvent(AlertOf(ThreadId)) ? kSuccess : kInvalidParameter; });
    // The same, with the lock that the thread waits for: how ntdll.dll hands over locks that several threads want.
    AddService("NtAlertThreadByThreadIdEx", [](uint64_t ThreadId, void*) { return SetEvent(AlertOf(ThreadId)) ? kSuccess : kInvalidParameter; });
}

// ---- events, mutexes and semaphores ----

// Stores a new object, or the one that has its name, as OBJECT_ATTRIBUTES say.
static uint32_t Create(HANDLE* Out, OBJECT_ATTRIBUTES* Attributes, HANDLE New) {
    uint32_t Error = 0;
    HANDLE Result = Quietly(&Error, [&] { return User::CreateNamed(Attributes ? ReadObjectName(Attributes) : L"", nullptr, New); });
    if (!Result) return kTypeMismatch;
    if (Attributes && (UcPtr(Attributes)->Attributes & 2)) User::SetInherit(Result, true);
    Store(Out, Result);
    return Error == 183 ? kNameExists : kSuccess;
}

static uint32_t Open(HANDLE* Out, OBJECT_ATTRIBUTES* Attributes, HANDLE Kind) {
    uint32_t Error = 0;
    HANDLE Result = Quietly(&Error, [&] { return User::OpenNamed(ReadObjectName(Attributes), Kind, UcPtr(Attributes)->Attributes & 2); });
    if (!Result) return Error == 6 ? kTypeMismatch : kNotFound;
    Store(Out, Result);
    return kSuccess;
}

// Null, with a status, unless the program has such a handle.
static std::shared_ptr<HandleObject> Find(HANDLE Handle, HandleType Type, uint32_t& Status) {
    auto Object = User::IsOwn(Handle) ? FindHandle(Handle) : nullptr;
    Status = !Object ? kInvalidHandle : Object->Type != Type ? kTypeMismatch : kSuccess;
    return Status ? nullptr : Object;
}

static uint32_t Signal(HANDLE Handle, int32_t* Previous, bool Set) {
    uint32_t Status;
    auto Event = Find(Handle, HandleType::Event, Status);
    if (!Event) return Status;
    Store(Previous, (int32_t)Event->Signaled);
    if (Set) SetEvent(Handle);
    else ResetEvent(Handle);
    return kSuccess;
}

static void RegisterSynchronization() {
    AddService("NtCreateEvent", [](HANDLE* Out, uint32_t, OBJECT_ATTRIBUTES* Attributes, uint32_t Type, uint8_t Initial) {
        return Create(Out, Attributes, CreateEventW(nullptr, Type == 0, Initial, nullptr));
    });
    AddService("NtOpenEvent",
        [](HANDLE* Out, uint32_t, OBJECT_ATTRIBUTES* Attributes) { return Open(Out, Attributes, CreateEventW(nullptr, 0, 0, nullptr)); });
    AddService("NtSetEvent", [](HANDLE Handle, int32_t* Previous) { return Signal(Handle, Previous, true); });
    AddService("NtResetEvent", [](HANDLE Handle, int32_t* Previous) { return Signal(Handle, Previous, false); });
    AddService("NtClearEvent", [](HANDLE Handle) { return Signal(Handle, nullptr, false); });
    AddService("NtQueryEvent", [](HANDLE Handle, uint32_t, void* Out, uint32_t Room, uint32_t* Length) {
        uint32_t Status;
        auto Event = Find(Handle, HandleType::Event, Status);
        return Event ? Answer(Out).Add((uint32_t)!Event->Manual).Add((uint32_t)Event->Signaled).Finish(Room, Length, kLengthMismatch) : Status;
    });
    AddService("NtCreateMutant", [](HANDLE* Out, uint32_t, OBJECT_ATTRIBUTES* Attributes, uint8_t Owned) {
        return Create(Out, Attributes, CreateMutexW(nullptr, Owned, nullptr));
    });
    AddService("NtOpenMutant",
        [](HANDLE* Out, uint32_t, OBJECT_ATTRIBUTES* Attributes) { return Open(Out, Attributes, CreateMutexW(nullptr, 0, nullptr)); });
    AddService("NtReleaseMutant", [](HANDLE Handle, int32_t* Previous) {
        uint32_t Status;
        if (!Find(Handle, HandleType::Mutex, Status)) return Status;
        if (!ReleaseMutex(Handle)) return 0xC0000046u; // STATUS_MUTANT_NOT_OWNED
        Store(Previous, 0);
        return kSuccess;
    });
    AddService("NtCreateSemaphore", [](HANDLE* Out, uint32_t, OBJECT_ATTRIBUTES* Attributes, int32_t Initial, int32_t Max) {
        return Create(Out, Attributes, CreateSemaphoreW(nullptr, Initial, Max, nullptr));
    });
    AddService("NtOpenSemaphore",
        [](HANDLE* Out, uint32_t, OBJECT_ATTRIBUTES* Attributes) { return Open(Out, Attributes, CreateSemaphoreW(nullptr, 0, 1, nullptr)); });
    AddService("NtReleaseSemaphore", [](HANDLE Handle, int32_t Count, LONG* Previous) {
        uint32_t Status;
        if (!Find(Handle, HandleType::Semaphore, Status)) return Status;
        return ReleaseSemaphore(Handle, Count, UcPtr(Previous)) ? kSuccess : 0xC0000047u; // STATUS_SEMAPHORE_LIMIT_EXCEEDED
    });
}

// ---- tokens ----

// Programs run as SYSTEM.
struct Sid {
    uint8_t Revision = 1, Count;
    uint8_t Authority[6] = {};
    uint32_t Parts[2] = {};
    size_t Size() const { return 8 + 4 * Count; }
};
static Sid SidOf(uint8_t Authority, uint32_t First, std::optional<uint32_t> Second = {}) {
    Sid Result = { .Count = (uint8_t)(Second ? 2 : 1) };
    Result.Authority[5] = Authority;
    Result.Parts[0] = First;
    Result.Parts[1] = Second.value_or(0);
    return Result;
}

static uint32_t QueryToken(HANDLE Handle, uint32_t Class, void* Out, uint32_t Room, uint32_t* Length) {
    constexpr uint32_t kGroupEnabled = 7; // mandatory, by default, now
    static const Sid kSystem = SidOf(5, 18), kAdministrators = SidOf(5, 32, 544), kEveryone = SidOf(1, 0), kAuthenticated = SidOf(5, 11),
                     kIntegrity = SidOf(16, 0x4000);
    auto Object = User::FindObject(Handle);
    if (!Object && (int64_t)Handle == -5) return kNoToken;                                // the thread's own
    if (!Object && (int64_t)Handle != -4 && (int64_t)Handle != -6) return kInvalidHandle; // the process's, the one in effect
    if (Object && Object->Type != Object::Kind::Token) return kTypeMismatch;

    Answer Result(Out);
    auto One = [&](const Sid& Value, uint32_t Attributes) { Result.Add(Result.Here() + 16).Add((uint64_t)Attributes).Add(&Value, Value.Size()); };
    switch (Class) {
    case 1: One(kSystem, 0); break; // user
    case 2: {                       // groups
        const std::pair<Sid, uint32_t> Groups[] = { { kAdministrators, kGroupEnabled | 8 }, { kEveryone, kGroupEnabled },
            { kAuthenticated, kGroupEnabled }, { kIntegrity, 0x60 } };
        uint64_t Text = Result.Here() + 8 + 16 * std::size(Groups);
        Result.Add((uint64_t)std::size(Groups));
        for (auto& [Value, Attributes] : Groups) {
            Result.Add(Text).Add((uint64_t)Attributes);
            Text += Value.Size();
        }
        for (auto& [Value, Attributes] : Groups) Result.Add(&Value, Value.Size());
        break;
    }
    case 3: // privileges: all that there are, enabled
        Result.Add(35u);
        for (uint32_t Privilege = 2; Privilege <= 36; Privilege++) Result.Add(Privilege).Add(0u).Add(3u);
        break;
    case 4: Result.Add(Result.Here() + 8).Add(&kAdministrators, kAdministrators.Size()); break; // owner
    case 5: Result.Add(Result.Here() + 8).Add(&kSystem, kSystem.Size()); break;                 // primary group
    case 6: Result.Add(0ULL); break;                                                            // default DACL: none
    case 7: Result.Add("*SYSTEM*", 8).Add(0ULL); break;                                         // source
    case 8: Result.Add(1u); break;                                                              // type: primary
    case 10: // statistics: ids of the token and the logon session, expiration, type, level, sizes, counts, id of the last change
        Result.Add(0x3E8ULL).Add(0x3E7ULL).Add(INT64_MAX).Add(1u).Add(0u).Add(0x1000u).Add(0x1000u).Add(4u).Add(35u).Add(0x3E9ULL);
        break;
    case 12: Result.Add(0u); break;        // session
    case 18: Result.Add(1u); break;        // elevation type: default
    case 19: return 0xC000005F;            // linked token: STATUS_NO_SUCH_LOGON_SESSION
    case 20: Result.Add(1u); break;        // elevated
    case 25: One(kIntegrity, 0x60); break; // integrity level
    case 27: Result.Add(1u); break;        // mandatory policy
    case 31: Result.Add(0ULL); break;      // SID of the app container
    case 21:
    case 23:
    case 24:
    case 26:
    case 29: // restrictions, virtualization allowed and enabled, UI access, app container
    case 40:
    case 42: Result.Add(0u); break; // restricted, less privileged app container
    default:
        Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("NtQueryInformationToken class %u", Class), "returns STATUS_INVALID_INFO_CLASS");
        return kInvalidClass;
    }
    return Result.Finish(Room, Length, kTooSmall);
}

static void RegisterTokens() {
    auto New = [](HANDLE* Out) {
        Store(Out, User::AddObject({ .Type = Object::Kind::Token }));
        return kSuccess;
    };
    static constexpr auto kNew = +New;
    AddService("NtOpenProcessToken", [](HANDLE, uint32_t, HANDLE* Out) { return kNew(Out); });
    AddService("NtOpenProcessTokenEx", [](HANDLE, uint32_t, uint32_t, HANDLE* Out) { return kNew(Out); });
    AddService("NtOpenThreadToken", [](HANDLE, uint32_t, uint8_t, HANDLE*) { return kNoToken; });
    AddService("NtOpenThreadTokenEx", [](HANDLE, uint32_t, uint8_t, uint32_t, HANDLE*) { return kNoToken; });
    AddService("NtDuplicateToken", [](HANDLE, uint32_t, void*, uint8_t, uint32_t, HANDLE* Out) { return kNew(Out); });
    AddService("NtQueryInformationToken", QueryToken);
    AddService("NtAdjustPrivilegesToken", [](HANDLE, uint8_t, void*, uint32_t, void*, uint32_t* Length) {
        Store(Length, 0u);
        return kSuccess;
    });
}

// ---- objects and files ----

static const wchar_t* TypeOf(HANDLE Handle) {
    if (VirtualReg::IsHandle(Handle)) return L"Key";
    if (auto Object = User::FindObject(Handle)) {
        switch (Object->Type) {
        case Object::Kind::Process: return L"Process";
        case Object::Kind::Thread: return L"Thread";
        case Object::Kind::Token: return L"Token";
        case Object::Kind::Device:
        case Object::Kind::Pipe:
        case Object::Kind::Socket: return L"File";
        default: return L"Section";
        }
    }
    auto Host = User::IsOwn(Handle) ? FindHandle(Handle) : nullptr;
    if (!Host) return (uint64_t)Handle <= 0x30 && Handle ? L"File" : nullptr; // the console
    switch (Host->Type) {
    case HandleType::Thread: return L"Thread";
    case HandleType::Event: return L"Event";
    case HandleType::Mutex: return L"Mutant";
    case HandleType::Semaphore: return L"Semaphore";
    default: return L"File";
    }
}

static uint32_t QueryObject(HANDLE Handle, uint32_t Class, void* Out, uint32_t Room, uint32_t* Length) {
    auto Type = TypeOf(Handle);
    if (!Type) return kInvalidHandle;
    Answer Result(Out);
    auto Text = [&](const std::wstring& Value, size_t Fields) { // UNICODE_STRING, other fields, the characters
        size_t Bytes = Value.size() * 2;
        Result.Add((uint16_t)Bytes).Add((uint16_t)(Bytes ? Bytes + 2 : 0)).Add(0u).Add(Bytes ? (uint64_t)Out + 16 + Fields : 0ULL);
        Result.Fill(16 + Fields);
        if (Bytes) Result.Add(Value.c_str(), Bytes + 2);
    };
    switch (Class) {
    case 0: Result.Add(User::GetInherit(Handle) ? 2u : 0u).Add(0x1F01FFu).Add(1u).Add(1u).Fill(0x38); break;
    case 1: {
        auto Path = !wcscmp(Type, L"File") && VirtualFs::Query(Handle) ? VirtualFs::GetPath(Handle) : std::wstring();
        Text(Path.size() > 2 ? FilterManager::VolumeName() + Path.substr(2) : Path, 0);
        break;
    }
    case 2: Text(Type, 0x58); break;
    case 4: Result.Add((uint8_t)User::GetInherit(Handle)).Add((uint8_t)0); break;
    default:
        Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("NtQueryObject class %u", Class), "returns STATUS_INVALID_INFO_CLASS");
        return kInvalidClass;
    }
    return Result.Finish(Room, Length, kLengthMismatch);
}

static uint32_t QueryVolume(HANDLE Handle, void* Io, void* Out, uint32_t Room, uint32_t Class) {
    auto Object = User::FindObject(Handle);
    bool Console = !Object && Handle && (uint64_t)Handle <= 0x30, Pipe = Object && Object->Type == Object::Kind::Pipe;
    bool File = !Object && !Console && User::IsOwn(Handle) && VirtualFs::Query(Handle);
    if (!Object && !Console && !File) return kInvalidHandle;
    Answer Result(Out);
    constexpr uint64_t kUnits = 0x3B9ACA0, kFree = 0x1DCD650; // of 4 KB: 256 GB, half of them free
    static constexpr wchar_t kFileSystem[] = L"NTFS";
    switch (File || Class == 4 ? Class : 0) {
    case 1: Result.Add(0x1D8000000000000LL).Add(0x4B45564Cu).Add(0u).Add((uint16_t)1).Fill(24); break; // creation, serial number, no label
    case 3: Result.Add(kUnits).Add(kFree).Add(8u).Add(512u); break;
    case 4: Result.Add(Console ? 0x50u : Pipe ? 0x11u : Object ? 0x22u : 7u).Add(File ? 0x20020u : 0u); break;
    case 5: Result.Add(0x03E72EFFu).Add(255u).Add(8u).Add(kFileSystem, 8); break;
    case 7: Result.Add(kUnits).Add(kFree).Add(kFree).Add(8u).Add(512u); break;
    default:
        Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("NtQueryVolumeInformationFile class %u", Class), "returns STATUS_INVALID_INFO_CLASS");
        return kInvalidClass;
    }
    uint32_t Size = 0, Status = Result.Finish(Room, &Size, kLengthMismatch);
    WriteIoStatus(Io, (NTSTATUS)Status, Status ? 0 : Size);
    return Status;
}

static void RegisterObjects() {
    AddService("NtClose", [](HANDLE Handle) { return User::CloseObject(Handle) ? kSuccess : (uint32_t)h_ZwClose(Handle); });
    AddService("NtQueryObject", QueryObject);
    AddService("NtQueryVolumeInformationFile", QueryVolume);
    AddService("NtQueryAttributesFile", [](OBJECT_ATTRIBUTES* Attributes, void* Out) {
        auto Info = VirtualFs::Query(ReadObjectName(Attributes));
        if (!Info) return kNotFound;
        int64_t Times[] = { Info->CreationTime, Info->AccessTime, Info->WriteTime, Info->ChangeTime };
        return Answer(Out).Add(Times).Add((uint64_t)Info->Attributes).Finish(0x28, nullptr, 0);
    });
    AddService("NtLockFile", [](HANDLE, HANDLE, void*, void*, void* Io, int64_t*, int64_t*, uint32_t, uint8_t, uint8_t) {
        Gaps::Report(Gaps::Kind::Ignored, "locks of file ranges", "every program gets them");
        WriteIoStatus(Io, 0, 0);
        return kSuccess;
    });
    AddService("NtUnlockFile", [](HANDLE, void* Io, int64_t*, int64_t*, uint32_t) {
        WriteIoStatus(Io, 0, 0);
        return kSuccess;
    });
    AddService("NtFsControlFile", [](HANDLE, HANDLE, void*, void*, void*, uint32_t Code) {
        Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("NtFsControlFile code 0x%x", Code), "returns STATUS_INVALID_DEVICE_REQUEST");
        return 0xC0000010u;
    });
}

// ---- languages ----

// A file of the DLL directory in the current process, once.
static uint64_t MapSystemFile(const std::string& Name, uint32_t* Size) {
    static std::mutex Lock;
    static std::map<std::pair<uint64_t, std::string>, std::pair<uint64_t, uint32_t>> Known;
    std::lock_guard Guard(Lock);
    auto& [Address, Length] = Known[{ User::Current()->Pid, Name }];
    if (!Address) {
        std::ifstream File(User::SystemFile(Name), std::ios::binary);
        std::vector<char> Bytes((std::istreambuf_iterator<char>(File)), {});
        Address = Bytes.empty() ? 0 : User::AllocatePages(0, Bytes.size(), PAGE_READONLY);
        Length = (uint32_t)Bytes.size();
        if (Address) memcpy(UnicornMem::UcToHost(Address), Bytes.data(), Bytes.size());
    }
    *Size = Length;
    return Address;
}

static std::string NlsFile(uint32_t Type, uint32_t Id) {
    if (Type == 10) return "l_intl.nls";
    if (Type == 11) return Gaps::Text("c_%03u.nls", Id);
    static const std::map<uint32_t, const char*> kForms = { { 1, "normnfc.nls" }, { 2, "normnfd.nls" }, { 5, "normnfkc.nls" }, { 6, "normnfkd.nls" },
        { 13, "normidna.nls" } };
    auto Form = kForms.find(Id);
    return Type == 12 && Form != kForms.end() ? Form->second : "";
}

static void RegisterLanguages() {
    AddService("NtInitializeNlsFiles", [](uint64_t* Base, uint32_t* Locale, int64_t* CasingSize) {
        uint32_t Size, Casing;
        uint64_t Address = MapSystemFile("locale.nls", &Size);
        if (!Address) return kNotFound;
        MapSystemFile("l_intl.nls", &Casing);
        Store(Base, Address);
        Store(Locale, (uint32_t)kLanguage);
        Store(CasingSize, (int64_t)Casing);
        return kSuccess;
    });
    AddService("NtGetNlsSectionPtr", [](uint32_t Type, uint32_t Id, void*, uint64_t* Base, uint32_t* Size) {
        uint32_t Length = 0;
        auto Name = NlsFile(Type, Id);
        uint64_t Address = Name.empty() ? 0 : MapSystemFile(Name, &Length);
        if (!Address) return kNotFound;
        Store(Base, Address);
        Store(Size, Length);
        return kSuccess;
    });
    AddService("NtQueryDefaultLocale", [](uint8_t, uint32_t* Locale) {
        Store(Locale, (uint32_t)kLanguage);
        return kSuccess;
    });
    for (auto Name : { "NtQueryDefaultUILanguage", "NtQueryInstallUILanguage" })
        AddService(Name, [](uint16_t* Language) {
            Store(Language, kLanguage);
            return kSuccess;
        });
    AddService("NtIsUILanguageComitted", [] { return kSuccess; });
    AddService("NtGetMUIRegistryInfo", [](uint32_t, uint32_t* Size, void*) { // no languages besides the usual one
        Store(Size, 0u);
        return kSuccess;
    });
}

// ---- the process, its threads and the system ----

// The registers of a thread. The start of one that did not run yet is where Windows starts all of them:
// RtlUserThreadStart(start routine, argument).
static uint32_t GetContext(HANDLE Handle, CONTEXT* Guest) {
    auto Thread = User::ThreadOf(Handle);
    if (!Thread) return kInvalidHandle;
    CONTEXT Context;
    if (Thread == UnicornThread::GetCurrent()) Exceptions::CaptureContext(Thread->Engine, Context);
    else if (!UnicornThread::GetContext(Thread, Context)) return 0xC0000001;
    auto Out = UcPtr(Guest);
    Context.ContextFlags = Out->ContextFlags;
    *Out = Context;
    return kSuccess;
}

static uint32_t SetContext(HANDLE Handle, const CONTEXT* Guest) {
    auto Thread = User::ThreadOf(Handle);
    if (!Thread) return kInvalidHandle;
    CONTEXT Context = *UcPtr(Guest);
    if (Thread != UnicornThread::GetCurrent()) return UnicornThread::SetContext(Thread, Context) ? kSuccess : 0xC0000001;
    constexpr uint32_t kDebugRegisters = 0x10, kArchitecture = 0x100000;
    if (Context.ContextFlags & ~(kDebugRegisters | kArchitecture)) UnicornEmu::ContinueWith(Context);
    return kSuccess;
}

static void RegisterSettings() {
    // CSRSS: nothing in KEVLAR stands for it. What it shares with processes is in the PEB.
    AddService("CsrClientConnectToServer", [](const wchar_t*, uint32_t, void*, uint32_t, uint8_t* FromServer) {
        Store(FromServer, (uint8_t)0);
        return kSuccess;
    });
    AddService("CsrClientCallServer", [](void*, void*, uint32_t Number, uint32_t) {
        Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("CSRSS request 0x%x", Number), "returns STATUS_NOT_SUPPORTED");
        return kNotSupported;
    });
    AddService("NtQueryLicenseValue", [](UNICODE_STRING* Name, uint32_t*, void*, uint32_t, uint32_t*) {
        Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("license value %ls", ReadUnicodeString(Name).c_str()), "not found");
        return kNotFound;
    });
    AddService("NtSetInformationProcess", [](HANDLE, uint32_t Class, void*, uint32_t) {
        Gaps::Report(Gaps::Kind::Ignored, Gaps::Text("NtSetInformationProcess class %u", Class), "returns success");
        return kSuccess;
    });
    AddService("NtSetInformationThread", [](HANDLE, uint32_t Class, void*, uint32_t) {
        Gaps::Report(Gaps::Kind::Ignored, Gaps::Text("NtSetInformationThread class %u", Class), "returns success");
        return kSuccess;
    });
    AddService("NtGetContextThread", GetContext);
    AddService("NtSetContextThread", SetContext);
    AddService("NtSuspendThread", [](HANDLE Handle, uint32_t* Previous) {
        auto Thread = User::ThreadOf(Handle);
        if (!Thread) return kInvalidHandle;
        Store(Previous, (uint32_t)UnicornThread::Suspend(Thread));
        return kSuccess;
    });
    AddService("NtResumeThread", [](HANDLE Handle, uint32_t* Previous) {
        auto Thread = User::ThreadOf(Handle);
        if (!Thread) return kInvalidHandle;
        Store(Previous, (uint32_t)UnicornThread::Resume(Thread));
        return kSuccess;
    });
    AddService("NtQueryPerformanceCounter", [](int64_t* Counter, int64_t* Frequency) {
        Store(Counter, GuestClock::Qpc());
        Store(Frequency, GuestClock::kQpcFrequency);
        return kSuccess;
    });
    AddService("NtQuerySystemTime", [](int64_t* Out) {
        Store(Out, GuestClock::SystemTime());
        return kSuccess;
    });
}

void User::RegisterNtdll() {
    RegisterWaits();
    RegisterSynchronization();
    RegisterTokens();
    RegisterObjects();
    RegisterLanguages();
    RegisterSettings();
}
