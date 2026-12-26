// System services that programs use and drivers do not: the ones below the functions of kernelbase.dll, which run their
// own code. What drivers use too has its handlers in kernel/.
#include "base/files.h"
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
#include "kernel/ps/ps_process.h"
#include "user/security.h"
#include "user/system_calls.h"
#include "win32/handles.h"

#include <algorithm>
#include <cstring>
#include <optional>

using namespace SystemCalls;
using User::Object;
using User::Store;

static constexpr uint16_t kLanguage = 0x409; // English (United States), as the locale and the code pages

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
    if (Error != 183) Security::Describe(Result, Attributes);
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

// ---- objects and files ----

static const wchar_t* TypeOf(HANDLE Handle) {
    if (VirtualReg::IsHandle(Handle)) return L"Key";
    if (auto Object = User::FindObject(Handle)) {
        switch (Object->Type) {
        case Object::Kind::Process: return L"Process";
        case Object::Kind::Thread: return L"Thread";
        case Object::Kind::Token: return L"Token";
        case Object::Kind::Device:
        case Object::Kind::SystemDevice:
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
        auto Bytes = ReadWholeFile(User::SystemFile(Name)).value_or(std::vector<uint8_t>{});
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

// The kernel reads them from one value of the registry: a header of 20 bytes, whose second field is the size of what follows,
// and entries { u16 size, name size, type, data size; u32 flags, reserved; name; data }.
static uint32_t QueryLicenseValue(UNICODE_STRING* Name, uint32_t* Type, void* Data, uint32_t Room, uint32_t* Size) {
    constexpr size_t kHeader = 20, kEntryHeader = 16;
    auto Wanted = ReadUnicodeString(Name);
    auto Policy = VirtualReg::ReadValue(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\ProductOptions", L"ProductPolicy")
                      .value_or(VirtualReg::Value{});
    auto Field = [&](size_t At) { return (size_t)(At + 2 <= Policy.Data.size() ? Policy.Data[At] | Policy.Data[At + 1] << 8 : 0); };
    for (size_t At = kHeader; Field(At) >= kEntryHeader && At + Field(At) <= Policy.Data.size(); At += Field(At)) {
        size_t NameSize = Field(At + 2), DataSize = Field(At + 6);
        if (kEntryHeader + NameSize + DataSize > Field(At)) break;
        std::wstring Found((const wchar_t*)(Policy.Data.data() + At + kEntryHeader), NameSize / sizeof(wchar_t));
        if (_wcsicmp(Found.c_str(), Wanted.c_str()) != 0) continue;
        Store(Type, (uint32_t)Field(At + 4));
        Store(Size, (uint32_t)DataSize);
        if (Room < DataSize) return kTooSmall;
        if (DataSize) memcpy(UcBuffer(Data, DataSize), Policy.Data.data() + At + kEntryHeader + NameSize, DataSize);
        return kSuccess;
    }
    if (Policy.Data.empty()) Gaps::Report(Gaps::Kind::Missing, Gaps::Text("license value %ls", Wanted.c_str()), "the registry has none");
    return kNotFound;
}

// Events for traces. Nobody records any, so they are written to nowhere, as on a computer where no trace runs.
static void RegisterTracing() {
    static constexpr auto kRegister = [](uint64_t* Handle) {
        static std::atomic<uint64_t> Next = 0x1000;
        Store(Handle, Next += 0x10);
        return 0u;
    };
    AddService("EtwEventRegister", [](void*, void*, void*, uint64_t* Handle) { return kRegister(Handle); });
    AddService("EtwRegisterTraceGuidsW",
        [](void*, void*, void*, uint32_t, void*, const wchar_t*, const wchar_t*, uint64_t* Handle) { return kRegister(Handle); });
    for (auto Name : { "EtwEventUnregister", "EtwUnregisterTraceGuids", "EtwEventSetInformation", "EtwEventEnabled", "EtwEventProviderEnabled",
             "EtwEventWrite", "EtwEventWriteTransfer", "EtwEventWriteEx", "EtwEventWriteString" })
        AddService(Name, [] { return 0u; });
}

// The thread pool. DLLs of Windows create timers and waits as they start: to report what they used, and to notice settings
// that change. Nothing is called here.
static void RegisterThreadPool() {
    static constexpr auto kCreate = [](uint64_t* Out, uint64_t Callback) {
        uint64_t Item = User::HeapAllocate(0x168);
        if (Item) memcpy(UcBuffer((void*)Item, 8), &Callback, 8);
        Store(Out, Item);
        return Item ? kSuccess : 0xC0000017;
    };
    static constexpr auto kReport = [](const char* What, const uint64_t* Item) {
        Gaps::Report(Gaps::Kind::Undelivered, What, UnicornEmu::DescribeAddress(*UcPtr(Item)) + " is not called");
    };
    for (auto Name : { "TpAllocTimer", "TpAllocWait" })
        AddService(Name, [](uint64_t* Out, uint64_t Callback, void*, void*) { return kCreate(Out, Callback); });
    AddService("TpSetTimer", [](const uint64_t* Timer, const int64_t* When, uint32_t, uint32_t) {
        if (When) kReport("timers of the thread pool", Timer); // null stops it
    });
    static constexpr auto kWait = [](const uint64_t* Wait, HANDLE Object) {
        if (Object) kReport("waits of the thread pool", Wait);
        return 0u; // whether there was one before
    };
    AddService("TpSetWait", [](const uint64_t* Wait, HANDLE Object, const int64_t*) { kWait(Wait, Object); });
    AddService("TpSetWaitEx", [](const uint64_t* Wait, HANDLE Object, const int64_t*, void*) { return kWait(Wait, Object); });
    for (auto Name : { "TpWaitForTimer", "TpWaitForWait" }) AddService(Name, [](void*, uint32_t) {});
    for (auto Name : { "TpReleaseTimer", "TpReleaseWait" }) AddService(Name, [](uint64_t Item) { User::HeapRelease(Item); });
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
    AddService("NtQueryLicenseValue", QueryLicenseValue);
    AddService("NtQueryWnfStateData", [](const uint64_t* Name, void*, void*, uint32_t* ChangeStamp, void*, uint32_t* Size) {
        Gaps::Report(Gaps::Kind::Invented, "states that other programs publish", Gaps::Text("WNF 0x%llx: never published", *UcPtr(Name)));
        Store(ChangeStamp, 0u);
        Store(Size, 0u);
        return kSuccess;
    });
    // Features of Windows that are switched on and off while it runs: they stay as they are. ntdll.dll's own code for that relies
    // on what its loader sets up.
    AddService("RtlRegisterFeatureConfigurationChangeNotification", [](void*, void*, uint64_t* ChangeStamp, uint64_t* Registration) {
        if (ChangeStamp) Store(ChangeStamp, 0ULL);
        Store(Registration, 1ULL);
        return kSuccess;
    });
    AddService("RtlUnregisterFeatureConfigurationChangeNotification", [](void*) {});
    AddService("NtSetInformationProcess", [](HANDLE Handle, uint32_t Class, void* Data, uint32_t Size) {
        constexpr uint32_t kConsoleHostProcess = 49;
        if (auto Target = User::Find(ProcessIdFromHandle(Handle)); Class == kConsoleHostProcess && Target) {
            if (Size != 8) return kLengthMismatch;
            Target->ConsoleHost = *UcPtr((const uint64_t*)Data);
            return kSuccess;
        }
        Gaps::Report(Gaps::Kind::Ignored, Gaps::Text("NtSetInformationProcess class %u", Class), "returns success");
        return kSuccess;
    });
    AddService("NtSetInformationThread", [](HANDLE, uint32_t Class, void* Data, uint32_t Size) {
        constexpr uint32_t kImpersonationToken = 5;
        if (Class == kImpersonationToken && Size == 8 && !*UcPtr((const uint64_t*)Data)) return kSuccess; // back to the process's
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
    // Heaps have tags only if a debugger asked for them.
    AddService("RtlCreateTagHeap", [](void*, uint32_t, const wchar_t*, const wchar_t*) { return 0u; });
    AddService("RtlDisownModuleHeapAllocation", [](void*, void*) { return kSuccess; });            // matters when the module is unloaded
    AddService("NtGetCurrentProcessorNumberEx", [](uint32_t* Out) { return Store(Out, 0u), 0u; }); // as the KPCR of every thread has it
    AddService("NtQuerySystemTime", [](int64_t* Out) {
        Store(Out, GuestClock::SystemTime());
        return kSuccess;
    });
}

void User::RegisterNtdll() {
    RegisterWaits();
    RegisterSynchronization();
    Security::RegisterHandlers();
    RegisterObjects();
    RegisterLanguages();
    RegisterTracing();
    RegisterThreadPool();
    RegisterSettings();
}
