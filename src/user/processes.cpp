// What a program does with other processes: listing, opening and starting them.
#include "engine/clock.h"
#include "engine/engine.h"
#include "engine/gaps.h"
#include "env/process_table.h"
#include "env/virtual_fs.h"
#include "kernel/callbacks.h"
#include "kernel/nt/nt_file.h"
#include "kernel/ps/ps_process.h"
#include "user/handlers.h"

#include <algorithm>
#include <optional>

using User::Object;
using User::Store;

// ---- lists ----

// Next entry of a snapshot, or null at its end.
static const uint64_t* NextItem(HANDLE Snapshot, bool First) {
    auto Object = User::FindObject(Snapshot);
    if (!Object || Object->Type != User::Object::Kind::Snapshot) return User::Fail(6, (const uint64_t*)nullptr);
    if (First) Object->Next = 0;
    if (Object->Next >= Object->Items.size()) return User::Fail(18, (const uint64_t*)nullptr);
    return &Object->Items[Object->Next++];
}

template <typename Char> static int ProcessEntry(HANDLE Snapshot, uint8_t* Out, bool First) {
    auto Pid = NextItem(Snapshot, First);
    if (!Pid) return 0;
    auto Process = ProcessTable::FindByPid(*Pid);
    if (!Process) return ProcessEntry<Char>(Snapshot, Out, false); // it ended since
    Store(Out + 8, (uint32_t)Process->Pid);
    Store(Out + 0x1C, (uint32_t)(1 + Process->OtherThreads.size()));
    Store(Out + 0x20, (uint32_t)(Process->ParentPid ? Process->ParentPid : Process->Pid == 4 ? 0 : 4));
    Store(Out + 0x24, 8u);
    std::basic_string<Char> Name;
    if constexpr (sizeof(Char) == 2) Name = Widen(Process->Name);
    else Name = Process->Name;
    Name.resize(std::min<size_t>(Name.size(), 259));
    User::CopyText((Char*)(Out + 0x2C), Name);
    return 1;
}

static int ThreadEntry(HANDLE Snapshot, uint8_t* Out, bool First) {
    auto Tid = NextItem(Snapshot, First);
    if (!Tid) return 0;
    auto Process = ProcessTable::FindByTid(*Tid);
    Store(Out + 8, (uint32_t)*Tid);
    Store(Out + 12, (uint32_t)(Process ? Process->Pid : 4));
    Store(Out + 16, 8u);
    return 1;
}

static int ModuleEntry(HANDLE Snapshot, uint8_t* Out, bool First) {
    auto Base = NextItem(Snapshot, First);
    if (!Base) return 0;
    auto Module = User::ModuleAt(*Base);
    std::wstring Path;
    User::ModuleFileName(*Base, Path);
    auto Full = Narrow(std::wstring_view(Path)), Name = Full.substr(Full.find_last_of('\\') + 1);
    Store(Out + 8, (uint32_t)User::Current()->Pid);
    Store(Out + 0x18, Module->Base);
    Store(Out + 0x20, (uint32_t)Module->Size);
    Store(Out + 0x28, Module->Base);
    User::CopyText((char*)Out + 0x30, Name.substr(0, 255));
    User::CopyText((char*)Out + 0x130, Full.substr(0, 259));
    return 1;
}

// ---- opening ----

// Shows the drivers that the program opens a process or thread. The access that they leave.
static uint32_t Announce(uint64_t Object, bool Thread, uint32_t Access) {
    constexpr uint32_t kMaximumAllowed = 0x02000000, kAll = 0x1FFFFF;
    Callbacks::HandleOpen Open;
    Open.TargetObject = Object;
    Open.Thread = Thread;
    Open.DesiredAccess = Access & kMaximumAllowed ? kAll : Access;
    Callbacks::HandleOpened(Open);
    return Open.GrantedAccess;
}

static HANDLE OpenProcess(uint32_t Access, int Inherit, uint32_t Pid) {
    uint64_t Process = GetProcessObject(Pid);
    if (!Process || !Pid) return User::Fail(87, (HANDLE) nullptr);
    if (Pid == 4) return User::Fail(5, (HANDLE) nullptr);
    auto Target = User::Find(Pid);
    return User::AddObject({ .Type = Object::Kind::Process, .Pid = Pid, .Target = Target, .Access = Announce(Process, false, Access) }, Inherit);
}

static HANDLE OpenThread(uint32_t Access, int Inherit, uint32_t Tid) {
    uint64_t Thread = GetThreadObject(Tid);
    if (!Thread) return User::Fail(87, (HANDLE) nullptr);
    return User::AddObject(
        { .Type = Object::Kind::Thread, .Tid = Tid, .Thread = UnicornThread::FindById(Tid), .Access = Announce(Thread, true, Access) }, Inherit);
}

// The process table's entry for a handle; nothing, with the last error set, if there is none.
static std::optional<ProcessTable::Process> EntryOf(HANDLE Handle) {
    auto Object = User::FindObject(Handle);
    if (Handle != (HANDLE)-1 && (!Object || Object->Type != Object::Kind::Process)) return User::Fail(6, std::nullopt);
    auto Entry = ProcessTable::FindByPid(Object ? Object->Pid : User::Current()->Pid);
    if (!Entry) User::SetLastError(31);
    return Entry;
}

static int ExitCodeOf(HANDLE Handle, uint32_t* Code) {
    constexpr uint32_t kStillActive = 259;
    if (Handle == (HANDLE)-1) return Store(Code, kStillActive), 1;
    auto Object = User::FindObject(Handle);
    if (!Object || Object->Type != Object::Kind::Process) return User::Fail(6, 0);
    if (!(Object->Access & 0x1400)) return User::Fail(5, 0); // PROCESS_QUERY_(LIMITED_)INFORMATION
    Store(Code, Object->Target && Object->Target->Ended ? Object->Target->ExitCode.load() : kStillActive);
    return 1;
}

static int Terminate(HANDLE Handle, uint32_t Code) {
    if (Handle == (HANDLE)-1) return User::End(*User::Current(), Code), 1;
    auto Object = User::FindObject(Handle);
    if (!Object || Object->Type != Object::Kind::Process) return User::Fail(6, 0);
    if (!(Object->Access & 1)) return User::Fail(5, 0);
    if (Object->Target && Object->Target->Ended) return User::Fail(5, 0);
    if (Object->Target) User::End(*Object->Target, Code);
    else Gaps::Report(Gaps::Kind::Ignored, "TerminateProcess", "of a process that is only known by name");
    return 1;
}

static int DuplicateBetween(HANDLE From, HANDLE Source, HANDLE To, HANDLE* Target, uint32_t Access, int Inherit, uint32_t Options) {
    constexpr uint32_t kDuplicate = 0x40, kCloseSource = 1, kSameAccess = 2;
    uint64_t FromPid = User::ProcessOf(From, kDuplicate), ToPid = To ? User::ProcessOf(To, kDuplicate) : FromPid;
    if (!FromPid || !ToPid) return 0;
    HANDLE New;
    {
        UnicornMem::InSpace Space(FromPid);
        New = User::Duplicate(Source, ToPid, Options & kSameAccess ? 0 : Access, Inherit);
        if (New && (Options & kCloseSource)) User::CloseObject(Source);
    }
    if (!New) return User::Fail(6, 0);
    Store(Target, New);
    return 1;
}

// ---- starting ----

// The program that a command line names, as a path. It ends at a space only if it is in quotes
// or if there is a file up to there.
std::wstring User::ProgramOf(const std::wstring& CommandLine) {
    auto Existing = [](std::wstring Name) -> std::wstring {
        auto File = Name.substr(Name.find_last_of(L"\\/") + 1);
        if (File.find(L'.') == std::wstring::npos) Name += L".exe";
        if (Name.find_first_of(L"\\/:") != std::wstring::npos) return User::ProgramFile(Name).empty() ? L"" : Name;
        auto Own = Widen(User::Current()->Program->GuestPath);
        for (const auto& Directory : { Own.substr(0, Own.find_last_of(L'\\')), User::CurrentDirectory(), std::wstring(L"C:\\Windows\\System32"),
                 std::wstring(L"C:\\Windows") })
            if (auto Path = Directory + (Directory.ends_with(L'\\') ? L"" : L"\\") + Name; !User::ProgramFile(Path).empty()) return Path;
        return L"";
    };
    if (CommandLine.starts_with(L'"')) return Existing(CommandLine.substr(1, CommandLine.find(L'"', 1) - 1));
    for (size_t End = CommandLine.find(L' ');; End = CommandLine.find(L' ', End + 1)) {
        if (auto Path = Existing(CommandLine.substr(0, End)); !Path.empty()) return Path;
        if (End == std::wstring::npos) return L"";
    }
}

struct StartupInfo { // STARTUPINFOW and A
    uint32_t Size, Padding;
    uint64_t Reserved, Desktop, Title;
    uint32_t X, Y, Width, Height, Columns, Rows, Fill, Flags;
    uint16_t ShowWindow, MoreSize;
    uint32_t Padding2;
    uint64_t More, Standard[3];
};
static_assert(sizeof(StartupInfo) == 0x68);

struct ProcessInformation {
    HANDLE Process, Thread;
    uint32_t Pid, Tid;
};

template <typename Char> static std::wstring ReadEnvironment(const Char* Block) {
    std::wstring Result;
    for (;;) {
        std::wstring Entry = User::TextOf(Block);
        if (Entry.empty()) return Result;
        Block += Entry.size() + 1;
        Result += Entry + L'\0';
    }
}

template <typename Char>
static int CreateProcess(const Char* Application, const Char* CommandLine, const void* ProcessSecurity, const void* ThreadSecurity, int Inherit,
    uint32_t Flags, const void* Environment, const Char* Directory, const StartupInfo* Startup, ProcessInformation* Out) {
    constexpr uint32_t kSuspended = 4, kUnicodeEnvironment = 0x400, kUseHandles = 0x100;
    auto& Self = *User::Current();
    auto Info = *UcPtr(Startup);
    UcPtr(Out);
    User::Creation From;
    From.ParentPid = Self.Pid;
    From.CreatorTid = UnicornThread::GetCurrent()->ThreadId;
    From.CommandLine = CommandLine ? User::TextOf(CommandLine) : User::TextOf(Application);
    From.Directory = Directory ? User::TextOf(Directory) : User::CurrentDirectory();
    From.Environment = !Environment                    ? User::ReadEnvironmentOf(Self)
                       : (Flags & kUnicodeEnvironment) ? ReadEnvironment((const wchar_t*)Environment)
                                                       : ReadEnvironment((const char*)Environment);
    From.StartFlags = Info.Flags;
    From.ShowWindow = Info.ShowWindow;
    for (int I = 0; I < 3; I++) From.Standard[I] = Info.Flags & kUseHandles ? Info.Standard[I] : 0;
    auto Path = Application ? User::TextOf(Application) : User::ProgramOf(From.CommandLine);
    auto File = Path.empty() ? "" : User::ProgramFile(Path);
    Logger::Log(
        "{CYN}\tThe program starts %ls: %ls{RESET}\n", File.empty() ? L"a program that does not exist" : Path.c_str(), From.CommandLine.c_str());
    if (File.empty()) return User::Fail(2, 0);

    User::Process* New;
    User::ImageFiles Image;
    auto Full = Narrow(std::wstring_view(VirtualFs::DosPath(User::NtPathOf(Path))));
    VirtualFs::AddOverlay(L"\\??\\" + Widen(Full), File);
    if (NTSTATUS Status = Image.Open(Full, true); Status < 0) return User::Fail(User::ErrorOf(Status), 0);
    {
        GuestClock::Working Loading; // can take longer than other threads wait
        New = User::Create({ .Program = File, .GuestPath = Full }, From);
    }
    if (!New) return User::Fail(193, 0);
    if (Inherit) User::InheritHandles(Self.Pid, New->Pid);
    auto Thread = User::Start(*New, Flags & kSuspended);
    if (!Thread) return User::Fail(User::ErrorOf((NTSTATUS)New->ExitCode.load()), 0);

    ProcessInformation Result{ .Pid = (uint32_t)New->Pid, .Tid = (uint32_t)New->Tid };
    Result.Process = User::AddObject(
        { .Type = Object::Kind::Process, .Pid = New->Pid, .Target = New, .Access = Announce(GetProcessObject(New->Pid), false, 0x1FFFFF) },
        User::Inherits(ProcessSecurity));
    Result.Thread = User::AddObject(
        { .Type = Object::Kind::Thread, .Tid = New->Tid, .Thread = Thread, .Access = Announce(Thread->EthreadUcAddr, true, 0x1FFFFF) },
        User::Inherits(ThreadSecurity));
    Store(Out, Result);
    if (!(Flags & kSuspended)) UnicornThread::Resume(Thread);
    User::SetLastError(0);
    return 1;
}

static HANDLE CreateRemoteThread(HANDLE Process, void*, uint64_t, uint64_t Routine, uint64_t Argument, uint32_t Flags, uint32_t* Id) {
    auto Pid = User::ProcessOf(Process, 0x2A); // PROCESS_CREATE_THREAD | VM_OPERATION | VM_WRITE
    if (!Pid) return nullptr;
    ThreadContext* Thread;
    {
        UnicornMem::InSpace Space(Pid);
        Thread = User::StartThread(Routine, Argument, 0, true);
    }
    if (!Thread) return User::Fail(8, (HANDLE) nullptr);
    Store(Id, (uint32_t)Thread->ThreadId);
    HANDLE Handle = User::AddObject(
        { .Type = Object::Kind::Thread, .Tid = Thread->ThreadId, .Thread = Thread, .Access = Announce(Thread->EthreadUcAddr, true, 0x1FFFFF) });
    if (!(Flags & 4)) UnicornThread::Resume(Thread);
    return Handle;
}

void User::RegisterProcesses() {
    AddHandler("CreateToolhelp32Snapshot", [](uint32_t Flags, uint32_t Pid) {
        User::Object Snapshot{ User::Object::Kind::Snapshot };
        // One kind per snapshot is what programs ask for; processes win.
        if (Flags & 2)
            for (auto& P : ProcessTable::List()) Snapshot.Items.push_back(P.Pid);
        else if (Flags & 4)
            for (auto& P : ProcessTable::List()) {
                Snapshot.Items.push_back(P.Tid);
                for (auto Tid : P.OtherThreads) Snapshot.Items.push_back(Tid);
            }
        else if (Flags & 0x18) {
            if (Pid && Pid != User::Current()->Pid) return User::Fail(5, INVALID_HANDLE_VALUE);
            for (auto M : User::Modules()) Snapshot.Items.push_back(M->Base);
        }
        return User::AddObject(std::move(Snapshot));
    });
    AddHandler("Process32First", [](HANDLE S, uint8_t* Out) { return ProcessEntry<char>(S, Out, true); });
    AddHandler("Process32Next", [](HANDLE S, uint8_t* Out) { return ProcessEntry<char>(S, Out, false); });
    AddHandler("Process32FirstW", [](HANDLE S, uint8_t* Out) { return ProcessEntry<wchar_t>(S, Out, true); });
    AddHandler("Process32NextW", [](HANDLE S, uint8_t* Out) { return ProcessEntry<wchar_t>(S, Out, false); });
    AddHandler("Thread32First", [](HANDLE S, uint8_t* Out) { return ThreadEntry(S, Out, true); });
    AddHandler("Thread32Next", [](HANDLE S, uint8_t* Out) { return ThreadEntry(S, Out, false); });
    AddHandler("Module32First", [](HANDLE S, uint8_t* Out) { return ModuleEntry(S, Out, true); });
    AddHandler("Module32Next", [](HANDLE S, uint8_t* Out) { return ModuleEntry(S, Out, false); });
    AddHandler("OpenProcess", OpenProcess);
    AddHandler("OpenThread", OpenThread);
    AddHandler("GetProcessId", [](HANDLE Handle) {
        auto Entry = EntryOf(Handle);
        return Entry ? (uint32_t)Entry->Pid : 0u;
    });
    AddHandler("GetExitCodeProcess", ExitCodeOf);
    AddHandler("TerminateProcess", Terminate);
    AddHandler("DuplicateHandle", DuplicateBetween);
    AddHandler("CreateProcessA", CreateProcess<char>);
    AddHandler("CreateProcessW", CreateProcess<wchar_t>);
    AddHandler("CreateRemoteThread", CreateRemoteThread);
    AddHandler("QueryFullProcessImageNameW", [](HANDLE Handle, uint32_t, wchar_t* Out, uint32_t* Size) {
        auto Process = EntryOf(Handle);
        if (!Process) return 0;
        auto Path = Process->ImagePath.empty() ? L"C:\\Windows\\System32\\" + Widen(Process->Name) : VirtualFs::DosPath(Process->ImagePath);
        if (*UcPtr(Size) <= Path.size()) return Fail(122, 0);
        CopyText(Out, Path);
        *UcPtr(Size) = (uint32_t)Path.size();
        return 1;
    });
    AddHandler("CloseHandle", [](HANDLE Handle) { return CloseObject(Handle) || (IsOwn(Handle) && h_ZwClose(Handle) >= 0) ? 1 : Fail(6, 0); });
    AddHandler("SetHandleInformation", [](HANDLE Handle, uint32_t Mask, uint32_t Flags) {
        return !(Mask & 1) || SetInherit(Handle, Flags & 1) ? 1 : Fail(6, 0); // HANDLE_FLAG_INHERIT
    });
    AddHandler("GetHandleInformation", [](HANDLE Handle, uint32_t* Flags) {
        if (!IsOwn(Handle)) return Fail(6, 0);
        Store(Flags, GetInherit(Handle) ? 1u : 0u);
        return 1;
    });
}
