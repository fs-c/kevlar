#include "user/process.h"
#include "base/logger.h"
#include "base/numbers.h"
#include "base/problems.h"
#include "engine/clock.h"
#include "engine/engine.h"
#include "engine/engine_internal.h"
#include "engine/gaps.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "engine/unwind.h"
#include "env/process_table.h"
#include "env/virtual_fs.h"
#include "kernel/callbacks.h"
#include "kernel/io/flt_manager.h"
#include "kernel/io/io_manager.h"
#include "kernel/ke/ke_apc.h"
#include "kernel/mm/process_memory.h"
#include "kernel/nt/nt_file.h"
#include "kernel/ps/ps_process.h"
#include "pe/pe_file.h"
#include "user/handlers.h"
#include "win32/pe_image.h"
#include "win32/text.h"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sys/mman.h>
#include <utility>

namespace fs = std::filesystem;
using User::Library;
using User::Process;

static constexpr uint64_t kUsualProgramBase = 0x140000000;

static std::shared_mutex ProcessLock;
static auto& All = *new std::vector<Process*>; // threads can outlive the end of a run

Process* User::Find(uint64_t Pid) {
    std::shared_lock Guard(ProcessLock);
    for (auto It = All.rbegin(); It != All.rend(); ++It) // the last one, if a given id was used before
        if ((*It)->Pid == Pid) return *It;
    return nullptr;
}

Process* User::Current() { return Find(UnicornMem::Space()); }

std::vector<Process*> User::Processes() {
    std::shared_lock Guard(ProcessLock);
    return All;
}

// ---- modules ----

static std::string Lower(std::string Text) {
    std::transform(Text.begin(), Text.end(), Text.begin(), [](unsigned char C) { return std::tolower(C); });
    return Text;
}

std::vector<const Library*> User::Modules() {
    auto P = Current();
    if (!P) return {};
    std::shared_lock Guard(P->ModuleLock);
    return P->Modules;
}

const Library* User::FindModule(std::string Name) {
    Name = ResolveName(Name);
    for (auto L : Modules())
        if (L->Name == Name) return L;
    return nullptr;
}

const Library* User::ModuleAt(uint64_t Address) {
    auto P = Current();
    if (!P) return nullptr;
    std::shared_lock Guard(P->ModuleLock);
    for (auto L : P->Modules)
        if (Address - L->Base < L->Size) return L;
    return nullptr;
}

// Maps a DLL and what it imports into the current process, unless they are there.
static bool Map(Process& P, const Library* L) {
    {
        std::unique_lock Guard(P.ModuleLock);
        if (std::find(P.Modules.begin(), P.Modules.end(), L) != P.Modules.end()) return true;
        auto Host = mmap(nullptr, L->Size, PROT_READ | PROT_WRITE, MAP_PRIVATE, L->Image, 0);
        if (Host == MAP_FAILED) return false;
        UnicornMem::TrackExisting(L->Base, Host, L->Size, L->Name.c_str(), PAGE_EXECUTE_WRITECOPY);
        ProcessMemory::ProtectImage(L->Base);
        P.Modules.push_back(L);
    }
    User::AddTlsIndex(P, *L);
    for (auto Other : L->Imports) Map(P, Other);
    std::unique_lock Guard(P.ModuleLock);
    P.Uninitialized.push_back(L); // after what it needs
    return true;
}

// "C:\..." -> "\Device\HarddiskVolume3\...", as drivers see it.
static std::wstring DevicePath(const std::string& Path) { return FilterManager::VolumeName() + Widen(Path).substr(2); }

static void AnnounceImage(const Process& P, const Library& L) { Callbacks::ImageLoaded(P.Pid, DevicePath(L.GuestPath), L.Base, L.Size, false); }

User::ImageFiles::~ImageFiles() {
    for (HANDLE Handle : Handles_) GuestFile::Close(Handle);
}

NTSTATUS User::ImageFiles::Open(const std::string& GuestPath, bool IsProgram) {
    if (!FilterManager::Active()) return STATUS_SUCCESS;
    constexpr ACCESS_MASK kReadExecute = 0x100021, kReadAttributes = 0x80; // with SYNCHRONIZE
    constexpr ULONG kSynchronousFile = 0x60, kShareReadDelete = 5;
    HANDLE Handle = nullptr;
    ULONG Information = 0;
    NTSTATUS Status = GuestFile::Open({ .Path = L"\\??\\" + Widen(GuestPath),
                                          .Access = kReadExecute | (IsProgram ? kReadAttributes : 0),
                                          .Options = kSynchronousFile,
                                          .Attributes = 0,
                                          .Share = kShareReadDelete },
        Handle, Information);
    if (Handle) Handles_.push_back(Handle);
    if (Status >= 0) Status = GuestFile::CreateSection(Handle, PAGE_EXECUTE, true);
    if (Status < 0) Logger::Log("{MAG}The image %s cannot be loaded: 0x%08x{RESET}\n", GuestPath.c_str(), (uint32_t)Status);
    return Status;
}

// The DLL and what it imports, without what is in the process already and what is known to need no file.
static void CollectNew(const Library* L, const std::vector<const Library*>& Loaded, std::vector<const Library*>& Out) {
    if (std::find(Loaded.begin(), Loaded.end(), L) != Loaded.end() || std::find(Out.begin(), Out.end(), L) != Out.end()) return;
    Out.push_back(L);
    for (auto Other : L->Imports) CollectNew(Other, Loaded, Out);
}

// The DLL, which is in the process afterwards. Why is only for null.
static const Library* MapModule(Process& P, const std::string& Name, NTSTATUS& Why) {
    Why = STATUS_DLL_NOT_FOUND;
    std::lock_guard Guard(P.LoadLock);
    if (auto Loaded = User::FindModule(Name)) return Loaded;
    std::optional<GuestClock::Working> Loading(std::in_place); // can take longer than other threads wait
    const Library* L = nullptr;
    if (Name.find_first_of("\\/") != std::string::npos) {
        auto NtPath = User::NtPathOf(Widen(Name));
        auto Path = Narrow(std::wstring_view(VirtualFs::DosPath(NtPath)));
        if (VirtualFs::Query(NtPath) && !Lower(Path).starts_with("c:\\windows\\system32\\"))
            L = User::LoadLibraryAt(VirtualFs::ToHostPath(NtPath), Path);
    }
    if (!L) L = User::LoadLibraryFile(Name, P.Program);
    if (!L) return nullptr;
    // Windows maps every DLL before it opens the next. Here all of them are asked for first, as none is unmapped again.
    User::ImageFiles Files;
    std::vector<const Library*> New;
    CollectNew(L, User::Modules(), New);
    Loading.reset(); // drivers can wait for other threads here
    for (auto Other : New) {
        NTSTATUS Status = User::IsKnownDll(*Other) ? STATUS_SUCCESS : Files.Open(Other->GuestPath);
        if (Status >= 0) continue;
        Why = Status;
        return nullptr;
    }
    Loading.emplace();
    size_t Known = User::Modules().size();
    if (!Map(P, L)) return nullptr;
    auto All = User::Modules();
    for (size_t I = Known; I < All.size(); I++) AddLoaderEntry(P, *All[I]);
    Loading.reset();
    for (size_t I = Known; I < All.size(); I++) AnnounceImage(P, *All[I]);
    return L;
}

const Library* User::LoadModule(const std::string& Name, NTSTATUS* Why) {
    auto& P = *Current();
    NTSTATUS Status = STATUS_SUCCESS;
    auto L = MapModule(P, Name, Status);
    // Also if it was there: another thread can still be initializing it.
    auto Refusing = L ? InitializeLibraries(P) : nullptr;
    if (Refusing) {
        Gaps::Report(Gaps::Kind::Ignored, "DLLs that are unloaded", Refusing->Name + " refuses to be loaded, but stays");
        Status = STATUS_DLL_INIT_FAILED;
    }
    if (Why) *Why = Status;
    return Refusing ? nullptr : L;
}

// ---- creating a process ----

static bool MapProgram(Process& P) {
    auto L = User::OpenProgram(P.Options.Program, P.Options.GuestPath);
    if (!L) return false;
    if (L->Base & 0xFFFF || User::IsReserved(L->Base, L->Size) || !UnicornMem::IsFree(L->Base, L->Size)) L->Base = kUsualProgramBase;
    auto Host = (uint8_t*)mmap(nullptr, L->Size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (Host == MAP_FAILED) return false;
    memcpy(Host, L->Pe->Image(), L->Pe->GetVirtualSize());
    UnicornEmu::RelocateImage(Host, L->Size, L->Base);
    Unwind::RegisterImage(Host, L->Size, L->Base, P.Pid);
    UnicornMem::TrackExisting(L->Base, Host, L->Size, L->Name.c_str(), PAGE_EXECUTE_WRITECOPY);
    ProcessMemory::ProtectImage(L->Base);
    P.Program = L;
    P.ConsoleTitle = Widen(L->GuestPath);
    P.Modules.push_back(L);
    User::AddTlsIndex(P, *L);
    return true;
}

// More slots of the program to fill, from a file.
static std::vector<User::Import> ReadPointerFile(const std::string& Path, uint64_t Size) {
    std::vector<User::Import> Result;
    if (Path.empty()) return Result;
    std::ifstream File(Path);
    std::string Line, Unusable;
    int Count = 0;
    while (std::getline(File, Line)) {
        if (Line.ends_with('\r')) Line.pop_back();
        if (Line.empty()) continue;
        auto Tab = Line.find('\t'), Mark = Line.find('!');
        auto Slot = Tab == std::string::npos ? std::nullopt : ParseNumber((Line.starts_with("0x") ? "" : "0x") + Line.substr(0, Tab));
        if (Slot && *Slot + 8 <= Size && Mark != std::string::npos && Mark > Tab + 1 && Mark + 1 < Line.size()) {
            Result.push_back({ Line.substr(Tab + 1, Mark - Tab - 1), Line.substr(Mark + 1), (uint32_t)*Slot });
        } else if (!Count++) {
            Unusable = Line;
        }
    }
    if (Count) {
        auto Text =
            "--program-pointers: " + std::to_string(Count) + " lines of " + Path + " are no RVA in the program, tab and DLL!Function: " + Unusable;
        Logger::Log("{YEL}%s{RESET}\n", Text.c_str());
        Problems::Add("request", Text);
    }
    Logger::Log("{CYN}Filling %zu slots from %s{RESET}\n", Result.size(), Path.c_str());
    return Result;
}

// Maps the DLLs of the program and points its slots to their functions.
static void BindProgram(Process& P) {
    for (auto Name : { "ntdll.dll", "kernel32.dll", "kernelbase.dll" })
        if (auto L = User::LoadLibraryFile(Name, P.Program)) Map(P, L);
    auto Image = (uint8_t*)UnicornMem::UcToHost(P.Program->Base);
    auto Imports = User::ImportsOf(Image, P.Program->Size);
    auto More = ReadPointerFile(P.Options.PointerFile, P.Program->Size);
    Imports.insert(Imports.end(), More.begin(), More.end());
    std::string Dll;
    for (auto& Import : Imports) {
        if (Import.Slot + 8ULL > P.Program->Size) continue;
        if (Import.Dll != Dll) {
            Dll = Import.Dll;
            if (auto L = User::LoadLibraryFile(Dll, P.Program)) Map(P, L);
        }
        auto Found = User::BindImport(*P.Program, Import.Dll, Import.Name);
        if (Found.In) Map(P, Found.In);
        memcpy(Image + Import.Slot, &Found.Address, 8);
    }
}

Process* User::Create(const Settings& Settings, const Creation& From) {
    auto P = new Process; // stays, as threads and summaries refer to it
    P->Options = Settings;
    P->From = From;
    P->EndEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (From.ParentPid) P->ParentPid = From.ParentPid;
    if (P->Options.GuestPath.empty()) P->Options.GuestPath = "C:\\Program\\" + fs::path(Settings.Program).filename().string();

    std::string Error;
    ProcessTable::Process Entry;
    Entry.Name = P->Options.GuestPath.substr(P->Options.GuestPath.find_last_of('\\') + 1);
    Entry.ImagePath = DevicePath(P->Options.GuestPath);
    Entry.StartedAfterBoot = GuestClock::InterruptTime();
    Entry.IsProgram = true;
    Entry.ParentPid = From.ParentPid;
    std::vector<ProcessTable::Process> Added;
    if (!ProcessTable::Add({ Entry }, Error, &Added)) {
        Logger::Log("{RED}Cannot add the process of %s: %s{RESET}\n", Entry.Name.c_str(), Error.c_str());
        return nullptr;
    }
    P->Pid = Added.front().Pid;
    P->Tid = Added.front().Tid;
    {
        std::unique_lock Guard(ProcessLock);
        All.push_back(P);
    }

    UnicornMem::InSpace Space(P->Pid);
    if (KusdBlock) UnicornMem::TrackExisting(USER_KUSD_BASE_UC, KusdBlock, 0x1000, "KUSER_SHARED_DATA (user)", PAGE_READONLY);
    bool Ok = MapProgram(*P);
    if (Ok) {
        BindProgram(*P);
        Ok = CreatePeb(*P);
    }
    if (auto Object = (_EPROCESS*)UnicornMem::UcToHost(Ok ? GetProcessObject(P->Pid) : 0)) {
        Object->Peb = (_PEB*)PebAddress();
        Object->SectionBaseAddress = (void*)P->Program->Base;
        Object->ObjectTable = (_HANDLE_TABLE*)UnicornMem::AllocateVariable(CurrentEngine(), 0x80, "HANDLE_TABLE"); // see ExEnumHandleTable
    }
    if (!Ok) {
        P->Ending = P->Ended = true;
        SetEvent(P->EndEvent);
        ProcessTable::Remove(P->Pid);
        return nullptr;
    }
    VirtualFs::AddOverlay(Entry.ImagePath, Settings.Program);
    Logger::Log(
        "{GRN}Program %s at 0x%llx, process %llu, with %zu modules{RESET}\n", Entry.Name.c_str(), P->Program->Base, P->Pid, P->Modules.size());
    return P;
}

// ---- the life of the process ----

ThreadContext* User::Start(Process& P, bool Suspended) {
    UnicornThread::AsProcess Context(P.Pid, GetProcessObject(P.Pid));
    uint64_t Entry = P.Options.EntryRva ? P.Options.EntryRva : P.Program->Pe->GetEP();
    P.LiveThreads++;
    // Runs on the first thread before the program does.
    auto Prepare = [&P] {
        for (auto L : Modules()) {
            ImageFiles File; // the program's was opened by who started it
            NTSTATUS Status = L == P.Program || IsKnownDll(*L) ? STATUS_SUCCESS : File.Open(L->GuestPath);
            if (Status < 0) return End(P, (uint32_t)Status);
            AnnounceImage(P, *L);
        }
        if (auto Refusing = InitializeLibraries(P)) {
            Logger::Log("{RED}%s cannot be initialized{RESET}\n", Refusing->Name.c_str());
            return End(P, 0xC0000142); // STATUS_DLL_INIT_FAILED
        }
        ProgramStarts(P);
        RunApcs();
    };
    auto Thread = UnicornThread::CreateUser(
        { .Routine = P.Program->Base + Entry, .First = PebAddress(), .ThreadId = P.Tid, .Suspended = true, .Before = Prepare });
    if (!Thread) {
        P.LiveThreads--;
        End(P, 1);
        return nullptr;
    }
    // As on Windows: the process and its first thread are announced before the thread runs, and
    // the images once it does.
    Callbacks::ProcessStart Start;
    Start.Pid = P.Pid;
    Start.Tid = P.Tid;
    Start.ParentPid = P.ParentPid;
    if (P.From.CreatorTid) {
        Start.CreatingPid = P.ParentPid;
        Start.CreatingTid = P.From.CreatorTid;
    }
    Start.ImagePath = L"\\??\\" + Widen(P.Options.GuestPath);
    Start.CommandLine = TextOf((const wchar_t*)P.CommandLineW);
    Callbacks::ProcessStarted(Start);
    if (Start.CreationStatus < 0) {
        End(P, (uint32_t)Start.CreationStatus);
        UnicornThread::Resume(Thread);
        return nullptr;
    }
    Callbacks::ThreadStarted(P.Pid, P.Tid, true, P.From.CreatorTid ? P.ParentPid : 0);
    if (!Suspended) UnicornThread::Resume(Thread);
    return Thread;
}

ThreadContext* User::StartThread(uint64_t Routine, uint64_t First, uint64_t Second, bool Suspended) {
    auto& P = *Current();
    if (P.Ending) return nullptr;
    UnicornThread::AsProcess Context(P.Pid, GetProcessObject(P.Pid));
    uint64_t Tid = ProcessTable::AddThread(P.Pid, 0);
    P.LiveThreads++;
    auto Thread = UnicornThread::CreateUser(
        { .Routine = Routine, .First = First, .Second = Second, .ThreadId = Tid, .Suspended = true, .Before = [] { ThreadStarts(), RunApcs(); } });
    if (!Thread) {
        P.LiveThreads--;
        ProcessTable::RemoveThread(Tid);
        return nullptr;
    }
    auto Creator = UnicornThread::GetCurrent(); // of another process for CreateRemoteThread
    Callbacks::ThreadStarted(P.Pid, Tid, true, Creator && Creator->User ? Creator->ProcessId : 0);
    if (!Suspended) UnicornThread::Resume(Thread);
    return Thread;
}

static void Signal(uint64_t Object) {
    if (auto Header = (_DISPATCHER_HEADER*)UnicornMem::UcToHost(Object)) Header->SignalState = 1;
}

static void SetExitCode(Process& P, uint32_t Code, const char* Detail) {
    if (P.Ending.exchange(true)) return;
    P.ExitCode = Code;
    Logger::Log("{CYN}The program %s ends with exit code %u (0x%x)%s{RESET}\n", P.Program ? P.Program->Name.c_str() : "", Code, Code, Detail);
}

void User::ThreadEnded(ThreadContext& Thread) {
    auto& P = *Find(Thread.ProcessId);
    if (P.Ending && !Thread.ExitCode) Thread.Result = P.ExitCode; // the end of the process stopped it
    Callbacks::ThreadStarted(P.Pid, Thread.ThreadId, false);
    Apcs::ThreadEnding(Thread.EthreadUcAddr);
    AbandonMutexes();
    ForgetApcs(Thread.ThreadId);
    IoManager::Cancel({ .Tid = Thread.ThreadId });
    P.LastThreadCode = (uint32_t)Thread.Result;
    P.Finishing++;
    if (--P.LiveThreads) {
        P.Finishing--;
        ProcessTable::RemoveThread(Thread.ThreadId);
        return;
    }
    SetExitCode(P, (uint32_t)Thread.Result, ", as its last thread did");
    uint64_t Eprocess = GetProcessObject(P.Pid);
    if (auto Object = (_EPROCESS*)UnicornMem::UcToHost(Eprocess)) {
        Object->ExitStatus = (NTSTATUS)P.ExitCode.load();
        Object->ExitTime.QuadPart = GuestClock::SystemTime();
    }
    SharedSections::ProcessEnded(P.Pid);
    Callbacks::ProcessEnded(P.Pid, Eprocess, P.ParentPid);
    Pipes::CancelAll(P.Pid);
    CloseHandles(P.Pid); // after the callbacks, as on Windows
    if (auto Object = (_EPROCESS*)UnicornMem::UcToHost(Eprocess)) Object->ObjectTable = nullptr;
    IoManager::Forget(P.Pid);
    ServiceEnded(P);
    EndConsoleLine(P);
    P.Ended = true;
    ProcessTable::Remove(P.Pid);
    Signal(Eprocess);
    UnicornMem::RemoveSpace(P.Pid);
    Unwind::ForgetImages(P.Pid);
    SetEvent(P.EndEvent);
}

void User::End(Process& P, uint32_t ExitCode, bool TellDlls) {
    auto Self = UnicornThread::GetCurrent();
    bool IsMine = Self && Self->User && Self->ProcessId == P.Pid;
    uint64_t Nobody = 0;
    if (IsMine && TellDlls) P.LastThread.compare_exchange_strong(Nobody, Self->ThreadId);
    SetExitCode(P, ExitCode, "");
    if (!P.LiveThreads && !P.Finishing && !P.Ended.exchange(true)) SetEvent(P.EndEvent); // no thread is there to do it
    // The thread that tells the DLLs has to finish that, unless somebody else terminates the process meanwhile.
    uint64_t Spared = IsMine || !Self ? P.LastThread.load() : 0;
    for (auto Thread : UnicornThread::List())
        if (Thread->User && Thread->ProcessId == P.Pid && Thread->Running && Thread != Self && Thread->ThreadId != Spared)
            UnicornThread::RequestStop(Thread);
    if (!IsMine) return;
    if (P.LastThread == Self->ThreadId && TellDlls) {
        for (int Ms = 0; P.LiveThreads > 1 && Ms < 200; Ms++) Sleep(1); // on Windows the others are gone by then
        ProcessLeaves();
    }
    UnicornEmu::StopCurrentThread();
}

bool User::AllEnded() {
    using Clock = std::chrono::steady_clock;
    struct Wait {
        Clock::time_point Since = Clock::now();
        bool TooLong = false;
    };
    static auto& Waits = *new std::map<Process*, Wait>; // called by the main thread only
    std::set<uint64_t> Running;                         // the processes that threads run in; the last one still does once it ended
    for (auto Thread : UnicornThread::List())
        if (Thread->User && Thread->Running) Running.insert(Thread->ProcessId);
    bool Result = true;
    for (auto P : Processes()) {
        if (P->Ended && !Running.contains(P->Pid)) continue;
        if (!P->Ending) {
            Result = false;
            continue;
        }
        auto& W = Waits[P];
        if (W.TooLong) continue;
        W.TooLong = Clock::now() - W.Since > std::chrono::seconds(10);
        if (W.TooLong) Logger::Log("{YEL}The threads of %s do not end{RESET}\n", P->Program->Name.c_str());
        else if (!P->Ended) End(*P, P->ExitCode);
        Result &= W.TooLong;
    }
    return Result;
}

bool User::IsEnding() {
    auto P = Current();
    return P && P->Ending;
}

bool User::HasEnded(uint64_t Pid) {
    auto P = Find(Pid);
    return !P || P->Ended;
}
