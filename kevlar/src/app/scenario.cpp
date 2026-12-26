#include "app/scenario.h"
#include "base/files.h"
#include "engine/coverage.h"

#include "base/events.h"
#include "base/json.h"
#include "base/logger.h"
#include "base/problems.h"
#include "engine/clock.h"
#include "engine/engine.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "env/process_table.h"
#include "kernel/callbacks.h"
#include "kernel/io/flt_manager.h"
#include "kernel/io/io_device.h"
#include "kernel/ke/ke_apc.h"
#include "kernel/io/io_manager.h"
#include "kernel/ps/ps_process.h"
#include "nt/ntoskrnl_struct.h"
#include "win32/text.h"

#include <atomic>
#include <cerrno>
#include <cmath>
#include <charconv>
#include <chrono>
#include <csignal>
#include <fcntl.h>
#include <mutex>
#include <set>
#include <spawn.h>
#include <sstream>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>

namespace {

struct ActionSpec {
    const char* Name;
    int Values;            // required positional values
    const char* Arguments; // for Help()
    std::set<std::string> Keys;
};

const std::vector<ActionSpec>& Specs() {
    static const std::vector<ActionSpec> kSpecs = {
        { "process-start", 1, "NAME [pid=] [tid=] [parent=PID] [by=PID] [path=NT-PATH] [cmdline=TEXT]",
            { "pid", "tid", "parent", "by", "path", "cmdline" } },
        { "process-exit", 1, "PID", {} },
        { "thread-start", 1, "PID [tid=]", { "tid" } },
        { "thread-exit", 1, "TID", {} },
        { "image-load", 2, "PID NT-PATH [base=] [size=]", { "base", "size" } },
        { "handle-open", 1, "PID [thread=TID] [by=PID] [access=MASK] [kernel=1]", { "thread", "by", "access", "kernel" } },
        { "open", 1, "DEVICE [by=PID]", { "by" } },
        { "close", 1, "DEVICE [by=PID]", { "by" } },
        { "ioctl", 2, "DEVICE CODE [in=HEX] [out=SIZE] [by=PID]", { "in", "out", "by" } },
        { "read", 2, "DEVICE SIZE [by=PID]", { "by" } },
        { "write", 2, "DEVICE HEX [by=PID]", { "by" } },
        { "file-open", 1, "NT-PATH [access=MASK] [disposition=N] [options=N] [by=PID]", { "access", "disposition", "options", "by" } },
        { "file-read", 2, "NT-PATH SIZE [offset=N] [io=irp|fast|paging] [by=PID]", { "offset", "io", "by" } },
        { "file-write", 2, "NT-PATH HEX [offset=N] [io=irp|fast|paging] [by=PID]", { "offset", "io", "by" } },
        { "file-query", 1, "NT-PATH [class=N] [size=N] [by=PID]", { "class", "size", "by" } },
        { "file-set", 3, "NT-PATH CLASS HEX [by=PID]", { "by" } },
        { "file-rename", 2, "NT-PATH NEW-NT-PATH [replace=1] [by=PID]", { "replace", "by" } },
        { "file-delete", 1, "NT-PATH [by=PID]", { "by" } },
        { "file-list", 1, "NT-PATH [class=N] [pattern=TEXT] [size=N] [restart=1] [single=1] [by=PID]",
            { "class", "pattern", "size", "restart", "single", "by" } },
        { "file-map", 1, "NT-PATH [protection=MASK] [image=1] [by=PID]", { "protection", "image", "by" } },
        { "file-close", 1, "NT-PATH [by=PID]", { "by" } },
    };
    return kSpecs;
}

const ActionSpec* FindSpec(const std::string& Name) {
    for (auto& Spec : Specs())
        if (Name == Spec.Name) return &Spec;
    return nullptr;
}

std::optional<uint64_t> Number(const std::string& Text) {
    std::string_view View = Text;
    int Base = 10;
    if (View.starts_with("0x") || View.starts_with("0X")) {
        View.remove_prefix(2);
        Base = 16;
    }
    uint64_t Value = 0;
    auto [End, Error] = std::from_chars(View.data(), View.data() + View.size(), Value, Base);
    if (View.empty() || Error != std::errc() || End != View.data() + View.size()) return std::nullopt;
    return Value;
}

std::optional<std::vector<uint8_t>> Hex(const std::string& Text) {
    if (Text.size() % 2) return std::nullopt;
    std::vector<uint8_t> Bytes;
    for (size_t I = 0; I < Text.size(); I += 2) {
        uint8_t Byte;
        auto [End, Error] = std::from_chars(Text.data() + I, Text.data() + I + 2, Byte, 16);
        if (Error != std::errc() || End != Text.data() + I + 2) return std::nullopt;
        Bytes.push_back(Byte);
    }
    return Bytes;
}

std::string ToHex(const uint8_t* Data, size_t Size) {
    static const char kDigits[] = "0123456789abcdef";
    std::string Text;
    for (size_t I = 0; I < Size; I++) {
        Text += kDigits[Data[I] >> 4];
        Text += kDigits[Data[I] & 15];
    }
    return Text;
}

// Splits a line into words; "..." keeps spaces, also after key=. A # that starts a word outside
// quotes starts a comment.
std::optional<std::vector<std::string>> Words(const std::string& Line) {
    std::vector<std::string> Words;
    std::string Word;
    bool Quoted = false, InWord = false;
    for (char C : Line) {
        if (C == '"') {
            Quoted = !Quoted;
            InWord = true;
        } else if (!Quoted && !InWord && C == '#') {
            break;
        } else if (!Quoted && (C == ' ' || C == '\t')) {
            if (InWord) Words.push_back(Word);
            Word.clear();
            InWord = false;
        } else {
            Word += C;
            InWord = true;
        }
    }
    if (Quoted) return std::nullopt;
    if (InWord) Words.push_back(Word);
    return Words;
}

// Which arguments must be numbers.
const std::set<std::string> kNumericKeys = { "pid", "tid", "parent", "by", "base", "size", "thread", "access", "kernel", "out", "disposition",
    "options", "offset", "class", "replace", "restart", "single", "protection", "image" };

std::string CheckStep(const Scenario::Step& Step) {
    auto Spec = FindSpec(Step.Action);
    if (!Spec) return "unknown action " + Step.Action;
    if ((int)Step.Values.size() != Spec->Values) return Step.Action + " takes " + Spec->Arguments;
    for (auto& [Key, Value] : Step.Named) {
        if (!Spec->Keys.contains(Key)) return Step.Action + " has no argument " + Key;
        if (kNumericKeys.contains(Key) && !Number(Value)) return Key + " must be a number";
        if (Key == "in" && !Hex(Value)) return "in must be hex bytes";
        if (Key == "io" && Value != "irp" && Value != "fast" && Value != "paging") return "io must be irp, fast or paging";
    }
    auto NumberAt = [&](size_t I) { return Number(Step.Values[I]).has_value(); };
    const std::string& Action = Step.Action;
    if ((Action == "process-exit" || Action == "thread-start" || Action == "thread-exit" || Action == "image-load" || Action == "handle-open") &&
        !NumberAt(0))
        return Action + ": the first value must be an id";
    if ((Action == "ioctl" || Action == "read" || Action == "file-read") && !NumberAt(1)) return Action + ": the second value must be a number";
    if ((Action == "write" || Action == "file-write") && !Hex(Step.Values[1])) return Action + ": the data must be hex bytes";
    if (Action == "file-set" && (!NumberAt(1) || !Hex(Step.Values[2]))) return Action + ": the class must be a number and the data hex bytes";
    return "";
}

// ---- running ----

std::mutex ResultLock;
std::vector<std::string> Results;
std::atomic<bool> Done = true, ClientDone = true;
std::atomic<bool> Ending = false; // the run is over: no more steps
std::atomic<size_t> StepsLeft = 0;
int64_t StartTime = 0;           // when DriverEntry returned
std::mutex StepLock;             // steps run one at a time
std::mutex ClientLock;           // for all about the client
int ToClient = -1;               // its standard input
std::string Client;              // the command; empty: there is none
pid_t ClientPid = 0;             // 0: it did not start, or its end is known
std::optional<int> ClientStatus; // as waitpid gives it

uint64_t Get(const Scenario::Step& Step, const char* Key, uint64_t Fallback) {
    auto It = Step.Named.find(Key);
    return It == Step.Named.end() ? Fallback : *Number(It->second);
}

uint64_t Value(const Scenario::Step& Step, size_t Index) { return *Number(Step.Values[Index]); }

// Marks a process or thread object as ended, so that waits for it end.
void Signal(uint64_t Object) {
    if (auto Header = (_DISPATCHER_HEADER*)UnicornMem::UcToHost(Object)) Header->SignalState = 1;
}

// The device a name means: \Device\X, or a symbolic link such as \??\X, \DosDevices\X or \\.\X.
uint64_t FindDevice(const std::string& Name, std::wstring& Canonical) {
    auto Wide = Widen(Name);
    std::wstring Link = Wide;
    for (const wchar_t* Prefix : { L"\\\\.\\", L"\\??\\", L"\\DosDevices\\", L"\\GLOBAL??\\" })
        if (Wide.starts_with(Prefix)) Link = L"\\DosDevices\\" + Wide.substr(wcslen(Prefix));
    for (auto& Candidate : { Wide, Link }) {
        if (uint64_t Device = DeviceTracker::FindByName(Candidate)) {
            Canonical = Candidate;
            return Device;
        }
    }
    return 0;
}

struct OpenFile {
    uint64_t Device, File;
};
std::map<std::pair<std::wstring, uint64_t>, OpenFile> OpenFiles; // by device and opening process

std::string StatusText(NTSTATUS Status) {
    char Text[16];
    snprintf(Text, sizeof(Text), "0x%08x", (uint32_t)Status);
    return Text;
}

std::map<std::pair<std::wstring, uint64_t>, uint64_t> FileObjects; // by lower-case path and opening process

// The names in a directory listing (NtQueryDirectoryFile) of a class whose layout is known.
std::vector<std::string> ListedNames(const std::vector<uint8_t>& Data, uint64_t Class) {
    static const std::map<uint64_t, std::pair<size_t, size_t>> kLayout = { { 1, { 0x3C, 0x40 } }, { 2, { 0x3C, 0x44 } }, { 3, { 0x3C, 0x5E } },
        { 12, { 0x8, 0xC } }, { 37, { 0x3C, 0x68 } }, { 38, { 0x3C, 0x50 } } };
    std::vector<std::string> Names;
    auto Layout = kLayout.find(Class);
    if (Layout == kLayout.end()) return Names;
    auto [LengthAt, NameAt] = Layout->second;
    for (size_t Entry = 0; Entry + NameAt <= Data.size();) {
        uint32_t Next = *(const uint32_t*)&Data[Entry], Length = *(const uint32_t*)&Data[Entry + LengthAt];
        if (Entry + NameAt + Length > Data.size()) break;
        Names.push_back(Narrow(std::wstring((const wchar_t*)&Data[Entry + NameAt], Length / sizeof(wchar_t))));
        if (!Next) break;
        Entry += Next;
    }
    return Names;
}

// What a step did, in words and for summary.json.
struct Outcome {
    Json::Object Members;
    std::string Summary;
    std::string Problem; // why it could not do what was asked for; empty if it could

    void Fail(const std::string& Why) {
        Summary = Problem = Why;
        Members.Add("error", Json::String(Why));
    }
};

// A file operation of a process, through the file system filters.
void RunFileStep(const Scenario::Step& Step, uint64_t By, Outcome& Outcome) {
    auto& Result = Outcome.Members;
    auto& Action = Step.Action;
    auto Path = Widen(Step.Values[0]);
    std::wstring Key = Path;
    for (auto& C : Key) C = (wchar_t)towlower(C);
    auto Opened = FileObjects.find({ Key, By });
    if (Action != "file-open" && Opened == FileObjects.end()) return Outcome.Fail("not open; use file-open first, with the same by=");
    auto Requestor = FilterManager::Requestor::Process(By);
    FilterManager::Io Options;
    Options.Offset = Step.Named.contains("offset") ? (int64_t)Get(Step, "offset", 0) : -1;
    if (auto Io = Step.Named.find("io"); Io != Step.Named.end())
        Options.Path = Io->second == "fast"     ? FilterManager::IoPath::FastIo
                       : Io->second == "paging" ? FilterManager::IoPath::Paging
                                                : FilterManager::IoPath::Irp;
    FilterManager::Result Io;
    std::string Detail;
    if (Action == "file-open") {
        if (Opened != FileObjects.end()) return Outcome.Fail("already open by this process");
        uint64_t FileObject = 0;
        // FILE_GENERIC_READ, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE
        Io = FilterManager::Create({ .Path = Path,
                                       .Access = (ACCESS_MASK)Get(Step, "access", 0x120089),
                                       .Disposition = (ULONG)Get(Step, "disposition", 1),
                                       .Options = (ULONG)Get(Step, "options", 0x60) },
            Requestor, FileObject);
        if (FileObject) FileObjects[{ Key, By }] = FileObject;
    } else if (Action == "file-read") {
        Io = FilterManager::Read(Opened->second, Requestor, (ULONG)Value(Step, 1), Options);
        Result.Add("data", Json::String(ToHex(Io.Data.data(), Io.Data.size())));
    } else if (Action == "file-write") {
        auto Data = *Hex(Step.Values[1]);
        Io = FilterManager::Write(Opened->second, Requestor, (ULONG)Data.size(), Data.data(), Options);
    } else if (Action == "file-query") {
        // FileBasicInformation: times and attributes.
        Io = FilterManager::Query(Opened->second, Requestor, (ULONG)Get(Step, "class", 4), (ULONG)Get(Step, "size", 0x100));
        Result.Add("out", Json::String(ToHex(Io.Data.data(), Io.Data.size())));
    } else if (Action == "file-set") {
        Io = FilterManager::SetInformation(Opened->second, Requestor, (ULONG)Value(Step, 1), *Hex(Step.Values[2]));
    } else if (Action == "file-rename") {
        // FILE_RENAME_INFORMATION: ReplaceIfExists, RootDirectory, FileNameLength, FileName.
        auto Target = Widen(Step.Values[1]);
        std::vector<uint8_t> Information(0x14 + Target.size() * sizeof(wchar_t));
        Information[0] = Get(Step, "replace", 0) ? 1 : 0;
        *(uint32_t*)&Information[0x10] = (uint32_t)(Target.size() * sizeof(wchar_t));
        memcpy(&Information[0x14], Target.data(), Target.size() * sizeof(wchar_t));
        Io = FilterManager::SetInformation(Opened->second, Requestor, 10, Information);
    } else if (Action == "file-delete") {
        Io = FilterManager::SetInformation(Opened->second, Requestor, 13, { 1 }); // FileDispositionInformation: DeleteFile
    } else if (Action == "file-list") {
        uint64_t Class = Get(Step, "class", 1); // FileDirectoryInformation
        std::optional<std::wstring> Pattern;
        if (auto It = Step.Named.find("pattern"); It != Step.Named.end()) Pattern = Widen(It->second);
        Io = FilterManager::QueryDirectory(
            Opened->second, Requestor, (ULONG)Class, (ULONG)Get(Step, "size", 0x1000), Pattern, Get(Step, "restart", 0), Get(Step, "single", 0));
        Result.Add("out", Json::String(ToHex(Io.Data.data(), Io.Data.size())));
        std::vector<std::string> Names;
        for (auto& Name : ListedNames(Io.Data, Class)) Names.push_back(Json::String(Name));
        Result.Add("names", Json::Array(Names));
        Detail = ", " + std::to_string(Names.size()) + " names";
    } else if (Action == "file-map") {
        // PAGE_EXECUTE by default: as an image is mapped.
        Io = FilterManager::CreateSection(Opened->second, Requestor, (ULONG)Get(Step, "protection", 0x10), Get(Step, "image", 0));
    } else if (Action == "file-close") {
        Io = FilterManager::Close(Opened->second, Requestor);
        FileObjects.erase(Opened);
    }
    Result.Add("status", Json::String(StatusText(Io.Status)))
        .Add("information", Json::Number(Io.Information))
        .Add("callbacks", Json::Number(Io.Callbacks));
    Outcome.Summary = "status " + StatusText(Io.Status) + ", " + std::to_string(Io.Callbacks) + " filter callbacks" + Detail;
}

// Runs one step; adds what happened to the outcome.
void RunStep(const Scenario::Step& Step, Outcome& Outcome) {
    auto& Result = Outcome.Members;
    auto& Summary = Outcome.Summary;
    auto& Action = Step.Action;
    uint64_t By = Get(Step, "by", 4);
    uint64_t ByObject = By == 4 ? 0 : GetProcessObject(By);
    if (By != 4 && !ByObject) return Outcome.Fail("process " + std::to_string(By) + " (by=) does not exist");
    UnicornThread::AsProcess Context(ByObject ? By : 0, ByObject);

    if (Action == "process-start") {
        ProcessTable::Process Process;
        Process.Name = Step.Values[0];
        Process.Pid = Get(Step, "pid", 0);
        Process.Tid = Get(Step, "tid", 0);
        Process.ParentPid = Get(Step, "parent", By);
        auto Path = Step.Named.contains("path") ? Step.Named.at("path") : "\\Device\\HarddiskVolume3\\Program Files\\" + Process.Name;
        Process.ImagePath = Widen(Path);
        Process.StartedAfterBoot = GuestClock::InterruptTime();
        std::string Error;
        std::vector<ProcessTable::Process> List;
        if (!ProcessTable::Add({ Process }, Error, &List, ProcessTable::kUnnamedIds)) return Outcome.Fail(Error);
        auto& Added = List[0];
        // As on Windows: the images are mapped, then the process and its first thread are announced.
        uint64_t ImageBase = 0x7FF600000000ULL + (Added.Pid << 20);
        int Calls = Callbacks::ImageLoaded(Added.Pid, Process.ImagePath, ImageBase, 0x200000, false);
        Calls += Callbacks::ImageLoaded(Added.Pid, L"\\Device\\HarddiskVolume3\\Windows\\System32\\ntdll.dll", 0x7FFB00000000ULL, 0x26C000, false);
        Callbacks::ProcessStart Start;
        Start.Pid = Added.Pid;
        Start.Tid = Added.Tid;
        Start.ParentPid = Process.ParentPid;
        Start.ImagePath = Process.ImagePath;
        Start.CommandLine = Widen(Step.Named.contains("cmdline") ? Step.Named.at("cmdline") : "\"" + Path + "\"");
        Start.CreatingPid = By;
        Calls += Callbacks::ProcessStarted(Start);
        Result.Add("pid", Json::Number(Added.Pid)).Add("tid", Json::Number(Added.Tid));
        if (Start.CreationStatus < 0) {
            ProcessTable::Remove(Added.Pid);
            Result.Add("denied", Json::String(StatusText(Start.CreationStatus)));
            Summary = "denied with " + StatusText(Start.CreationStatus);
        } else {
            Calls += Callbacks::ThreadStarted(Added.Pid, Added.Tid, true);
            Summary = "pid " + std::to_string(Added.Pid) + ", tid " + std::to_string(Added.Tid);
        }
        Result.Add("callbacks", Json::Number(Calls));
        Summary += ", " + std::to_string(Calls) + " callbacks";
    } else if (Action == "process-exit") {
        uint64_t Pid = Value(Step, 0);
        auto Process = ProcessTable::FindByPid(Pid);
        if (!Process || Pid == 4) return Outcome.Fail("no such process");
        uint64_t Eprocess = GetProcessObject(Pid);
        int Calls = 0;
        std::vector<uint64_t> Threads = Process->OtherThreads;
        Threads.push_back(Process->Tid);
        for (uint64_t Tid : Threads) {
            uint64_t Ethread = GetThreadObject(Tid);
            Calls += Callbacks::ThreadStarted(Pid, Tid, false);
            Apcs::ThreadEnding(Ethread);
            Signal(Ethread);
        }
        Calls += Callbacks::ProcessEnded(Pid, Eprocess, Process->ParentPid ? Process->ParentPid : 4);
        ProcessTable::Remove(Pid);
        Signal(Eprocess);
        Result.Add("callbacks", Json::Number(Calls));
        Summary = std::to_string(Calls) + " callbacks";
    } else if (Action == "thread-start") {
        uint64_t Pid = Value(Step, 0);
        uint64_t Tid = ProcessTable::AddThread(Pid, Get(Step, "tid", 0), ProcessTable::kUnnamedIds);
        if (!Tid) return Outcome.Fail("no such process, or the id is taken");
        int Calls = Callbacks::ThreadStarted(Pid, Tid, true);
        Result.Add("tid", Json::Number(Tid)).Add("callbacks", Json::Number(Calls));
        Summary = "tid " + std::to_string(Tid) + ", " + std::to_string(Calls) + " callbacks";
    } else if (Action == "thread-exit") {
        uint64_t Tid = Value(Step, 0);
        auto Process = ProcessTable::FindByTid(Tid);
        if (!Process || Process->Tid == Tid) return Outcome.Fail("no such thread (main threads end with their process)");
        uint64_t Ethread = GetThreadObject(Tid);
        int Calls = Callbacks::ThreadStarted(Process->Pid, Tid, false);
        ProcessTable::RemoveThread(Tid);
        Apcs::ThreadEnding(Ethread);
        Signal(Ethread);
        Result.Add("callbacks", Json::Number(Calls));
        Summary = std::to_string(Calls) + " callbacks";
    } else if (Action == "image-load") {
        uint64_t Pid = Value(Step, 0);
        int Calls = Callbacks::ImageLoaded(Pid, Widen(Step.Values[1]), Get(Step, "base", 0x7FFA00000000ULL), Get(Step, "size", 0x100000), Pid == 4);
        Result.Add("callbacks", Json::Number(Calls));
        Summary = std::to_string(Calls) + " callbacks";
    } else if (Action == "handle-open") {
        Callbacks::HandleOpen Open;
        Open.Thread = Step.Named.contains("thread");
        Open.TargetObject = Open.Thread ? GetThreadObject(Get(Step, "thread", 0)) : GetProcessObject(Value(Step, 0));
        if (!Open.TargetObject) return Outcome.Fail("no such process or thread");
        Open.DesiredAccess = (uint32_t)Get(Step, "access", 0x1FFFFF);
        Open.KernelHandle = Get(Step, "kernel", 0) != 0;
        int Calls = Callbacks::HandleOpened(Open);
        char Text[64];
        snprintf(Text, sizeof(Text), "access 0x%x -> 0x%x", Open.DesiredAccess, Open.GrantedAccess);
        Result.Add("desired", Json::Hex(Open.DesiredAccess)).Add("granted", Json::Hex(Open.GrantedAccess)).Add("callbacks", Json::Number(Calls));
        Summary = std::string(Text) + ", " + std::to_string(Calls) + " callbacks";
    } else if (Action.starts_with("file-")) {
        RunFileStep(Step, By, Outcome);
    } else {
        std::wstring Name;
        uint64_t Device = FindDevice(Step.Values[0], Name);
        if (!Device) return Outcome.Fail("no device " + Step.Values[0]);
        auto Key = std::make_pair(Name, By);
        IoManager::Result Io;
        IoManager::Request Request{ .Device = Device, .LimitSeconds = 30 };
        if (Action == "open") {
            Request.File = IoManager::AllocateFileObject(Device);
            Io = IoManager::Send(Request);
            if (Io.Status >= 0) OpenFiles[Key] = { Device, Request.File };
        } else {
            auto It = OpenFiles.find(Key);
            if (It == OpenFiles.end()) return Outcome.Fail("not open; use open first, with the same by=");
            Request.File = It->second.File;
            if (Action == "close") {
                Request.Major = IoManager::kCleanup;
                IoManager::Send(Request);
                Request.Major = IoManager::kClose;
                Io = IoManager::Send(Request);
                OpenFiles.erase(It);
            } else if (Action == "ioctl") {
                auto In = Step.Named.contains("in") ? *Hex(Step.Named.at("in")) : std::vector<uint8_t>();
                std::vector<uint8_t> Out(Get(Step, "out", 0));
                Request.Major = IoManager::kDeviceControl;
                Request.Code = (uint32_t)Value(Step, 1);
                Request.In = { .Host = In.data(), .Size = (uint32_t)In.size() };
                Request.Out = { .Host = Out.data(), .Size = (uint32_t)Out.size() };
                Io = IoManager::Send(Request);
                uint64_t Returned = std::min<uint64_t>(Io.Information, Out.size());
                Result.Add("returned", Json::Number(Returned)).Add("out", Json::String(ToHex(Out.data(), Returned)));
            } else if (Action == "read") {
                std::vector<uint8_t> Data(Value(Step, 1));
                Request.Major = IoManager::kRead;
                Request.Out = { .Host = Data.data(), .Size = (uint32_t)Data.size() };
                Io = IoManager::Send(Request);
                uint64_t Read = std::min<uint64_t>(Io.Information, Data.size());
                Result.Add("returned", Json::Number(Read)).Add("data", Json::String(ToHex(Data.data(), Read)));
            } else if (Action == "write") {
                auto Data = *Hex(Step.Values[1]);
                Request.Major = IoManager::kWrite;
                Request.In = { .Host = Data.data(), .Size = (uint32_t)Data.size() };
                Io = IoManager::Send(Request);
                Result.Add("written", Json::Number(Io.Information));
            }
        }
        Result.Add("status", Json::String(StatusText(Io.Status))).Add("information", Json::Number((uint64_t)Io.Information));
        if (Io.TimedOut) {
            Result.Add("timed_out", Json::Bool(true));
            Outcome.Problem = "the driver did not complete the request";
        }
        Summary = "status " + StatusText(Io.Status) + (Io.TimedOut ? " (timed out)" : "");
    }
}

// Writes a line to the client, if there is one and it still reads.
void Tell(const std::string& Line) {
    std::lock_guard Guard(ClientLock);
    if (ToClient < 0) return;
    std::string Text = Line + "\n";
    for (size_t Written = 0; Written < Text.size();) {
        ssize_t Count = write(ToClient, Text.data() + Written, Text.size() - Written);
        if (Count < 0 && errno == EINTR) continue;
        if (Count <= 0) {
            close(ToClient);
            ToClient = -1;
            return;
        }
        Written += Count;
    }
}

// An event for the client: {"event":Name, ...the members of Object}.
std::string ClientEvent(const char* Name, const std::string& Object) {
    return "{\"event\":" + Json::String(Name) + (Object.size() > 2 ? "," + Object.substr(1) : "}");
}

// Runs a step at its time and reports its outcome. Source is "scenario" or "client".
void RunAt(const Scenario::Step& Step, int64_t Deadline, const char* Source) {
    GuestClock::SleepUntil(Deadline);
    if (Ending) return;
    std::string Words = Step.Action;
    for (auto& Value : Step.Values) Words += " " + Value;
    for (auto& [Key, Value] : Step.Named) Words += " " + Key + "=" + Value;
    Logger::Log("{CYN}[%s %.3gs] %s{RESET}\n", Source, Step.Seconds, Words.c_str());

    Outcome Outcome;
    auto& Result = Outcome.Members;
    Result.Add("source", Json::String(Source))
        .Add("line", Json::Number(Step.Line))
        .Add("seconds", Json::Number(Step.Seconds))
        .Add("step", Json::String(Words));
    auto Name = "line " + std::to_string(Step.Line) + ": " + Words;
    {
        auto Guard = GuestClock::Acquire(StepLock);
        Coverage::OriginScope Origin(Coverage::AddOrigin(std::string(Source) + " " + Name));
        RunStep(Step, Outcome);
    }
    Logger::Log("%s[%s %.3gs] %s: %s{RESET}\n", Outcome.Problem.empty() ? "{CYN}" : "{RED}", Source, Step.Seconds, Step.Action.c_str(),
        Outcome.Summary.c_str());
    if (!Outcome.Problem.empty()) Problems::Add(Source, Name + ": " + Outcome.Problem);
    Events::Emit("scenario", Result);
    Tell(ClientEvent("step", Result.Str()));
    std::lock_guard Guard(ResultLock);
    Results.push_back(Result.Str());
}

void Run(const std::vector<Scenario::Step>& Steps) {
    Logger::MarkThreadStart("scenario");
    for (auto& Step : Steps) {
        RunAt(Step, StartTime + (int64_t)(Step.Seconds * 10'000'000), "scenario");
        if (Ending) return;
        StepsLeft--;
    }
    Logger::Log("{CYN}[scenario] done{RESET}\n");
    Logger::MarkThreadEnd("scenario");
    Done = true;
}

// Whether the client ended, or never ran. Requires ClientLock.
bool ClientEnded() {
    int Status = 0;
    if (ClientPid && waitpid(ClientPid, &Status, WNOHANG) == ClientPid) {
        ClientPid = 0;
        ClientStatus = Status;
    }
    return !ClientPid;
}

// Its output ended, so it is about to end too, once its input does. Its exit code is worth a moment.
void WaitForClient() {
    while (!Done && !Ending) std::this_thread::sleep_for(std::chrono::milliseconds(20)); // it can still read outcomes
    for (int Waited = 0; Waited < 2000; Waited += 10) {
        {
            std::lock_guard Guard(ClientLock);
            if (ToClient >= 0) close(std::exchange(ToClient, -1));
            if (ClientEnded()) return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

// Reads the client's steps, one per line, until it closes its output. A step without a time
// runs at once; "+N" is N seconds from now, N seconds after DriverEntry returned.
void RunClient(int FromClient) {
    Logger::MarkThreadStart("client");
    FILE* Input = fdopen(FromClient, "r");
    char* Buffer = nullptr;
    size_t Capacity = 0;
    auto Read = [&] {
        GuestClock::Listening Listening;
        return Input && getline(&Buffer, &Capacity, Input) > 0;
    };
    for (int Number = 1; Read(); Number++) {
        std::string Text = Buffer;
        auto First = Text.find_first_not_of(" \t\r\n");
        if (First == std::string::npos || Text[First] == '#') continue;
        bool Relative = Text[First] == '+';
        if (!Relative && !isdigit((unsigned char)Text[First])) {
            Text = "+0 " + Text;
            Relative = true;
        }
        std::string Error;
        auto Steps = Scenario::Parse(Text, Error);
        if (!Steps || Steps->size() != 1) {
            Error = Error.empty() ? "one step per line" : Error.substr(Error.find(": ") + 2);
            Problems::Report("client", "line " + std::to_string(Number) + ": " + Error);
            Tell(ClientEvent("error", Json::Object().Add("line", Json::Number(Number)).Add("error", Json::String(Error)).Str()));
            continue;
        }
        auto Step = (*Steps)[0];
        Step.Line = Number;
        int64_t Now = GuestClock::InterruptTime();
        int64_t Deadline = std::max(Now, (Relative ? Now : StartTime) + (int64_t)(Step.Seconds * 10'000'000));
        Step.Seconds = std::floor((double)(Deadline - StartTime) / 10'000) / 1000; // in milliseconds
        RunAt(Step, Deadline, "client");
    }
    free(Buffer);
    if (Input) fclose(Input);
    WaitForClient();
    Logger::Log("{CYN}[client] done{RESET}\n");
    Logger::MarkThreadEnd("client");
    ClientDone = true;
}

// Starts the client with sh, connected through pipes. False if it cannot run.
bool SpawnClient(const std::string& Command, int& FromClient) {
    int In[2], Out[2]; // the client's standard input and output
    if (pipe2(In, O_CLOEXEC) != 0) return false;
    if (pipe2(Out, O_CLOEXEC) != 0) {
        close(In[0]);
        close(In[1]);
        return false;
    }
    posix_spawn_file_actions_t Actions;
    posix_spawn_file_actions_init(&Actions);
    posix_spawn_file_actions_adddup2(&Actions, In[0], STDIN_FILENO);
    posix_spawn_file_actions_adddup2(&Actions, Out[1], STDOUT_FILENO);
    const char* Arguments[] = { "sh", "-c", Command.c_str(), nullptr };
    pid_t Pid = 0;
    // The signals that KEVLAR ignores end the client's programs as usual.
    posix_spawnattr_t Attributes;
    posix_spawnattr_init(&Attributes);
    sigset_t Defaults;
    sigemptyset(&Defaults);
    for (int Signal : { SIGPIPE, SIGXFSZ }) sigaddset(&Defaults, Signal);
    posix_spawnattr_setsigdefault(&Attributes, &Defaults);
    posix_spawnattr_setflags(&Attributes, POSIX_SPAWN_SETSIGDEF);
    int Error = posix_spawn(&Pid, "/bin/sh", &Actions, &Attributes, (char* const*)Arguments, environ);
    posix_spawn_file_actions_destroy(&Actions);
    posix_spawnattr_destroy(&Attributes);
    close(In[0]);
    close(Out[1]);
    if (Error != 0) {
        close(In[1]);
        close(Out[0]);
        errno = Error;
        return false;
    }
    std::lock_guard Guard(ClientLock);
    ClientPid = Pid;
    ToClient = In[1];
    FromClient = Out[0];
    return true;
}
}

std::optional<std::vector<Scenario::Step>> Scenario::Parse(const std::string& Text, std::string& Error) {
    std::vector<Step> Steps;
    std::istringstream Lines(Text);
    std::string Line;
    double Previous = 0;
    for (int Number = 1; std::getline(Lines, Line); Number++) {
        auto Fail = [&](const std::string& Message) {
            Error = "line " + std::to_string(Number) + ": " + Message;
            return std::nullopt;
        };
        auto LineWords = Words(Line);
        if (!LineWords) return Fail("unterminated quote");
        if (LineWords->empty()) continue;
        if (LineWords->size() < 2) return Fail("a step is TIME ACTION ...");

        Step Step;
        Step.Line = Number;
        auto& Time = (*LineWords)[0];
        bool Relative = Time.starts_with('+');
        char* End = nullptr;
        double Seconds = strtod(Time.c_str() + Relative, &End);
        if (End == Time.c_str() + Relative || *End || Seconds < 0) return Fail("invalid time " + Time);
        Step.Seconds = Relative ? Previous + Seconds : Seconds;
        if (Step.Seconds < Previous) return Fail("steps must be in order");
        Previous = Step.Seconds;

        Step.Action = (*LineWords)[1];
        for (size_t I = 2; I < LineWords->size(); I++) {
            auto& Word = (*LineWords)[I];
            auto Equals = Word.find('=');
            if (Equals != std::string::npos && Equals > 0 && Word.find('\\') > Equals) Step.Named[Word.substr(0, Equals)] = Word.substr(Equals + 1);
            else Step.Values.push_back(Word);
        }
        if (auto Problem = CheckStep(Step); !Problem.empty()) return Fail(Problem);
        Steps.push_back(Step);
    }
    return Steps;
}

std::optional<std::vector<Scenario::Step>> Scenario::ParseFile(const std::string& Path, std::string& Error) {
    auto Text = ReadTextFile(Path, Error);
    if (!Text) return std::nullopt;
    auto Steps = Parse(*Text, Error);
    if (!Steps) Error = Path + ": " + Error;
    return Steps;
}

std::vector<uint64_t> Scenario::IdsOf(const std::vector<Step>& Steps) {
    std::vector<uint64_t> Result;
    for (auto& Step : Steps)
        for (auto Key : { "pid", "tid" })
            if (uint64_t Id = Get(Step, Key, 0)) Result.push_back(Id);
    return Result;
}

std::string Scenario::Help() {
    std::string Text;
    for (auto& Spec : Specs()) Text += std::string("  ") + Spec.Name + " " + Spec.Arguments + "\n";
    return Text;
}

void Scenario::Start(std::vector<Step> Steps, const std::string& Command, const std::string& DriverEntry) {
    StartTime = GuestClock::InterruptTime();
    Client = Command;
    if (!Client.empty()) {
        int FromClient = -1;
        if (SpawnClient(Client, FromClient)) {
            Logger::Log("{CYN}[client] started: %s{RESET}\n", Client.c_str());
            Tell(ClientEvent("driver_entry", DriverEntry));
            ClientDone = false;
            GuestClock::StartThread("the client", [FromClient] { RunClient(FromClient); });
        } else {
            std::string Why = strerror(errno);
            Problems::Report("client", "cannot start " + Client + ": " + Why);
        }
    }
    if (Steps.empty()) return;
    StepsLeft = Steps.size();
    Done = false;
    GuestClock::StartThread("the scenario", [Steps = std::move(Steps)] { Run(Steps); });
}

bool Scenario::Finished() { return Done && ClientDone; }

void Scenario::Stop() {
    Ending = true;
    if (size_t Left = StepsLeft) Problems::Add("scenario", "the run ended before " + std::to_string(Left) + " of the steps");
    std::lock_guard Guard(ClientLock);
    if (!ClientEnded() || !ClientStatus) return;
    int Status = *ClientStatus;
    if (WIFSIGNALED(Status)) Problems::Add("client", "it was ended by signal " + std::to_string(WTERMSIG(Status)));
    else if (WEXITSTATUS(Status)) Problems::Add("client", "it ended with exit code " + std::to_string(WEXITSTATUS(Status)));
}

std::string Scenario::ClientJson() {
    std::lock_guard Guard(ClientLock);
    if (Client.empty()) return "";
    Json::Object Result;
    Result.Add("command", Json::String(Client)).Add("started", Json::Bool(ClientPid || ClientStatus));
    Result.Add("exit_code", ClientStatus && WIFEXITED(*ClientStatus) ? Json::Number(WEXITSTATUS(*ClientStatus)) : "null");
    if (ClientStatus && WIFSIGNALED(*ClientStatus)) Result.Add("signal", Json::Number(WTERMSIG(*ClientStatus)));
    return Result.Str();
}

std::string Scenario::Json() {
    std::lock_guard Guard(ResultLock);
    return Json::Array(Results);
}
