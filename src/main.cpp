// Runs the DriverEntry of a Windows kernel driver, and the threads it starts, in an emulator.
#include "app/options.h"
#include "app/scenario.h"
#include "base/events.h"
#include "base/json.h"
#include "base/logger.h"
#include "engine/clock.h"
#include "engine/coverage.h"
#include "engine/engine.h"
#include "engine/gaps.h"
#include "engine/image_dump.h"
#include "engine/probes.h"
#include "engine/stats.h"
#include "engine/threading.h"
#include "env/environment.h"
#include "env/kernel_structs.h"
#include "env/process_table.h"
#include "env/virtual_fs.h"
#include "env/virtual_registry.h"
#include "exports/ntoskrnl_provider.h"
#include "exports/static_export_provider.h"
#include "engine/trace.h"
#include "kernel/callbacks.h"
#include "kernel/ke/ke_apc.h"
#include "kernel/io/io_device.h"
#include "kernel/io/io_manager.h"
#include "kernel/ke/ke_timer.h"
#include "kernel/ob/ob_directory.h"
#include "nt/nt_status.h"
#include "pe/pe_file.h"
#include "user/process.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <filesystem>
#include <map>
#include <memory>
#include <thread>
#include <unistd.h>
#include <utility>

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

enum ExitCode {
    kExitSuccess = 0,
    kExitSetupFailed = 1,  // wrong arguments, unusable driver, ...
    kExitDriverFailed = 2, // DriverEntry returned an error or did not return
    kExitCrash = 3,        // bug in the emulator
};

static void OnCrash(int Signal) {
    // Only async-signal-safe functions from here on.
    char Text[256];
    auto Handler = UnicornEmu::CurrentHandler();
    int Length =
        snprintf(Text, sizeof(Text), "\nkevlar crashed (signal %d)%s%s\n", Signal, Handler ? " in the handler of " : "", Handler ? Handler : "");
    (void)!write(STDERR_FILENO, Text, std::min<size_t>(Length, sizeof(Text) - 1));
    _exit(kExitCrash);
}

static bool OpenLogs(const std::string& Directory, bool Json) {
    std::error_code Error;
    fs::create_directories(Directory, Error);
    if (!Logger::OpenFile(Directory + "/kevlar.log") || !Logger::OpenThreadFiles(Directory + "/threads") ||
        (Json && !Events::Open(Directory + "/events.jsonl"))) {
        fprintf(stderr, "Cannot write to %s\n", Directory.c_str());
        return false;
    }
    Logger::MarkThreadStart("main");
    return true;
}

static void ApplyEngineOptions(const Options& Options, const std::string& OutputDirectory) {
    Logger::SetFolding(Options.Fold);
    Coverage::SetEnabled(Options.Coverage);
    UnicornEmu::DiagnosticHooksEnabled = Options.Diagnostics;
    Trace::Routines.insert(Options.TracedRoutines.begin(), Options.TracedRoutines.end());
    Record::Requests = Options.Recordings;
    Record::Directory = OutputDirectory;
    UnicornEmu::MaxCallEvents = Options.MaxCallEvents;
    UnicornEmu::ModuleReadLoggingEnabled = Options.ModuleReads;
    UnicornEmu::IntelCpuSpoofEnabled = Options.IntelCpu;
    UnicornEmu::MsrFallbackEnabled = Options.MsrFallback;
    UnicornEmu::SehDispatchEnabled = Options.Seh;
    UnicornEmu::ModuleReadLogPath = OutputDirectory + "/modreads.tsv";
}

// Maps the system modules, the driver and the kernel structures.
static bool PrepareGuest(const Options& Options, const std::string& OutputDirectory, PEFile*& Driver) {
    Driver = nullptr;
    bool HasDriver = !Options.DriverPath.empty();
    if (!VirtualFs::Initialize(OutputDirectory + "/vfs") || !VirtualReg::Initialize(OutputDirectory + "/vreg")) {
        Logger::Log("{RED}Cannot create the guest's file system or registry in %s{RESET}\n", OutputDirectory.c_str());
        return false;
    }
    std::string Error;
    if (!ProcessTable::Add(Options.Processes, Error)) {
        Logger::Log("{RED}Invalid process %s{RESET}\n", Error.c_str());
        return false;
    }
    if (!UnicornEmu::Initialize()) return false;

    Environment::InitializeSystemModules(Options.ModuleDirectory);
    NtoskrnlProvider::Initialize();
    NtoskrnlExport::Initialize();
    UnicornEmu::PatchSystemModuleExports();
    UnicornEmu::BuildSysModFuncCache();

    if (!Options.Program.Program.empty()) User::RegisterHandlers();
    if (!HasDriver) {
        SetDriverIdentity(MakeDriverIdentity("none.sys"));
        return PopulateKernelStructs(nullptr) && UnicornEmu::MapKernelStructs() && UnicornEmu::MapKuserSharedData();
    }
    auto FileName = fs::path(Options.DriverPath).filename().string();
    Driver = PEFile::Open(Options.DriverPath, FileName);
    if (!Driver) return false;
    auto Identity = MakeDriverIdentity(FileName);
    SetDriverIdentity(Identity);
    VirtualFs::AddOverlay(Identity.ImagePath, Options.DriverPath);
    if (!CreateServiceKey(Identity)) Logger::Log("{YEL}Cannot create the driver's service key{RESET}\n");

    if (!UnicornEmu::MapDriverImage(Driver, DRIVER_BASE_UC)) return false;
    Coverage::SetDriver(Driver, Options.DriverPath, DRIVER_BASE_UC);
    if (!Probes::Set(Options.AtProbes, Driver, DRIVER_BASE_UC, Error)) {
        Logger::Log("{RED}%s{RESET}\n", Error.c_str());
        return false;
    }
    Probes::Attach(UnicornEmu::PrimaryEngine); // engines opened later get them when they are opened
    UnicornEmu::BuildSentinelIat(Driver);
    if (!PopulateKernelStructs(Driver) || !UnicornEmu::MapKernelStructs() || !UnicornEmu::MapKuserSharedData()) return false;
    UnicornEmu::InstallWatchpoints(UnicornEmu::PrimaryEngine);
    Environment::LogLoadedModuleList();
    return true;
}

static bool IsSuccess(const Options& Options, NTSTATUS Status) {
    auto& Overridden = Options.OverriddenStatuses;
    if (Status >= 0) return true;
    if (std::find(Overridden.begin(), Overridden.end(), (uint32_t)Status) == Overridden.end()) return false;
    Logger::Log("{YEL}Treating this as success (--override-status){RESET}\n");
    return true;
}

// The outcome of a run, for summary.json.
struct RunResult {
    // Shared with the DriverEntry thread, which is left behind if it is stuck.
    std::atomic<bool> Done = false, Returned = false, Succeeded = false;
    std::atomic<NTSTATUS> Status = 0;
    std::string End; // "idle" or "timeout"
    double Seconds = 0;
};

static std::atomic<int> StartingPrograms = 0; // that the drivers hear about
static constexpr double kProgramEndSeconds = 10;

// Guest time since the driver was loaded, in microseconds.
static int64_t LoadTime = 0;
static int64_t GuestMicroseconds() { return (GuestClock::InterruptTime() - LoadTime) / 10; }

// Runs DriverEntry on its own thread, then waits until no guest thread runs and no timer is
// due to start one, or for the timeout.
static void RunDriver(const Options& Options, PEFile* Driver, const std::shared_ptr<RunResult>& State, std::vector<Scenario::Step> Scenario) {
    auto Start = Clock::now(), LastActive = Start;
    auto SecondsSince = [](Clock::time_point Since) { return std::chrono::duration<double>(Clock::now() - Since).count(); };

    std::thread Entry([State, Options, Driver] {
        if (!Driver) {
            State->Succeeded = State->Done = true;
            return;
        }
        Logger::MarkThreadStart("DriverEntry");
        Coverage::OriginScope Origin(Coverage::AddOrigin("DriverEntry"));
        Events::SetThread(ProcessTable::List().front().Tid); // the System thread
        Logger::Log("{CYN}Starting DriverEntry at RVA 0x%llx{RESET}\n", Driver->GetEP());
        NTSTATUS Status = 0;
        if (UnicornEmu::RunDriverEntry(DRIVER_BASE_UC + Driver->GetEP(), Status)) {
            Logger::Log("{CYN}DriverEntry returned: 0x%x (%s){RESET}\n", Status, NtStatusName(Status));
            State->Status = Status;
            State->Returned = true;
            State->Succeeded = IsSuccess(Options, Status);
            Events::Emit("driver_entry", Json::Object().Add("status", Json::Hex((uint32_t)Status)).Add("name", Json::String(NtStatusName(Status))));
        } else {
            Logger::Log("{RED}DriverEntry did not return{RESET}\n");
            Events::Emit("driver_entry", Json::Object().Add("status", "null"));
        }
        Logger::MarkThreadEnd("DriverEntry");
        State->Done = true;
    });

    bool Started = false, HasProgram = !Options.Program.Program.empty();
    std::optional<Clock::time_point> Ending;
    for (int LastReport = 0;;) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        if (State->Done && !Started) {
            Json::Object Returned;
            Returned.Add("returned", Json::Bool(State->Returned));
            if (State->Returned)
                Returned.Add("status", Json::Hex((uint32_t)State->Status.load())).Add("name", Json::String(NtStatusName(State->Status)));
            Scenario::Start(std::exchange(Scenario, {}), Options.ClientCommand, Returned.Str());
            // On a thread of its own, as it waits for the driver's callbacks.
            if (HasProgram)
                StartingPrograms = 1, std::thread([] {
                    User::Start();
                    StartingPrograms = 0;
                }).detach();
            Started = true;
        }
        if (HasProgram && User::IsEnding()) {
            if (!Ending) Ending = Clock::now();
            bool Stuck = SecondsSince(*Ending) > kProgramEndSeconds;
            if (Stuck) Logger::Log("{YEL}The program's threads do not end{RESET}\n");
            if (User::HasEnded() || Stuck) {
                State->End = "exit";
                break;
            }
            User::End(0); // again, for threads that did not notice
        }
        auto Threads = UnicornThread::Count();
        bool Active =
            !State->Done || StartingPrograms || Threads.Running || TimerManager::PendingDpcs() || !Scenario::Finished() || Apcs::Delivering();
        if (Active) LastActive = Clock::now();
        if (!Active && SecondsSince(LastActive) >= Options.LingerSeconds) {
            Logger::Log("{CYN}The driver is idle, %d threads finished{RESET}\n", Threads.Total);
            State->End = "idle";
            break;
        }
        double Elapsed = SecondsSince(Start);
        if (Options.TimeoutSeconds && Elapsed >= Options.TimeoutSeconds) {
            Logger::Log("{YEL}Timeout after %d s with %d threads running%s{RESET}\n", Options.TimeoutSeconds, Threads.Running,
                State->Done ? "" : ", DriverEntry did not return");
            State->End = "timeout";
            break;
        }
        if ((int)Elapsed >= LastReport + 10) {
            LastReport = (int)Elapsed;
            Logger::Log("{GRY}[ALIVE %ds] threads: %d total, %d running{RESET}\n", LastReport, Threads.Total, Threads.Running);
        }
    }
    Entry.detach();
    State->Seconds = SecondsSince(Start);
}

// The driver's entry points that the run found, by RVA, to name them in coverage.json.
static std::map<uint64_t, std::string> EntryPointRoles(const PEFile* Driver) {
    std::map<uint64_t, std::string> Roles;
    auto Add = [&](uint64_t Address, const std::string& Role) {
        if (!UnicornEmu::IsDriverAddress(Address)) return;
        auto& Entry = Roles[Address - DRIVER_BASE_UC];
        if (Entry.find(Role) == std::string::npos) Entry += (Entry.empty() ? "" : ", ") + Role;
    };
    if (Driver) Add(DRIVER_BASE_UC + Driver->GetEP(), "DriverEntry");
    for (auto [Name, Routine] : IoManager::DispatchRoutines()) Add(Routine, std::string(Name) + " dispatch routine");
    for (auto& Registration : Callbacks::List()) {
        std::string Kind = Callbacks::KindName(Registration.Type);
        Add(Registration.Routine, Kind + " callback");
        Add(Registration.PostRoutine, Kind + " post-operation callback");
    }
    for (auto Thread : UnicornThread::List())
        if (!Roles.contains(Thread->StartRoutine - DRIVER_BASE_UC)) Add(Thread->StartRoutine, "thread start routine");
    return Roles;
}

// Writes summary.json: what happened, counted, for tools and agents.
static void WriteSummary(const Options& Options, const PEFile* Driver, const std::string& Path, const RunResult& Result, int ExitCode) {
    std::vector<std::string> Threads;
    for (auto Thread : UnicornThread::List()) {
        Json::Object Object;
        Object.Add("tid", Json::Number(Thread->ThreadId)).Add("start", Json::String(UnicornEmu::DescribeAddress(Thread->StartRoutine)));
        auto Outcome = Thread->Outcome.load();
        Object.Add("state", Json::String(Outcome ? Outcome : Thread->Running ? "running" : "stopped"));
        Threads.push_back(Object.Str());
    }
    Json::Object DriverEntry;
    DriverEntry.Add("returned", Json::Bool(Result.Returned));
    if (Result.Returned) DriverEntry.Add("status", Json::Hex((uint32_t)Result.Status.load())).Add("name", Json::String(NtStatusName(Result.Status)));
    Json::Object Run;
    Run.Add("driver", Json::String(Options.DriverPath))
        .Add("end", Json::String(Result.End))
        .Add("exit_code", Json::Number(ExitCode))
        .Add("wall_seconds", Json::Number(Result.Seconds))
        .Add("guest_seconds", Json::Number(GuestMicroseconds() / 1e6))
        .Add("guest_cycles", Json::Number(GuestClock::Cycles()));
    std::vector<std::string> Missing;
    for (auto& M : ObjectDirectory::MissingModules())
        Missing.push_back(Json::Object().Add("driver", Json::String(Narrow(M.Driver))).Add("module", Json::String(Narrow(M.Module))).Str());
    if (!Options.Program.Program.empty()) {
        Json::Object Program;
        Program.Add("path", Json::String(User::GuestPath())).Add("ended", Json::Bool(User::IsEnding()));
        if (User::IsEnding()) Program.Add("exit_code", Json::Number((uint64_t)User::ExitCode()));
        Run.Add("program", Program.Str());
    }
    Json::Object Summary;
    Summary.Add("run", Run.Str())
        .Add("driver_entry", DriverEntry.Str())
        .Add("threads", Json::Array(Threads))
        .Add("gaps", Gaps::Json())
        .Add("missing_modules", Json::Array(Missing))
        .Add("dispatch", IoManager::DispatchRoutinesJson())
        .Add("callbacks", Callbacks::Json())
        .Add("apcs", Apcs::Json())
        .Add("scenario", Scenario::Json())
        .Add("probes", Probes::Summarize())
        .Add("coverage", Coverage::Write(fs::path(Path).parent_path().string(), EntryPointRoles(Driver), LoadTime))
        .Add("calls", Stats::CallsJson())
        .Add("counts", Stats::CountsJson());
    if (FILE* File = fopen(Path.c_str(), "w")) {
        auto Text = Summary.Str() + "\n";
        fwrite(Text.data(), 1, Text.size(), File);
        fclose(File);
    } else {
        Logger::Log("{RED}Cannot write %s{RESET}\n", Path.c_str());
    }
}

// Every module whose driver object was made up, as the gap table names only the first.
static void LogMissingModules() {
    auto Missing = ObjectDirectory::MissingModules();
    if (Missing.empty()) return;
    Logger::Log(
        "{CYN}%zu driver objects were made up; these modules would make them real (missing_modules in summary.json):{RESET}\n", Missing.size());
    for (auto& M : Missing) Logger::Log("{YEL}  %-20ls %ls{RESET}\n", M.Module.c_str(), M.Driver.c_str());
}

// Guest threads can still be blocked in a handler, so static destructors must not run.
[[noreturn]] static void Exit(int Code) {
    Logger::Close();
    Events::Close();
    fflush(stdout);
    _exit(Code);
}

static int Run(const Options& Options) {
    auto OutputDirectory = Options.GetOutputDirectory();
    if (!OpenLogs(OutputDirectory, Options.Json)) return kExitSetupFailed;
    ApplyEngineOptions(Options, OutputDirectory);

    std::vector<Scenario::Step> Scenario;
    if (!Options.ScenarioPath.empty()) {
        std::string Error;
        auto Steps = Scenario::ParseFile(Options.ScenarioPath, Error);
        if (!Steps) {
            Logger::Log("{RED}%s{RESET}\nThe actions are:\n%s", Error.c_str(), Scenario::Help().c_str());
            return kExitSetupFailed;
        }
        Scenario = std::move(*Steps);
    }
    PEFile* Driver = nullptr;
    bool HasProgram = !Options.Program.Program.empty();
    if (!PrepareGuest(Options, OutputDirectory, Driver) || (HasProgram && !User::Load(Options.Program))) return kExitSetupFailed;

    LoadTime = GuestClock::InterruptTime();
    Events::SetClock(GuestMicroseconds);
    auto Result = std::make_shared<RunResult>();
    RunDriver(Options, Driver, Result, std::move(Scenario));
    if (Options.DumpImage && Driver) {
        auto Name = fs::path(Options.DriverPath).filename().string();
        if (ImageDump::Write(Driver, Name, DRIVER_BASE_UC, OutputDirectory + "/image"))
            Logger::Log("{CYN}The driver's image as it is now: %s/image/%s{RESET}\n", OutputDirectory.c_str(), Name.c_str());
        else Logger::Log("{RED}Cannot write the driver's image to %s/image{RESET}\n", OutputDirectory.c_str());
    }
    Callbacks::ReportUncalled();
    DeviceTracker::ReportUnused();
    int ExitCode = Result->Succeeded ? kExitSuccess : kExitDriverFailed;
    WriteSummary(Options, Driver, OutputDirectory + "/summary.json", *Result, ExitCode); // while threads still exist
    Gaps::LogTable();
    LogMissingModules();
    UnicornThread::TerminateAll();
    UnicornEmu::Shutdown();
    Logger::Log("{CYN}Output is in %s{RESET}\n", OutputDirectory.c_str());
    return ExitCode;
}

int main(int argc, char* argv[]) {
    std::string Error;
    auto Options = ParseOptions(std::vector<std::string>(argv + 1, argv + argc), Error);
    if (!Options) {
        fprintf(stderr, "%s: %s\nTry --help.\n", argv[0], Error.c_str());
        return kExitSetupFailed;
    }
    if (Options->Help) {
        fputs(UsageText(argv[0]).c_str(), stdout);
        return kExitSuccess;
    }
    for (int Signal : { SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGABRT }) std::signal(Signal, OnCrash);
    Exit(Run(*Options));
}
