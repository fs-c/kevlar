// Runs Windows kernel drivers and programs, and the threads they start, in an emulator.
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
#include "engine/memory.h"
#include "engine/probes.h"
#include "engine/stats.h"
#include "engine/threading.h"
#include "env/drivers.h"
#include "env/environment.h"
#include "env/kernel_structs.h"
#include "env/process_table.h"
#include "env/virtual_fs.h"
#include "env/virtual_registry.h"
#include "exports/ntoskrnl_provider.h"
#include "exports/static_export_provider.h"
#include "engine/trace.h"
#include "kernel/callback_lists.h"
#include "kernel/ke/ke_apc.h"
#include "kernel/io/driver_loader.h"
#include "kernel/io/io_device.h"
#include "kernel/io/io_manager.h"
#include "kernel/ke/ke_timer.h"
#include "kernel/ob/ob_directory.h"
#include "nt/nt_status.h"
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
    User::SetConsoleFile(OutputDirectory + "/console.txt");
    UnicornEmu::DiagnosticHooksEnabled = Options.Diagnostics;
    Trace::Routines = Options.TracedRoutines;
    Probes::Set(Options.AtProbes);
    DriverLoader::SuccessStatuses = Options.OverriddenStatuses;
    Record::Requests = Options.Recordings;
    Record::Directory = OutputDirectory;
    UnicornEmu::MaxCallEvents = Options.MaxCallEvents;
    UnicornEmu::ModuleReadLoggingEnabled = Options.ModuleReads;
    UnicornEmu::IntelCpuSpoofEnabled = Options.IntelCpu;
    UnicornEmu::MsrFallbackEnabled = Options.MsrFallback;
    UnicornEmu::SehDispatchEnabled = Options.Seh;
    UnicornEmu::ModuleReadLogPath = OutputDirectory + "/modreads.tsv";
}

// Maps the system modules, the drivers and the kernel structures.
static bool PrepareGuest(const Options& Options, const std::string& OutputDirectory) {
    if (!VirtualFs::Initialize(OutputDirectory + "/vfs") || !VirtualReg::Initialize(OutputDirectory + "/vreg")) {
        Logger::Log("{RED}Cannot create the guest's file system or registry in %s{RESET}\n", OutputDirectory.c_str());
        return false;
    }
    if (!Options.RegistryDirectory.empty() && !VirtualReg::AddHives(Options.RegistryDirectory)) return false;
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
    CallbackLists::Initialize();

    if (!Options.Programs.empty()) {
        User::SetSystemDirectory(Options.DllDirectory);
        User::RegisterHandlers();
        User::AddRegistryDefaults();
    }
    for (auto& File : Options.Drivers) {
        auto FileName = fs::path(File).filename().string();
        auto Identity = MakeDriverIdentity(FileName);
        if (Drivers::FindService(Identity.ServiceName)) {
            Logger::Log("{RED}There are two drivers with the name %s{RESET}\n", FileName.c_str());
            return false;
        }
        VirtualFs::AddOverlay(Identity.ImagePath, File);
        if (!CreateServiceKey(Identity)) Logger::Log("{YEL}Cannot create the driver's service key{RESET}\n");
        NTSTATUS Status = 0;
        auto D = DriverLoader::Load(File, Identity, Status);
        if (!D) return false;
        D->Given = true;
    }
    PopulateKernelStructs();
    if (!UnicornEmu::MapKernelStructs() || !UnicornEmu::MapKuserSharedData()) return false;
    if (!Options.Drivers.empty()) {
        UnicornEmu::InstallWatchpoints(UnicornEmu::PrimaryEngine);
        Environment::LogLoadedModuleList();
    }
    return true;
}

// The outcome of a run, for summary.json.
struct RunResult {
    std::atomic<bool> Done = false; // every DriverEntry returned; shared with their thread, which is left behind if one is stuck
    std::string End;                // "idle", "exit" (of all programs) or "timeout"
    double Seconds = 0;
};

static std::atomic<int> StartingPrograms = 0; // that the drivers hear about

// Guest time since the drivers were loaded, in microseconds.
static int64_t LoadTime = 0;
static int64_t GuestMicroseconds() { return (GuestClock::InterruptTime() - LoadTime) / 10; }

static Json::Object EntryJson(const Drivers::Driver* D) {
    Json::Object Result;
    Result.Add("returned", Json::Bool(D && D->Returned));
    if (D && D->Returned) Result.Add("status", Json::Hex((uint32_t)D->Status.load())).Add("name", Json::String(NtStatusName(D->Status)));
    return Result;
}

// Runs the DriverEntry of each driver on one thread, as at boot, then waits until no guest thread
// runs and no timer is due to start one, or for the timeout.
static void RunGuest(const Options& Options, const std::shared_ptr<RunResult>& State, std::vector<Scenario::Step> Scenario) {
    auto Start = Clock::now(), LastActive = Start;
    auto SecondsSince = [](Clock::time_point Since) { return std::chrono::duration<double>(Clock::now() - Since).count(); };

    std::thread Entry([State, Loaded = Drivers::All()] {
        if (!Loaded.empty()) {
            Logger::MarkThreadStart("DriverEntry");
            Events::SetThread(ProcessTable::List().front().Tid); // the System thread
            for (auto D : Loaded) DriverLoader::RunEntry(*D);
            Logger::MarkThreadEnd("DriverEntry");
        }
        State->Done = true;
    });

    bool Started = false;
    for (int LastReport = 0;;) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        if (State->Done && !Started) {
            Scenario::Start(std::exchange(Scenario, {}), Options.ClientCommand, EntryJson(Drivers::First()).Str());
            // On a thread of its own, as it waits for the driver's callbacks.
            if (!Options.Programs.empty()) {
                StartingPrograms++;
                std::thread([] {
                    for (auto Program : User::Processes()) User::Start(*Program);
                    StartingPrograms--;
                }).detach();
            }
            Started = true;
        }
        if (Started && !Options.Programs.empty() && !StartingPrograms && User::AllEnded()) {
            State->End = "exit";
            break;
        }
        auto Threads = UnicornThread::Count();
        bool Active =
            !State->Done || StartingPrograms || Threads.Running || TimerManager::PendingDpcs() || !Scenario::Finished() || Apcs::Delivering();
        if (Active) LastActive = Clock::now();
        if (!Active && SecondsSince(LastActive) >= Options.LingerSeconds) {
            const char* Who = Options.Drivers.size() > 1 ? "The drivers are" : "The driver is";
            Logger::Log("{CYN}%s idle, %d threads finished{RESET}\n", Who, Threads.Total);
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

// A driver's entry points that the run found, by RVA, to name them in coverage.json.
static std::map<uint64_t, std::string> EntryPointRoles(const Drivers::Driver& D) {
    std::map<uint64_t, std::string> Roles;
    auto Add = [&](uint64_t Address, const std::string& Role) {
        if (Address - D.Base >= D.Size) return;
        auto& Entry = Roles[Address - D.Base];
        if (Entry.find(Role) == std::string::npos) Entry += (Entry.empty() ? "" : ", ") + Role;
    };
    Add(D.Entry, "DriverEntry");
    for (auto [Name, Routine] : IoManager::DispatchRoutines(D)) Add(Routine, std::string(Name) + " dispatch routine");
    for (auto& Registration : Callbacks::List()) {
        std::string Kind = Callbacks::KindName(Registration.Type);
        Add(Registration.Routine, Kind + " callback");
        Add(Registration.PostRoutine, Kind + " post-operation callback");
    }
    for (auto Thread : UnicornThread::List())
        if (!Roles.contains(Thread->StartRoutine - D.Base)) Add(Thread->StartRoutine, "thread start routine");
    return Roles;
}

// Writes summary.json: what happened, counted, for tools and agents. What it says about a driver
// at the top level is about the first one; with several, "drivers" has the same for each.
static void WriteSummary(const Options& Options, const std::string& Path, const RunResult& Result, int ExitCode) {
    std::vector<std::string> Threads;
    for (auto Thread : UnicornThread::List()) {
        Json::Object Object;
        UnicornMem::InSpace Space(Thread->ProcessId);
        Object.Add("tid", Json::Number(Thread->ThreadId))
            .Add("start", Json::String(Thread->StartName.empty() ? UnicornEmu::DescribeAddress(Thread->StartRoutine) : Thread->StartName));
        auto Outcome = Thread->Outcome.load();
        Object.Add("state", Json::String(Outcome ? Outcome : Thread->Running ? "running" : "stopped"));
        Threads.push_back(Object.Str());
    }
    auto Loaded = Drivers::All();
    auto First = Drivers::First();
    Json::Object Run;
    Run.Add("driver", Json::String(First ? First->File : ""))
        .Add("end", Json::String(Result.End))
        .Add("exit_code", Json::Number(ExitCode))
        .Add("wall_seconds", Json::Number(Result.Seconds))
        .Add("guest_seconds", Json::Number(GuestMicroseconds() / 1e6))
        .Add("guest_cycles", Json::Number(GuestClock::Cycles()));
    std::vector<std::string> Missing;
    for (auto& M : ObjectDirectory::MissingModules())
        Missing.push_back(Json::Object().Add("driver", Json::String(Narrow(M.Driver))).Add("module", Json::String(Narrow(M.Module))).Str());
    if (!Options.Programs.empty()) {
        std::vector<std::string> Programs;
        for (auto P : User::Processes()) {
            Json::Object Program;
            if (!P->Program) continue; // CreateProcess of what is no program
            Program.Add("path", Json::String(P->Options.GuestPath)).Add("pid", Json::Number(P->Pid)).Add("ended", Json::Bool(P->Ending));
            if (P->Ending) Program.Add("exit_code", Json::Number((uint64_t)P->ExitCode));
            if (P->From.ParentPid) Program.Add("parent", Json::Number(P->From.ParentPid));
            Programs.push_back(Program.Str());
        }
        Run.Add("programs", Json::Array(Programs));
    }
    auto Directory = fs::path(Path).parent_path().string();
    std::vector<std::string> DriverItems, Covered, Dispatch;
    for (auto D : Loaded) {
        Covered.push_back(Coverage::Write(Directory, D, EntryPointRoles(*D), LoadTime));
        Dispatch.push_back(IoManager::DispatchRoutinesJson(*D));
    }
    if (Loaded.empty()) {
        Covered.push_back(Coverage::Write(Directory, nullptr, {}, LoadTime));
        Dispatch.push_back("{}");
    }
    for (auto D : Loaded)
        DriverItems.push_back(Json::Object()
                .Add("name", Json::String(D->Label))
                .Add("path", Json::String(D->File))
                .Add("image_path", Json::String(Narrow(D->Identity.ImagePath)))
                .Add("base", Json::Hex(D->Base))
                .Add("driver_entry", EntryJson(D).Str())
                .Add("unloaded", Json::Bool(D->Unloaded))
                .Add("dispatch", Dispatch[D->Index])
                .Add("coverage", Covered[D->Index])
                .Str());
    Json::Object Summary;
    Summary.Add("run", Run.Str());
    if (Loaded.size() > 1) Summary.Add("drivers", Json::Array(DriverItems));
    Summary.Add("driver_entry", EntryJson(First).Str())
        .Add("threads", Json::Array(Threads))
        .Add("gaps", Gaps::Json())
        .Add("missing_modules", Json::Array(Missing))
        .Add("dispatch", Dispatch[0])
        .Add("callbacks", Callbacks::Json())
        .Add("apcs", Apcs::Json())
        .Add("scenario", Scenario::Json())
        .Add("probes", Probes::Summarize())
        .Add("coverage", Covered[0])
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
    if (!PrepareGuest(Options, OutputDirectory)) return kExitSetupFailed;
    for (auto& Program : Options.Programs)
        if (!User::Create(Program)) return kExitSetupFailed;

    LoadTime = GuestClock::InterruptTime();
    Events::SetClock(GuestMicroseconds);
    auto Result = std::make_shared<RunResult>();
    RunGuest(Options, Result, std::move(Scenario));
    for (auto D : Options.DumpImage ? Drivers::All() : std::vector<Drivers::Driver*>()) {
        auto& Name = D->Index ? D->Label : D->Name;
        if (ImageDump::Write(D->Pe.get(), Name, D->Base, OutputDirectory + "/image"))
            Logger::Log("{CYN}The driver's image as it is now: %s/image/%s{RESET}\n", OutputDirectory.c_str(), Name.c_str());
        else Logger::Log("{RED}Cannot write the driver's image to %s/image{RESET}\n", OutputDirectory.c_str());
    }
    Record::ReportUnfinished();
    Callbacks::ReportUncalled();
    DeviceTracker::ReportUnused();
    // The drivers of the command line have to start. Whoever starts another one hears of it.
    int ExitCode = kExitSuccess;
    for (auto D : Drivers::All())
        if (D->Given && !D->Succeeded) ExitCode = kExitDriverFailed;
    WriteSummary(Options, OutputDirectory + "/summary.json", *Result, ExitCode); // while threads still exist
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
