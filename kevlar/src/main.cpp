// Runs Windows kernel drivers and programs, and the threads they start, in an emulator.
#include "app/options.h"
#include "app/output_folder.h"
#include "app/requests.h"
#include "app/scenario.h"
#include "app/summary.h"
#include "base/events.h"
#include "base/logger.h"
#include "base/problems.h"
#include "engine/clock.h"
#include "engine/coverage.h"
#include "engine/engine.h"
#include "engine/gaps.h"
#include "engine/image_dump.h"
#include "engine/memory.h"
#include "engine/probes.h"
#include "engine/record.h"
#include "engine/threading.h"
#include "engine/trace.h"
#include "env/drivers.h"
#include "env/environment.h"
#include "env/kernel_structs.h"
#include "env/process_table.h"
#include "env/virtual_fs.h"
#include "env/virtual_registry.h"
#include "kernel/handlers.h"
#include "exports/static_export_provider.h"
#include "kernel/callback_lists.h"
#include "kernel/callbacks.h"
#include "kernel/io/driver_loader.h"
#include "kernel/io/flt_manager.h"
#include "kernel/io/io_device.h"
#include "kernel/ke/ke_apc.h"
#include "kernel/ke/ke_timer.h"
#include "user/process.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <optional>
#include <thread>
#include <unistd.h>
#include <utility>

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

static void OnCrash(int Signal) {
    // Only async-signal-safe functions from here on.
    char Text[256];
    auto Handler = UnicornEmu::CurrentHandler();
    int Length =
        snprintf(Text, sizeof(Text), "\nkevlar crashed (signal %d)%s%s\n", Signal, Handler ? " in the handler of " : "", Handler ? Handler : "");
    (void)!write(STDERR_FILENO, Text, std::min<size_t>(Length, sizeof(Text) - 1));
    Summary::WriteCrash(Signal, Handler);
    _exit(kExitCrash);
}

// SIGINT and SIGTERM end the run as a timeout does, with all outputs. The second one does not wait for that.
static std::atomic<int> StopSignal = 0;

static void OnStopSignal(int Signal) {
    if (StopSignal.exchange(Signal)) _exit(128 + Signal);
    int Reason = errno;
    static const char kText[] = "\nkevlar: ending the run; once more to end it at once\n";
    (void)!write(STDERR_FILENO, kText, sizeof(kText) - 1);
    errno = Reason;
}

// Before anything that can stop the run.
static void CatchSignals() {
    for (int Signal : { SIGINT, SIGTERM }) std::signal(Signal, OnStopSignal);
    std::signal(SIGXFSZ, SIG_IGN); // a write that fails is reported
    std::signal(SIGPIPE, SIG_IGN); // whoever reads the log, or is the client, may stop
}

static bool OpenLogs(const std::string& Directory, bool Json) {
    if (!Logger::OpenFile(Directory + "/kevlar.log") || !Logger::OpenThreadFiles(Directory + "/threads") ||
        (Json && !Events::Open(Directory + "/events.jsonl")))
        return false;
    Logger::MarkThreadStart("main");
    return true;
}

static void ApplyEngineOptions(const Options& Options, const std::string& OutputDirectory) {
    Logger::SetFolding(Options.Fold);
    Coverage::SetEnabled(Options.Coverage);
    User::SetConsoleFile(OutputDirectory + "/console.txt");
    UnicornEmu::DiagnosticHooksEnabled = Options.Diagnostics;
    Gaps::Accept(Options.AcceptedGaps);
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

// ---- the start ----

// Why the run cannot start.
static bool Refuse(const std::string& Why) {
    Problems::Add("start", Why);
    return false;
}

// Maps the system modules, the drivers and the kernel structures.
static bool PrepareGuest(const Options& Options, const std::string& OutputDirectory) {
    if (!VirtualFs::Initialize(OutputDirectory + "/vfs") || !VirtualReg::Initialize(OutputDirectory + "/vreg")) return false;
    if (!OutputFolder::CopyFiles(Options, OutputDirectory)) return false;
    if (!Options.RegistryDirectory.empty() && !VirtualReg::AddHives(Options.RegistryDirectory)) return false;
    std::string Error;
    if (!ProcessTable::Add(Options.Processes, Error, nullptr, ProcessTable::kUnnamedIds)) return Refuse("--process: " + Error);
    if (!Requests::CheckFiles(Options)) return false;
    if (!UnicornEmu::Initialize()) return Refuse("the emulator cannot start, see the log");

    Environment::InitializeSystemModules(Options.ModuleDirectory.empty() ? kDefaultModules : Options.ModuleDirectory);
    Kernel::RegisterHandlers();
    NtoskrnlExport::Initialize();
    UnicornEmu::PatchSystemModuleExports();
    UnicornEmu::BuildSysModFuncCache();
    CallbackLists::Initialize();

    if (!Options.Programs.empty()) {
        User::SetSystemDirectory(Options.DllDirectory.empty() ? kDefaultDlls : Options.DllDirectory);
        User::RegisterHandlers();
        User::AddRegistryDefaults();
    }
    for (auto& File : Options.Drivers) {
        auto FileName = fs::path(File).filename().string();
        auto Identity = MakeDriverIdentity(FileName);
        if (Drivers::FindService(Identity.ServiceName)) return Refuse("there are two drivers with the name " + FileName);
        VirtualFs::AddOverlay(Identity.ImagePath, File);
        if (!CreateServiceKey(Identity)) Problems::Report("emulator", "Cannot create the driver's service key");
        NTSTATUS Status = 0;
        auto D = DriverLoader::Load(File, Identity, Status, Error);
        if (!D) return Refuse("cannot load " + File + ": " + Error);
        D->Given = true;
    }
    PopulateKernelStructs();
    if (!UnicornEmu::MapKernelStructs() || !UnicornEmu::MapKuserSharedData()) return Refuse("cannot map the kernel's structures, see the log");
    if (!Options.Drivers.empty()) {
        UnicornEmu::InstallWatchpoints(UnicornEmu::PrimaryEngine);
        Environment::LogLoadedModuleList();
    }
    for (auto& Program : Options.Programs)
        if (!User::Create(Program)) return Refuse("cannot run " + Program.Program + ", see the log");
    return Requests::CheckPlaces(Options);
}

static bool ReadScenario(const std::string& Path, std::vector<Scenario::Step>& Out) {
    if (Path.empty()) return true;
    std::string Error;
    auto Steps = Scenario::ParseFile(Path, Error);
    if (!Steps) return Refuse(Error + " (--help scenario lists the actions)");
    Out = std::move(*Steps);
    ProcessTable::Reserve(Scenario::IdsOf(Out));
    return true;
}

// ---- the run ----

static std::atomic<int> StartingPrograms = 0; // that the drivers hear about

// Guest time since the drivers were loaded, in microseconds.
static int64_t LoadTime = 0;
static int64_t GuestMicroseconds() { return (GuestClock::InterruptTime() - LoadTime) / 10; }

// Runs the DriverEntry of each driver on one thread, as at boot, then waits until no guest thread
// runs and no timer is due to start one, or for the timeout.
static Summary::Result RunGuest(const Options& Options, std::vector<Scenario::Step> Scenario) {
    if (int Signal = StopSignal) {
        Problems::Report("interrupted", "the run was ended by signal " + std::to_string(Signal) + " before anything ran");
        return { .End = "interrupted" };
    }
    auto Start = Clock::now(), LastActive = Start;
    auto SecondsSince = [](Clock::time_point Since) { return std::chrono::duration<double>(Clock::now() - Since).count(); };

    // Shared with the thread of DriverEntry, which is left behind if one is stuck.
    struct Entries {
        std::atomic<bool> Returned = false;
        std::optional<GuestClock::Working> Next; // from then on, until the scenario and the programs start
    };
    auto State = std::make_shared<Entries>();
    GuestClock::StartThread("the thread of DriverEntry", [State, Loaded = Drivers::All()] {
        if (!Loaded.empty()) {
            Logger::MarkThreadStart("DriverEntry");
            Events::SetThread(ProcessTable::List().front().Tid); // the System thread
            for (auto D : Loaded) DriverLoader::RunEntry(*D);
            Logger::MarkThreadEnd("DriverEntry");
        }
        State->Next.emplace("the start of the scenario");
        State->Returned = true;
    });

    Summary::Result Result;
    bool Started = false;
    for (int LastReport = 0;;) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        if (State->Returned && !Started) {
            Scenario::Start(std::exchange(Scenario, {}), Options.ClientCommand, Summary::DriverEntryJson(Drivers::First()));
            // On a thread of its own, as it waits for the driver's callbacks.
            if (!Options.Programs.empty()) {
                StartingPrograms++;
                GuestClock::StartThread("the start of the programs", [] {
                    for (auto Program : User::Processes()) User::Start(*Program);
                    StartingPrograms--;
                });
            }
            State->Next.reset();
            Started = true;
        }
        auto Threads = UnicornThread::Count();
        bool Active =
            !State->Returned || StartingPrograms || Threads.Running || TimerManager::PendingDpcs() || !Scenario::Finished() || Apcs::Delivering();
        // After that, as a program that ends in between was active.
        if (Started && !Options.Programs.empty() && !StartingPrograms && User::AllEnded()) {
            Result.End = "exit";
            break;
        }
        if (Active) LastActive = Clock::now();
        if (!Active && SecondsSince(LastActive) >= Options.LingerSeconds) {
            const char* Who = Options.Drivers.size() > 1 ? "The drivers are" : "The driver is";
            Logger::Log("{CYN}%s idle, %d threads finished{RESET}\n", Who, Threads.Total);
            Result.End = "idle";
            break;
        }
        auto Running = " with " + std::to_string(Threads.Running) + " threads running" + (State->Returned ? "" : ", DriverEntry did not return");
        if (int Signal = StopSignal) {
            Problems::Report("interrupted", "the run was ended by signal " + std::to_string(Signal) + Running);
            Result.End = "interrupted";
            break;
        }
        double Elapsed = SecondsSince(Start);
        if (Options.TimeoutSeconds && Elapsed >= Options.TimeoutSeconds) {
            auto Text = "after " + std::to_string(Options.TimeoutSeconds) + " s" + Running;
            // The usual end of drivers and services that never end by themselves.
            if (State->Returned && !StartingPrograms && Scenario::Finished()) Logger::Log("{CYN}The time is up: %s{RESET}\n", Text.c_str());
            else Problems::Report("timeout", Text);
            Result.End = "timeout";
            break;
        }
        if ((int)Elapsed >= LastReport + 10) {
            LastReport = (int)Elapsed;
            Logger::Log("{GRY}[ALIVE %ds] threads: %d total, %d running{RESET}\n", LastReport, Threads.Total, Threads.Running);
        }
    }
    Result.Seconds = SecondsSince(Start);
    return Result;
}

// ---- the end ----

static void DumpImages(const std::string& Directory) {
    for (auto D : Drivers::All()) {
        auto& Name = D->Index ? D->Label : D->Name;
        errno = 0;
        if (ImageDump::Write(D->Pe.get(), Name, D->Base, Directory))
            Logger::Log("{CYN}The driver's image as it is now: %s/%s{RESET}\n", Directory.c_str(), Name.c_str());
        else Problems::ReportOutput(Directory + "/" + Name);
    }
}

static int ExitCodeOf(const Options& Options, const Summary::Result& Result) {
    if (Result.End == "failed") return kExitSetupFailed;
    if (Problems::Any("output")) return kExitIncomplete;
    if (Result.End == "interrupted") return kExitSignal + StopSignal;
    // The drivers of the command line have to start. Whoever starts another one hears of it.
    for (auto D : Drivers::All())
        if (D->Given && !D->Succeeded) return kExitDriverFailed;
    return Options.Strict && (Problems::Any() || Gaps::Any()) ? kExitProblems : kExitSuccess;
}

// Writes what is written last and ends the process. Guest threads can still be blocked in a handler, so static destructors
// must not run.
[[noreturn]] static void Finish(const Options& Options, Summary::Result Result) {
    Events::Close();
    Summary::Log(Result);
    Logger::Close();
    fflush(stdout);
    Result.ExitCode = ExitCodeOf(Options, Result); // the log can be what is not complete
    if (!Summary::Write(Result)) {
        Problems::AddOutput("summary.json");
        Result.ExitCode = ExitCodeOf(Options, Result);
        fprintf(stderr, "kevlar: cannot write summary.json: %s\n", strerror(errno));
    }
    _exit(Result.ExitCode);
}

[[noreturn]] static void Run(const Options& Options) {
    CatchSignals();
    std::string Error;
    auto [OutputDirectory, Prepared] = OutputFolder::Prepare(Options, Error);
    if (OutputDirectory.empty()) {
        fprintf(stderr, "%s\n", Error.c_str());
        _exit(kExitSetupFailed);
    }
    if (!Summary::Begin(Options, OutputDirectory, Prepared) || !OpenLogs(OutputDirectory, Options.Json)) {
        fprintf(stderr, "Cannot write to %s: %s\n", OutputDirectory.c_str(), strerror(errno));
        _exit(kExitSetupFailed);
    }
    for (int Signal : { SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGABRT }) std::signal(Signal, OnCrash);
    ApplyEngineOptions(Options, OutputDirectory);

    std::vector<Scenario::Step> Scenario;
    if (!ReadScenario(Options.ScenarioPath, Scenario) || !PrepareGuest(Options, OutputDirectory)) Finish(Options, { .End = "failed" });

    LoadTime = GuestClock::InterruptTime();
    Events::SetClock(GuestMicroseconds);
    auto Result = RunGuest(Options, std::move(Scenario));
    Scenario::Stop();
    if (Options.DumpImage) DumpImages(OutputDirectory + "/image");
    Callbacks::ReportUncalled();
    DeviceTracker::ReportUnused();
    FilterManager::ReportUncaused();
    Trace::ReportUnused();
    Summary::Collect(Options, LoadTime); // while threads still exist
    UnicornThread::TerminateAll();
    UnicornEmu::Shutdown();
    Record::ReportUnfinished();
    Finish(Options, std::move(Result));
}

int main(int argc, char* argv[]) {
    std::string Error;
    auto Options = ParseOptions(std::vector<std::string>(argv + 1, argv + argc), Error);
    if (!Options) {
        fprintf(stderr, "%s: %s\nTry --help.\n", argv[0], Error.c_str());
        return kExitSetupFailed;
    }
    if (!Options->Help.empty()) {
        fputs(Options->Help.c_str(), stdout);
        return kExitSuccess;
    }
    Run(*Options);
}
