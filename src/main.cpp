// Runs the DriverEntry of a Windows kernel driver, and the threads it starts, in an emulator.
#include "app/options.h"
#include "base/logger.h"
#include "engine/engine.h"
#include "engine/threading.h"
#include "env/environment.h"
#include "env/kernel_structs.h"
#include "env/process_table.h"
#include "env/virtual_fs.h"
#include "env/virtual_registry.h"
#include "exports/ntoskrnl_provider.h"
#include "exports/static_export_provider.h"
#include "kernel/ke/ke_timer.h"
#include "nt/nt_status.h"
#include "pe/pe_file.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <thread>
#include <unistd.h>

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

enum ExitCode {
    kExitSuccess = 0,
    kExitSetupFailed = 1,  // wrong arguments, unusable driver, ...
    kExitDriverFailed = 2, // DriverEntry returned an error or did not return
    kExitCrash = 3,        // bug in the emulator
};

static void OnCrash(int signal) {
    // Only async-signal-safe functions from here on.
    char text[256];
    auto handler = UnicornEmu::CurrentHandler();
    int length = snprintf(text, sizeof(text), "\nkevlar crashed (signal %d)%s%s\n", signal, handler ? " in the handler of " : "", handler ? handler : "");
    (void)!write(STDERR_FILENO, text, std::min<size_t>(length, sizeof(text) - 1));
    _exit(kExitCrash);
}

static bool OpenLogs(const std::string& directory) {
    std::error_code error;
    fs::create_directories(directory, error);
    if (!Logger::OpenFile(directory + "/kevlar.log") || !Logger::OpenThreadFiles(directory + "/threads")) {
        fprintf(stderr, "Cannot write to %s\n", directory.c_str());
        return false;
    }
    Logger::MarkThreadStart("main");
    return true;
}

static void ApplyEngineOptions(const Options& options, const std::string& outputDirectory) {
    UnicornEmu::DiagnosticHooksEnabled = options.Diagnostics;
    UnicornEmu::ModuleReadLoggingEnabled = options.ModuleReads;
    UnicornEmu::IntelCpuSpoofEnabled = options.IntelCpu;
    UnicornEmu::MsrFallbackEnabled = options.MsrFallback;
    UnicornEmu::SehDispatchEnabled = options.Seh;
    UnicornEmu::ModuleReadLogPath = outputDirectory + "/modreads.tsv";
}

// Maps the system modules, the driver and the kernel structures.
static PEFile* PrepareGuest(const Options& options, const std::string& outputDirectory) {
    if (!VirtualFs::Initialize(outputDirectory + "/vfs") || !VirtualReg::Initialize(outputDirectory + "/vreg")) {
        Logger::Log("{RED}Cannot create the guest's file system or registry in %s{RESET}\n", outputDirectory.c_str());
        return nullptr;
    }
    std::string error;
    if (!ProcessTable::Add(options.Processes, error)) {
        Logger::Log("{RED}Invalid process %s{RESET}\n", error.c_str());
        return nullptr;
    }
    if (!UnicornEmu::Initialize()) return nullptr;

    Environment::InitializeSystemModules(options.ModuleDirectory);
    ntoskrnl_provider::Initialize();
    ntoskrnl_export::Initialize();
    UnicornEmu::PatchSystemModuleExports();
    UnicornEmu::BuildSysModFuncCache();

    auto fileName = fs::path(options.DriverPath).filename().string();
    auto driver = PEFile::Open(options.DriverPath, fileName);
    if (!driver) return nullptr;
    auto identity = MakeDriverIdentity(fileName);
    SetDriverIdentity(identity);
    VirtualFs::AddOverlay(identity.ImagePath, options.DriverPath);
    if (!CreateServiceKey(identity)) Logger::Log("{YEL}Cannot create the driver's service key{RESET}\n");

    if (!UnicornEmu::MapDriverImage(driver, DRIVER_BASE_UC)) return nullptr;
    UnicornEmu::BuildSentinelIat(driver);
    if (!PopulateKernelStructs(driver) || !UnicornEmu::MapKernelStructs() || !UnicornEmu::MapKuserSharedData()) return nullptr;
    UnicornEmu::InstallWatchpoints(UnicornEmu::PrimaryEngine);
    Environment::LogLoadedModuleList();
    return driver;
}

static bool IsSuccess(const Options& options, NTSTATUS status) {
    auto& overridden = options.OverriddenStatuses;
    if (status >= 0) return true;
    if (std::find(overridden.begin(), overridden.end(), (uint32_t)status) == overridden.end()) return false;
    Logger::Log("{YEL}Treating this as success (--override-status){RESET}\n");
    return true;
}

// Runs DriverEntry on its own thread, then waits until no guest thread runs and no timer is
// due to start one, or for the timeout. True if DriverEntry succeeded.
static bool RunDriver(const Options& options, PEFile* driver) {
    // Shared with the thread, which is left behind if it is stuck.
    struct Entry { std::atomic<bool> Done = false, Succeeded = false; };
    auto state = std::make_shared<Entry>();
    auto start = Clock::now(), lastActive = start;
    auto secondsSince = [](Clock::time_point since) { return std::chrono::duration<double>(Clock::now() - since).count(); };

    std::thread entry([state, options, driver] {
        Logger::MarkThreadStart("DriverEntry");
        Logger::Log("{CYN}Starting DriverEntry at RVA 0x%llx{RESET}\n", driver->GetEP());
        NTSTATUS status = 0;
        if (UnicornEmu::RunDriverEntry(DRIVER_BASE_UC + driver->GetEP(), status)) {
            Logger::Log("{CYN}DriverEntry returned: 0x%x (%s){RESET}\n", status, NtStatusName(status));
            state->Succeeded = IsSuccess(options, status);
        } else {
            Logger::Log("{RED}DriverEntry did not return{RESET}\n");
        }
        Logger::MarkThreadEnd("DriverEntry");
        state->Done = true;
    });

    for (int lastReport = 0;;) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        auto threads = UnicornThread::Count();
        bool active = !state->Done || threads.Running || TimerManager::PendingDpcs();
        if (active) lastActive = Clock::now();
        if (!active && secondsSince(lastActive) >= options.LingerSeconds) {
            Logger::Log("{CYN}The driver is idle, %d threads finished{RESET}\n", threads.Total);
            break;
        }
        double elapsed = secondsSince(start);
        if (options.TimeoutSeconds && elapsed >= options.TimeoutSeconds) {
            Logger::Log("{YEL}Timeout after %d s with %d threads running%s{RESET}\n", options.TimeoutSeconds, threads.Running,
                state->Done ? "" : ", DriverEntry did not return");
            break;
        }
        if ((int)elapsed >= lastReport + 10) {
            lastReport = (int)elapsed;
            Logger::Log("{GRY}[ALIVE %ds] threads: %d total, %d running{RESET}\n", lastReport, threads.Total, threads.Running);
        }
    }
    entry.detach();
    return state->Succeeded;
}

// Guest threads can still be blocked in a handler, so static destructors must not run.
[[noreturn]] static void Exit(int code) {
    Logger::Close();
    fflush(stdout);
    _exit(code);
}

static int Run(const Options& options) {
    auto outputDirectory = options.GetOutputDirectory();
    if (!OpenLogs(outputDirectory)) return kExitSetupFailed;
    ApplyEngineOptions(options, outputDirectory);

    auto driver = PrepareGuest(options, outputDirectory);
    if (!driver) return kExitSetupFailed;

    bool succeeded = RunDriver(options, driver);
    UnicornThread::TerminateAll();
    UnicornEmu::Shutdown();
    Logger::Log("{CYN}Output is in %s{RESET}\n", outputDirectory.c_str());
    return succeeded ? kExitSuccess : kExitDriverFailed;
}

int main(int argc, char* argv[]) {
    std::string error;
    auto options = ParseOptions(std::vector<std::string>(argv + 1, argv + argc), error);
    if (!options) {
        fprintf(stderr, "%s: %s\nTry --help.\n", argv[0], error.c_str());
        return kExitSetupFailed;
    }
    if (options->Help) {
        fputs(UsageText(argv[0]).c_str(), stdout);
        return kExitSuccess;
    }
    for (int signal : { SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGABRT }) std::signal(signal, OnCrash);
    Exit(Run(*options));
}
