#include "app/summary.h"

#include "app/scenario.h"
#include "app/version.h"
#include "base/json.h"
#include "base/logger.h"
#include "base/outputs.h"
#include "base/problems.h"
#include "engine/clock.h"
#include "engine/coverage.h"
#include "engine/engine.h"
#include "engine/gaps.h"
#include "engine/memory.h"
#include "engine/probes.h"
#include "engine/record.h"
#include "engine/stats.h"
#include "engine/threading.h"
#include "kernel/callbacks.h"
#include "kernel/io/io_manager.h"
#include "kernel/ke/ke_apc.h"
#include "kernel/ob/ob_directory.h"
#include "nt/nt_status.h"
#include "user/process.h"
#include "win32/text.h"

#include <cstdio>
#include <ctime>
#include <map>
#include <vector>

namespace {

std::string Directory, Made, Driver;
double GuestSeconds = 0;
uint64_t GuestCycles = 0;
std::string Programs; // empty: none were asked for
std::vector<std::string> ProgramLines;
Json::Object Guest, Rest; // the members of the file before and after what only Write knows

std::string EntryText(const Drivers::Driver& D) {
    auto Status = Gaps::Text("returned 0x%x (%s)", D.Status.load(), NtStatusName(D.Status));
    return "DriverEntry of " + D.Name + " " + (D.Returned ? Status : "did not return");
}

std::string DriversJson(const std::vector<std::string>& Dispatch, const std::vector<std::string>& Covered) {
    std::vector<std::string> Items;
    for (auto D : Drivers::All()) {
        Json::Object Item;
        Item.Add("name", Json::String(D->Label))
            .Add("path", Json::String(D->File))
            .Add("image_path", Json::String(Narrow(D->Identity.ImagePath)))
            .Add("base", Json::Hex(D->Base))
            .Add("size", Json::Hex(D->Size))
            .Add("sha256", Json::String(ToHex(D->Digest)))
            .Add("driver_entry", Summary::DriverEntryJson(D))
            .Add("unloaded", Json::Bool(D->Unloaded));
        if (D->Index < Dispatch.size()) Item.Add("dispatch", Dispatch[D->Index]);
        if (D->Index < Covered.size()) Item.Add("coverage", Covered[D->Index]);
        Items.push_back(Item.Str());
    }
    return Json::Array(Items);
}

// Whether an exit code is the status of an exception that nothing handled, or of a start that failed.
bool IsExceptionStatus(uint32_t Code) { return Code >> 16 == 0xC000 || Code >> 28 == 0xE || Code >> 8 == 0x800000; }

std::string ProgramsJson() {
    std::vector<std::string> Items;
    for (auto P : User::Processes()) {
        if (!P->Program) continue; // CreateProcess of what is no program
        Json::Object Item;
        Item.Add("path", Json::String(P->Options.GuestPath)).Add("pid", Json::Number(P->Pid)).Add("ended", Json::Bool(P->Ending));
        if (P->Ending) Item.Add("exit_code", Json::Number((uint64_t)P->ExitCode));
        if (P->From.ParentPid) Item.Add("parent", Json::Number(P->From.ParentPid));
        Items.push_back(Item.Str());

        auto Text = P->Options.GuestPath + " (process " + std::to_string(P->Pid) + ") ";
        uint32_t Code = P->ExitCode;
        if (P->Ending)
            Text +=
                Gaps::Text(Code > 255 ? "ended with 0x%x" : "ended with %u", Code) + (Code > 255 ? " (" + std::string(NtStatusName(Code)) + ")" : "");
        else Text += "did not end";
        ProgramLines.push_back(Text);
        if (P->Ending && IsExceptionStatus(Code)) Problems::Add("program", Text);
        if (!P->Options.PipeMessages.empty() && !P->HasPipe)
            Problems::Add("request", "--pipe-message: " + P->Options.GuestPath + " made no named pipe");
    }
    return Json::Array(Items);
}

std::string ThreadsJson() {
    std::vector<std::string> Items;
    for (auto Thread : UnicornThread::List()) {
        UnicornMem::InSpace Space(Thread->ProcessId);
        auto Outcome = Thread->Outcome.load();
        Items.push_back(Json::Object()
                .Add("tid", Json::Number(Thread->ThreadId))
                .Add("start", Json::String(Thread->StartName.empty() ? UnicornEmu::DescribeAddress(Thread->StartRoutine) : Thread->StartName))
                .Add("state", Json::String(Outcome           ? Outcome
                                           : Thread->Running ? "running"
                                                             : "stopped"))
                .Str());
    }
    return Json::Array(Items);
}

std::string MissingModulesJson() {
    std::vector<std::string> Items;
    for (auto& M : ObjectDirectory::MissingModules())
        Items.push_back(Json::Object().Add("driver", Json::String(Narrow(M.Driver))).Add("module", Json::String(Narrow(M.Module))).Str());
    return Json::Array(Items);
}

// A driver's entry points that the run found, by RVA, to name them in coverage.json.
std::map<uint64_t, std::string> EntryPointRoles(const Drivers::Driver& D) {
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

// Every module whose driver object was made up, as the gap table names only the first.
void LogMissingModules() {
    auto Missing = ObjectDirectory::MissingModules();
    if (Missing.empty()) return;
    Logger::Log(
        "{CYN}%zu driver objects were made up; these modules would make them real (missing_modules in summary.json):{RESET}\n", Missing.size());
    for (auto& M : Missing) Logger::Log("{YEL}  %-20ls %ls{RESET}\n", M.Module.c_str(), M.Driver.c_str());
}

}

std::string Summary::DriverEntryJson(const Drivers::Driver* Driver) {
    Json::Object Result;
    Result.Add("returned", Json::Bool(Driver && Driver->Returned));
    if (Driver && Driver->Returned)
        Result.Add("status", Json::Hex((uint32_t)Driver->Status.load())).Add("name", Json::String(NtStatusName(Driver->Status)));
    return Result.Str();
}

bool Summary::Begin(const Options& Options, const std::string& OutputDirectory, const std::vector<std::string>& Prepared) {
    Directory = OutputDirectory;
    std::vector<std::string> Arguments;
    for (auto& Argument : Options.CommandLine) Arguments.push_back(Json::String(Argument));
    Made = Json::Object()
               .Add("version", Json::String(kVersion))
               .Add("commit", *kCommit ? Json::String(kCommit) : "null")
               .Add("changed", Json::Bool(kChangedSinceCommit))
               .Add("argv", Json::Array(Arguments))
               .Str();
    Driver = Options.Drivers.empty() ? "" : Options.Drivers.front();
    return Outputs::Begin(Directory, Made, Driver, Prepared);
}

void Summary::Collect(const Options& Options, int64_t LoadTime) {
    for (auto D : Drivers::All())
        if (D->Given && !D->Succeeded) Problems::Add("driver", EntryText(*D));
    GuestSeconds = (double)(GuestClock::InterruptTime() - LoadTime) / 1e7;
    GuestCycles = GuestClock::Cycles();
    if (!Options.Programs.empty()) Programs = ProgramsJson();
    std::vector<std::string> Covered, Dispatch;
    for (auto D : Drivers::All()) {
        Covered.push_back(Coverage::Write(Directory, D, EntryPointRoles(*D), LoadTime));
        Dispatch.push_back(IoManager::DispatchRoutinesJson(*D));
    }
    if (Covered.empty()) {
        Covered.push_back(Coverage::Write(Directory, nullptr, {}, LoadTime));
        Dispatch.push_back("{}");
    }
    Guest.Add("drivers", DriversJson(Dispatch, Covered)).Add("driver_entry", DriverEntryJson(Drivers::First())).Add("threads", ThreadsJson());
    Rest.Add("gaps", Gaps::Json())
        .Add("not_reached", Gaps::NotReachedJson())
        .Add("missing_modules", MissingModulesJson())
        .Add("dispatch", Dispatch[0])
        .Add("callbacks", Callbacks::Json())
        .Add("apcs", Apcs::Json())
        .Add("scenario", Scenario::Json())
        .Add("probes", Probes::Summarize())
        .Add("coverage", Covered[0])
        .Add("calls", Stats::CallsJson())
        .Add("counts", Stats::CountsJson());
}

bool Summary::Write(const Result& Result) {
    timespec Now; // nothing of the guest writes files anymore
    clock_gettime(CLOCK_REALTIME, &Now);
    Json::Object Run;
    Run.Add("driver", Json::String(Driver))
        .Add("end", Json::String(Result.End))
        .Add("exit_code", Json::Number(Result.ExitCode))
        .Add("ended_at", Json::Number((int64_t)Now.tv_sec * 1'000'000'000 + Now.tv_nsec))
        .Add("wall_seconds", Json::Number(Result.Seconds))
        .Add("guest_seconds", Json::Number(GuestSeconds))
        .Add("guest_cycles", Json::Number(GuestCycles));
    if (!Programs.empty()) Run.Add("programs", Programs);
    if (auto Client = Scenario::ClientJson(); !Client.empty()) Run.Add("client", Client);
    Json::Object File;
    File.Add("made", Made)
        .Add("run", Run.Str())
        .Add("problems", Problems::Json())
        .Add("prepared", Outputs::PreparedJson())
        .Add("files", Outputs::FilesJson());
    if (Guest.Empty()) File.Add("drivers", DriversJson({}, {}));
    else File.Append(Guest).Add("recordings", Record::Json()).Append(Rest);
    return Outputs::Finish(File.Str() + "\n");
}

void Summary::Log(const Result& Result) {
    Logger::Log("{CYN}==== The run ended: %s, after %.1f s (%.1f s for the guest) ===={RESET}\n", Result.End.c_str(), Result.Seconds, GuestSeconds);
    for (auto D : Drivers::All()) Logger::Log("{CYN}  %s{RESET}\n", EntryText(*D).c_str());
    for (auto& Line : ProgramLines) Logger::Log("{CYN}  %s{RESET}\n", Line.c_str());
    Problems::Log();
    if (!Guest.Empty()) {
        Gaps::LogTable();
        Gaps::LogNotReached();
        LogMissingModules();
    }
    Logger::Log("{CYN}Output is in %s{RESET}\n", Directory.c_str());
}

void Summary::WriteCrash(int Signal, const char* Handler) {
    // Only async-signal-safe functions here.
    char Text[256];
    snprintf(Text, sizeof(Text), "KEVLAR crashed (signal %d)%s%s", Signal, Handler ? " in the handler of " : "", Handler ? Handler : "");
    Outputs::FinishCrashed(Text);
}
