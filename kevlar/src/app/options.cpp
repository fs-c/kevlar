#include "app/options.h"
#include "app/scenario.h"
#include "base/numbers.h"

#include <filesystem>
#include <fstream>
#include <functional>
#include <string_view>

namespace fs = std::filesystem;

// Why the last option value was invalid, if its parser says more than that.
static std::string Problem;

// The program that an option is about: the last one so far.
static User::Settings* LastProgram(Options& O) {
    if (O.Programs.empty()) Problem = "a --program has to come first";
    return O.Programs.empty() ? nullptr : &O.Programs.back();
}

struct OptionSpec {
    const char* Name;
    const char* Argument; // null for a flag
    const char* Help;
    std::function<bool(Options&, const std::string&)> Apply;
};

// A count or a number of seconds.
static bool ParseCount(const std::string& Text, int& Out) {
    auto Value = ParseNumber(Text);
    if (!Value || *Value > 1000000) return false;
    Out = (int)*Value;
    return true;
}

// HOST=C:\...: the host's path can have an = too.
static std::optional<CopiedFile> ParseFileOption(const std::string& Text) {
    for (auto At = Text.find('='); At != std::string::npos; At = Text.find('=', At + 1)) {
        auto Guest = Text.substr(At + 1);
        if (At && Guest.size() > 3 && isalpha((unsigned char)Guest[0]) && Guest[1] == ':' && Guest[2] == '\\')
            return CopiedFile{ Text.substr(0, At), Guest };
    }
    return std::nullopt;
}

static const std::vector<OptionSpec>& Specs() {
    static const std::vector<OptionSpec> kSpecs = {
        { "--modules", "DIR", "Windows system modules to map (default: modules, if it is there)",
            [](Options& O, const std::string& V) {
                O.ModuleDirectory = V;
                return !V.empty();
            } },
        { "--driver", "FILE", "load this driver, the same as naming it without an option; repeatable. Drivers start one after the other",
            [](Options& O, const std::string& V) {
                O.Drivers.push_back(V);
                return !V.empty();
            } },
        { "--out", "DIR", "logs, guest file system and registry (default: kevlar-out/<first driver or program>)",
            [](Options& O, const std::string& V) {
                O.OutputDirectory = V;
                return !V.empty();
            } },
        { "--program", "FILE",
            "run this program in a process of its own once the drivers have started; repeatable, and drivers are optional then. The options "
            "--program-... and --pipe-message are for the --program before them",
            [](Options& O, const std::string& V) {
                O.Programs.push_back({ .Program = V });
                return !V.empty();
            } },
        { "--program-path", "PATH", "the program's path in the guest (default: C:\\Program\\<file name>)",
            [](Options& O, const std::string& V) {
                auto Program = LastProgram(O);
                if (Program) Program->GuestPath = V;
                return Program && V.size() > 3 && V[1] == ':' && V[2] == '\\';
            } },
        { "--program-args", "TEXT", "the program's command line after its path",
            [](Options& O, const std::string& V) {
                auto Program = LastProgram(O);
                if (Program) Program->Arguments = V;
                return Program != nullptr;
            } },
        { "--program-entry", "RVA", "start the program there instead of at its entry point",
            [](Options& O, const std::string& V) {
                auto Program = LastProgram(O);
                auto Rva = ParseNumber(V.starts_with("0x") || V.starts_with("0X") ? V : "0x" + V);
                if (!Rva || !*Rva) Problem = "a hexadecimal number";
                if (Program && Rva) Program->EntryRva = *Rva;
                return Program && Rva && *Rva;
            } },
        { "--program-pointers", "FILE", "fill these slots of the program with functions; lines of RVA, tab, DLL!Function",
            [](Options& O, const std::string& V) {
                auto Program = LastProgram(O);
                if (Program) Program->PointerFile = V;
                return Program && !V.empty();
            } },
        { "--pipe-message", "HEX", "a client connects to the program's first named pipe and sends this; repeatable",
            [](Options& O, const std::string& V) {
                auto Program = LastProgram(O);
                bool IsHex = !V.empty() && V.size() % 2 == 0 && V.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos;
                if (!IsHex) Problem = "two hexadecimal digits for each byte";
                if (Program) Program->PipeMessages.push_back(V);
                return Program && IsHex;
            } },
        { "--dlls", "DIR", "the DLLs of the programs, from System32 (default: dlls, if it is there)",
            [](Options& O, const std::string& V) {
                O.DllDirectory = V;
                return !V.empty();
            } },
        { "--keep-state", nullptr,
            "go on with the guest's files and registry in the output directory (vfs, vreg), of an earlier run or prepared; without it, a run "
            "does not start where there are any",
            [](Options& O, const std::string&) { return O.KeepState = true; } },
        { "--file", "HOST=GUEST", "copy a file or directory to where the guest finds it, C:\\...; repeatable",
            [](Options& O, const std::string& V) {
                auto File = ParseFileOption(V);
                if (File) O.Files.push_back(*File);
                else Problem = "HOST=C:\\...";
                return File.has_value();
            } },
        { "--seed", "DIR", "copy vfs and vreg of DIR, such as the output directory of another run, for this one to start with; repeatable",
            [](Options& O, const std::string& V) {
                O.Seeds.push_back(V);
                return !V.empty();
            } },
        { "--registry", "DIR",
            "take what KEVLAR's registry does not have from these registry files of a Windows: SOFTWARE, SYSTEM, ... from System32\\config, or as "
            "\"reg save\" writes them",
            [](Options& O, const std::string& V) {
                O.RegistryDirectory = V;
                return !V.empty();
            } },
        { "--scenario", "FILE", "run the steps in FILE once the drivers have started: processes, handles, requests",
            [](Options& O, const std::string& V) {
                O.ScenarioPath = V;
                return !V.empty();
            } },
        { "--client", "COMMAND",
            "run COMMAND with sh once the drivers have started: it writes scenario steps, one per line, and reads their outcomes as JSON",
            [](Options& O, const std::string& V) {
                O.ClientCommand = V;
                return !V.empty();
            } },
        { "--process", "NAME[:PID[:TID]]", "process that drivers and programs can find; repeatable",
            [](Options& O, const std::string& V) {
                auto Process = ProcessTable::Parse(V);
                if (Process) O.Processes.push_back(*Process);
                return Process.has_value();
            } },
        { "--override-status", "CODE", "treat this DriverEntry result as success; repeatable",
            [](Options& O, const std::string& V) {
                auto Status = ParseNumber(V);
                if (Status) O.OverriddenStatuses.push_back((uint32_t)*Status);
                return Status && *Status <= UINT32_MAX;
            } },
        { "--timeout", "SECONDS", "stop after this time (default: 0, no limit)",
            [](Options& O, const std::string& V) { return ParseCount(V, O.TimeoutSeconds); } },
        { "--linger", "SECONDS", "wait this long for new threads once the drivers are idle (default: 1)",
            [](Options& O, const std::string& V) { return ParseCount(V, O.LingerSeconds); } },
        { "--json", nullptr, "also write events.jsonl: every call and log message as JSON, for tools",
            [](Options& O, const std::string&) { return O.Json = true; } },
        { "--call-events", "N", "with --json, record N calls per function, caller and result (default: 20, 0: all)",
            [](Options& O, const std::string& V) { return ParseCount(V, O.MaxCallEvents); } },
        { "--no-fold", nullptr, "write repeated log lines in full instead of counting them",
            [](Options& O, const std::string&) {
                O.Fold = false;
                return true;
            } },
        { "--no-coverage", nullptr, "do not record which code runs (coverage.json, coverage.drcov)",
            [](Options& O, const std::string&) {
                O.Coverage = false;
                return true;
            } },
        { "--intel", nullptr, "identify the processor as an Intel Core i9-13900K", [](Options& O, const std::string&) { return O.IntelCpu = true; } },
        { "--no-seh", nullptr, "do not dispatch exceptions to the handlers of drivers",
            [](Options& O, const std::string&) {
                O.Seh = false;
                return true;
            } },
        { "--msr-fallback", nullptr, "intercept and log RDMSR and WRMSR (slow)",
            [](Options& O, const std::string&) { return O.MsrFallback = true; } },
        { "--modreads", nullptr, "write the drivers' reads of system modules to modreads.tsv (slow)",
            [](Options& O, const std::string&) { return O.ModuleReads = true; } },
        { "--trace-routine", "PLACE", "log the memory accesses of guest threads that start there; repeatable",
            [](Options& O, const std::string& V) {
                auto Place = Drivers::ParsePlace(V);
                if (Place) O.TracedRoutines.push_back(*Place);
                return Place.has_value();
            } },
        { "--at", "\"PLACE ACTION\"", "each time the instruction at PLACE runs: log, set REG=VALUE..., jump PLACE, return [VALUE]; repeatable",
            [](Options& O, const std::string& V) {
                auto Probe = Probes::Parse(V, Problem);
                if (Probe) O.AtProbes.push_back(*Probe);
                return Probe.has_value();
            } },
        { "--record", "\"ROUTINE PLACE [COUNT] [limit=N] [jumps]\"",
            "write the instructions and memory accesses of a thread, from when it gets to ROUTINE until PLACE runs COUNT times or it "
            "ran N instructions, to record-<thread>.bin; jumps: only where jumps go; repeatable",
            [](Options& O, const std::string& V) {
                auto Request = Record::Parse(V, Problem);
                if (Request) O.Recordings.push_back(*Request);
                return Request.has_value();
            } },
        { "--dump-image", nullptr, "write the drivers' images as they are at the end to image/, as PE files for disassemblers",
            [](Options& O, const std::string&) { return O.DumpImage = true; } },
        { "--diag", nullptr, "log calls, reads of kernel structures, registers at exceptions and the last instructions before a failure (very slow)",
            [](Options& O, const std::string&) { return O.Diagnostics = true; } },
        { "--strict", nullptr, "exit with 4 if there is anything in the list of problems that ends the log (\"problems\" in summary.json)",
            [](Options& O, const std::string&) { return O.Strict = true; } },
        { "--help", nullptr, "show this text", [](Options& O, const std::string&) { return O.Help = true; } },
    };
    return kSpecs;
}

std::string UsageText(const std::string& Program) {
    std::string Text = "Usage: " + Program + " [options] [driver.sys ...]\n\nOptions:\n";
    auto Add = [&Text](std::string Left, const std::string& Help) {
        Left.resize(std::max<size_t>(Left.size() + 1, 34), ' ');
        Text += "  " + Left + Help + "\n";
    };
    for (auto& Spec : Specs()) Add(Spec.Name + (Spec.Argument ? std::string(" ") + Spec.Argument : ""), Spec.Help);
    Add("--config FILE", "read options from a file, one per line");
    Text += "\nA PLACE in a driver is an RVA (0x1234 or drv+0x1234) or EXPORT[+OFFSET] in the first driver, and other.sys+0x1234 or "
            "other.sys!EXPORT[+OFFSET] in the others.\n";
    Text += "\nScenario steps (--scenario), one per line: SECONDS|+SECONDS ACTION ARGUMENTS\n" + Scenario::Help();
    return Text;
}

static std::string Trim(const std::string& Text) {
    auto Begin = Text.find_first_not_of(" \t\r");
    return Begin == std::string::npos ? "" : Text.substr(Begin, Text.find_last_not_of(" \t\r") - Begin + 1);
}

static bool Parse(const std::vector<std::string>& Args, Options& Options, std::string& Error, bool FromFile);

static bool ParseFile(const std::string& Path, Options& Options, std::string& Error) {
    std::ifstream File(Path);
    if (!File) {
        Error = "cannot read " + Path;
        return false;
    }
    std::string Line;
    for (int Number = 1; std::getline(File, Line); Number++) {
        Line = Trim(Line.substr(0, Line.find('#')));
        if (Line.empty()) continue;
        auto End = std::min(Line.find_first_of(" \t="), Line.size());
        std::vector<std::string> Args = { Line.substr(0, End) };
        if (!Args[0].starts_with("--")) Args[0] = "--" + Args[0];
        auto Value = Trim(Line.substr(End));
        if (Value.starts_with('=')) Value = Trim(Value.substr(1));
        if (End < Line.size()) Args.push_back(Value);
        if (Parse(Args, Options, Error, true)) continue;
        Error = Path + ":" + std::to_string(Number) + ": " + Error;
        return false;
    }
    return true;
}

static bool Parse(const std::vector<std::string>& Args, Options& Options, std::string& Error, bool FromFile) {
    for (size_t I = 0; I < Args.size(); I++) {
        auto Name = Args[I];
        if (!Name.starts_with("--")) {
            if (FromFile || Name.empty()) {
                Error = "unexpected argument: " + Name;
                return false;
            }
            Options.Drivers.push_back(Name);
            continue;
        }
        std::optional<std::string> Value;
        if (auto Equals = Name.find('='); Equals != std::string::npos) {
            Value = Name.substr(Equals + 1);
            Name.resize(Equals);
        }
        auto TakeValue = [&] {
            if (!Value && I + 1 < Args.size()) Value = Args[++I];
            if (!Value) Error = Name + " needs a value";
            return Value.has_value();
        };
        if (Name == "--config" && !FromFile) {
            if (!TakeValue() || !ParseFile(*Value, Options, Error)) return false;
            continue;
        }
        const OptionSpec* Spec = nullptr;
        for (auto& Candidate : Specs())
            if (Name == Candidate.Name) Spec = &Candidate;
        if (!Spec) {
            Error = "unknown option: " + Name;
            return false;
        }
        if (Spec->Argument && !TakeValue()) return false;
        if (!Spec->Argument && Value) {
            Error = Name + " does not take a value";
            return false;
        }
        Problem.clear();
        if (!Spec->Apply(Options, Value.value_or(""))) {
            Error = "invalid value for " + Name + ": " + Value.value_or("") + (Problem.empty() ? "" : " (" + Problem + ")");
            return false;
        }
    }
    return true;
}

std::optional<Options> ParseOptions(const std::vector<std::string>& Args, std::string& Error) {
    Options Options;
    Options.CommandLine = Args;
    if (!Parse(Args, Options, Error, false)) return std::nullopt;
    if (Options.Drivers.empty() && Options.Programs.empty() && !Options.Help) {
        Error = "no driver or program given";
        return std::nullopt;
    }
    return Options;
}

std::string Options::GetOutputDirectory() const {
    if (!OutputDirectory.empty()) return OutputDirectory;
    return (fs::path("kevlar-out") / fs::path(Drivers.empty() ? Programs.front().Program : Drivers.front()).stem()).string();
}
