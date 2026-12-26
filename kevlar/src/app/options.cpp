#include "app/options.h"
#include "app/scenario.h"
#include "base/files.h"
#include "base/numbers.h"

#include <filesystem>
#include <functional>
#include <regex>
#include <sstream>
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
    const char* Name = nullptr;     // null: Help is the title of the options that follow
    const char* Argument = nullptr; // null for a flag
    const char* Help;
    std::function<bool(Options&, const std::string&)> Apply = nullptr;
    bool IsPath = false; // the value is, or begins with, a path of the host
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
        { .Help = "What runs" },
        { "--driver", "FILE", "load this driver, the same as naming it without an option; repeatable. Drivers start one after the other",
            [](Options& O, const std::string& V) {
                O.Drivers.push_back(V);
                return !V.empty();
            },
            true },
        { "--modules", "DIR", "Windows system modules to map (default: modules, if it is there)",
            [](Options& O, const std::string& V) {
                O.ModuleDirectory = V;
                return !V.empty();
            },
            true },
        { "--program", "FILE",
            "run this program in a process of its own once the drivers have started; repeatable, and drivers are optional then. The options "
            "--program-... and --pipe-message are for the --program before them",
            [](Options& O, const std::string& V) {
                O.Programs.push_back({ .Program = V });
                return !V.empty();
            },
            true },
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
            },
            true },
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
            },
            true },
        { .Help = "What drivers and programs find" },
        { "--file", "HOST=GUEST", "copy a file or directory to where the guest finds it, C:\\...; repeatable",
            [](Options& O, const std::string& V) {
                auto File = ParseFileOption(V);
                if (File) O.Files.push_back(*File);
                else Problem = "HOST=C:\\...";
                return File.has_value();
            },
            true },
        { "--seed", "DIR", "copy vfs and vreg of DIR, such as the output directory of another run, for this one to start with; repeatable",
            [](Options& O, const std::string& V) {
                O.Seeds.push_back(V);
                return !V.empty();
            },
            true },
        { "--registry", "DIR",
            "take what KEVLAR's registry does not have from these registry files of a Windows: SOFTWARE, SYSTEM, ... from System32\\config, or as "
            "\"reg save\" writes them",
            [](Options& O, const std::string& V) {
                O.RegistryDirectory = V;
                return !V.empty();
            },
            true },
        { "--keep-state", nullptr,
            "go on with the guest's files and registry in the directory of --out (vfs, vreg), of an earlier run or prepared; without this, a run "
            "removes those of an earlier one, and does not start if they were changed since then or prepared",
            [](Options& O, const std::string&) { return O.KeepState = true; } },
        { "--process", "NAME[:PID[:TID]]", "process that drivers and programs can find; repeatable",
            [](Options& O, const std::string& V) {
                auto Process = ProcessTable::Parse(V);
                if (Process) O.Processes.push_back(*Process);
                return Process.has_value();
            } },
        { "--intel", nullptr, "identify the processor as an Intel Core i9-13900K", [](Options& O, const std::string&) { return O.IntelCpu = true; } },
        { .Help = "What happens to them" },
        { "--scenario", "FILE", "run the steps in FILE once the drivers have started: processes, handles, requests",
            [](Options& O, const std::string& V) {
                O.ScenarioPath = V;
                return !V.empty();
            },
            true },
        { "--client", "COMMAND",
            "run COMMAND with sh once the drivers have started: it writes scenario steps, one per line, and reads their outcomes as JSON",
            [](Options& O, const std::string& V) {
                O.ClientCommand = V;
                return !V.empty();
            } },
        { .Help = "When the run ends, and how" },
        { "--timeout", "SECONDS",
            "stop after this time (default: 0, no limit). For drivers and services that never end by themselves this is the usual end, so the exit "
            "code stays 0",
            [](Options& O, const std::string& V) { return ParseCount(V, O.TimeoutSeconds); } },
        { "--linger", "SECONDS", "wait this long for new threads once the drivers are idle (default: 1)",
            [](Options& O, const std::string& V) { return ParseCount(V, O.LingerSeconds); } },
        { "--override-status", "CODE", "treat this DriverEntry result as success; repeatable",
            [](Options& O, const std::string& V) {
                auto Status = ParseNumber(V);
                if (Status) O.OverriddenStatuses.push_back((uint32_t)*Status);
                return Status && *Status <= UINT32_MAX;
            } },
        { "--strict", nullptr, "exit with 4 if there are problems, or gaps that are not accepted: the lists that end the log",
            [](Options& O, const std::string&) { return O.Strict = true; } },
        { "--accept-gap", "\"KIND KEY\"",
            "a gap that is known to make no difference, by what the list says, such as \"missing ci.dll\"; a * at its end stands for any rest; "
            "repeatable",
            [](Options& O, const std::string& V) {
                auto Gap = Gaps::ParseAccepted(V);
                if (Gap) O.AcceptedGaps.push_back(*Gap);
                else Problem = "KIND KEY as in the list of gaps, such as \"missing ci.dll\"";
                return Gap.has_value();
            } },
        { .Help = "What is written" },
        { "--out", "DIR",
            "logs, guest file system and registry (default: a new one for each run, kevlar-out/<first driver or program>, then with -2, -3, ...; "
            "kevlar-out/latest is a link to the newest)",
            [](Options& O, const std::string& V) {
                O.OutputDirectory = V;
                return !V.empty();
            },
            true },
        { "--json", nullptr, "also write events.jsonl: every call and log message as JSON, for tools",
            [](Options& O, const std::string&) { return O.Json = true; } },
        { "--call-events", "N", "with --json, record N calls per function, caller and result (default: 20, 0: all)",
            [](Options& O, const std::string& V) { return ParseCount(V, O.MaxCallEvents); } },
        { "--dump-image", nullptr, "write the drivers' images as they are at the end to image/, as PE files for disassemblers",
            [](Options& O, const std::string&) { return O.DumpImage = true; } },
        { "--modreads", nullptr, "write the drivers' reads of system modules to modreads.tsv (slow)",
            [](Options& O, const std::string&) { return O.ModuleReads = true; } },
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
        { .Help = "Looking closer" },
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
        { "--diag", nullptr, "log calls, reads of kernel structures, registers at exceptions and the last instructions before a failure (very slow)",
            [](Options& O, const std::string&) { return O.Diagnostics = true; } },
        { "--no-seh", nullptr, "do not dispatch exceptions to the handlers of drivers",
            [](Options& O, const std::string&) {
                O.Seh = false;
                return true;
            } },
        { "--msr-fallback", nullptr, "intercept and log RDMSR and WRMSR (slow)",
            [](Options& O, const std::string&) { return O.MsrFallback = true; } },
        { .Help = "Other" },
        { "--config", "FILE", "read options from a file, see below", nullptr },
        { "--help", "[scenario]", "show this text, or the steps of scenarios", nullptr },
    };
    return kSpecs;
}

// Breaks Text between words, and indents all lines but the first.
static std::string Wrap(const std::string& Text, size_t Indent) {
    constexpr size_t kWidth = 110;
    std::string Result;
    size_t Column = Indent;
    std::istringstream Words(Text);
    for (std::string Word; Words >> Word; Column += Word.size()) {
        if (Column > Indent && Column + 1 + Word.size() > kWidth) {
            Result += "\n" + std::string(Indent, ' ');
            Column = Indent;
        } else if (Column > Indent) {
            Result += ' ';
            Column++;
        }
        Result += Word;
    }
    return Result + "\n";
}

static std::string UsageText() {
    constexpr size_t kIndent = 34;
    std::string Text = "Usage: kevlar [options] [driver.sys ...]\n";
    for (auto& Spec : Specs()) {
        if (!Spec.Name) {
            Text += "\n" + std::string(Spec.Help) + ":\n";
            continue;
        }
        auto Left = "  " + std::string(Spec.Name) + (Spec.Argument ? std::string(" ") + Spec.Argument : "");
        Left += Left.size() < kIndent ? std::string(kIndent - Left.size(), ' ') : "\n" + std::string(kIndent, ' ');
        Text += Left + Wrap(Spec.Help, kIndent);
    }
    Text += "\n" + Wrap("A PLACE is an RVA (0x1234 or drv+0x1234) or EXPORT[+OFFSET] in the first driver, and other.sys+0x1234 or "
                        "other.sys!EXPORT[+OFFSET] in other drivers; for --record also in programs and their DLLs.",
                       0);
    Text += "\n" + Wrap("A file for --config has one option per line, with or without the dashes: driver a.sys. A # at the start of a word, "
                        "outside of \"quotes\", starts a comment. Quotes around a whole value are not part of it. Relative paths are relative to "
                        "the directory of the file, not to the current one, and so is the command of a client that has a slash, such as "
                        "./client.py; its arguments are not looked at.",
                       0);
    return Text;
}

static std::string ScenarioHelp() {
    return Wrap("A scenario (--scenario) has one step per line: TIME ACTION ARGUMENTS. TIME is in seconds of the guest after the drivers have "
                "started, or +SECONDS after the step before. Put values with spaces in \"quotes\"; a # at the start of a word starts a comment. "
                "by=PID runs the step in that process, which an earlier process-start, --process or --program has made. A --client writes the "
                "same lines, where +SECONDS counts from now and TIME can be left out.",
               0) +
           "\nActions:\n" + Scenario::Help();
}

static std::string Trim(const std::string& Text) {
    auto Begin = Text.find_first_not_of(" \t\r");
    return Begin == std::string::npos ? "" : Text.substr(Begin, Text.find_last_not_of(" \t\r") - Begin + 1);
}

// Null if there is no such option.
static const OptionSpec* FindSpec(const std::string& Name) {
    for (auto& Spec : Specs())
        if (Spec.Name && Name == Spec.Name) return &Spec;
    return nullptr;
}

// The line up to a # that starts a word outside of quotes. Nothing if a quote does not end.
static std::optional<std::string> WithoutComment(const std::string& Line) {
    bool Quoted = false;
    for (size_t I = 0; I < Line.size(); I++) {
        if (Line[I] == '"') Quoted = !Quoted;
        else if (Line[I] == '#' && !Quoted && (I == 0 || Line[I - 1] == ' ' || Line[I - 1] == '\t')) return Line.substr(0, I);
    }
    return Quoted ? std::nullopt : std::optional(Line);
}

static bool Parse(const std::vector<std::string>& Args, Options& Options, std::string& Error, bool FromFile);

// A client that a file names as ./client.py or tools/client.sh is one next to the file, as the paths are.
static std::string ClientOf(const std::string& Command, const fs::path& Directory) {
    static const std::regex kRelative(R"(([\w.+@%-][\w.+@%/-]*/[\w.+@%/-]*)(\s.*)?)");
    std::smatch Match;
    if (Directory.empty() || !std::regex_match(Command, Match, kRelative)) return Command;
    std::string Quoted; // for sh
    for (char C : (Directory / Match[1].str()).string()) Quoted += C == '\'' ? "'\\''" : std::string(1, C);
    return "'" + Quoted + "'" + Match[2].str();
}

static bool ParseFile(const std::string& Path, Options& Options, std::string& Error) {
    auto Text = ReadTextFile(Path, Error);
    if (!Text) return false;
    std::istringstream File(*Text);
    std::string Line;
    for (int Number = 1; std::getline(File, Line); Number++) {
        auto Prefix = Path + ":" + std::to_string(Number) + ": ";
        auto Content = WithoutComment(Line);
        if (!Content) {
            Error = Prefix + "a quote does not end";
            return false;
        }
        Line = Trim(*Content);
        if (Line.empty()) continue;
        auto End = std::min(Line.find_first_of(" \t="), Line.size());
        std::vector<std::string> Args = { Line.substr(0, End) };
        if (!Args[0].starts_with("--")) Args[0] = "--" + Args[0];
        auto Value = Trim(Line.substr(End));
        if (Value.starts_with('=')) Value = Trim(Value.substr(1));
        if (Value.size() > 1 && Value[0] == '"' && Value.find('"', 1) == Value.size() - 1) Value = Value.substr(1, Value.size() - 2);
        auto Spec = FindSpec(Args[0]);
        if (Spec && Spec->IsPath && !Value.empty() && Value[0] != '/') Value = (fs::path(Path).parent_path() / Value).string();
        if (Args[0] == "--client") Value = ClientOf(Value, fs::path(Path).parent_path());
        if (End < Line.size()) Args.push_back(Value);
        if (Parse(Args, Options, Error, true)) continue;
        Error = Prefix + Error;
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
        if (Name == "--help" && !FromFile) {
            if (!Value && I + 1 < Args.size() && Args[I + 1] == "scenario") Value = Args[++I];
            Options.Help = Value ? ScenarioHelp() : UsageText();
            if (!Value || Value == "scenario") continue;
            Error = "no help about " + *Value + ", only about: scenario";
            return false;
        }
        auto Spec = FindSpec(Name);
        if (!Spec || !Spec->Apply) {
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
    if (Options.Drivers.empty() && Options.Programs.empty() && Options.Help.empty()) {
        Error = "no driver or program given";
        return std::nullopt;
    }
    if (Options.KeepState && Options.OutputDirectory.empty()) {
        Error = "--keep-state needs --out, as a run without it has a new directory";
        return std::nullopt;
    }
    return Options;
}
