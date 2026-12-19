#include "app/options.h"
#include "app/scenario.h"

#include <charconv>
#include <filesystem>
#include <fstream>
#include <functional>
#include <string_view>

namespace fs = std::filesystem;

static std::optional<uint32_t> ParseNumber(std::string_view text) {
    int base = 10;
    if (text.starts_with("0x") || text.starts_with("0X")) {
        base = 16;
        text.remove_prefix(2);
    }
    uint32_t value = 0;
    auto result = std::from_chars(text.data(), text.data() + text.size(), value, base);
    if (text.empty() || result.ec != std::errc() || result.ptr != text.data() + text.size()) return std::nullopt;
    return value;
}

struct OptionSpec {
    const char* Name;
    const char* Argument; // null for a flag
    const char* Help;
    std::function<bool(Options&, const std::string&)> Apply;
};

// A count or a number of seconds.
static bool ParseCount(const std::string& text, int& out) {
    auto value = ParseNumber(text);
    if (!value || *value > 1000000) return false;
    out = (int)*value;
    return true;
}

static const std::vector<OptionSpec>& Specs() {
    static const std::vector<OptionSpec> specs = {
        { "--modules", "DIR", "Windows system modules to map (default: modules)",
            [](Options& o, const std::string& v) { o.ModuleDirectory = v; return !v.empty(); } },
        { "--out", "DIR", "logs, guest file system and registry (default: kevlar-out/<driver>)",
            [](Options& o, const std::string& v) { o.OutputDirectory = v; return !v.empty(); } },
        { "--scenario", "FILE", "run the steps in FILE once DriverEntry returned: processes, handles, requests",
            [](Options& o, const std::string& v) { o.ScenarioPath = v; return !v.empty(); } },
        { "--process", "NAME[:PID[:TID]]", "process the driver can find; repeatable",
            [](Options& o, const std::string& v) {
                auto process = ProcessTable::Parse(v);
                if (process) o.Processes.push_back(*process);
                return process.has_value();
            } },
        { "--override-status", "CODE", "treat this DriverEntry result as success; repeatable",
            [](Options& o, const std::string& v) {
                auto status = ParseNumber(v);
                if (status) o.OverriddenStatuses.push_back(*status);
                return status.has_value();
            } },
        { "--timeout", "SECONDS", "stop after this time (default: 0, no limit)",
            [](Options& o, const std::string& v) { return ParseCount(v, o.TimeoutSeconds); } },
        { "--linger", "SECONDS", "wait this long for new threads once the driver is idle (default: 1)",
            [](Options& o, const std::string& v) { return ParseCount(v, o.LingerSeconds); } },
        { "--json", nullptr, "also write events.jsonl: every call and log message as JSON, for tools",
            [](Options& o, const std::string&) { return o.Json = true; } },
        { "--call-events", "N", "with --json, record N calls per function, caller and result (default: 20, 0: all)",
            [](Options& o, const std::string& v) { return ParseCount(v, o.MaxCallEvents); } },
        { "--no-fold", nullptr, "write repeated log lines in full instead of counting them",
            [](Options& o, const std::string&) { o.Fold = false; return true; } },
        { "--intel", nullptr, "identify the processor as an Intel Core i9-13900K",
            [](Options& o, const std::string&) { return o.IntelCpu = true; } },
        { "--no-seh", nullptr, "do not dispatch exceptions to the driver's handlers",
            [](Options& o, const std::string&) { o.Seh = false; return true; } },
        { "--msr-fallback", nullptr, "intercept and log RDMSR and WRMSR (slow)",
            [](Options& o, const std::string&) { return o.MsrFallback = true; } },
        { "--modreads", nullptr, "write the driver's reads of system modules to modreads.tsv (slow)",
            [](Options& o, const std::string&) { return o.ModuleReads = true; } },
        { "--trace-routine", "RVA", "log the memory accesses of guest threads that start at drv+RVA; repeatable",
            [](Options& o, const std::string& v) {
                auto rva = ParseNumber(v.starts_with("drv+") ? v.substr(4) : v);
                if (rva) o.TracedRoutines.push_back(*rva);
                return rva.has_value();
            } },
        { "--diag", nullptr, "trace handlers, instructions and memory reads (very slow)",
            [](Options& o, const std::string&) { return o.Diagnostics = true; } },
        { "--help", nullptr, "show this text", [](Options& o, const std::string&) { return o.Help = true; } },
    };
    return specs;
}

std::string UsageText(const std::string& program) {
    std::string text = "Usage: " + program + " [options] driver.sys\n\nOptions:\n";
    auto add = [&text](std::string left, const std::string& help) {
        left.resize(std::max<size_t>(left.size() + 1, 34), ' ');
        text += "  " + left + help + "\n";
    };
    for (auto& spec : Specs()) add(spec.Name + (spec.Argument ? std::string(" ") + spec.Argument : ""), spec.Help);
    add("--config FILE", "read options from a file, one per line");
    text += "\nScenario steps (--scenario), one per line: SECONDS|+SECONDS ACTION ARGUMENTS\n" + Scenario::Help();
    return text;
}

static std::string Trim(const std::string& text) {
    auto begin = text.find_first_not_of(" \t\r");
    return begin == std::string::npos ? "" : text.substr(begin, text.find_last_not_of(" \t\r") - begin + 1);
}

static bool Parse(const std::vector<std::string>& args, Options& options, std::string& error, bool fromFile);

static bool ParseFile(const std::string& path, Options& options, std::string& error) {
    std::ifstream file(path);
    if (!file) {
        error = "cannot read " + path;
        return false;
    }
    std::string line;
    for (int number = 1; std::getline(file, line); number++) {
        line = Trim(line.substr(0, line.find('#')));
        if (line.empty()) continue;
        auto end = std::min(line.find_first_of(" \t="), line.size());
        std::vector<std::string> args = { line.substr(0, end) };
        if (!args[0].starts_with("--")) args[0] = "--" + args[0];
        auto value = Trim(line.substr(end));
        if (value.starts_with('=')) value = Trim(value.substr(1));
        if (end < line.size()) args.push_back(value);
        if (Parse(args, options, error, true)) continue;
        error = path + ":" + std::to_string(number) + ": " + error;
        return false;
    }
    return true;
}

static bool Parse(const std::vector<std::string>& args, Options& options, std::string& error, bool fromFile) {
    for (size_t i = 0; i < args.size(); i++) {
        auto name = args[i];
        if (!name.starts_with("--")) {
            if (fromFile || !options.DriverPath.empty()) {
                error = "unexpected argument: " + name;
                return false;
            }
            options.DriverPath = name;
            continue;
        }
        std::optional<std::string> value;
        if (auto equals = name.find('='); equals != std::string::npos) {
            value = name.substr(equals + 1);
            name.resize(equals);
        }
        auto takeValue = [&] {
            if (!value && i + 1 < args.size()) value = args[++i];
            if (!value) error = name + " needs a value";
            return value.has_value();
        };
        if (name == "--config" && !fromFile) {
            if (!takeValue() || !ParseFile(*value, options, error)) return false;
            continue;
        }
        const OptionSpec* spec = nullptr;
        for (auto& candidate : Specs())
            if (name == candidate.Name) spec = &candidate;
        if (!spec) {
            error = "unknown option: " + name;
            return false;
        }
        if (spec->Argument && !takeValue()) return false;
        if (!spec->Argument && value) {
            error = name + " does not take a value";
            return false;
        }
        if (!spec->Apply(options, value.value_or(""))) {
            error = "invalid value for " + name + ": " + value.value_or("");
            return false;
        }
    }
    return true;
}

std::optional<Options> ParseOptions(const std::vector<std::string>& args, std::string& error) {
    Options options;
    if (!Parse(args, options, error, false)) return std::nullopt;
    if (options.DriverPath.empty() && !options.Help) {
        error = "no driver given";
        return std::nullopt;
    }
    return options;
}

std::string Options::GetOutputDirectory() const {
    return OutputDirectory.empty() ? (fs::path("kevlar-out") / fs::path(DriverPath).stem()).string() : OutputDirectory;
}
