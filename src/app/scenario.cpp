#include "app/scenario.h"

#include "base/events.h"
#include "base/json.h"
#include "base/logger.h"
#include "engine/clock.h"
#include "engine/engine.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "env/process_table.h"
#include "kernel/callbacks.h"
#include "kernel/io/io_device.h"
#include "kernel/ke/ke_apc.h"
#include "kernel/io/io_manager.h"
#include "kernel/ps/ps_process.h"
#include "nt/ntoskrnl_struct.h"
#include "win32/text.h"

#include <atomic>
#include <charconv>
#include <fstream>
#include <mutex>
#include <set>
#include <sstream>
#include <thread>

namespace {

struct ActionSpec {
    const char* Name;
    int Values;            // required positional values
    const char* Arguments; // for Help()
    std::set<std::string> Keys;
};

const std::vector<ActionSpec>& Specs() {
    static const std::vector<ActionSpec> specs = {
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
    };
    return specs;
}

const ActionSpec* FindSpec(const std::string& name) {
    for (auto& spec : Specs())
        if (name == spec.Name) return &spec;
    return nullptr;
}

std::optional<uint64_t> Number(const std::string& text) {
    std::string_view view = text;
    int base = 10;
    if (view.starts_with("0x") || view.starts_with("0X")) {
        view.remove_prefix(2);
        base = 16;
    }
    uint64_t value = 0;
    auto [end, error] = std::from_chars(view.data(), view.data() + view.size(), value, base);
    if (view.empty() || error != std::errc() || end != view.data() + view.size()) return std::nullopt;
    return value;
}

std::optional<std::vector<uint8_t>> Hex(const std::string& text) {
    if (text.size() % 2) return std::nullopt;
    std::vector<uint8_t> bytes;
    for (size_t i = 0; i < text.size(); i += 2) {
        uint8_t byte;
        auto [end, error] = std::from_chars(text.data() + i, text.data() + i + 2, byte, 16);
        if (error != std::errc() || end != text.data() + i + 2) return std::nullopt;
        bytes.push_back(byte);
    }
    return bytes;
}

std::string ToHex(const uint8_t* data, size_t size) {
    static const char digits[] = "0123456789abcdef";
    std::string text;
    for (size_t i = 0; i < size; i++) {
        text += digits[data[i] >> 4];
        text += digits[data[i] & 15];
    }
    return text;
}

// Splits a line into words; "..." keeps spaces, also after key=. A # that starts a word outside
// quotes starts a comment.
std::optional<std::vector<std::string>> Words(const std::string& line) {
    std::vector<std::string> words;
    std::string word;
    bool quoted = false, inWord = false;
    for (char c : line) {
        if (c == '"') {
            quoted = !quoted;
            inWord = true;
        } else if (!quoted && !inWord && c == '#') {
            break;
        } else if (!quoted && (c == ' ' || c == '\t')) {
            if (inWord) words.push_back(word);
            word.clear();
            inWord = false;
        } else {
            word += c;
            inWord = true;
        }
    }
    if (quoted) return std::nullopt;
    if (inWord) words.push_back(word);
    return words;
}

// Which arguments must be numbers.
const std::set<std::string> kNumericKeys = { "pid", "tid", "parent", "by", "base", "size", "thread", "access", "kernel", "out" };

std::string CheckStep(const Scenario::Step& step) {
    auto spec = FindSpec(step.Action);
    if (!spec) return "unknown action " + step.Action;
    if ((int)step.Values.size() != spec->Values) return step.Action + " takes " + spec->Arguments;
    for (auto& [key, value] : step.Named) {
        if (!spec->Keys.contains(key)) return step.Action + " has no argument " + key;
        if (kNumericKeys.contains(key) && !Number(value)) return key + " must be a number";
        if (key == "in" && !Hex(value)) return "in must be hex bytes";
    }
    auto numberAt = [&](size_t i) { return Number(step.Values[i]).has_value(); };
    const std::string& action = step.Action;
    if ((action == "process-exit" || action == "thread-start" || action == "thread-exit" || action == "image-load" || action == "handle-open") && !numberAt(0))
        return action + ": the first value must be an id";
    if ((action == "ioctl" || action == "read") && !numberAt(1)) return action + ": the second value must be a number";
    if (action == "write" && !Hex(step.Values[1])) return "write: the data must be hex bytes";
    return "";
}

// ---- running ----

std::mutex ResultLock;
std::vector<std::string> Results;
std::atomic<bool> Done = true;

uint64_t Get(const Scenario::Step& step, const char* key, uint64_t fallback) {
    auto it = step.Named.find(key);
    return it == step.Named.end() ? fallback : *Number(it->second);
}

uint64_t Value(const Scenario::Step& step, size_t index) { return *Number(step.Values[index]); }

// Marks a process or thread object as ended, so that waits for it end.
void Signal(uint64_t object) {
    if (auto header = (_DISPATCHER_HEADER*)UnicornMem::UcToHost(object)) header->SignalState = 1;
}

// The device a name means: \Device\X, or a symbolic link such as \??\X, \DosDevices\X or \\.\X.
uint64_t FindDevice(const std::string& name, std::wstring& canonical) {
    auto wide = Widen(name);
    std::wstring link = wide;
    for (const wchar_t* prefix : { L"\\\\.\\", L"\\??\\", L"\\DosDevices\\", L"\\GLOBAL??\\" })
        if (wide.starts_with(prefix)) link = L"\\DosDevices\\" + wide.substr(wcslen(prefix));
    for (auto& candidate : { wide, link }) {
        if (uint64_t device = DeviceTracker::FindByName(candidate)) {
            canonical = candidate;
            return device;
        }
    }
    return 0;
}

struct OpenFile {
    uint64_t Device, File;
};
std::map<std::pair<std::wstring, uint64_t>, OpenFile> OpenFiles; // by device and opening process

std::string StatusText(NTSTATUS status) {
    char text[16];
    snprintf(text, sizeof(text), "0x%08x", (uint32_t)status);
    return text;
}

// Runs one step; adds what happened to the result.
void RunStep(const Scenario::Step& step, Json::Object& result, std::string& summary) {
    auto& action = step.Action;
    uint64_t by = Get(step, "by", 4);
    uint64_t byObject = by == 4 ? 0 : GetProcessObject(by);
    if (by != 4 && !byObject) {
        summary = "process " + std::to_string(by) + " (by=) does not exist";
        result.Add("error", Json::String(summary));
        return;
    }
    UnicornThread::AsProcess context(byObject ? by : 0, byObject);

    if (action == "process-start") {
        ProcessTable::Process process;
        process.Name = step.Values[0];
        process.Pid = Get(step, "pid", 0);
        process.Tid = Get(step, "tid", 0);
        process.ParentPid = Get(step, "parent", by);
        auto path = step.Named.contains("path") ? step.Named.at("path") : "\\Device\\HarddiskVolume3\\Program Files\\" + process.Name;
        process.ImagePath = Widen(path);
        process.StartedAfterBoot = GuestClock::InterruptTime();
        std::string error;
        std::vector<ProcessTable::Process> list;
        if (!ProcessTable::Add({ process }, error, &list)) {
            summary = error;
            result.Add("error", Json::String(error));
            return;
        }
        auto& added = list[0];
        // As on Windows: the images are mapped, then the process and its first thread are announced.
        uint64_t imageBase = 0x7FF600000000ULL + (added.Pid << 20);
        int calls = Callbacks::ImageLoaded(added.Pid, process.ImagePath, imageBase, 0x200000, false);
        calls += Callbacks::ImageLoaded(added.Pid, L"\\Device\\HarddiskVolume3\\Windows\\System32\\ntdll.dll", 0x7FFB00000000ULL, 0x26C000, false);
        Callbacks::ProcessStart start;
        start.Pid = added.Pid;
        start.Tid = added.Tid;
        start.ParentPid = process.ParentPid;
        start.ImagePath = process.ImagePath;
        start.CommandLine = Widen(step.Named.contains("cmdline") ? step.Named.at("cmdline") : "\"" + path + "\"");
        start.CreatingPid = by;
        calls += Callbacks::ProcessStarted(start);
        result.Add("pid", Json::Number(added.Pid)).Add("tid", Json::Number(added.Tid));
        if (start.CreationStatus < 0) {
            ProcessTable::Remove(added.Pid);
            result.Add("denied", Json::String(StatusText(start.CreationStatus)));
            summary = "denied with " + StatusText(start.CreationStatus);
        } else {
            calls += Callbacks::ThreadStarted(added.Pid, added.Tid, true);
            summary = "pid " + std::to_string(added.Pid) + ", tid " + std::to_string(added.Tid);
        }
        result.Add("callbacks", Json::Number(calls));
        summary += ", " + std::to_string(calls) + " callbacks";
    } else if (action == "process-exit") {
        uint64_t pid = Value(step, 0);
        auto process = ProcessTable::FindByPid(pid);
        if (!process || pid == 4) {
            summary = "no such process";
            result.Add("error", Json::String(summary));
            return;
        }
        uint64_t eprocess = GetProcessObject(pid);
        int calls = 0;
        std::vector<uint64_t> threads = process->OtherThreads;
        threads.push_back(process->Tid);
        for (uint64_t tid : threads) {
            uint64_t ethread = GetThreadObject(tid);
            calls += Callbacks::ThreadStarted(pid, tid, false);
            Apcs::ThreadEnding(ethread);
            Signal(ethread);
        }
        calls += Callbacks::ProcessEnded(pid, eprocess, process->ParentPid ? process->ParentPid : 4);
        ProcessTable::Remove(pid);
        Signal(eprocess);
        result.Add("callbacks", Json::Number(calls));
        summary = std::to_string(calls) + " callbacks";
    } else if (action == "thread-start") {
        uint64_t pid = Value(step, 0);
        uint64_t tid = ProcessTable::AddThread(pid, Get(step, "tid", 0));
        if (!tid) {
            summary = "no such process, or the id is taken";
            result.Add("error", Json::String(summary));
            return;
        }
        int calls = Callbacks::ThreadStarted(pid, tid, true);
        result.Add("tid", Json::Number(tid)).Add("callbacks", Json::Number(calls));
        summary = "tid " + std::to_string(tid) + ", " + std::to_string(calls) + " callbacks";
    } else if (action == "thread-exit") {
        uint64_t tid = Value(step, 0);
        auto process = ProcessTable::FindByTid(tid);
        if (!process || process->Tid == tid) {
            summary = "no such thread (main threads end with their process)";
            result.Add("error", Json::String(summary));
            return;
        }
        uint64_t ethread = GetThreadObject(tid);
        int calls = Callbacks::ThreadStarted(process->Pid, tid, false);
        ProcessTable::RemoveThread(tid);
        Apcs::ThreadEnding(ethread);
        Signal(ethread);
        result.Add("callbacks", Json::Number(calls));
        summary = std::to_string(calls) + " callbacks";
    } else if (action == "image-load") {
        uint64_t pid = Value(step, 0);
        int calls = Callbacks::ImageLoaded(pid, Widen(step.Values[1]), Get(step, "base", 0x7FFA00000000ULL), Get(step, "size", 0x100000), pid == 4);
        result.Add("callbacks", Json::Number(calls));
        summary = std::to_string(calls) + " callbacks";
    } else if (action == "handle-open") {
        Callbacks::HandleOpen open;
        open.Thread = step.Named.contains("thread");
        open.TargetObject = open.Thread ? GetThreadObject(Get(step, "thread", 0)) : GetProcessObject(Value(step, 0));
        if (!open.TargetObject) {
            summary = "no such process or thread";
            result.Add("error", Json::String(summary));
            return;
        }
        open.DesiredAccess = (uint32_t)Get(step, "access", 0x1FFFFF);
        open.KernelHandle = Get(step, "kernel", 0) != 0;
        int calls = Callbacks::HandleOpened(open);
        char text[64];
        snprintf(text, sizeof(text), "access 0x%x -> 0x%x", open.DesiredAccess, open.GrantedAccess);
        result.Add("desired", Json::Hex(open.DesiredAccess)).Add("granted", Json::Hex(open.GrantedAccess)).Add("callbacks", Json::Number(calls));
        summary = std::string(text) + ", " + std::to_string(calls) + " callbacks";
    } else {
        std::wstring name;
        uint64_t device = FindDevice(step.Values[0], name);
        if (!device) {
            summary = "no device " + step.Values[0];
            result.Add("error", Json::String(summary));
            return;
        }
        auto key = std::make_pair(name, by);
        IoManager::DispatchResult io = {};
        if (action == "open") {
            uint64_t file = IoManager::AllocateFileObject(UnicornEmu::PrimaryEngine, device);
            io = IoManager::DispatchCreate(device, file);
            if (io.Status >= 0) OpenFiles[key] = { device, file };
        } else {
            auto it = OpenFiles.find(key);
            if (it == OpenFiles.end()) {
                summary = "not open; use open first, with the same by=";
                result.Add("error", Json::String(summary));
                return;
            }
            uint64_t file = it->second.File;
            if (action == "close") {
                IoManager::DispatchCleanup(device, file);
                io = IoManager::DispatchClose(device, file);
                OpenFiles.erase(it);
            } else if (action == "ioctl") {
                auto in = step.Named.contains("in") ? *Hex(step.Named.at("in")) : std::vector<uint8_t>();
                std::vector<uint8_t> out(Get(step, "out", 0));
                ULONG returned = 0;
                io = IoManager::DispatchDeviceIoControl(device, file, (ULONG)Value(step, 1), in.data(), (ULONG)in.size(), out.data(), (ULONG)out.size(), &returned);
                returned = std::min<ULONG>(returned, (ULONG)out.size());
                result.Add("returned", Json::Number((uint64_t)returned)).Add("out", Json::String(ToHex(out.data(), returned)));
            } else if (action == "read") {
                std::vector<uint8_t> data(Value(step, 1));
                ULONG read = 0;
                io = IoManager::DispatchRead(device, file, data.data(), (ULONG)data.size(), 0, &read);
                read = std::min<ULONG>(read, (ULONG)data.size());
                result.Add("returned", Json::Number((uint64_t)read)).Add("data", Json::String(ToHex(data.data(), read)));
            } else if (action == "write") {
                auto data = *Hex(step.Values[1]);
                ULONG written = 0;
                io = IoManager::DispatchWrite(device, file, data.data(), (ULONG)data.size(), 0, &written);
                result.Add("written", Json::Number((uint64_t)written));
            }
        }
        result.Add("status", Json::String(StatusText(io.Status))).Add("information", Json::Number((uint64_t)io.Information));
        if (io.TimedOut) result.Add("timed_out", Json::Bool(true));
        summary = "status " + StatusText(io.Status) + (io.TimedOut ? " (timed out)" : "");
    }
}

void Run(std::vector<Scenario::Step> steps) {
    Logger::MarkThreadStart("scenario");
    int64_t start = GuestClock::InterruptTime();
    for (auto& step : steps) {
        int64_t deadline = start + (int64_t)(step.Seconds * 10'000'000);
        GuestClock::SleepUntil(deadline);
        std::string words = step.Action;
        for (auto& value : step.Values) words += " " + value;
        for (auto& [key, value] : step.Named) words += " " + key + "=" + value;
        Logger::Log("{CYN}[scenario %.3gs] %s{RESET}\n", step.Seconds, words.c_str());

        Json::Object result;
        result.Add("line", Json::Number(step.Line)).Add("seconds", Json::Number(step.Seconds)).Add("step", Json::String(words));
        std::string summary;
        RunStep(step, result, summary);
        Logger::Log("{CYN}[scenario %.3gs] %s: %s{RESET}\n", step.Seconds, step.Action.c_str(), summary.c_str());
        Events::Emit("scenario", result);
        std::lock_guard Guard(ResultLock);
        Results.push_back(result.Str());
    }
    Logger::Log("{CYN}[scenario] done{RESET}\n");
    Logger::MarkThreadEnd("scenario");
    Done = true;
}

}

std::optional<std::vector<Scenario::Step>> Scenario::Parse(const std::string& text, std::string& error) {
    std::vector<Step> steps;
    std::istringstream lines(text);
    std::string line;
    double previous = 0;
    for (int number = 1; std::getline(lines, line); number++) {
        auto fail = [&](const std::string& message) {
            error = "line " + std::to_string(number) + ": " + message;
            return std::nullopt;
        };
        auto words = Words(line);
        if (!words) return fail("unterminated quote");
        if (words->empty()) continue;
        if (words->size() < 2) return fail("a step is TIME ACTION ...");

        Step step;
        step.Line = number;
        auto& time = (*words)[0];
        bool relative = time.starts_with('+');
        char* end = nullptr;
        double seconds = strtod(time.c_str() + relative, &end);
        if (end == time.c_str() + relative || *end || seconds < 0) return fail("invalid time " + time);
        step.Seconds = relative ? previous + seconds : seconds;
        if (step.Seconds < previous) return fail("steps must be in order");
        previous = step.Seconds;

        step.Action = (*words)[1];
        for (size_t i = 2; i < words->size(); i++) {
            auto& word = (*words)[i];
            auto equals = word.find('=');
            if (equals != std::string::npos && equals > 0 && word.find('\\') > equals)
                step.Named[word.substr(0, equals)] = word.substr(equals + 1);
            else
                step.Values.push_back(word);
        }
        if (auto problem = CheckStep(step); !problem.empty()) return fail(problem);
        steps.push_back(step);
    }
    return steps;
}

std::optional<std::vector<Scenario::Step>> Scenario::ParseFile(const std::string& path, std::string& error) {
    std::ifstream file(path);
    if (!file) {
        error = "cannot read " + path;
        return std::nullopt;
    }
    std::stringstream text;
    text << file.rdbuf();
    auto steps = Parse(text.str(), error);
    if (!steps) error = path + ": " + error;
    return steps;
}

std::string Scenario::Help() {
    std::string text;
    for (auto& spec : Specs()) text += std::string("  ") + spec.Name + " " + spec.Arguments + "\n";
    return text;
}

void Scenario::Start(std::vector<Step> steps) {
    if (steps.empty()) return;
    Done = false;
    std::thread(Run, std::move(steps)).detach();
}

bool Scenario::Finished() { return Done; }

std::string Scenario::Json() {
    std::lock_guard Guard(ResultLock);
    return Json::Array(Results);
}
