#include "base/logger.h"

#include "base/events.h"
#include "base/repeat_folder.h"

#include "win32/format.h"
#include "win32/win32.h"

#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <unistd.h>

namespace {

struct FileCloser {
    void operator()(FILE* f) const { fclose(f); }
};
using File = std::unique_ptr<FILE, FileCloser>;

struct ColorTag {
    const char* Tag;
    const char* Ansi;
};
constexpr ColorTag kColorTags[] = {
    { "{RED}", "\x1b[91m" },
    { "{GRN}", "\x1b[92m" },
    { "{YEL}", "\x1b[93m" },
    { "{CYN}", "\x1b[96m" },
    { "{MAG}", "\x1b[95m" },
    { "{BLU}", "\x1b[94m" },
    { "{WHT}", "\x1b[97m" },
    { "{GRY}", "\x1b[90m" },
    { "{RESET}", "\x1b[0m" },
};

// Never destroyed: detached guest threads may still log while the process exits.
void Write(FILE* file, const std::string& text);

struct ThreadLog {
    File Output;
    RepeatFolder Folder;
    explicit ThreadLog(FILE* file) : Output(file), Folder([this](const std::string& m) { Write(Output.get(), Logger::RenderTags(m, false)); }) {}
};

struct State {
    std::mutex Lock;
    bool Console = true;
    bool Ansi = isatty(STDOUT_FILENO) && !getenv("NO_COLOR");
    bool Folding = true;
    File Main;
    // Console and main file, which show the same messages.
    RepeatFolder MainFolder{ [this](const std::string& message) { WriteMain(message); } };
    std::string ThreadDirectory;
    std::map<DWORD, std::unique_ptr<ThreadLog>> ThreadFiles;
    unsigned NextThreadIndex = 1;

    void WriteMain(const std::string& message) {
        if (Console) Write(stdout, Logger::RenderTags(message, Ansi));
        if (Main) Write(Main.get(), Logger::RenderTags(message, false));
    }
};
State& S() {
    static State& state = *new State;
    return state;
}

std::string Timestamp() {
    timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    tm local;
    localtime_r(&now.tv_sec, &local);
    char text[64];
    size_t n = strftime(text, sizeof(text), "%Y-%m-%d %H:%M:%S", &local);
    snprintf(text + n, sizeof(text) - n, ".%03ld", now.tv_nsec / 1000000);
    return text;
}

void Write(FILE* file, const std::string& text) {
    fwrite(text.data(), 1, text.size(), file);
    fflush(file);
}

// The current thread's log, opened on first use. The caller holds the lock.
ThreadLog* ThreadFile(const char* reason) {
    State& s = S();
    if (s.ThreadDirectory.empty()) return nullptr;
    DWORD tid = GetCurrentThreadId();
    auto it = s.ThreadFiles.find(tid);
    if (it == s.ThreadFiles.end()) {
        auto path = s.ThreadDirectory + "/thread" + std::to_string(s.NextThreadIndex++) + ".log";
        it = s.ThreadFiles.emplace(tid, std::make_unique<ThreadLog>(fopen(path.c_str(), "w"))).first;
        if (it->second->Output)
            Write(it->second->Output.get(), "=== " + Timestamp() + " thread started: " + reason + " (host tid " + std::to_string(tid) + ") ===\n");
    }
    return it->second->Output ? it->second.get() : nullptr;
}

} // namespace

std::string Logger::RenderTags(const std::string& message, bool ansi) {
    std::string out;
    out.reserve(message.size());
    for (size_t i = 0; i < message.size();) {
        const ColorTag* match = nullptr;
        if (message[i] == '{') {
            for (auto& tag : kColorTags)
                if (message.compare(i, strlen(tag.Tag), tag.Tag) == 0) match = &tag;
        }
        if (match) {
            if (ansi) out += match->Ansi;
            i += strlen(match->Tag);
        } else {
            out += message[i++];
        }
    }
    return out;
}

void Logger::Log(const char* format, ...) {
    va_list args;
    va_start(args, format);
    std::string message = FormatHost(format, args);
    va_end(args);
    if (message.empty()) return;

    Events::LogMessage(RenderTags(message, false));
    State& s = S();
    std::lock_guard Guard(s.Lock);
    auto thread = ThreadFile("first message");
    if (!s.Folding) {
        s.WriteMain(message);
        if (thread) Write(thread->Output.get(), RenderTags(message, false));
        return;
    }
    s.MainFolder.Add(message);
    if (thread) thread->Folder.Add(message);
}

bool Logger::OpenFile(const std::string& path) {
    std::error_code ec;
    auto parent = std::filesystem::path(path).parent_path();
    if (!parent.empty()) std::filesystem::create_directories(parent, ec);
    State& s = S();
    std::lock_guard Guard(s.Lock);
    s.Main.reset(fopen(path.c_str(), "w"));
    if (!s.Main) return false;
    Write(s.Main.get(), "=== " + Timestamp() + " KEVLAR log started ===\n");
    return true;
}

bool Logger::OpenThreadFiles(const std::string& directory) {
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::create_directories(directory, ec);
    if (!fs::is_directory(directory, ec)) return false;
    for (auto& entry : fs::directory_iterator(directory, ec)) {
        auto name = entry.path().filename().string();
        if (name.starts_with("thread") && name.ends_with(".log")) fs::remove(entry.path(), ec);
    }
    State& s = S();
    std::lock_guard Guard(s.Lock);
    s.ThreadDirectory = directory;
    s.ThreadFiles.clear();
    s.NextThreadIndex = 1;
    return true;
}

void Logger::MarkThreadStart(const char* reason) {
    std::lock_guard Guard(S().Lock);
    ThreadFile(reason);
}

void Logger::MarkThreadEnd(const char* reason) {
    State& s = S();
    std::lock_guard Guard(s.Lock);
    if (auto thread = ThreadFile(reason)) {
        thread->Folder.Flush();
        Write(thread->Output.get(), "=== " + Timestamp() + " thread ended: " + reason + " ===\n");
    }
    s.ThreadFiles.erase(GetCurrentThreadId()); // the host may reuse the thread id
}

void Logger::SetConsoleEnabled(bool enabled) {
    std::lock_guard Guard(S().Lock);
    S().Console = enabled;
}

void Logger::SetFolding(bool enabled) {
    State& s = S();
    std::lock_guard Guard(s.Lock);
    if (!enabled) {
        s.MainFolder.Flush();
        for (auto& [tid, thread] : s.ThreadFiles) thread->Folder.Flush();
    }
    s.Folding = enabled;
}

void Logger::Close() {
    State& s = S();
    std::lock_guard Guard(s.Lock);
    s.MainFolder.Flush();
    for (auto& [tid, thread] : s.ThreadFiles) thread->Folder.Flush();
    s.Main.reset();
    s.ThreadDirectory.clear();
    s.ThreadFiles.clear();
}
