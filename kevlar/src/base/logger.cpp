#include "base/logger.h"

#include "base/events.h"
#include "base/problems.h"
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
    void operator()(FILE* F) const { fclose(F); }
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
void Write(FILE* File, const std::string& Text);

struct ThreadLog {
    File Output;
    RepeatFolder Folder;
    explicit ThreadLog(FILE* File) : Output(File), Folder([this](const std::string& M) { Write(Output.get(), Logger::RenderTags(M, false)); }) {}
};

struct State {
    std::mutex Lock;
    bool Console = true;
    bool Ansi = isatty(STDOUT_FILENO) && !getenv("NO_COLOR");
    bool Folding = true;
    File Main;
    // Console and main file, which show the same messages.
    RepeatFolder MainFolder{ [this](const std::string& Message) { WriteMain(Message); } };
    std::string ThreadDirectory;
    std::map<DWORD, std::unique_ptr<ThreadLog>> ThreadFiles;
    unsigned NextThreadIndex = 1;

    void WriteMain(const std::string& Message) {
        if (Console) Write(stdout, Logger::RenderTags(Message, Ansi));
        if (Main) Write(Main.get(), Logger::RenderTags(Message, false));
    }
};
State& Shared() {
    static State& Instance = *new State;
    return Instance;
}

std::string Timestamp() {
    timespec Now;
    clock_gettime(CLOCK_REALTIME, &Now);
    tm Local;
    localtime_r(&Now.tv_sec, &Local);
    char Text[64];
    size_t N = strftime(Text, sizeof(Text), "%Y-%m-%d %H:%M:%S", &Local);
    snprintf(Text + N, sizeof(Text) - N, ".%03ld", Now.tv_nsec / 1000000);
    return Text;
}

void Write(FILE* File, const std::string& Text) {
    bool Written = fwrite(Text.data(), 1, Text.size(), File) == Text.size();
    if (fflush(File) == 0 && Written) return;
    clearerr(File);
    if (File != stdout) Problems::AddOutput("the log");
}

// The current thread's log, opened on first use. The caller holds the lock.
ThreadLog* ThreadFile(const char* Reason) {
    State& S = Shared();
    if (S.ThreadDirectory.empty()) return nullptr;
    DWORD Tid = GetCurrentThreadId();
    auto It = S.ThreadFiles.find(Tid);
    if (It == S.ThreadFiles.end()) {
        auto Path = S.ThreadDirectory + "/thread" + std::to_string(S.NextThreadIndex++) + ".log";
        It = S.ThreadFiles.emplace(Tid, std::make_unique<ThreadLog>(fopen(Path.c_str(), "w"))).first;
        if (It->second->Output)
            Write(It->second->Output.get(), "=== " + Timestamp() + " thread started: " + Reason + " (host tid " + std::to_string(Tid) + ") ===\n");
    }
    return It->second->Output ? It->second.get() : nullptr;
}

} // namespace

std::string Logger::RenderTags(const std::string& Message, bool Ansi) {
    std::string Out;
    Out.reserve(Message.size());
    for (size_t I = 0; I < Message.size();) {
        const ColorTag* Match = nullptr;
        if (Message[I] == '{') {
            for (auto& Tag : kColorTags)
                if (Message.compare(I, strlen(Tag.Tag), Tag.Tag) == 0) Match = &Tag;
        }
        if (Match) {
            if (Ansi) Out += Match->Ansi;
            I += strlen(Match->Tag);
        } else {
            Out += Message[I++];
        }
    }
    return Out;
}

void Logger::Log(const char* Format, ...) {
    va_list Args;
    va_start(Args, Format);
    std::string Message = FormatHost(Format, Args);
    va_end(Args);
    if (Message.empty()) return;

    Events::LogMessage(RenderTags(Message, false));
    State& S = Shared();
    std::lock_guard Guard(S.Lock);
    auto Thread = ThreadFile("first message");
    if (!S.Folding) {
        S.WriteMain(Message);
        if (Thread) Write(Thread->Output.get(), RenderTags(Message, false));
        return;
    }
    S.MainFolder.Add(Message);
    if (Thread) Thread->Folder.Add(Message);
}

bool Logger::OpenFile(const std::string& Path) {
    std::error_code Ec;
    auto Parent = std::filesystem::path(Path).parent_path();
    if (!Parent.empty()) std::filesystem::create_directories(Parent, Ec);
    State& S = Shared();
    std::lock_guard Guard(S.Lock);
    S.Main.reset(fopen(Path.c_str(), "w"));
    if (!S.Main) return false;
    Write(S.Main.get(), "=== " + Timestamp() + " KEVLAR log started ===\n");
    return true;
}

bool Logger::OpenThreadFiles(const std::string& Directory) {
    namespace fs = std::filesystem;
    std::error_code Ec;
    fs::create_directories(Directory, Ec);
    if (!fs::is_directory(Directory, Ec)) return false;
    for (auto& Entry : fs::directory_iterator(Directory, Ec)) {
        auto Name = Entry.path().filename().string();
        if (Name.starts_with("thread") && Name.ends_with(".log")) fs::remove(Entry.path(), Ec);
    }
    State& S = Shared();
    std::lock_guard Guard(S.Lock);
    S.ThreadDirectory = Directory;
    S.ThreadFiles.clear();
    S.NextThreadIndex = 1;
    return true;
}

void Logger::MarkThreadStart(const char* Reason) {
    std::lock_guard Guard(Shared().Lock);
    ThreadFile(Reason);
}

void Logger::MarkThreadEnd(const char* Reason) {
    State& S = Shared();
    std::lock_guard Guard(S.Lock);
    if (auto Thread = ThreadFile(Reason)) {
        Thread->Folder.Flush();
        Write(Thread->Output.get(), "=== " + Timestamp() + " thread ended: " + Reason + " ===\n");
    }
    S.ThreadFiles.erase(GetCurrentThreadId()); // the host may reuse the thread id
}

void Logger::SetConsoleEnabled(bool Enabled) {
    std::lock_guard Guard(Shared().Lock);
    Shared().Console = Enabled;
}

void Logger::SetFolding(bool Enabled) {
    State& S = Shared();
    std::lock_guard Guard(S.Lock);
    if (!Enabled) {
        S.MainFolder.Flush();
        for (auto& [Tid, Thread] : S.ThreadFiles) Thread->Folder.Flush();
    }
    S.Folding = Enabled;
}

void Logger::Close() {
    State& S = Shared();
    std::lock_guard Guard(S.Lock);
    S.MainFolder.Flush();
    for (auto& [Tid, Thread] : S.ThreadFiles) Thread->Folder.Flush();
    S.Main.reset();
    S.ThreadDirectory.clear();
    S.ThreadFiles.clear();
}
