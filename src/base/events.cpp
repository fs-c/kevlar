#include "base/events.h"

#include <atomic>
#include <cstdio>
#include <mutex>

namespace {

std::mutex Lock;
FILE* File = nullptr;
std::atomic<bool> IsOpen = false;
std::atomic<uint64_t> Sequence = 0;
std::atomic<int64_t (*)()> Clock = nullptr;
thread_local uint64_t CurrentThread = 0;
thread_local Events::Capture* ActiveCapture = nullptr;

std::string Trim(const std::string& text) {
    size_t begin = text.find_first_not_of(" \t\r\n"), end = text.find_last_not_of(" \t\r\n");
    return begin == std::string::npos ? "" : text.substr(begin, end - begin + 1);
}

}

bool Events::Open(const std::string& path) {
    std::lock_guard Guard(Lock);
    if (File) fclose(File);
    File = fopen(path.c_str(), "w");
    IsOpen = File != nullptr;
    return IsOpen;
}

bool Events::Enabled() { return IsOpen; }

void Events::Close() {
    std::lock_guard Guard(Lock);
    IsOpen = false;
    if (File) fclose(File);
    File = nullptr;
}

void Events::SetClock(int64_t (*microseconds)()) { Clock = microseconds; }
void Events::SetThread(uint64_t tid) { CurrentThread = tid; }
uint64_t Events::Thread() { return CurrentThread; }

void Events::Emit(const char* kind, const Json::Object& members) {
    if (!IsOpen) return;
    auto clock = Clock.load();
    Json::Object event;
    event.Add("seq", Json::Number(++Sequence));
    event.Add("t", Json::Number(clock ? clock() : 0));
    event.Add("tid", CurrentThread ? Json::Number(CurrentThread) : "null");
    event.Add("kind", Json::String(kind));
    std::string line = event.Str();
    if (!members.Empty()) {
        line.pop_back();
        line += ',' + members.Str().substr(1);
    }
    line += '\n';
    std::lock_guard Guard(Lock);
    if (File) fwrite(line.data(), 1, line.size(), File);
}

Events::Capture::Capture() : Outer(ActiveCapture) { ActiveCapture = this; }
Events::Capture::~Capture() { ActiveCapture = Outer; }

void Events::LogMessage(const std::string& plain) {
    if (!IsOpen) return;
    auto message = Trim(plain);
    if (message.empty()) return;
    if (ActiveCapture) {
        ActiveCapture->Add(message);
        return;
    }
    Emit("log", Json::Object().Add("msg", Json::String(message)));
}
