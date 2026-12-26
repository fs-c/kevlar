#include "base/events.h"

#include "base/outputs.h"
#include "base/problems.h"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <mutex>

namespace {

std::mutex Lock;
FILE* File = nullptr;
std::string FilePath;
int WriteError = 0; // errno of the first one
std::atomic<bool> IsOpen = false;
std::atomic<uint64_t> Sequence = 0;
std::atomic<int64_t (*)()> Clock = nullptr;
thread_local uint64_t CurrentThread = 0;
thread_local Events::Capture* ActiveCapture = nullptr;

std::string Trim(const std::string& Text) {
    size_t Begin = Text.find_first_not_of(" \t\r\n"), End = Text.find_last_not_of(" \t\r\n");
    return Begin == std::string::npos ? "" : Text.substr(Begin, End - Begin + 1);
}

}

bool Events::Open(const std::string& Path) {
    std::lock_guard Guard(Lock);
    if (File) fclose(File);
    File = Outputs::Create(Path);
    FilePath = Path;
    IsOpen = File != nullptr;
    return IsOpen;
}

bool Events::Enabled() { return IsOpen; }

void Events::Close() {
    std::lock_guard Guard(Lock);
    IsOpen = false;
    if (!File) return;
    bool Closed = fclose(File) == 0;
    if (WriteError) errno = WriteError;
    if (!Closed || WriteError) Problems::AddOutput(FilePath);
    File = nullptr;
    WriteError = 0;
}

void Events::SetClock(int64_t (*Microseconds)()) { Clock = Microseconds; }
void Events::SetThread(uint64_t Tid) { CurrentThread = Tid; }
uint64_t Events::Thread() { return CurrentThread; }

void Events::Emit(const char* Kind, const Json::Object& Members) {
    if (!IsOpen) return;
    auto Now = Clock.load();
    Json::Object Event;
    Event.Add("seq", Json::Number(++Sequence));
    Event.Add("t", Json::Number(Now ? Now() : 0));
    Event.Add("tid", CurrentThread ? Json::Number(CurrentThread) : "null");
    Event.Add("kind", Json::String(Kind));
    std::string Line = Event.Str();
    if (!Members.Empty()) {
        Line.pop_back();
        Line += ',' + Members.Str().substr(1);
    }
    Line += '\n';
    std::lock_guard Guard(Lock);
    if (File && fwrite(Line.data(), 1, Line.size(), File) != Line.size() && !WriteError) WriteError = errno;
}

Events::Capture::Capture() : Outer_(ActiveCapture) { ActiveCapture = this; }
Events::Capture::~Capture() { ActiveCapture = Outer_; }

void Events::LogMessage(const std::string& Plain) {
    if (!IsOpen) return;
    auto Message = Trim(Plain);
    if (Message.empty()) return;
    if (ActiveCapture) {
        ActiveCapture->Add(Message);
        return;
    }
    Emit("log", Json::Object().Add("msg", Json::String(Message)));
}
