#pragma once
// A machine-readable record of the run: one JSON object per line (JSON Lines), written to
// events.jsonl with --json. Every object has "seq" (its number), "t" (guest time in
// microseconds since the driver was loaded), "tid" (the guest thread, null on host threads)
// and "kind". Log messages become "log" events; calls of kernel functions are "call" events,
// which carry the messages their handler logged.
#include <cstdint>
#include <string>
#include <vector>

#include "base/json.h"

namespace Events {

bool Open(const std::string& path);
bool Enabled();
void Close();

// Called once the guest's clock runs; until then events have time 0.
void SetClock(int64_t (*microseconds)());

// The guest thread the calling host thread runs; 0 for none.
void SetThread(uint64_t tid);
uint64_t Thread();

// Writes an event. Members: further fields, as JSON.
void Emit(const char* kind, const Json::Object& members = {});

// While a capture is active on a thread, its log messages are collected instead of being
// written as "log" events. Captures nest.
class Capture {
public:
    Capture();
    ~Capture();
    Capture(const Capture&) = delete;
    Capture& operator=(const Capture&) = delete;
    const std::vector<std::string>& Messages() const { return Collected; }
    void Add(std::string message) { Collected.push_back(std::move(message)); }

private:
    std::vector<std::string> Collected;
    Capture* Outer;
};

// For the logger: records a message as a "log" event, or in the active capture.
void LogMessage(const std::string& plain);

}
