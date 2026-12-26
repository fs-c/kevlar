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

bool Open(const std::string& Path);
bool Enabled();
void Close();

// Called once the guest's clock runs; until then events have time 0.
void SetClock(int64_t (*Microseconds)());

// The guest thread the calling host thread runs; 0 for none.
void SetThread(uint64_t Tid);
uint64_t Thread();

// Writes an event. Members: further fields, as JSON.
void Emit(const char* Kind, const Json::Object& Members = {});

// While a capture is active on a thread, its log messages are collected instead of being
// written as "log" events. Captures nest.
class Capture {
public:
    Capture();
    ~Capture();
    Capture(const Capture&) = delete;
    Capture& operator=(const Capture&) = delete;
    const std::vector<std::string>& Messages() const { return Collected_; }
    void Add(std::string Message) { Collected_.push_back(std::move(Message)); }

private:
    std::vector<std::string> Collected_;
    Capture* Outer_;
};

// For the logger: records a message as a "log" event, or in the active capture.
void LogMessage(const std::string& Plain);

}
