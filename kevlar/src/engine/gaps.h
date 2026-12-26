#pragma once
// Gaps: where the emulation differs from Windows. Every place that invents data, ignores a
// request, lacks an implementation or never delivers what Windows would reports it here, so the
// places that matter for a driver can be found and filled in.
//
// A gap is logged as "[gap] <kind> <key>: <detail> (at <caller>)" the first few times, and is
// counted in summary.json ("gaps") and listed at the end of kevlar.log, most frequent first.
//
// What a run only did not get to is no gap: see NotReached().
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace Gaps {

enum class Kind {
    Unimplemented, // no implementation: the driver gets an error, zeroes or nothing
    Invented,      // made-up data that real Windows would have, such as physical addresses
    Ignored,       // a request that succeeds but has no effect
    Undelivered,   // something Windows would do that never happens: APCs, callbacks, IRPs
    Missing,       // a file or module that the run needed and lacks, replaced by a stand-in
    Failed,        // a handler threw an exception, which is an error in KEVLAR: the driver gets an error or zeroes
};
const char* KindName(Kind Kind);

// at for gaps that no guest code is involved in
constexpr uint64_t kNoCode = UINT64_MAX;

// key names the gap and stays the same between occurrences ("NtQuerySystemInformation class
// 0x23"); detail describes this one. at is the guest code involved; 0 means the caller of the
// current handler.
void Report(Kind Kind, const std::string& Key, const std::string& Detail = "", uint64_t At = 0);

// printf-style text for keys and details, with the conversions of Logger::Log (%ls for guest text).
std::string Text(const char* Format, ...);

// Gaps that the user knows and accepts. They stay in the lists, marked as accepted.
struct Accepted {
    Gaps::Kind Kind;
    std::string Key;
    bool Rest = false; // Key is only how the keys begin
};
// "KIND KEY", where a * at the end of KEY stands for any rest. Nothing if that is no kind, or without a key.
std::optional<Accepted> ParseAccepted(const std::string& Text);
void Accept(std::vector<Accepted> Gaps);

bool Any();         // that are not accepted
std::string Json(); // for summary.json
void LogTable();    // writes the table of gaps to the log

// What a driver is there for and the run never caused: an event that it registered for, or a request to its device. A scenario
// or a program can cause it, so this says something about the run and nothing about KEVLAR. What KEVLAR can never cause
// is a gap instead (Undelivered). Kind is "callback", "filter operation" or "request". The same Key again is only counted.
void NotReached(const std::string& Kind, const std::string& Key, const std::string& Detail, uint64_t At = kNoCode);
std::string NotReachedJson();
void LogNotReached();

}
