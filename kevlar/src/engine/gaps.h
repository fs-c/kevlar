#pragma once
// Gaps: where the emulation differs from Windows. Every place that invents data, ignores a
// request, lacks an implementation or never delivers what Windows would reports it here, so the
// places that matter for a driver can be found and filled in.
//
// A gap is logged as "[gap] <kind> <key>: <detail> (at <caller>)" the first few times, and is
// counted in summary.json ("gaps") and listed at the end of kevlar.log, most frequent first.
#include <cstdint>
#include <string>

namespace Gaps {

enum class Kind {
    Unimplemented, // no implementation: the driver gets an error, zeroes or nothing
    Invented,      // made-up data that real Windows would have, such as physical addresses
    Ignored,       // a request that succeeds but has no effect
    Undelivered,   // something Windows would do that never happens: APCs, callbacks, IRPs
    Missing,       // a file or module the run lacks, replaced by a stand-in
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

std::string Json(); // for summary.json
void LogTable();    // writes the table of gaps to the log

}
