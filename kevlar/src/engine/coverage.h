#pragma once
// Code coverage: which blocks of guest code ran, how often, and what made them run first.
//
// Every guest thread has an origin, the event that led to it: DriverEntry, a scenario step, or
// a later thread started by code of either. A thread passes its origin on to the threads, timers
// and APCs it starts, so the code of a system thread that DriverEntry created counts as reached
// through DriverEntry.
//
// The first driver's code is written as coverage.drcov (for IDA's Lighthouse and other drcov
// readers) and coverage.json (per function, from the image's unwind data); code that runs outside
// the drivers is listed as well. coverage.json also lists the frontier: the conditional jumps that
// end blocks of the driver and of which only one side ever ran, with the instruction that set the
// flags they test. Other drivers get files of their own, coverage-other.sys.json and .drcov.
#include <cstdint>
#include <map>
#include <string>
#include <unicorn/unicorn.h>

namespace Drivers {
struct Driver;
}

namespace Coverage {

void SetEnabled(bool Enabled);
bool IsEnabled();

// Before a driver runs.
void AddDriver(const Drivers::Driver& Driver);

// Records the blocks that run in this engine.
void Attach(uc_engine* Uc);

// Origins, by index. 0 is "unknown".
int AddOrigin(const std::string& Name);
int CurrentOrigin(); // of the calling host thread
void SetCurrentOrigin(int Origin);

// Sets the calling thread's origin while it exists.
class OriginScope {
public:
    explicit OriginScope(int Origin) : Outer_(CurrentOrigin()) { SetCurrentOrigin(Origin); }
    ~OriginScope() { SetCurrentOrigin(Outer_); }
    OriginScope(const OriginScope&) = delete;
    OriginScope& operator=(const OriginScope&) = delete;

private:
    int Outer_;
};

// Writes the files of a driver to Directory and returns the totals for summary.json. Without any
// driver (null), coverage.json lists the code that ran. Roles name known entry points by RVA
// ("DriverEntry", "process callback", ...). Times are given relative to TimeBase (interrupt time).
std::string Write(const std::string& Directory, const Drivers::Driver* Driver, const std::map<uint64_t, std::string>& Roles, int64_t TimeBase);

}
