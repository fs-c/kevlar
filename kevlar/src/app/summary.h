#pragma once
// How a run ended: summary.json, for tools and agents, and the last lines of the log. The file says what happened and
// how often; what it says about a driver at the top level is about the first one, and "drivers" has the same of each.
//
// It is there from the start, then with "end": "running", which stays if the run is killed (base/outputs.h). It is also
// there for a run that did not start ("failed") and one in which KEVLAR crashed ("crashed"). These lack what the guest did.
#include "app/options.h"
#include "env/drivers.h"

#include <cstdint>
#include <string>
#include <vector>

enum ExitCode {
    kExitSuccess = 0,
    kExitSetupFailed = 1,  // wrong arguments, unusable driver, ...
    kExitDriverFailed = 2, // DriverEntry returned an error or did not return
    kExitCrash = 3,        // bug in the emulator
    kExitProblems = 4,     // with --strict: there are problems
    kExitIncomplete = 5,   // an output is missing or not complete
};
constexpr int kExitSignal = 128; // and the signal that ended the run

namespace Summary {

struct Result {
    std::string End; // "idle", "exit" (of all programs), "timeout", "interrupted" or "failed"
    double Seconds = 0;
    int ExitCode = 0;
};

// Writes the file of the start. Prepared: see OutputFolder. False if that is not possible; errno says why.
bool Begin(const Options& Options, const std::string& Directory, const std::vector<std::string>& Prepared);

// Takes what the guest did, and writes the coverage files: before its threads are stopped, as that would show. Times
// are relative to LoadTime (interrupt time).
void Collect(const Options& Options, int64_t LoadTime);

// The same in the log, for people, with the problems so far.
void Log(const Result& Result);

// Writes the file. It is the last output, as it says how the others went. False if that is not possible; errno says why.
bool Write(const Result& Result);

// For the handler of a fatal signal. Handler: of which function, or null.
void WriteCrash(int Signal, const char* Handler);

// {"returned", "status", "name"}
std::string DriverEntryJson(const Drivers::Driver* Driver);

}
