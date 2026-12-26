#pragma once
// How a run ended: summary.json, for tools and agents, and the last lines of the log. The file says what happened and
// how often; what it says about a driver at the top level is about the first one, and "drivers" has the same of each.
//
// It is there after every run that got to write its outputs, also one that did not start ("end": "failed") and one in
// which KEVLAR crashed ("crashed"). These lack what the guest did.
#include "app/options.h"
#include "env/drivers.h"

#include <cstdint>
#include <string>

enum ExitCode {
    kExitSuccess = 0,
    kExitSetupFailed = 1,  // wrong arguments, unusable driver, ...
    kExitDriverFailed = 2, // DriverEntry returned an error or did not return
    kExitCrash = 3,        // bug in the emulator
    kExitProblems = 4,     // with --strict: there are problems
    kExitIncomplete = 5,   // an output is missing or not complete
};

namespace Summary {

struct Result {
    std::string End; // "idle", "exit" (of all programs), "timeout", "interrupted" or "failed"
    double Seconds = 0;
    int ExitCode = 0;
};

// Before anything can crash.
void Prepare(const Options& Options, const std::string& Directory);

// Takes what the guest did, and writes the coverage files: before its threads are stopped, as that would show. Times
// are relative to LoadTime (interrupt time).
void Collect(const Options& Options, int64_t LoadTime);

// Writes the file, with the problems and recordings so far. False if that is not possible.
bool Write(const Result& Result);

// The same in the log, for people.
void Log(const Result& Result);

// Writes the file from the handler of a fatal signal. Handler: of which function, or null.
void WriteCrash(int Signal, const char* Handler);

// {"returned", "status", "name"}
std::string DriverEntryJson(const Drivers::Driver* Driver);

}
