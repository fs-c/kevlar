#pragma once
// A scenario: what happens on the system while the driver runs, one step per line. Steps run
// in order, each at a guest time in seconds after DriverEntry returned ("+N": N seconds after
// the previous step). Values are NAME or key=value; quote values with spaces.
//
//   0    process-start game.exe pid=0x1000 tid=0x1004 parent=0x1008 path="\Device\HarddiskVolume3\Games\game.exe"
//   +1   thread-start 0x1000
//   +1   image-load 0x1000 "\Device\HarddiskVolume3\Games\engine.dll" size=0x2000000
//   +1   handle-open 0x1000 by=0x1008 access=0x1fffff
//   +1   open \Device\Example by=0x1008
//   +0.5 ioctl \Device\Example 0x222004 in=00112233 out=0x100 by=0x1008
//   +1   file-open "\Device\HarddiskVolume3\Games\save.dat" access=0x12019f disposition=3 by=0x1000
//   +0   file-write "\Device\HarddiskVolume3\Games\save.dat" 0011223344 by=0x1000
//   +0   file-read "\Device\HarddiskVolume3\Games\save.dat" 0x10 offset=0 io=fast by=0x1000
//   +0   file-rename "\Device\HarddiskVolume3\Games\save.dat" "\??\C:\Games\save.bak" by=0x1000
//   +0   file-close "\Device\HarddiskVolume3\Games\save.dat" by=0x1000
//   +0   file-open "\Device\HarddiskVolume3\Games" options=0x21 by=0x1000
//   +0   file-list "\Device\HarddiskVolume3\Games" pattern=*.dat by=0x1000
//   +0   file-map "\Device\HarddiskVolume3\Games\game.exe" image=1 by=0x1000
//   +5   process-exit 0x1000
//
// File steps go through the file system filters' callbacks (kernel/io/flt_manager.h) to the
// virtual file system; a path is open once per process, and later steps name the file by the
// path it was opened with, also after a rename. file-read and file-write go as cached IRPs, on
// the fast I/O path (io=fast; an IRP again if a filter refuses) or as paging I/O (io=paging).
// file-list lists a directory opened with FILE_DIRECTORY_FILE (options=0x21); file-map creates
// a section, which filters see as IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION.
//
// Each step's outcome is logged, written to events.jsonl ("scenario") and listed in
// summary.json.
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace Scenario {

struct Step {
    int Line = 0;
    double Seconds = 0; // after DriverEntry returned
    std::string Action;
    std::vector<std::string> Values;
    std::map<std::string, std::string> Named;
};

// Checks actions and their arguments. Sets error to "line N: ..." if the text is invalid.
std::optional<std::vector<Step>> Parse(const std::string& Text, std::string& Error);
std::optional<std::vector<Step>> ParseFile(const std::string& Path, std::string& Error);

// The ids that steps give to processes and threads. Those that they only refer to are of processes that others make.
std::vector<uint64_t> IdsOf(const std::vector<Step>& Steps);

// The actions, with their arguments, for --help scenario.
std::string Help();

// Runs the steps on a host thread of its own; Start() returns at once. A client, if given, is a
// command that sh runs. It writes steps to its standard output, one per line as in a scenario
// file, where "+N" counts from now and a step without a time runs at once. Its standard input gets
// one JSON object per line: {"event":"driver_entry", ...DriverEntry's members} first, then
// {"event":"step", ...} with the outcome of each step, its own and the scenario's, and
// {"event":"error","line":N,...} for a line that is not a step.
void Start(std::vector<Step> Steps, const std::string& Command = "", const std::string& DriverEntry = "{}");
bool Finished(); // true if there is no scenario and no client, or both are done
// At the end of the run: no further step begins. Reports steps that did not run, and a client that failed.
void Stop();
std::string Json();       // the outcomes, for summary.json
std::string ClientJson(); // the client's command and exit code; empty if there is none

}
