#pragma once
// A scenario: what happens on the system while the driver runs, one step per line. Steps run
// in order, each at a guest time in seconds after DriverEntry returned ("+N": N seconds after
// the previous step). Values are NAME or key=value; quote values with spaces.
//
//   0    process-start Game.exe pid=0x1000 tid=0x1004 parent=0x1008 path="\Device\HarddiskVolume3\Games\Game.exe"
//   +1   thread-start 0x1000
//   +1   image-load 0x1000 "\Device\HarddiskVolume3\Games\engine.dll" size=0x2000000
//   +1   handle-open 0x1000 by=0x1008 access=0x1fffff
//   +1   open \Device\Example by=0x1008
//   +0.5 ioctl \Device\Example 0x222004 in=00112233 out=0x100 by=0x1008
//   +5   process-exit 0x1000
//
// Each step's outcome is logged, written to events.jsonl ("scenario") and listed in
// summary.json.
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

// The actions, with their arguments, for --help and error messages.
std::string Help();

// Runs the steps on a host thread of its own; Start() returns at once.
void Start(std::vector<Step> Steps);
bool Finished();    // true if there is no scenario
std::string Json(); // the outcomes, for summary.json

}
