#pragma once
// The processes the guest can see. System (PID 4) always exists, others are configured.
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ProcessTable {

struct Process {
    std::string Name;  // image file name
    uint64_t Pid = 0;
    uint64_t Tid = 0;  // main thread
};

// Parses "NAME[:PID[:TID]]" (decimal or 0x...). Missing ids are 0.
std::optional<Process> Parse(std::string_view text);

// Ids that are 0 are assigned. Fails and adds nothing if an id is taken or not a multiple of 4.
bool Add(std::vector<Process> processes, std::string& error);

std::vector<Process> List();
std::optional<Process> FindByPid(uint64_t pid);
std::optional<Process> FindByTid(uint64_t tid);

void Reset(); // back to System only

}
