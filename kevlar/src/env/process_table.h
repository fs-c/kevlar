#pragma once
// The processes the guest can see. System (PID 4) always exists; others are configured or
// started by a scenario while the driver runs.
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ProcessTable {

struct Process {
    std::string Name; // image file name
    uint64_t Pid = 0;
    uint64_t Tid = 0;             // main thread
    int64_t StartedAfterBoot = 0; // 100 ns units; 0: assigned by Add
    uint64_t ParentPid = 0;       // 0: System
    std::wstring ImagePath;       // NT path of the image; empty: unknown
    std::vector<uint64_t> OtherThreads;
    bool IsProgram = false; // it runs one: its ids are not given to others once it ended
};

// Parses "NAME[:PID[:TID]]" (decimal or 0x...). Missing ids are 0.
std::optional<Process> Parse(std::string_view Text);

// Ids that are not assigned to others, as steps of the scenario are to use them.
void Reserve(std::vector<uint64_t> Ids);

// Where ids for --process and steps begin that do not say one: far from those that a client may use, which nobody knows before.
constexpr uint64_t kUnnamedIds = 0x10000;

// Ids that are 0 are assigned, from First on. Fails and adds nothing if an id is taken or not a multiple of 4.
// added receives the processes with their ids.
bool Add(std::vector<Process> NewProcesses, std::string& Error, std::vector<Process>* Added = nullptr, uint64_t First = 0x1000);

std::vector<Process> List(); // System first
bool IsIdUsed(uint64_t Id);  // as a process or thread id
uint64_t FreeId();           // a multiple of 4 that is neither used nor reserved

// Changes while the driver runs. AddThread returns the thread id (tid, or if 0 a free one
// from First on), or 0 if the process does not exist or the id is taken.
uint64_t AddThread(uint64_t Pid, uint64_t Tid, uint64_t First = 0x2000);
bool RemoveThread(uint64_t Tid);
bool Remove(uint64_t Pid);
std::optional<Process> FindByPid(uint64_t Pid);
std::optional<Process> FindByTid(uint64_t Tid);

void Reset(); // back to System only

}
