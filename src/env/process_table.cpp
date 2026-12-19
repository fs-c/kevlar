#include "env/process_table.h"

#include <algorithm>
#include <charconv>
#include <mutex>
#include <set>

namespace {
const ProcessTable::Process kSystem = { "System", 4, 8 };
std::mutex Lock;
std::vector<ProcessTable::Process> Processes = { kSystem };

std::optional<uint64_t> ParseId(std::string_view text) {
    int base = 10;
    if (text.starts_with("0x") || text.starts_with("0X")) {
        text.remove_prefix(2);
        base = 16;
    }
    uint32_t value = 0;
    auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value, base);
    if (text.empty() || error != std::errc() || end != text.data() + text.size() || value == 0) return std::nullopt;
    return value;
}
}

std::optional<ProcessTable::Process> ProcessTable::Parse(std::string_view text) {
    Process process;
    uint64_t* ids[] = { &process.Pid, &process.Tid };
    size_t colon = text.find(':');
    process.Name = text.substr(0, colon);
    if (process.Name.empty() || process.Name.find_first_of("\\/") != std::string::npos) return std::nullopt;
    for (size_t i = 0; colon != text.npos; i++) {
        text.remove_prefix(colon + 1);
        colon = text.find(':');
        auto id = ParseId(text.substr(0, colon));
        if (!id || i >= std::size(ids)) return std::nullopt;
        *ids[i] = *id;
    }
    return process;
}

bool ProcessTable::Add(std::vector<Process> processes, std::string& error) {
    std::lock_guard Guard(Lock);
    std::set<uint64_t> used; // process and thread ids share one number space
    for (auto& process : Processes) used.insert({ process.Pid, process.Tid });

    // Given ids come first, so that assigned ones do not take them.
    for (auto& process : processes) {
        for (uint64_t id : { process.Pid, process.Tid }) {
            if (id == 0 || (id % 4 == 0 && used.insert(id).second)) continue;
            error = process.Name + ": id " + std::to_string(id) + (id % 4 ? " is not a multiple of 4" : " is already used");
            return false;
        }
    }
    uint64_t next = 0x1000;
    for (auto& process : processes) {
        for (uint64_t* id : { &process.Pid, &process.Tid }) {
            if (*id) continue;
            while (!used.insert(next).second) next += 4;
            *id = next;
        }
    }
    Processes.insert(Processes.end(), processes.begin(), processes.end());
    return true;
}

std::vector<ProcessTable::Process> ProcessTable::List() {
    std::lock_guard Guard(Lock);
    return Processes;
}

std::optional<ProcessTable::Process> ProcessTable::FindByPid(uint64_t pid) {
    std::lock_guard Guard(Lock);
    auto it = std::find_if(Processes.begin(), Processes.end(), [&](auto& p) { return p.Pid == pid; });
    return it == Processes.end() ? std::nullopt : std::optional(*it);
}

std::optional<ProcessTable::Process> ProcessTable::FindByTid(uint64_t tid) {
    std::lock_guard Guard(Lock);
    auto it = std::find_if(Processes.begin(), Processes.end(), [&](auto& p) { return p.Tid == tid; });
    return it == Processes.end() ? std::nullopt : std::optional(*it);
}

void ProcessTable::Reset() {
    std::lock_guard Guard(Lock);
    Processes = { kSystem };
}
