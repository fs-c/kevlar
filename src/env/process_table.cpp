#include "env/process_table.h"

#include <algorithm>
#include <charconv>
#include <mutex>
#include <set>

namespace {
const ProcessTable::Process kSystem = { "System", 4, 8 };
std::mutex Lock;
std::vector<ProcessTable::Process> Processes = { kSystem };

bool HasThread(const ProcessTable::Process& p, uint64_t tid) {
    return p.Tid == tid || std::find(p.OtherThreads.begin(), p.OtherThreads.end(), tid) != p.OtherThreads.end();
}

bool IsUsed(uint64_t id) { // the caller holds the lock
    return std::any_of(Processes.begin(), Processes.end(), [&](auto& p) { return p.Pid == id || HasThread(p, id); });
}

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

bool ProcessTable::Add(std::vector<Process> processes, std::string& error, std::vector<Process>* added) {
    std::lock_guard Guard(Lock);
    std::set<uint64_t> used; // process and thread ids share one number space
    for (auto& process : Processes) {
        used.insert({ process.Pid, process.Tid });
        used.insert(process.OtherThreads.begin(), process.OtherThreads.end());
    }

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
    // Started one after the other, some minutes after boot.
    for (auto& process : processes)
        if (!process.StartedAfterBoot) process.StartedAfterBoot = (3 * 60 + 41 * (int64_t)Processes.size()) * 10'000'000LL;
    Processes.insert(Processes.end(), processes.begin(), processes.end());
    if (added) *added = processes;
    return true;
}

bool ProcessTable::IsIdUsed(uint64_t id) {
    std::lock_guard Guard(Lock);
    return IsUsed(id);
}

uint64_t ProcessTable::FreeId() {
    std::lock_guard Guard(Lock);
    uint64_t id = 0x2000;
    while (IsUsed(id)) id += 4;
    return id;
}

uint64_t ProcessTable::AddThread(uint64_t pid, uint64_t tid) {
    std::lock_guard Guard(Lock);
    auto it = std::find_if(Processes.begin(), Processes.end(), [&](auto& p) { return p.Pid == pid; });
    if (it == Processes.end() || tid % 4) return 0;
    if (!tid) {
        tid = 0x2000;
        while (IsUsed(tid)) tid += 4;
    } else if (IsUsed(tid)) {
        return 0;
    }
    it->OtherThreads.push_back(tid);
    return tid;
}

bool ProcessTable::RemoveThread(uint64_t tid) {
    std::lock_guard Guard(Lock);
    for (auto& p : Processes) {
        auto it = std::find(p.OtherThreads.begin(), p.OtherThreads.end(), tid);
        if (it == p.OtherThreads.end()) continue;
        p.OtherThreads.erase(it);
        return true;
    }
    return false;
}

bool ProcessTable::Remove(uint64_t pid) {
    std::lock_guard Guard(Lock);
    if (pid == kSystem.Pid) return false;
    return std::erase_if(Processes, [&](auto& p) { return p.Pid == pid; }) > 0;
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
    auto it = std::find_if(Processes.begin(), Processes.end(), [&](auto& p) { return HasThread(p, tid); });
    return it == Processes.end() ? std::nullopt : std::optional(*it);
}

void ProcessTable::Reset() {
    std::lock_guard Guard(Lock);
    Processes = { kSystem };
}
