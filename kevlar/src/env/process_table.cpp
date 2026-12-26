#include "env/process_table.h"

#include <algorithm>
#include <charconv>
#include <mutex>
#include <set>

namespace {
const ProcessTable::Process kSystem = { "System", 4, 8 };
std::mutex Lock;
std::vector<ProcessTable::Process> Processes = { kSystem };
std::set<uint64_t> Retired; // ids of programs' processes and threads that ended: others can still have handles to them
std::set<uint64_t> Reserved;

bool HasThread(const ProcessTable::Process& P, uint64_t Tid) {
    return P.Tid == Tid || std::find(P.OtherThreads.begin(), P.OtherThreads.end(), Tid) != P.OtherThreads.end();
}

bool IsUsed(uint64_t Id) { // the caller holds the lock
    return std::any_of(Processes.begin(), Processes.end(), [&](auto& P) { return P.Pid == Id || HasThread(P, Id); });
}

// Whether it can be assigned, as far as it is not used.
bool IsForAll(uint64_t Id) { return !Retired.contains(Id) && !Reserved.contains(Id); }

std::optional<uint64_t> ParseId(std::string_view Text) {
    int Base = 10;
    if (Text.starts_with("0x") || Text.starts_with("0X")) {
        Text.remove_prefix(2);
        Base = 16;
    }
    uint32_t Value = 0;
    auto [End, Error] = std::from_chars(Text.data(), Text.data() + Text.size(), Value, Base);
    if (Text.empty() || Error != std::errc() || End != Text.data() + Text.size() || Value == 0) return std::nullopt;
    return Value;
}
}

std::optional<ProcessTable::Process> ProcessTable::Parse(std::string_view Text) {
    Process Process;
    uint64_t* Ids[] = { &Process.Pid, &Process.Tid };
    size_t Colon = Text.find(':');
    Process.Name = Text.substr(0, Colon);
    if (Process.Name.empty() || Process.Name.find_first_of("\\/") != std::string::npos) return std::nullopt;
    for (size_t I = 0; Colon != Text.npos; I++) {
        Text.remove_prefix(Colon + 1);
        Colon = Text.find(':');
        auto Id = ParseId(Text.substr(0, Colon));
        if (!Id || I >= std::size(Ids)) return std::nullopt;
        *Ids[I] = *Id;
    }
    return Process;
}

bool ProcessTable::Add(std::vector<Process> NewProcesses, std::string& Error, std::vector<Process>* Added, uint64_t First) {
    std::lock_guard Guard(Lock);
    std::set<uint64_t> Used; // process and thread ids share one number space
    for (auto& Process : Processes) {
        Used.insert({ Process.Pid, Process.Tid });
        Used.insert(Process.OtherThreads.begin(), Process.OtherThreads.end());
    }

    // Given ids come first, so that assigned ones do not take them.
    for (auto& Process : NewProcesses) {
        for (uint64_t Id : { Process.Pid, Process.Tid }) {
            if (Id == 0 || (Id % 4 == 0 && Used.insert(Id).second)) continue;
            Error = Process.Name + ": id " + std::to_string(Id) + (Id % 4 ? " is not a multiple of 4" : " is already used");
            return false;
        }
    }
    uint64_t Next = First;
    for (auto& Process : NewProcesses) {
        for (uint64_t* Id : { &Process.Pid, &Process.Tid }) {
            if (*Id) continue;
            while (!IsForAll(Next) || !Used.insert(Next).second) Next += 4;
            *Id = Next;
        }
    }
    // Started one after the other, some minutes after boot.
    for (auto& Process : NewProcesses)
        if (!Process.StartedAfterBoot) Process.StartedAfterBoot = (3 * 60 + 41 * (int64_t)Processes.size()) * 10'000'000LL;
    Processes.insert(Processes.end(), NewProcesses.begin(), NewProcesses.end());
    if (Added) *Added = std::move(NewProcesses);
    return true;
}

void ProcessTable::Reserve(std::vector<uint64_t> Ids) {
    std::lock_guard Guard(Lock);
    Reserved.insert(Ids.begin(), Ids.end());
}

bool ProcessTable::IsIdUsed(uint64_t Id) {
    std::lock_guard Guard(Lock);
    return IsUsed(Id);
}

uint64_t ProcessTable::FreeId() {
    std::lock_guard Guard(Lock);
    uint64_t Id = 0x2000;
    while (Reserved.contains(Id) || IsUsed(Id)) Id += 4;
    return Id;
}

uint64_t ProcessTable::AddThread(uint64_t Pid, uint64_t Tid, uint64_t First) {
    std::lock_guard Guard(Lock);
    auto It = std::find_if(Processes.begin(), Processes.end(), [&](auto& P) { return P.Pid == Pid; });
    if (It == Processes.end() || Tid % 4) return 0;
    if (!Tid) {
        Tid = First;
        while (!IsForAll(Tid) || IsUsed(Tid)) Tid += 4;
    } else if (IsUsed(Tid)) {
        return 0;
    }
    It->OtherThreads.push_back(Tid);
    return Tid;
}

bool ProcessTable::RemoveThread(uint64_t Tid) {
    std::lock_guard Guard(Lock);
    for (auto& P : Processes) {
        auto It = std::find(P.OtherThreads.begin(), P.OtherThreads.end(), Tid);
        if (It == P.OtherThreads.end()) continue;
        P.OtherThreads.erase(It);
        if (P.IsProgram) Retired.insert(Tid);
        return true;
    }
    return false;
}

bool ProcessTable::Remove(uint64_t Pid) {
    std::lock_guard Guard(Lock);
    if (Pid == kSystem.Pid) return false;
    return std::erase_if(Processes, [&](auto& P) {
        if (P.Pid != Pid) return false;
        if (P.IsProgram) Retired.insert({ P.Pid, P.Tid });
        if (P.IsProgram) Retired.insert(P.OtherThreads.begin(), P.OtherThreads.end());
        return true;
    }) > 0;
}

std::vector<ProcessTable::Process> ProcessTable::List() {
    std::lock_guard Guard(Lock);
    return Processes;
}

std::optional<ProcessTable::Process> ProcessTable::FindByPid(uint64_t Pid) {
    std::lock_guard Guard(Lock);
    auto It = std::find_if(Processes.begin(), Processes.end(), [&](auto& P) { return P.Pid == Pid; });
    return It == Processes.end() ? std::nullopt : std::optional(*It);
}

std::optional<ProcessTable::Process> ProcessTable::FindByTid(uint64_t Tid) {
    std::lock_guard Guard(Lock);
    auto It = std::find_if(Processes.begin(), Processes.end(), [&](auto& P) { return HasThread(P, Tid); });
    return It == Processes.end() ? std::nullopt : std::optional(*It);
}

void ProcessTable::Reset() {
    std::lock_guard Guard(Lock);
    Processes = { kSystem };
    Retired.clear();
    Reserved.clear();
}
