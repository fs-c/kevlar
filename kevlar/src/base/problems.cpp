#include "base/problems.h"

#include "base/json.h"
#include "base/logger.h"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <vector>

namespace {

constexpr size_t kMaxKept = 1000, kMaxLogged = 20;

struct Problem {
    std::string Kind, Text;
    uint64_t Count = 1;
};

std::mutex Lock;
auto& All = *new std::vector<Problem>; // threads can outlive the end of a run
uint64_t NotKept = 0;

}

static std::string OutputText(const std::string& Path) { return Path + " is missing or not complete: " + strerror(errno); }

bool Problems::Add(const std::string& Kind, const std::string& Text) {
    std::lock_guard Guard(Lock);
    auto Known = std::find_if(All.begin(), All.end(), [&](auto& P) { return P.Kind == Kind && P.Text == Text; });
    if (Known != All.end()) return Known->Count++, false;
    if (All.size() < kMaxKept) All.push_back({ Kind, Text });
    else NotKept++;
    return true;
}

void Problems::Report(const std::string& Kind, const std::string& Text) {
    if (Add(Kind, Text)) Logger::Log("{RED}[%s] %s{RESET}\n", Kind.c_str(), Text.c_str());
}

void Problems::ReportOutput(const std::string& Path) { Report("output", OutputText(Path)); }
void Problems::AddOutput(const std::string& Path) { Add("output", OutputText(Path)); }

bool Problems::Any() {
    std::lock_guard Guard(Lock);
    return !All.empty();
}

bool Problems::Any(const std::string& Kind) {
    std::lock_guard Guard(Lock);
    return std::any_of(All.begin(), All.end(), [&](auto& P) { return P.Kind == Kind; });
}

std::string Problems::Json() {
    std::lock_guard Guard(Lock);
    std::vector<std::string> Items;
    for (auto& P : All)
        Items.push_back(Json::Object().Add("kind", Json::String(P.Kind)).Add("text", Json::String(P.Text)).Add("count", Json::Number(P.Count)).Str());
    return Json::Array(Items);
}

void Problems::Log() {
    std::vector<Problem> List;
    uint64_t Rest = 0;
    {
        std::lock_guard Guard(Lock);
        List = All;
        Rest = NotKept;
    }
    if (List.empty()) return;
    Rest += List.size() - std::min(List.size(), kMaxLogged);
    Logger::Log("{RED}%zu problem%s{RESET}\n", List.size(), List.size() == 1 ? ":" : "s:");
    for (size_t I = 0; I < std::min(List.size(), kMaxLogged); I++) {
        auto Times = List[I].Count > 1 ? " (" + std::to_string(List[I].Count) + " times)" : "";
        Logger::Log("{RED}  %s: %s%s{RESET}\n", List[I].Kind.c_str(), List[I].Text.c_str(), Times.c_str());
    }
    if (Rest) Logger::Log("{RED}  and %llu more{RESET}\n", (unsigned long long)Rest);
}
