#include "engine/gaps.h"

#include "base/events.h"
#include "base/json.h"
#include "base/logger.h"
#include "engine/engine.h"
#include "win32/format.h"

#include <cstdarg>

#include <algorithm>
#include <map>
#include <mutex>
#include <vector>

namespace {

constexpr uint64_t kLoggedPerKey = 3;
constexpr size_t kListedCallers = 10;

struct Gap {
    Gaps::Kind Kind;
    uint64_t Count = 0;
    std::string FirstDetail;
    std::string Handler; // where it was first reported
    std::map<uint64_t, uint64_t> Callers;
};

std::mutex Lock;
std::map<std::string, Gap> All; // by key

std::vector<std::pair<std::string, Gap>> Sorted() {
    std::lock_guard Guard(Lock);
    std::vector<std::pair<std::string, Gap>> sorted(All.begin(), All.end());
    std::stable_sort(sorted.begin(), sorted.end(), [](auto& a, auto& b) { return a.second.Count > b.second.Count; });
    return sorted;
}

}

std::string Gaps::Text(const char* format, ...) {
    va_list args;
    va_start(args, format);
    auto text = FormatHost(format, args);
    va_end(args);
    return text;
}

const char* Gaps::KindName(Kind kind) {
    switch (kind) {
    case Kind::Unimplemented: return "unimplemented";
    case Kind::Invented: return "invented";
    case Kind::Ignored: return "ignored";
    case Kind::Undelivered: return "undelivered";
    case Kind::Missing: return "missing";
    }
    return "?";
}

void Gaps::Report(Kind kind, const std::string& key, const std::string& detail, uint64_t at) {
    if (!at) at = UnicornEmu::CurrentCaller();
    if (at == kNoCode) at = 0;
    auto handler = UnicornEmu::CurrentHandler();
    uint64_t count;
    {
        std::lock_guard Guard(Lock);
        auto [it, added] = All.try_emplace(key, Gap{ kind });
        auto& gap = it->second;
        if (added) {
            gap.FirstDetail = detail;
            gap.Handler = handler ? handler : "";
        }
        count = ++gap.Count;
        gap.Callers[at]++;
    }
    if (count > kLoggedPerKey) return;
    auto where = at ? UnicornEmu::DescribeAddress(at) : std::string();
    Logger::Log("{YEL}[gap] %s %s%s%s%s%s%s{RESET}\n", KindName(kind), key.c_str(), detail.empty() ? "" : ": ", detail.c_str(),
        where.empty() ? "" : " (at ", where.c_str(), where.empty() ? "" : ")");
    if (count == kLoggedPerKey) Logger::Log("{GRY}[gap] further ones of %s are only counted{RESET}\n", key.c_str());
    Json::Object event;
    event.Add("gap", Json::String(KindName(kind))).Add("key", Json::String(key));
    if (!detail.empty()) event.Add("detail", Json::String(detail));
    if (at) event.Add("at", Json::String(where));
    Events::Emit("gap", event);
}

std::string Gaps::Json() {
    std::vector<std::string> items;
    for (auto& [key, gap] : Sorted()) {
        std::vector<std::pair<uint64_t, uint64_t>> callers(gap.Callers.begin(), gap.Callers.end());
        std::stable_sort(callers.begin(), callers.end(), [](auto& a, auto& b) { return a.second > b.second; });
        if (callers.size() > kListedCallers) callers.resize(kListedCallers);
        std::vector<std::string> at;
        for (auto& [address, count] : callers)
            at.push_back(Json::Object().Add("at", address ? Json::String(UnicornEmu::DescribeAddress(address)) : "null").Add("count", Json::Number(count)).Str());
        Json::Object object;
        object.Add("kind", Json::String(KindName(gap.Kind))).Add("key", Json::String(key)).Add("count", Json::Number(gap.Count));
        if (!gap.FirstDetail.empty()) object.Add("example", Json::String(gap.FirstDetail));
        if (!gap.Handler.empty()) object.Add("handler", Json::String(gap.Handler));
        object.Add("callers", Json::Array(at));
        items.push_back(object.Str());
    }
    return Json::Array(items);
}

void Gaps::LogTable() {
    auto sorted = Sorted();
    if (sorted.empty()) return;
    Logger::Log("{CYN}%zu gaps, most frequent first (details in summary.json):{RESET}\n", sorted.size());
    for (auto& [key, gap] : sorted)
        Logger::Log("{YEL}  %8llu  %-13s %s{RESET}\n", (unsigned long long)gap.Count, Gaps::KindName(gap.Kind), key.c_str());
}
