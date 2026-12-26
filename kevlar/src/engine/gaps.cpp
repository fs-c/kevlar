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
    std::map<UnicornEmu::Location, uint64_t> Callers;
};

struct Unreached {
    std::string Kind, Key, Detail;
    uint64_t At = 0, Count = 1;
};

std::mutex Lock;
std::map<std::string, Gap> All; // by key
std::vector<Unreached> NeverReached;

std::vector<std::pair<std::string, Gap>> Sorted() {
    std::lock_guard Guard(Lock);
    std::vector<std::pair<std::string, Gap>> Sorted(All.begin(), All.end());
    std::stable_sort(Sorted.begin(), Sorted.end(), [](auto& A, auto& B) { return A.second.Count > B.second.Count; });
    return Sorted;
}

}

std::string Gaps::Text(const char* Format, ...) {
    va_list Args;
    va_start(Args, Format);
    auto Text = FormatHost(Format, Args);
    va_end(Args);
    return Text;
}

const char* Gaps::KindName(Kind Kind) {
    switch (Kind) {
    case Kind::Unimplemented: return "unimplemented";
    case Kind::Invented: return "invented";
    case Kind::Ignored: return "ignored";
    case Kind::Undelivered: return "undelivered";
    case Kind::Missing: return "missing";
    case Kind::Failed: return "failed";
    }
    return "?";
}

void Gaps::Report(Kind Kind, const std::string& Key, const std::string& Detail, uint64_t At) {
    if (!At) At = UnicornEmu::CurrentCaller();
    if (At == kNoCode) At = 0;
    auto Handler = UnicornEmu::CurrentHandler();
    auto Location = UnicornEmu::LocationOf(At);
    uint64_t Count;
    {
        std::lock_guard Guard(Lock);
        auto [It, Added] = All.try_emplace(Key, Gap{ Kind });
        auto& Gap = It->second;
        if (Added) {
            Gap.FirstDetail = Detail;
            Gap.Handler = Handler ? Handler : "";
        }
        Count = ++Gap.Count;
        Gap.Callers[Location]++;
    }
    if (Count > kLoggedPerKey) return;
    auto Where = At ? UnicornEmu::DescribeAddress(At) : std::string();
    Logger::Log("{YEL}[gap] %s %s%s%s%s%s%s{RESET}\n", KindName(Kind), Key.c_str(), Detail.empty() ? "" : ": ", Detail.c_str(),
        Where.empty() ? "" : " (at ", Where.c_str(), Where.empty() ? "" : ")");
    if (Count == kLoggedPerKey) Logger::Log("{GRY}[gap] further ones of %s are only counted{RESET}\n", Key.c_str());
    Json::Object Event;
    Event.Add("gap", Json::String(KindName(Kind))).Add("key", Json::String(Key));
    if (!Detail.empty()) Event.Add("detail", Json::String(Detail));
    if (At) Event.Add("at", Json::String(Where));
    Events::Emit("gap", Event);
}

std::string Gaps::Json() {
    std::vector<std::string> Items;
    for (auto& [Key, Gap] : Sorted()) {
        auto Callers = UnicornEmu::DescribeByCount(Gap.Callers);
        if (Callers.size() > kListedCallers) Callers.resize(kListedCallers);
        std::vector<std::string> At;
        for (auto& [Where, Count] : Callers)
            At.push_back(Json::Object().Add("at", Where == "0x0" ? "null" : Json::String(Where)).Add("count", Json::Number(Count)).Str());
        Json::Object Object;
        Object.Add("kind", Json::String(KindName(Gap.Kind))).Add("key", Json::String(Key)).Add("count", Json::Number(Gap.Count));
        if (!Gap.FirstDetail.empty()) Object.Add("example", Json::String(Gap.FirstDetail));
        if (!Gap.Handler.empty()) Object.Add("handler", Json::String(Gap.Handler));
        Object.Add("callers", Json::Array(At));
        Items.push_back(Object.Str());
    }
    return Json::Array(Items);
}

void Gaps::LogTable() {
    auto Ranked = Sorted();
    if (Ranked.empty()) return;
    Logger::Log("{CYN}%zu gaps, most frequent first (details in summary.json):{RESET}\n", Ranked.size());
    for (auto& [Key, Gap] : Ranked)
        Logger::Log("{YEL}  %8llu  %-13s %s{RESET}\n", (unsigned long long)Gap.Count, Gaps::KindName(Gap.Kind), Key.c_str());
}

void Gaps::NotReached(const std::string& Kind, const std::string& Key, const std::string& Detail, uint64_t At) {
    std::lock_guard Guard(Lock);
    auto Known = std::find_if(NeverReached.begin(), NeverReached.end(), [&](auto& Entry) { return Entry.Kind == Kind && Entry.Key == Key; });
    if (Known != NeverReached.end()) Known->Count++;
    else NeverReached.push_back({ Kind, Key, Detail, At });
}

std::string Gaps::NotReachedJson() {
    std::lock_guard Guard(Lock);
    std::vector<std::string> Items;
    for (auto& Entry : NeverReached) {
        Json::Object Object;
        Object.Add("kind", Json::String(Entry.Kind)).Add("key", Json::String(Entry.Key)).Add("count", Json::Number(Entry.Count));
        Object.Add("example", Json::String(Entry.Detail));
        if (Entry.At != kNoCode) Object.Add("at", Json::String(UnicornEmu::DescribeAddress(Entry.At)));
        Items.push_back(Object.Str());
    }
    return Json::Array(Items);
}

void Gaps::LogNotReached() {
    std::lock_guard Guard(Lock);
    if (NeverReached.empty()) return;
    std::map<std::string, std::string> Lines; // by kind
    for (auto& Entry : NeverReached) Lines[Entry.Kind] += (Lines[Entry.Kind].empty() ? "" : ", ") + Entry.Key;
    Logger::Log("{CYN}Never caused (a scenario or a program can):{RESET}\n");
    for (auto& [Kind, Keys] : Lines) Logger::Log("{GRY}  %ss: %s{RESET}\n", Kind.c_str(), Keys.c_str());
}
