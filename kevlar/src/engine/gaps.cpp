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

namespace {

constexpr uint64_t kLoggedPerKey = 3;
constexpr size_t kListedCallers = 10;
constexpr Gaps::Kind kKinds[] = { Gaps::Kind::Unimplemented, Gaps::Kind::Invented, Gaps::Kind::Ignored, Gaps::Kind::Undelivered, Gaps::Kind::Missing,
    Gaps::Kind::Failed };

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
std::vector<Gaps::Accepted> AcceptedGaps;
std::vector<Unreached> NeverReached;

bool Matches(const Gaps::Accepted& Accepted, const std::string& Key, const Gap& Gap) {
    return Accepted.Kind == Gap.Kind && (Accepted.Rest ? Key.starts_with(Accepted.Key) : Key == Accepted.Key);
}

bool IsAccepted(const std::string& Key, const Gap& Gap) {
    return std::any_of(AcceptedGaps.begin(), AcceptedGaps.end(), [&](auto& Accepted) { return Matches(Accepted, Key, Gap); });
}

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
        if (IsAccepted(Key, Gap)) Object.Add("accepted", Json::Bool(true));
        if (!Gap.FirstDetail.empty()) Object.Add("example", Json::String(Gap.FirstDetail));
        if (!Gap.Handler.empty()) Object.Add("handler", Json::String(Gap.Handler));
        Object.Add("callers", Json::Array(At));
        Items.push_back(Object.Str());
    }
    return Json::Array(Items);
}

std::optional<Gaps::Accepted> Gaps::ParseAccepted(const std::string& Text) {
    auto Space = Text.find(' '), Start = Space == std::string::npos ? Space : Text.find_first_not_of(' ', Space);
    if (Start == std::string::npos) return std::nullopt;
    for (auto Kind : kKinds) {
        if (Text.substr(0, Space) != KindName(Kind)) continue;
        Accepted Result{ Kind, Text.substr(Start), Text.ends_with('*') };
        if (Result.Rest) Result.Key.pop_back();
        return Result;
    }
    return std::nullopt;
}

void Gaps::Accept(std::vector<Accepted> Gaps) { AcceptedGaps = std::move(Gaps); }

bool Gaps::Any() {
    std::lock_guard Guard(Lock);
    return std::any_of(All.begin(), All.end(), [](auto& Entry) { return !IsAccepted(Entry.first, Entry.second); });
}

void Gaps::LogTable() {
    auto Ranked = Sorted();
    auto Accepted = std::stable_partition(Ranked.begin(), Ranked.end(), [](auto& Entry) { return !IsAccepted(Entry.first, Entry.second); });
    auto Log = [](const char* Color, const std::pair<std::string, Gap>& Entry) {
        Logger::Log("%s  %8llu  %-13s %s{RESET}\n", Color, (unsigned long long)Entry.second.Count, KindName(Entry.second.Kind), Entry.first.c_str());
    };
    if (Accepted != Ranked.begin())
        Logger::Log("{CYN}%zu gaps, most frequent first (details in summary.json):{RESET}\n", (size_t)(Accepted - Ranked.begin()));
    for (auto Entry = Ranked.begin(); Entry != Accepted; ++Entry) Log("{YEL}", *Entry);
    if (Accepted != Ranked.end()) Logger::Log("{CYN}%zu accepted gaps:{RESET}\n", (size_t)(Ranked.end() - Accepted));
    for (auto Entry = Accepted; Entry != Ranked.end(); ++Entry) Log("{GRY}", *Entry);

    std::string Unused;
    for (auto& Gap : AcceptedGaps)
        if (std::none_of(Ranked.begin(), Ranked.end(), [&](auto& Entry) { return Matches(Gap, Entry.first, Entry.second); }))
            Unused += (Unused.empty() ? "" : ", ") + std::string(KindName(Gap.Kind)) + " " + Gap.Key + (Gap.Rest ? "*" : "");
    if (!Unused.empty()) Logger::Log("{YEL}Accepted gaps that did not occur: %s{RESET}\n", Unused.c_str());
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
