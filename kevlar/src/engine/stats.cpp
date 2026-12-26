#include "engine/stats.h"

#include "base/json.h"
#include "engine/engine.h"
#include "nt/nt_status.h"

#include <algorithm>
#include <map>
#include <mutex>
#include <span>
#include <unordered_map>
#include <vector>

namespace {

constexpr size_t kMaxListed = 20; // results and callers per function, keys per category

struct FunctionStats {
    uint64_t Count = 0;
    bool Handled = true;
    Provider::Signature::Result Kind = Provider::Signature::Result::Unknown;
    std::map<uint64_t, uint64_t> Results;
    std::map<UnicornEmu::Location, uint64_t> Callers;
    std::map<std::pair<UnicornEmu::Location, uint64_t>, uint64_t> ByCallerAndResult;
};

std::mutex Lock;
std::unordered_map<std::string, FunctionStats> Functions;
std::map<std::string, std::map<std::string, uint64_t>> Categories;
std::map<std::string, std::map<UnicornEmu::Location, uint64_t>> AddressCategories;

template <class Map> std::vector<std::pair<typename Map::key_type, uint64_t>> MostFrequent(const Map& Counts) {
    std::vector<std::pair<typename Map::key_type, uint64_t>> Sorted(Counts.begin(), Counts.end());
    std::stable_sort(Sorted.begin(), Sorted.end(), [](auto& A, auto& B) { return A.second > B.second; });
    if (Sorted.size() > kMaxListed) Sorted.resize(kMaxListed);
    return Sorted;
}

std::string ResultJson(uint64_t Result, Provider::Signature::Result Kind, uint64_t Count) {
    Json::Object Object;
    Object.Add("ret", Json::Hex(Result));
    if (Kind == Provider::Signature::Result::Status) Object.Add("status", Json::String(NtStatusName((uint32_t)Result)));
    return Object.Add("count", Json::Number(Count)).Str();
}

}

uint64_t Stats::RecordCall(const std::string& Function, uint64_t Caller, uint64_t Result, Provider::Signature::Result Kind, bool Handled) {
    if (Kind == Provider::Signature::Result::None) Result = 0;
    else if (Kind == Provider::Signature::Result::Status) Result = (uint32_t)Result;
    else if (Kind == Provider::Signature::Result::Boolean) Result = (uint8_t)Result;
    auto Where = UnicornEmu::LocationOf(Caller);
    std::lock_guard Guard(Lock);
    auto& Entry = Functions[Function];
    Entry.Count++;
    Entry.Handled = Handled;
    Entry.Kind = Kind;
    if (Kind != Provider::Signature::Result::None) Entry.Results[Result]++;
    Entry.Callers[Where]++;
    return ++Entry.ByCallerAndResult[{ Where, Result }];
}

void Stats::Count(const std::string& Category, const std::string& Key, uint64_t Amount) {
    std::lock_guard Guard(Lock);
    Categories[Category][Key] += Amount;
}

std::string Stats::CallsJson() {
    std::vector<std::pair<std::string, FunctionStats>> Sorted;
    {
        std::lock_guard Guard(Lock);
        Sorted.assign(Functions.begin(), Functions.end());
    }
    std::stable_sort(Sorted.begin(), Sorted.end(), [](auto& A, auto& B) { return A.second.Count > B.second.Count; });
    std::vector<std::string> Items;
    for (auto& [Name, Stats] : Sorted) {
        std::vector<std::string> Results, Callers;
        for (auto& [Result, Count] : MostFrequent(Stats.Results)) Results.push_back(ResultJson(Result, Stats.Kind, Count));
        auto Described = UnicornEmu::DescribeByCount(Stats.Callers);
        for (auto& [Caller, Count] : std::span(Described).first(std::min(Described.size(), kMaxListed)))
            Callers.push_back(Json::Object().Add("at", Json::String(Caller)).Add("count", Json::Number(Count)).Str());
        Json::Object Object;
        Object.Add("fn", Json::String(Name)).Add("count", Json::Number(Stats.Count)).Add("handled", Json::Bool(Stats.Handled));
        if (Stats.Kind != Provider::Signature::Result::None) Object.Add("results", Json::Array(Results));
        Object.Add("callers", Json::Array(Callers)).Add("distinct_callers", Json::Number((uint64_t)Described.size()));
        Items.push_back(Object.Str());
    }
    return Json::Array(Items);
}

void Stats::CountAt(const char* Category, uint64_t Address) {
    std::lock_guard Guard(Lock);
    AddressCategories[Category][UnicornEmu::LocationOf(Address)]++;
}

std::string Stats::CountsJson() {
    std::lock_guard Guard(Lock);
    auto Merged = Categories;
    for (auto& [Category, Counts] : AddressCategories)
        for (auto& [Address, Count] : UnicornEmu::DescribeByCount(Counts)) Merged[Category]["at " + Address] += Count;
    Json::Object Object;
    for (auto& [Category, Counts] : Merged) {
        std::vector<std::string> Items;
        uint64_t Total = 0;
        for (auto& [Key, Count] : Counts) Total += Count;
        for (auto& [Key, Count] : MostFrequent(Counts))
            Items.push_back(Json::Object().Add("what", Json::String(Key)).Add("count", Json::Number(Count)).Str());
        Object.Add(Category, Json::Object()
                                 .Add("total", Json::Number(Total))
                                 .Add("distinct", Json::Number((uint64_t)Counts.size()))
                                 .Add("top", Json::Array(Items))
                                 .Str());
    }
    return Object.Str();
}
