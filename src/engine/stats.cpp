#include "engine/stats.h"

#include "base/json.h"
#include "engine/engine.h"
#include "nt/nt_status.h"

#include <algorithm>
#include <map>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace {

constexpr size_t kMaxListed = 20; // results and callers per function, keys per category

struct FunctionStats {
    uint64_t Count = 0;
    bool Handled = true;
    Provider::Signature::Result Kind = Provider::Signature::Result::Unknown;
    std::map<uint64_t, uint64_t> Results, Callers;
    std::map<std::pair<uint64_t, uint64_t>, uint64_t> ByCallerAndResult;
};

std::mutex Lock;
std::unordered_map<std::string, FunctionStats> Functions;
std::map<std::string, std::map<std::string, uint64_t>> Categories;
std::map<std::string, std::map<uint64_t, uint64_t>> AddressCategories;

template <class Map> std::vector<std::pair<typename Map::key_type, uint64_t>> MostFrequent(const Map& counts) {
    std::vector<std::pair<typename Map::key_type, uint64_t>> sorted(counts.begin(), counts.end());
    std::stable_sort(sorted.begin(), sorted.end(), [](auto& a, auto& b) { return a.second > b.second; });
    if (sorted.size() > kMaxListed) sorted.resize(kMaxListed);
    return sorted;
}

std::string ResultJson(uint64_t result, Provider::Signature::Result kind, uint64_t count) {
    Json::Object object;
    object.Add("ret", Json::Hex(result));
    if (kind == Provider::Signature::Result::Status) object.Add("status", Json::String(NtStatusName((uint32_t)result)));
    return object.Add("count", Json::Number(count)).Str();
}

}

uint64_t Stats::RecordCall(const std::string& Function, uint64_t Caller, uint64_t Result, Provider::Signature::Result Kind, bool Handled) {
    if (Kind == Provider::Signature::Result::None) Result = 0;
    else if (Kind == Provider::Signature::Result::Status) Result = (uint32_t)Result;
    else if (Kind == Provider::Signature::Result::Boolean) Result = (uint8_t)Result;
    std::lock_guard Guard(Lock);
    auto& Entry = Functions[Function];
    Entry.Count++;
    Entry.Handled = Handled;
    Entry.Kind = Kind;
    if (Kind != Provider::Signature::Result::None) Entry.Results[Result]++;
    Entry.Callers[Caller]++;
    return ++Entry.ByCallerAndResult[{ Caller, Result }];
}

void Stats::Count(const std::string& Category, const std::string& Key, uint64_t Amount) {
    std::lock_guard Guard(Lock);
    Categories[Category][Key] += Amount;
}

std::string Stats::CallsJson() {
    std::vector<std::pair<std::string, FunctionStats>> sorted;
    {
        std::lock_guard Guard(Lock);
        sorted.assign(Functions.begin(), Functions.end());
    }
    std::stable_sort(sorted.begin(), sorted.end(), [](auto& a, auto& b) { return a.second.Count > b.second.Count; });
    std::vector<std::string> items;
    for (auto& [name, stats] : sorted) {
        std::vector<std::string> results, callers;
        for (auto& [result, count] : MostFrequent(stats.Results)) results.push_back(ResultJson(result, stats.Kind, count));
        for (auto& [caller, count] : MostFrequent(stats.Callers))
            callers.push_back(Json::Object().Add("at", Json::String(UnicornEmu::DescribeAddress(caller))).Add("count", Json::Number(count)).Str());
        Json::Object object;
        object.Add("fn", Json::String(name)).Add("count", Json::Number(stats.Count)).Add("handled", Json::Bool(stats.Handled));
        if (stats.Kind != Provider::Signature::Result::None) object.Add("results", Json::Array(results));
        object.Add("callers", Json::Array(callers)).Add("distinct_callers", Json::Number((uint64_t)stats.Callers.size()));
        items.push_back(object.Str());
    }
    return Json::Array(items);
}

void Stats::CountAt(const char* Category, uint64_t Address) {
    std::lock_guard Guard(Lock);
    AddressCategories[Category][Address]++;
}

std::string Stats::CountsJson() {
    std::lock_guard Guard(Lock);
    auto categories = Categories;
    for (auto& [category, counts] : AddressCategories)
        for (auto& [address, count] : counts) categories[category]["at " + UnicornEmu::DescribeAddress(address)] += count;
    Json::Object object;
    for (auto& [category, counts] : categories) {
        std::vector<std::string> items;
        uint64_t total = 0;
        for (auto& [key, count] : counts) total += count;
        for (auto& [key, count] : MostFrequent(counts))
            items.push_back(Json::Object().Add("what", Json::String(key)).Add("count", Json::Number(count)).Str());
        object.Add(category, Json::Object().Add("total", Json::Number(total)).Add("distinct", Json::Number((uint64_t)counts.size())).Add("top", Json::Array(items)).Str());
    }
    return object.Str();
}
