#pragma once
// Folds repetition in a log: once a block of up to kMaxPeriod messages has been written twice
// in a row, further copies are only counted, and a note says how often the block repeated once
// the repetition ends. Drivers that poll write the same few lines thousands of times.
#include <cstdint>
#include <deque>
#include <functional>
#include <string>
#include <vector>

class RepeatFolder {
public:
    static constexpr size_t kMaxPeriod = 32;

    explicit RepeatFolder(std::function<void(const std::string&)> write) : Write(std::move(write)) {}

    void Add(const std::string& message);
    void Flush(); // ends a repetition, e.g. before the output is closed

private:
    void Remember(const std::string& message);

    std::function<void(const std::string&)> Write;
    std::deque<std::string> History; // the last 2 * kMaxPeriod messages, written or not
    size_t Period = 0;               // of the current repetition; 0 if there is none
    uint64_t Repeats = 0;            // complete copies that were not written
    std::vector<std::string> Pending; // of an incomplete copy
};
