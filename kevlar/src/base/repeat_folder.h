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

    explicit RepeatFolder(std::function<void(const std::string&)> Write) : Write_(std::move(Write)) {}

    void Add(const std::string& Message);
    void Flush(); // ends a repetition, e.g. before the output is closed

private:
    void Remember(const std::string& Message);

    std::function<void(const std::string&)> Write_;
    std::deque<std::string> History_;  // the last 2 * kMaxPeriod messages, written or not
    size_t Period_ = 0;                // of the current repetition; 0 if there is none
    uint64_t Repeats_ = 0;             // complete copies that were not written
    std::vector<std::string> Pending_; // of an incomplete copy
};
