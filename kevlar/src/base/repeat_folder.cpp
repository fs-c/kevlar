#include "base/repeat_folder.h"

#include <algorithm>

void RepeatFolder::Remember(const std::string& Message) {
    History_.push_back(Message);
    if (History_.size() > 2 * kMaxPeriod) History_.pop_front();
}

void RepeatFolder::Add(const std::string& Message) {
    if (Period_) {
        if (Message == History_[History_.size() - Period_]) {
            Remember(Message);
            Pending_.push_back(Message);
            if (Pending_.size() == Period_) {
                Repeats_++;
                Pending_.clear();
            }
            return;
        }
        Flush();
    }
    Write_(Message);
    Remember(Message);
    for (size_t P = 1; P <= kMaxPeriod && 2 * P <= History_.size(); P++) {
        if (std::equal(History_.end() - P, History_.end(), History_.end() - 2 * P)) {
            Period_ = P;
            break;
        }
    }
}

void RepeatFolder::Flush() {
    if (Repeats_)
        Write_("{GRY}(the last " + std::to_string(Period_) + (Period_ == 1 ? " line" : " lines") + " repeated " + std::to_string(Repeats_) +
               (Repeats_ == 1 ? " more time)" : " more times)") + "{RESET}\n");
    for (auto& Message : Pending_) Write_(Message);
    Period_ = 0;
    Repeats_ = 0;
    Pending_.clear();
}
