#include "base/repeat_folder.h"

#include <algorithm>

void RepeatFolder::Remember(const std::string& message) {
    History.push_back(message);
    if (History.size() > 2 * kMaxPeriod) History.pop_front();
}

void RepeatFolder::Add(const std::string& message) {
    if (Period) {
        if (message == History[History.size() - Period]) {
            Remember(message);
            Pending.push_back(message);
            if (Pending.size() == Period) {
                Repeats++;
                Pending.clear();
            }
            return;
        }
        Flush();
    }
    Write(message);
    Remember(message);
    for (size_t p = 1; p <= kMaxPeriod && 2 * p <= History.size(); p++) {
        if (std::equal(History.end() - p, History.end(), History.end() - 2 * p)) {
            Period = p;
            break;
        }
    }
}

void RepeatFolder::Flush() {
    if (Repeats)
        Write("{GRY}(the last " + std::to_string(Period) + (Period == 1 ? " line" : " lines") + " repeated " + std::to_string(Repeats) +
            (Repeats == 1 ? " more time)" : " more times)") + "{RESET}\n");
    for (auto& message : Pending) Write(message);
    Period = 0;
    Repeats = 0;
    Pending.clear();
}
