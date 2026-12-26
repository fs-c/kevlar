#pragma once
// Probes (--at): actions at an instruction of the driver, each time a guest thread is about to
// run it. A probe logs the instruction with the values of its operands, sets registers or flags,
// jumps elsewhere or returns from the function. It is a code hook on that one instruction, so
// the driver's code stays as it is and checks of its own bytes do not see it.
//
//   0x1234 log                  the instruction, its operands' values, for a conditional jump
//                               whether it jumps
//   drv+0x1234 set zf=1 rcx=5   registers (rax ... r15) and flags (cf pf af zf sf df of)
//   0x1234 jump 0x1250          continue at another instruction of the same driver
//   Export+0x10 return 0        return from the function, which has just been called, with rax
//
// Places are those of Drivers::Place. Several probes at one place act in the order they were
// given; jump and return end the list.
#include "env/drivers.h"

#include <cstdint>
#include <optional>
#include <string>
#include <unicorn/unicorn.h>
#include <utility>
#include <vector>

namespace Probes {

enum class Action { Log, Set, Jump, Return };

struct Probe {
    std::string Text; // as given
    Drivers::Place At;
    Action Kind = Action::Log;
    std::vector<std::pair<std::string, uint64_t>> Values; // set: register or flag, value
    Drivers::Place Target;                                // jump: of the same driver
    uint64_t Result = 0;                                  // return
};

constexpr int kMaxLogged = 200; // log lines per probe; further runs are counted

// Parses "PLACE ACTION [ARGUMENTS]". Sets error if the text is invalid.
std::optional<Probe> Parse(const std::string& Text, std::string& Error);

void Set(std::vector<Probe> Probes);
// Resolves the places in a driver that is about to run. False, with the problem in error, if it
// does not export a name. Threads that already run code do not get its probes.
bool Add(const Drivers::Driver& Driver, std::string& Error);

// Adds the probes to an engine that runs no code at the moment: those it does not have yet.
void Attach(uc_engine* Uc);

// Logs how often each probe ran; returns the same for summary.json.
std::string Summarize();

}
