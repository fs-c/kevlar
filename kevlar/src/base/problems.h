#pragma once
// Problems: what whoever started the run has to know before trusting its results, such as a step of a scenario that
// failed, a program that crashed, a handler that threw or an output that is not complete. What KEVLAR lacks is a gap
// instead (engine/gaps.h).
//
// They are in summary.json ("problems") and at the end of the log. With --strict, they change the exit code.
#include <string>

namespace Problems {

// Kind says what has the problem, and stays the same for scripts: "start" (the run did not), "driver", "program", "scenario",
// "client", "timeout", "interrupted", "request" (something that was asked for and did nothing), "handler", "emulator" (what
// KEVLAR could not do for the guest, such as map memory), "output", "crash". Text is one line that says the rest.
//
// This also logs it, in red, so that the log shows when it happened. The same problem again is only counted.
void Report(const std::string& Kind, const std::string& Text);
// An output that could not be written as a whole, with errno as the reason. It changes the exit code.
void ReportOutput(const std::string& Path);

// These do not log, for what is found out at the end, or by the log itself. False if the problem is known already.
bool Add(const std::string& Kind, const std::string& Text);
void AddOutput(const std::string& Path);

bool Any();
bool Any(const std::string& Kind);

std::string Json(); // for summary.json: [{"kind", "text", "count"}]
void Log();         // the list

}
