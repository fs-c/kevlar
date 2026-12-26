#pragma once
// Recording a guest thread (--record "ROUTINE PLACE [COUNT] [limit=N] [jumps]"): from when a thread
// first is about to run ROUTINE until it is about to run PLACE for the COUNTth time after that (see
// Drivers::Place; the file name can also be that of a program or one of its DLLs), each instruction
// it runs and each memory access it makes go to record-<thread>.bin in the output folder: see
// engine/record_format.h. A second recording of the same thread is record-<thread>-2.bin.
//
// With limit=N it ends after N instructions at the latest. With jumps, the file only has the
// instructions that can go elsewhere than to the next one (jumps, calls, returns, system calls), each
// with the one that ran after it, and no memory accesses.
#include "env/drivers.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

struct ThreadContext;

namespace Record {

struct Request {
    std::string RoutineText, PlaceText; // as given
    Drivers::Place Routine, Place;
    uint64_t Count = 1;
    uint64_t Limit = 0; // of instructions; 0: none
    bool OnlyJumps = false;
};

extern std::vector<Request> Requests;
extern std::string Directory;

// Parses "ROUTINE PLACE [COUNT] [limit=N] [jumps]". Sets error if the text is invalid.
std::optional<Request> Parse(const std::string& Text, std::string& Error);

// For a thread that is about to run its start routine: what is asked for starts there, or once the
// thread gets to its place. Of a program's DLLs, those count that are loaded by then.
void Attach(ThreadContext* Thread);

// Ends the recordings of a thread once its start routine returned, if they did not reach their places.
// True if there were any.
bool Finish(ThreadContext* Thread);

// At the end of the run, once the guest's threads were stopped: recordings that did not start or end.
void ReportUnfinished();

std::string Json(); // the files, for summary.json

}
