#pragma once
// Recording a guest thread (--record "ROUTINE PLACE [COUNT] [limit=N] [jumps]"): from when a thread
// first is about to run ROUTINE until it is about to run PLACE for the COUNTth time after that (see
// Drivers::Place; the file name can also be that of a program or one of its DLLs), each instruction
// it runs and each memory access it makes go to record-<thread>.bin in the output folder, for tools
// that follow where values come from (tools/provenance) or where jumps went (deobf).
// A second recording of the same thread is record-<thread>-2.bin.
//
// With limit=N it ends after N instructions at the latest. With jumps, the file only has the
// instructions that can go elsewhere than to the next one (jumps, calls, returns, system calls), each
// with the one that ran after it, and no memory accesses.
//
// The file is a series of records, little-endian:
//   'C' address:u64 size:u8 bytes   the bytes of the instruction at address, before its first
//                                   'I' and again whenever they changed
//   'I' address:u64                 an instruction about to run
//   'R' / 'W' address:u64 size:u8 value:u64   a read or write; value has the low 8 bytes
//   'S' kind:u8 rip:u64 rax..r15:16*u64 rflags:u64 xmm0..xmm15:16*16 bytes name_size:u16 name
//                                   the registers: kind 0 at the start, 1 when the thread
//                                   leaves the drivers (name: where to), 2 when it comes back,
//                                   3 at the end. Code outside the drivers (the kernel's, as
//                                   KEVLAR runs it) is not recorded instruction by instruction,
//                                   only its accesses, between the snapshots 1 and 2; what
//                                   KEVLAR's own handlers write is not recorded. For a program's
//                                   thread, the DLLs of Windows are outside, and everything else
//                                   that it runs is inside: its images, and code in other memory.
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

}
