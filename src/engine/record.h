#pragma once
// Recording a guest thread (--record "ROUTINE PLACE [COUNT]"): from the start of a thread that
// starts at ROUTINE until it is about to run PLACE for the COUNTth time (see Drivers::Place), each
// instruction it runs and each memory access it makes go to record-<thread>.bin in the output
// folder, for tools that follow where values come from (tools/provenance) or where jumps went (tools/deobf).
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
//                                   KEVLAR's own handlers write is not recorded.
#include "env/drivers.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

struct ThreadContext;

namespace Record {

struct Request {
    std::string PlaceText; // as given
    Drivers::Place Routine, Place;
    uint64_t Count = 1;
};

extern std::vector<Request> Requests;
extern std::string Directory;

// Parses "ROUTINE PLACE [COUNT]". Sets error if the text is invalid.
std::optional<Request> Parse(const std::string& Text, std::string& Error);

// Starts recording a thread that is about to run its start routine, if one is asked for.
// True if it does.
bool Attach(ThreadContext* Thread);

// Ends the recording of a thread once its start routine returned, if it did not reach its place.
void Finish(ThreadContext* Thread);

}
