#pragma once
// The files that --record writes, record-<thread>.bin, for tools that follow where values come from (tools/provenance)
// or where jumps went (deobf). All numbers are little-endian. A file is a Header, and after it a series of records:
//
//   'C' address:u64 size:u8 bytes   the bytes of the instruction at address, before its first
//                                   'I' and again whenever they changed
//   'I' address:u64                 an instruction about to run
//   'R' / 'W' address:u64 size:u8 value:u64   a read or write; value has the low 8 bytes
//   'S' kind:u8 rip:u64 rax rbx rcx rdx rsi rdi rbp rsp r8..r15 rflags:17*u64 xmm0..xmm15:16*16 bytes name_size:u16 name
//                                   the registers: kind 0 at the start, 1 when the thread
//                                   leaves the drivers (name: where to, as "ntoskrnl.exe!ZwClose"
//                                   where a function starts there), 2 when it comes back,
//                                   3 at the end. Code outside the drivers (the kernel's, as
//                                   KEVLAR runs it) is not recorded instruction by instruction,
//                                   only its accesses, between the snapshots 1 and 2; what
//                                   KEVLAR's own handlers write is not recorded. For a program's
//                                   thread, the DLLs of Windows are outside, and everything else
//                                   that it runs is inside: its images, and code in other memory.
//
// With kOnlyJumps, the file only has the instructions that can go elsewhere than to the next one, each with the one that
// ran after it, and no accesses. A file without a snapshot of kind 3 at its end is of a run that was killed.
//
// Older files have no header and begin with an 'S'.
#include <cstdint>

namespace RecordFormat {

constexpr char kMagic[8] = { 'K', 'V', 'R', 'E', 'C', 'O', 'R', 'D' };
constexpr uint32_t kVersion = 1; // a reader refuses others
enum Flag : uint32_t { kOnlyJumps = 1 };

struct Header {
    char Magic[8];
    uint32_t Version;
    uint32_t HeaderSize; // where the records begin
    uint32_t Flags;
    uint32_t Reserved;
    uint64_t ThreadId, ProcessId;
    // The image that the recording started in: a driver, a program or one of its DLLs.
    uint64_t ImageBase, ImageSize;
    uint8_t ImageSha256[32]; // of its file
    char ImageName[128];     // the name of its file, in UTF-8 and with a zero at the end
};
static_assert(sizeof(Header) == 216);

}
