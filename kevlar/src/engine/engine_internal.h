#pragma once
// Shared by the files in engine/.

#include "engine/engine.h"
#include "engine/exceptions.h"

#include <cstdint>
#include <functional>

struct KernelEntryPoints;

// Host memory behind fixed guest addresses.
extern uint8_t* HyperspaceBlock;
extern uint8_t* HypervisorSharedPageBlock;
extern uint8_t* KusdBlock;

namespace UnicornEmu {

void SetupCpuState(uc_engine* Uc); // descriptor tables, segments, control registers
void SetKernelEntryPoints(uc_engine* Uc, uint64_t KernelBase, const KernelEntryPoints& Entries);

void SetupMsrs(uc_engine* Uc);
void SetMsr(uc_engine* Uc, uint32_t Id, uint64_t Value);

void InstallCodeTrace(uc_engine* Uc); // remembers the last instructions for LogCpuState()
void LogRegisters(const CONTEXT& Context);
void InstallSseAlignCheck(uc_engine* Uc); // Unicorn does not raise #GP for misaligned operands

// Raises an exception in the guest once the calling hook returned. If no handler accepts it,
// IfUnhandled can repair the state; the thread continues at RIP if that returns true.
void RaiseAfterHook(uc_engine* Uc, const GuestException& Exception, std::function<bool()> IfUnhandled = {});
// Runs the instruction that the calling hook is for once more.
void RestartAfterHook(uc_engine* Uc, std::function<void()> Before = {}); // Before runs while the engine stands still

// For hooks of instructions: whether the hook, which ran last as Last says, runs again for the same instruction because one
// after it asked for a restart. Last is of one hook and thread.
struct HookRun {
    uint64_t Address = 0, Restarts = ~1ULL;
};
bool IsRepeated(uint64_t Address, HookRun& Last);
// The same from a handler, in its caller: Rip and InCaller are filled in. The handler's result
// stays in RAX if IfUnhandled continues.
void RaiseFromHandler(GuestException Exception, std::function<bool()> IfUnhandled);

// Called on the single step trap: ends the instruction that ran with zero pages for unmapped
// memory (hooks_memory.cpp). True if the trap was only for that and the guest does not see it.
bool EndTransientStep(uc_engine* Uc);

// What a driver's IAT entry at this address is for ("ntoskrnl.exe!ZwClose"); "" if there is none.
std::string ImportAt(uint64_t Slot);

namespace Hooks {

// hooks_call.cpp
void OnSentinelExec(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData);
void OnSysModExec(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData);
void OnUserDllExec(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData);
bool StopsAtUserDll(uint64_t Addr); // whether OnUserDllExec does something there
// hooks_memory.cpp
bool OnMemFetchUnmapped(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData);
bool OnMemReadUnmapped(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData);
bool OnMemWriteUnmapped(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData);
bool OnMemWriteProtected(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData);
bool OnMemFetchProtected(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData);
// hooks_exception.cpp
void OnInterrupt(uc_engine* Uc, uint32_t IntNo, void* UserData);
void OnSyscall(uc_engine* Uc, void* UserData);
uint32_t OnIn(uc_engine* Uc, uint32_t Port, int Size, void* UserData);
void OnOut(uc_engine* Uc, uint32_t Port, int Size, uint32_t Value, void* UserData);
// hooks_insn.cpp
int OnCpuid(uc_engine* Uc, void* UserData);
int OnRdtsc(uc_engine* Uc, void* UserData);
int OnRdtscp(uc_engine* Uc, void* UserData);
// msr.cpp
void OnMsrFallback(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData);

}

// Number of interrupts by vector, for the summary.
void LogInterruptCounts();

}

inline uint64_t ReadReg(uc_engine* Uc, int Register) {
    uint64_t Value = 0;
    uc_reg_read(Uc, Register, &Value);
    return Value;
}
inline void WriteReg(uc_engine* Uc, int Register, uint64_t Value) { uc_reg_write(Uc, Register, &Value); }
