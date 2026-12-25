#pragma once
// Structured exception handling: finds and runs the handlers of the guest's functions.
#include "win32/win32.h"

#include <cstdint>
#include <unicorn/unicorn.h>

struct GuestException {
    static constexpr uint32_t kMaxParameters = 15;
    uint32_t Code = 0;
    uint64_t Rip = 0; // where execution continues if a filter asks for that
    uint32_t Flags = 0;
    uint32_t ParameterCount = 0;
    uint64_t Parameters[kMaxParameters] = {};
    bool InCaller = false; // raised by a function that was called right before Rip

    enum AccessType : uint64_t { kRead = 0, kWrite = 1, kExecute = 8 };
    static GuestException AccessViolation(uint64_t Rip, uint64_t Address, AccessType Type);
    static GuestException FromInterrupt(uint32_t Vector, uint64_t Rip);
};

namespace Exceptions {

// Dispatches an exception on the calling guest thread, whose engine must not be running. True
// if it was handled: the registers are set and execution can continue at RIP. Otherwise the
// registers are unchanged.
bool Dispatch(uc_engine* Uc, const GuestException& Exception);

void CaptureContext(uc_engine* Uc, CONTEXT& Out);
// Sets the registers that ContextFlags name.
void ApplyContext(uc_engine* Uc, const CONTEXT& Context);

// __C_specific_handler, the language handler of __try statements. Addresses are guest addresses.
EXCEPTION_DISPOSITION CSpecificHandler(EXCEPTION_RECORD* Record, uint64_t EstablisherFrame, CONTEXT* Context, _DISPATCHER_CONTEXT* Dispatcher);

// RtlUnwindEx: leaves the frames up to the target, whose termination handlers run. Language handlers of other compilers and
// languages use it, and longjmp.
void UnwindEx(uint64_t TargetFrame, uint64_t TargetIp, EXCEPTION_RECORD* Record, uint64_t ReturnValue, CONTEXT* Context, void* History);
void Unwind(uint64_t TargetFrame, uint64_t TargetIp, EXCEPTION_RECORD* Record, uint64_t ReturnValue);
void RestoreContext(CONTEXT* Context, EXCEPTION_RECORD* Record); // RtlRestoreContext
void Raise(EXCEPTION_RECORD* Record);                            // RtlRaiseException

}
