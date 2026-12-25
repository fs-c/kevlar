#include "engine/stack_walk.h"

#include "engine/engine.h"
#include "engine/exceptions.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "engine/unwind.h"

#include <algorithm>

namespace {

struct Walk {
    std::vector<uint64_t> Found;
    size_t Max;

    // False if there is no room for more.
    bool Add(uint64_t Address) {
        if (Address && Found.size() < Max) Found.push_back(Address);
        return Found.size() < Max;
    }

    // Goes up from a function that the guest called in an engine that stands at its start. False if that ends the walk.
    bool AddStack(uc_engine* Uc, HandlerState& State) {
        constexpr int kMaxFrames = 1000;
        Unwind::Reader Read = [Uc](uint64_t Address, void* Out, size_t Size) { return UnicornMem::Read(Uc, Address, Out, Size); };
        auto Calls = State.CallList();
        CONTEXT Context;
        Exceptions::CaptureContext(Uc, Context);
        if (!Read(Context.Rsp, &Context.Rip, sizeof(Context.Rip))) return false;
        Context.Rsp += 8;
        for (int Count = 0; Count < kMaxFrames; Count++) {
            if (Context.Rip == SENTINEL_RET_ADDR) {
                auto Call = std::find_if(Calls.rbegin(), Calls.rend(), [&](auto& C) { return C.Frame == Context.Rsp - 8; });
                if (Call == Calls.rend()) return true; // the end of this stack
                if (!Add(UnicornEmu::FirstReturnAddressIn(Call->Handler))) return false;
                Context = Call->Caller;
                if (!Read(Context.Rsp, &Context.Rip, sizeof(Context.Rip))) return false;
                Context.Rsp += 8;
                continue;
            }
            if (UnicornMem::IsUserAddress(Context.Rip) || !Add(Context.Rip)) return false;
            // A call can be the last instruction of a function, so its return address can be outside.
            auto Function = Unwind::FindFunction(Read, Context.Rip - 1);
            Unwind::Frame Frame;
            if (!Unwind::VirtualUnwind(Read, Function ? &*Function : nullptr, Context.Rip, Unwind::kNoHandler, Context, Frame)) return false;
        }
        return false;
    }

    // Below the kernel code that a thread of a program runs is the system call that led there.
    void AddSystemCall(const HandlerState& State) {
        if (const char* Service = State.Service) Add(UnicornEmu::FirstReturnAddressIn(UnicornEmu::ServiceAddress(Service)));
        Add(UnicornEmu::FirstReturnAddressIn(UnicornEmu::SystemCallAddress));
    }
};

}

std::vector<uint64_t> StackWalk::KernelFrames(size_t Max) {
    Walk W{ .Max = Max };
    auto Thread = UnicornThread::GetCurrent();
    if (!W.AddStack(UnicornThread::GetCurrentEngine(), UnicornEmu::CurrentState())) return W.Found;
    while (Thread) {
        auto Below = Thread->CalledBy;
        if (Thread->IsApc) {
            auto& Internals = UnicornEmu::Internals;
            if (Internals.DeliverApc) W.Add(UnicornEmu::FirstReturnAddressIn(Internals.DeliverApc));
            if (Below && Below->User && !Below->Handlers.Address && !Below->Handlers.Service) { // interrupted its own code
                W.Add(Internals.ApcInterruptReturn);
                break;
            }
        }
        if (!Below) break;
        if (Below->User) {
            W.AddSystemCall(Below->Handlers);
            break;
        }
        uint64_t Handler = Below->Handlers.Address;
        if (!Handler) break; // it was interrupted while it ran, which it still does: there are no registers to start with
        if (!W.Add(UnicornEmu::FirstReturnAddressIn(Handler)) || !W.AddStack(Below->Engine, Below->Handlers)) break;
        Thread = Below;
    }
    return W.Found;
}
