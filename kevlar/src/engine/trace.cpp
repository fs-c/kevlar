#include "engine/trace.h"

#include "base/events.h"
#include "base/json.h"
#include "base/logger.h"
#include "base/problems.h"
#include "engine/engine.h"
#include "engine/threading.h"

#include <mutex>
#include <set>

std::vector<Drivers::Place> Trace::Routines;

namespace {

std::mutex Lock;
std::set<const Drivers::Place*> Used;

struct State {
    ThreadContext* Thread;
    int Lines = 0;
};

void OnAccess(uc_engine* Uc, uc_mem_type Type, uint64_t Address, int Size, int64_t Value, void* User) {
    auto S = (State*)User;
    // Below the start frame are the routine's own frames. Above it, where Windows has the frames
    // of the code that called the routine, are only the return address and arguments.
    uint64_t Start = S->Thread->StackBase + S->Thread->StackSize - 0x108;
    if (Address - S->Thread->StackBase < Start - S->Thread->StackBase) return;
    if (UnicornEmu::IsDriverAddress(Address)) { // its code, and the bytecode of protectors, are not of interest; its data is
        auto Section = Drivers::SectionAt(Address);
        if (!Section || Section->Executable) return;
    }
    if (S->Lines >= Trace::kMaxLines) return;
    bool Write = Type == UC_MEM_WRITE;
    uint64_t Data = Write ? (uint64_t)Value : 0;
    if (!Write && Size <= 8) uc_mem_read(Uc, Address, &Data, Size);
    if (Size < 8) Data &= (1ULL << (Size * 8)) - 1;
    uint64_t Rip = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
    // The return address and the home space belong to the routine; a return from a kernel
    // function the routine jumped to is shown, as it reveals the tail call.
    if (Address - Start < 0x28 && UnicornEmu::IsDriverAddress(Rip)) return;
    char Above[48];
    snprintf(Above, sizeof(Above), "caller's stack+0x%llx", (unsigned long long)(Address - Start));
    auto Target = Address - Start < 0x108 ? std::string(Above) : UnicornEmu::DescribeData(Address);
    Logger::Log("{GRY}[trace] %s %d at %s %s 0x%llx (rip %s){RESET}\n", Write ? "write" : "read", Size, Target.c_str(), Write ? "<-" : "=",
        (unsigned long long)Data, UnicornEmu::DescribeAddress(Rip).c_str());
    Events::Emit("access", Json::Object()
                               .Add("op", Json::String(Write ? "write" : "read"))
                               .Add("size", Json::Number(Size))
                               .Add("target", Json::String(Target))
                               .Add("address", Json::Hex(Address))
                               .Add("value", Json::Hex(Data))
                               .Add("rip", Json::String(UnicornEmu::DescribeAddress(Rip))));
    if (++S->Lines == Trace::kMaxLines) Logger::Log("{GRY}[trace] limit of %d accesses reached{RESET}\n", Trace::kMaxLines);
}

}

bool Trace::IsTraced(uint64_t Routine) {
    for (auto& Place : Routines) {
        if (!Drivers::IsAt(Place, Routine)) continue;
        std::lock_guard Guard(Lock);
        Used.insert(&Place);
        return true;
    }
    return false;
}

void Trace::ReportUnused() {
    std::lock_guard Guard(Lock);
    for (auto& Place : Routines)
        if (!Used.contains(&Place)) Problems::Add("request", "--trace-routine: no thread started at " + Drivers::TextOf(Place));
}

void Trace::Attach(ThreadContext* Thread) {
    uc_hook Hook;
    auto S = new State{ Thread }; // lives as long as the engine
    uc_hook_add(Thread->Engine, &Hook, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, (void*)OnAccess, S, 1, 0);
    Logger::Log("{GRY}[trace] accesses of thread %llu, which starts at %s{RESET}\n", (unsigned long long)Thread->ThreadId,
        UnicornEmu::DescribeAddress(Thread->StartRoutine).c_str());
}
