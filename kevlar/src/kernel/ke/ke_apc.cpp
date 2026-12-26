#include "kernel/ke/ke_apc.h"

#include "base/events.h"
#include "base/json.h"
#include "base/logger.h"
#include "engine/clock.h"
#include "engine/coverage.h"
#include "engine/engine.h"
#include "engine/gaps.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "kernel/handlers.h"
#include "user/handlers.h"

#include <atomic>
#include <cstddef>
#include <map>
#include <mutex>
#include <thread>

namespace {

struct Counts {
    uint64_t Queued = 0, Delivered = 0, Removed = 0, RunDown = 0, Undelivered = 0;
};

std::mutex Lock;
std::map<uint64_t, uint64_t> Queued;  // APC -> thread, for APCs in a thread's list
std::map<uint64_t, Counts> ByRoutine; // by kernel routine
std::atomic<int> Pending = 0;

template <typename T> T* Host(uint64_t Address) { return (T*)UnicornMem::UcToHost(Address); }

uint64_t ListHead(uint64_t Ethread, int Mode) { return Ethread + offsetof(_ETHREAD, Tcb.ApcState.ApcListHead) + Mode * sizeof(LIST_ENTRY); }

// The APC's entry in the thread's list, which code that walks KTHREAD.ApcState finds.
void Link(uint64_t Apc, uint64_t Ethread, int Mode) {
    uint64_t Head = ListHead(Ethread, Mode), Entry = Apc + offsetof(_KAPC, ApcListEntry);
    auto HeadHost = Host<LIST_ENTRY>(Head);
    if (!HeadHost) return;
    if (!HeadHost->Flink) HeadHost->Flink = HeadHost->Blink = (PLIST_ENTRY)Head;
    uint64_t Last = (uint64_t)HeadHost->Blink;
    auto EntryHost = Host<LIST_ENTRY>(Entry);
    auto LastHost = Host<LIST_ENTRY>(Last);
    if (!EntryHost || !LastHost) return;
    EntryHost->Flink = (PLIST_ENTRY)Head;
    EntryHost->Blink = (PLIST_ENTRY)Last;
    LastHost->Flink = (PLIST_ENTRY)Entry;
    HeadHost->Blink = (PLIST_ENTRY)Entry;
    if (Mode == 0)
        if (auto Thread = Host<_ETHREAD>(Ethread)) Thread->Tcb.ApcState.KernelApcPending = 1;
}

void Unlink(uint64_t Apc, uint64_t Ethread, int Mode) {
    auto EntryHost = Host<LIST_ENTRY>(Apc + offsetof(_KAPC, ApcListEntry));
    if (!EntryHost) return;
    auto Next = Host<LIST_ENTRY>((uint64_t)EntryHost->Flink), Previous = Host<LIST_ENTRY>((uint64_t)EntryHost->Blink);
    if (Next && Previous) {
        Previous->Flink = EntryHost->Flink;
        Next->Blink = EntryHost->Blink;
    }
    EntryHost->Flink = EntryHost->Blink = nullptr;
    uint64_t Head = ListHead(Ethread, Mode);
    auto HeadHost = Host<LIST_ENTRY>(Head);
    if (Mode == 0 && HeadHost && (uint64_t)HeadHost->Flink == Head)
        if (auto Thread = Host<_ETHREAD>(Ethread)) Thread->Tcb.ApcState.KernelApcPending = 0;
}

// Takes the APC off its thread's list; false if it was not queued.
bool Dequeue(uint64_t Apc, _KAPC* ApcHost) {
    auto It = Queued.find(Apc);
    if (It == Queued.end()) return false;
    Unlink(Apc, It->second, ApcHost->ApcMode ? 1 : 0);
    ApcHost->Inserted = 0;
    Queued.erase(It);
    return true;
}

// What an APC that leaves its thread's list says. Its memory can be gone once the kernel routine ran.
struct Content {
    uint64_t Thread = 0, Kernel = 0;
    std::array<uint64_t, 4> Normal = {}; // the normal routine and its arguments, which the kernel routine can change
};

std::optional<Content> Take(uint64_t Apc) {
    std::lock_guard Guard(Lock);
    auto ApcHost = Host<_KAPC>(Apc);
    if (!ApcHost || !Dequeue(Apc, ApcHost)) return std::nullopt; // removed in the meantime
    Content Result{ (uint64_t)ApcHost->Thread, (uint64_t)ApcHost->Reserved[0] };
    Result.Normal = { (uint64_t)ApcHost->Reserved[2], (uint64_t)ApcHost->NormalContext, (uint64_t)ApcHost->SystemArgument1,
        (uint64_t)ApcHost->SystemArgument2 };
    ByRoutine[Result.Kernel].Delivered++;
    return Result;
}

// Calls KernelRoutine(Apc, &NormalRoutine, &NormalContext, &SystemArgument1, &SystemArgument2) with Run.
bool RunKernelRoutine(uint64_t Apc, Content& C, const std::function<std::optional<uint64_t>(const std::vector<uint64_t>&)>& Run) {
    uint64_t Block = UnicornMem::AllocatePool(UnicornEmu::PrimaryEngine, sizeof(C.Normal));
    if (auto BlockHost = Host<uint64_t>(Block)) memcpy(BlockHost, C.Normal.data(), sizeof(C.Normal));
    auto Result = Run({ Apc, Block, Block + 8, Block + 16, Block + 24 });
    if (auto BlockHost = Host<uint64_t>(Block)) memcpy(C.Normal.data(), BlockHost, sizeof(C.Normal));
    UnicornMem::FreePool(UnicornEmu::PrimaryEngine, Block);
    return Result.has_value();
}

void Deliver(uint64_t Apc, std::unique_ptr<GuestClock::Working> Preparing) {
    auto Taken = Take(Apc);
    if (!Taken) {
        Pending--;
        return;
    }
    uint64_t Thread = Taken->Thread, Kernel = Taken->Kernel, Normal = Taken->Normal[0];
    auto ThreadHost = Host<_ETHREAD>(Thread);
    uint64_t Tid = ThreadHost ? (uint64_t)ThreadHost->Cid.UniqueThread : 0;
    Logger::MarkThreadStart("APC delivery");
    Events::SetThread(Tid);
    Logger::Log("{MAG}Delivering APC 0x%llx to thread %llu: kernel routine %s, normal routine %s{RESET}\n", Apc, Tid,
        UnicornEmu::DescribeAddress(Kernel).c_str(), Normal ? UnicornEmu::DescribeAddress(Normal).c_str() : "none");

    if (ThreadHost && (Normal ? ThreadHost->Tcb.CombinedApcDisable : ThreadHost->Tcb.SpecialApcDisable))
        Gaps::Report(Gaps::Kind::Ignored, "critical and guarded regions",
            Gaps::Text("APC 0x%llx is delivered to thread %llu, which is in one", Apc, Tid), Kernel);

    // A thread of a program stands still in the meantime, wherever it is. It can also be waiting in a driver.
    auto Program = UnicornThread::FindByObject(Thread);
    if (Program) UnicornThread::Suspend(Program);
    auto& Values = Taken->Normal;
    bool KernelResult =
        RunKernelRoutine(Apc, *Taken, [&](auto& Args) { return UnicornThread::RunAsApc(Thread, Kernel, Args, [&] { Preparing.reset(); }); });
    std::optional<uint64_t> NormalResult;
    if (KernelResult && Values[0]) NormalResult = UnicornThread::RunAsApc(Thread, Values[0], { Values[1], Values[2], Values[3] });
    if (Program) UnicornThread::Resume(Program);

    const char* Outcome = !KernelResult                ? "kernel routine did not return"
                          : Values[0] && !NormalResult ? "normal routine did not return"
                                                       : "delivered";
    Logger::Log("{MAG}APC 0x%llx to thread %llu: %s%s{RESET}\n", Apc, Tid, Outcome, Values[0] ? "" : " (no normal routine)");
    Json::Object Event;
    Event.Add("apc", Json::Hex(Apc)).Add("thread", Json::Number(Tid)).Add("kernel_routine", Json::String(UnicornEmu::DescribeAddress(Kernel)));
    if (Values[0]) Event.Add("normal_routine", Json::String(UnicornEmu::DescribeAddress(Values[0])));
    Event.Add("outcome", Json::String(Outcome));
    Events::Emit("apc", Event);
    Logger::MarkThreadEnd(Outcome);
    Pending--;
}

}

static void h_KeInitializeApc(_KAPC* Apc, _KTHREAD* Thread, uint8_t Environment, void* KernelRoutine, void* RundownRoutine, void* NormalRoutine,
    uint8_t ApcMode, void* NormalContext) {
    auto HostApc = UcPtr(Apc);
    if (!HostApc) return;
    memset(HostApc, 0, sizeof(_KAPC));
    HostApc->Type = 0x12;
    HostApc->Size = sizeof(_KAPC);
    HostApc->Thread = Thread;
    HostApc->ApcStateIndex = (CHAR)Environment;
    HostApc->Reserved[0] = KernelRoutine;
    HostApc->Reserved[1] = RundownRoutine;
    HostApc->Reserved[2] = NormalRoutine;
    HostApc->ApcMode = NormalRoutine ? (CHAR)ApcMode : 0; // without a normal routine, it is a kernel APC
    HostApc->NormalContext = NormalRoutine ? NormalContext : nullptr;
}

static BOOLEAN h_KeInsertQueueApc(_KAPC* Apc, void* SystemArgument1, void* SystemArgument2, uint8_t /*Increment*/) {
    auto ApcHost = UcPtr(Apc);
    if (!ApcHost) return FALSE;
    uint64_t Address = (uint64_t)Apc, Thread = (uint64_t)ApcHost->Thread, Kernel = (uint64_t)ApcHost->Reserved[0];
    auto ThreadHost = Host<_ETHREAD>(Thread);
    if (!ThreadHost) return FALSE;
    if (ThreadHost->Tcb.Header.SignalState) return FALSE; // the thread ended and takes no more APCs
    int Mode = ApcHost->ApcMode ? 1 : 0;
    {
        std::lock_guard Guard(Lock);
        if (ApcHost->Inserted) return FALSE;
        ApcHost->SystemArgument1 = SystemArgument1;
        ApcHost->SystemArgument2 = SystemArgument2;
        ApcHost->Inserted = 1;
        Link(Address, Thread, Mode);
        Queued[Address] = Thread;
        ByRoutine[Kernel].Queued++;
    }
    uint64_t Tid = (uint64_t)ThreadHost->Cid.UniqueThread;
    auto Emulated = UnicornThread::FindByObject(Thread);
    bool OfProgram = Emulated && Emulated->User;
    if (Mode && OfProgram) {
        Logger::Log("{CYN}\tKeInsertQueueApc: user-mode APC %p to thread %llu, for %s{RESET}\n", Apc, Tid,
            UnicornEmu::DescribeAddress((uint64_t)ApcHost->Reserved[2]).c_str());
        // Runs on the thread once it waits alertably. The kernel routine comes first, and can cancel it.
        return User::QueueApc(*Emulated, 0, {}, [Address](uint64_t& Routine, std::array<uint64_t, 4>& Arguments) {
            auto Taken = Take(Address);
            if (!Taken) return;
            bool Ran = !Taken->Kernel ||
                       RunKernelRoutine(Address, *Taken, [&](auto& Args) { return UnicornThread::RunAsApc(Taken->Thread, Taken->Kernel, Args); });
            if (Ran) Routine = Taken->Normal[0];
            Arguments = { Taken->Normal[1], Taken->Normal[2], Taken->Normal[3], 0 };
        });
    }
    const char* Problem = Mode                     ? "the thread runs no program"
                          : Emulated && !OfProgram ? "APCs to threads that a driver created are not delivered yet"
                                                   : nullptr;
    if (Problem) {
        {
            std::lock_guard Guard(Lock);
            ByRoutine[Kernel].Undelivered++;
        }
        Gaps::Report(Gaps::Kind::Undelivered, Mode ? "user-mode APC delivery" : "APC delivery to emulated threads",
            Gaps::Text("APC %p to thread %llu, kernel routine %s, stays queued: %s", Apc, Tid, UnicornEmu::DescribeAddress(Kernel).c_str(), Problem));
        return TRUE;
    }
    Logger::Log("{CYN}\tKeInsertQueueApc: APC %p to thread %llu, kernel routine %s{RESET}\n", Apc, Tid, UnicornEmu::DescribeAddress(Kernel).c_str());
    Pending++;
    std::thread([Address, Origin = Coverage::CurrentOrigin(), Preparing = std::make_unique<GuestClock::Working>()]() mutable {
        Coverage::SetCurrentOrigin(Origin);
        Deliver(Address, std::move(Preparing));
    }).detach();
    return TRUE;
}

static BOOLEAN h_KeRemoveQueueApc(_KAPC* Apc) {
    auto ApcHost = UcPtr(Apc);
    if (!ApcHost) return FALSE;
    std::lock_guard Guard(Lock);
    if (!Dequeue((uint64_t)Apc, ApcHost)) return FALSE;
    ByRoutine[(uint64_t)ApcHost->Reserved[0]].Removed++;
    return TRUE;
}

void Apcs::ThreadEnding(uint64_t Ethread) {
    std::vector<std::pair<uint64_t, uint64_t>> Rundowns; // APC, rundown routine
    {
        std::lock_guard Guard(Lock);
        for (auto It = Queued.begin(); It != Queued.end();) {
            auto ApcHost = Host<_KAPC>(It->first);
            if (It->second != Ethread || !ApcHost) {
                ++It;
                continue;
            }
            uint64_t Apc = It->first;
            ++It;
            Dequeue(Apc, ApcHost);
            ByRoutine[(uint64_t)ApcHost->Reserved[0]].RunDown++;
            if (ApcHost->Reserved[1]) Rundowns.emplace_back(Apc, (uint64_t)ApcHost->Reserved[1]);
        }
    }
    for (auto [Apc, Rundown] : Rundowns) {
        Logger::Log("{MAG}Running down APC 0x%llx: %s{RESET}\n", Apc, UnicornEmu::DescribeAddress(Rundown).c_str());
        UnicornThread::RunAsThread(Ethread, Rundown, { Apc });
    }
}

int Apcs::Delivering() { return Pending; }

std::string Apcs::Json() {
    std::lock_guard Guard(Lock);
    std::vector<std::string> Items;
    for (auto& [Routine, C] : ByRoutine)
        Items.push_back(Json::Object()
                .Add("kernel_routine", Json::String(UnicornEmu::DescribeAddress(Routine)))
                .Add("queued", Json::Number(C.Queued))
                .Add("delivered", Json::Number(C.Delivered))
                .Add("removed", Json::Number(C.Removed))
                .Add("run_down", Json::Number(C.RunDown))
                .Add("undelivered", Json::Number(C.Undelivered))
                .Str());
    return Json::Array(Items);
}

void Kernel::RegisterKeApc() {
    AddHandler("KeInitializeApc", h_KeInitializeApc);
    AddHandler("KeInsertQueueApc", h_KeInsertQueueApc);
    AddHandler("KeRemoveQueueApc", h_KeRemoveQueueApc);
}
