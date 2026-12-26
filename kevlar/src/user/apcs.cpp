// APCs of programs: they wait in a queue until their thread waits alertably, or starts.
#include "engine/clock.h"
#include "engine/gaps.h"
#include "engine/engine.h"
#include "engine/threading.h"
#include "user/handlers.h"

#include <deque>

struct Apc {
    uint64_t Routine;
    std::array<uint64_t, 4> Arguments;
    User::BeforeApc Before;
};
struct ApcQueue {
    std::deque<Apc> Waiting;
    HANDLE Arrived = nullptr; // an event of the host: set while there can be some
};
static std::mutex QueueLock;
static std::map<uint64_t, ApcQueue> Queues; // by thread id

static HANDLE ArrivalOf(uint64_t Tid) {
    std::lock_guard Guard(QueueLock);
    auto& Queue = Queues[Tid];
    if (!Queue.Arrived) Queue.Arrived = CreateEventW(nullptr, TRUE, !Queue.Waiting.empty(), nullptr);
    return Queue.Arrived;
}

bool User::QueueApc(ThreadContext& Thread, uint64_t Routine, const std::array<uint64_t, 4>& Arguments, BeforeApc Before) {
    if (!Thread.Running) return false;
    HANDLE Arrived = ArrivalOf(Thread.ThreadId);
    std::lock_guard Guard(QueueLock);
    Queues[Thread.ThreadId].Waiting.push_back({ Routine, Arguments, std::move(Before) });
    SetEvent(Arrived);
    return true;
}

bool User::RunApcs() {
    uint64_t Tid = UnicornThread::GetCurrent()->ThreadId;
    for (bool Any = false;; Any = true) {
        Apc Next;
        {
            std::lock_guard Guard(QueueLock);
            auto Queue = Queues.find(Tid);
            if (Queue == Queues.end() || Queue->second.Waiting.empty()) {
                if (Queue != Queues.end() && Queue->second.Arrived) ResetEvent(Queue->second.Arrived);
                return Any;
            }
            Next = std::move(Queue->second.Waiting.front());
            Queue->second.Waiting.pop_front();
        }
        if (Next.Before) Next.Before(Next.Routine, Next.Arguments);
        UnicornEmu::CallGuest(Next.Routine, Next.Arguments);
        if (UnicornEmu::IsLeaving()) return true;
    }
}

void User::ForgetApcs(uint64_t Tid) {
    std::lock_guard Guard(QueueLock);
    auto Queue = Queues.find(Tid);
    if (Queue == Queues.end()) return;
    if (Queue->second.Arrived) CloseHandle(Queue->second.Arrived);
    Queues.erase(Queue);
}

// What is there already comes first, then APCs, then the wait.
uint32_t User::WaitAlertably(uint32_t Count, const HANDLE* Handles, bool All, uint32_t Milliseconds) {
    uint32_t Result = Count ? WaitFor(Count, Handles, All, 0) : WAIT_TIMEOUT;
    if (Result != WAIT_TIMEOUT) return Result;
    if (RunApcs()) return kUserApc;
    if (!Milliseconds) return Result;
    HANDLE Arrived = ArrivalOf(UnicornThread::GetCurrent()->ThreadId);
    int64_t Deadline = Milliseconds == INFINITE ? GuestClock::kForever : GuestClock::InterruptTime() + Milliseconds * 10000LL;
    if (Count && All) { // all of them and an APC cannot be waited for in one call
        GuestClock::WaitUntil(Deadline, [&](DWORD Host) {
            if (Host) Sleep(std::min<DWORD>(Host, 1));
            Result = WaitForSingleObject(Arrived, 0) == WAIT_OBJECT_0 ? kUserApc : WaitFor(Count, Handles, All, 0);
            return Result != WAIT_TIMEOUT || IsEnding();
        });
    } else {
        std::vector<HANDLE> List(Handles, Handles + Count);
        List.push_back(Arrived);
        Result = WaitFor((uint32_t)List.size(), List.data(), false, Milliseconds);
        if (Result == Count) Result = kUserApc;
    }
    if (Result == kUserApc) RunApcs();
    return Result;
}

void User::RegisterApcs() {
    // Special user APCs interrupt a thread; the others wait until it is ready for them.
    static constexpr auto kReportSpecial = [](uint64_t Flags) {
        if (Flags & 1) Gaps::Report(Gaps::Kind::Undelivered, "special user APCs", "they wait for the thread like the others");
    };
    AddHandler("ntdll.dll!NtQueueApcThread", [](HANDLE Handle, uint64_t Routine, uint64_t A, uint64_t B, uint64_t C) {
        auto Thread = ThreadOf(Handle);
        return Thread && QueueApc(*Thread, Routine, { A, B, C, 0 }) ? 0u : 0xC0000008u;
    });
    AddHandler("ntdll.dll!NtQueueApcThreadEx", [](HANDLE Handle, uint64_t Reserve, uint64_t Routine, uint64_t A, uint64_t B, uint64_t C) {
        if (Reserve == 1) kReportSpecial(1); // instead of a reserve object
        auto Thread = ThreadOf(Handle);
        return Thread && QueueApc(*Thread, Routine, { A, B, C, 0 }) ? 0u : 0xC0000008u;
    });
    AddHandler("ntdll.dll!NtQueueApcThreadEx2", [](HANDLE Handle, HANDLE, uint32_t Flags, uint64_t Routine, uint64_t A, uint64_t B, uint64_t C) {
        kReportSpecial(Flags);
        auto Thread = ThreadOf(Handle);
        return Thread && QueueApc(*Thread, Routine, { A, B, C, 0 }) ? 0u : 0xC0000008u;
    });
    AddHandler("ntdll.dll!NtTestAlert", [] { return RunApcs() ? kUserApc : 0u; });
    // Without kernelbase.dll, which would call one of the above.
    AddHandler("QueueUserAPC", [](uint64_t Routine, HANDLE Handle, uint64_t Argument) {
        auto Thread = ThreadOf(Handle);
        return Thread && QueueApc(*Thread, Routine, { Argument, 0, 0, 0 }) ? 1 : Fail(6, 0);
    });
}
