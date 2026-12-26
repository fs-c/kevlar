#include "kernel/ke/ke_event.h"
#include "engine/gaps.h"
#include "engine/clock.h"
#include "win32/handles.h"

#include <chrono>
#include <optional>
#include <vector>

enum DispatcherType : UCHAR { NotificationEventObject = 0, SynchronizationEventObject = 1, SynchronizationTimerObject = 9 };

static void h_KeInitializeEvent(_KEVENT* Event, _EVENT_TYPE Type, BOOLEAN State) {
    auto HostEvent = UcPtr(Event);
    if (!HostEvent) return;
    memset(HostEvent, 0, sizeof(*HostEvent));
    uint64_t WaitList = (uint64_t)Event + offsetof(_KEVENT, Header.WaitListHead);
    HostEvent->Header.Type = (UCHAR)Type;
    HostEvent->Header.Size = sizeof(_KEVENT) / sizeof(ULONG);
    HostEvent->Header.SignalState = State;
    HostEvent->Header.WaitListHead.Flink = (PLIST_ENTRY)WaitList;
    HostEvent->Header.WaitListHead.Blink = (PLIST_ENTRY)WaitList;

    bool ManualReset = (int)Type == NotificationEventObject;
    HandleManager::Replace((uintptr_t)Event, (uintptr_t)CreateEventW(nullptr, ManualReset, State, nullptr));
    Logger::Log("{GRY}\tKeInitializeEvent: 0x%llx %s state=%u{RESET}\n", Event, ManualReset ? "notification" : "synchronization", State);
}

// Held while a thread looks at the signals of objects and takes them, so that one is for one thread
// only, and while an event changes in its header and on the host.
static std::mutex SignalLock;

// Programs that share an event change only the host's.
static LONG h_KeReadStateEvent(_KEVENT* Event) {
    if (auto Host = FindHandle((HANDLE)HandleManager::GetHandle((uintptr_t)Event))) return Host->Signaled;
    auto Header = UcPtr(Event);
    return Header ? Header->Header.SignalState : 0;
}

static LONG ChangeEvent(_KEVENT* Event, bool Set) {
    std::lock_guard Guard(SignalLock);
    LONG PreviousState = h_KeReadStateEvent(Event);
    if (auto HostEvent = UcPtr(Event)) HostEvent->Header.SignalState = Set;
    if (auto Handle = (HANDLE)HandleManager::GetHandle((uintptr_t)Event)) Set ? SetEvent(Handle) : ResetEvent(Handle);
    return PreviousState;
}

LONG h_KeSetEvent(_KEVENT* Event, LONG /*Increment*/, BOOLEAN /*Wait*/) { return ChangeEvent(Event, true); }
LONG h_KeResetEvent(_KEVENT* Event) { return ChangeEvent(Event, false); }
void h_KeClearEvent(_KEVENT* Event) { h_KeResetEvent(Event); }

// A satisfied wait resets synchronization events and timers.
static void ConsumeSignal(PVOID Object) {
    auto Header = (_DISPATCHER_HEADER*)UcPtr(Object);
    if (Header && (Header->Type == SynchronizationEventObject || Header->Type == SynchronizationTimerObject)) Header->SignalState = 0;
}

static const char* DispatcherTypeName(UCHAR Type) {
    switch (Type) {
    case 0: return "notification event";
    case 1: return "synchronization event";
    case 2: return "mutant";
    case 3: return "process";
    case 4: return "queue";
    case 5: return "semaphore";
    case 6: return "thread";
    case 8: return "notification timer";
    case 9: return "synchronization timer";
    default: return "object";
    }
}

// Waits for objects on behalf of the guest, with a timeout in guest time. Threads, processes and
// objects that the driver set up itself have no host object; they are waited for through their
// dispatcher header, which stays unsignaled while a thread or process runs. Long waits show up in
// the log, as they are often deadlocks.
NTSTATUS WaitForObjects(const char* Api, std::span<const PVOID> Objects, bool All, PLARGE_INTEGER Timeout) {
    std::vector<HANDLE> Hosts; // of the objects, null if there is none
    std::vector<HANDLE> Known; // those that there are
    for (PVOID Object : Objects) {
        Hosts.push_back((HANDLE)HandleManager::GetHandle((uintptr_t)Object));
        if (Hosts.back()) Known.push_back(Hosts.back());
        else if (!UcPtr(Object))
            Gaps::Report(Gaps::Kind::Invented, "wait for an unmapped object", Gaps::Text("%p, which counts as signaled", Object));
    }
    auto HeaderSignaled = [&](size_t I) {
        auto Header = (volatile _DISPATCHER_HEADER*)UcPtr(Objects[I]);
        return !Header || Header->SignalState > 0;
    };
    // The result of the wait if it is over; this takes the signals.
    auto PollAll = [&]() -> std::optional<NTSTATUS> {
        for (size_t I = 0; I < Hosts.size(); I++)
            if (!Hosts[I] && !HeaderSignaled(I)) return std::nullopt;
        DWORD Result = Known.empty() ? WAIT_OBJECT_0 : WaitForMultipleObjects((DWORD)Known.size(), Known.data(), TRUE, 0);
        if (Result == WAIT_TIMEOUT) return std::nullopt;
        if (Result == WAIT_FAILED) return STATUS_INVALID_HANDLE;
        for (PVOID Object : Objects) ConsumeSignal(Object);
        return STATUS_SUCCESS;
    };
    auto PollAny = [&]() -> std::optional<NTSTATUS> {
        for (size_t I = 0; I < Hosts.size(); I++) {
            DWORD Result = Hosts[I] ? WaitForSingleObject(Hosts[I], 0) : HeaderSignaled(I) ? WAIT_OBJECT_0 : WAIT_TIMEOUT;
            if (Result == WAIT_FAILED) return STATUS_INVALID_HANDLE;
            if (Result == WAIT_TIMEOUT) continue;
            ConsumeSignal(Objects[I]);
            return (NTSTATUS)(Result - WAIT_OBJECT_0 + I); // STATUS_WAIT_0 or STATUS_ABANDONED_WAIT_0
        }
        return std::nullopt;
    };

    constexpr auto kReportInterval = std::chrono::seconds(30);
    auto Start = std::chrono::steady_clock::now(), NextReport = Start + kReportInterval;
    std::optional<NTSTATUS> Status;
    GuestClock::WaitUntil(GuestClock::Deadline(UcPtr(Timeout)), [&](DWORD Ms) {
        // A signaled host object ends the wait at once; its signal is still there for the next look.
        if (Ms && Hosts.size() == 1 && Hosts[0]) AwaitSignal(Hosts[0], Ms);
        else if (Ms) Sleep(Ms);
        {
            std::lock_guard Guard(SignalLock);
            Status = All ? PollAll() : PollAny();
        }
        if (Status) return true;
        if (std::chrono::steady_clock::now() >= NextReport) {
            NextReport += kReportInterval;
            auto Seconds = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - Start).count();
            Logger::Log("{YEL}\t%s: still waiting for %p after %llds{RESET}\n", Api, Objects[0], (long long)Seconds);
        }
        return false;
    });
    for (size_t I = 0; I < Objects.size(); I++) {
        auto Header = Hosts[I] ? nullptr : (_DISPATCHER_HEADER*)UcPtr(Objects[I]);
        if (Header)
            Logger::Log("{GRY}\t%s: %s %p -> %08x{RESET}\n", Api, DispatcherTypeName(Header->Type), Objects[I], Status.value_or(STATUS_TIMEOUT));
    }
    return Status.value_or(STATUS_TIMEOUT);
}

NTSTATUS h_KeWaitForSingleObject(PVOID Object, void* /*WaitReason*/, void* /*WaitMode*/, BOOLEAN /*Alertable*/, PLARGE_INTEGER Timeout) {
    return WaitForObjects("KeWaitForSingleObject", { &Object, 1 }, true, Timeout);
}

static NTSTATUS h_KeWaitForMultipleObjects(ULONG Count, PVOID Object[], uint32_t WaitType, _KWAIT_REASON /*WaitReason*/, uint32_t /*WaitMode*/,
    BOOLEAN /*Alertable*/, PLARGE_INTEGER Timeout, _KWAIT_BLOCK* /*WaitBlockArray*/) {
    constexpr uint32_t kWaitAll = 0;
    if (Count == 0 || Count > 64) return STATUS_INVALID_PARAMETER;
    return WaitForObjects("KeWaitForMultipleObjects", { UcBuffer(Object, Count * sizeof(PVOID)), Count }, WaitType == kWaitAll, Timeout);
}

void Kernel::RegisterKeEvent() {
    AddHandler("KeClearEvent", h_KeClearEvent);
    AddHandler("KeWaitForMutexObject", h_KeWaitForSingleObject);
    AddHandler("KeWaitForMultipleObjects", h_KeWaitForMultipleObjects);
    AddHandler("KeSetEvent", h_KeSetEvent);
    AddHandler("KeInitializeEvent", h_KeInitializeEvent);
    AddHandler("KeWaitForSingleObject", h_KeWaitForSingleObject);
    AddHandler("KeResetEvent", h_KeResetEvent);
    AddHandler("KeReadStateEvent", h_KeReadStateEvent);
}
