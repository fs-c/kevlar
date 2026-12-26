#include "kernel/ke/ke_event.h"
#include "engine/gaps.h"
#include "engine/clock.h"
#include "win32/handles.h"

#include <chrono>
#include <string>

enum DispatcherType : UCHAR { NotificationEventObject = 0, SynchronizationEventObject = 1, SynchronizationTimerObject = 9 };

void h_KeInitializeEvent(_KEVENT* Event, _EVENT_TYPE Type, BOOLEAN State) {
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

// Programs that share an event change only the host's.
LONG h_KeReadStateEvent(_KEVENT* Event) {
    if (auto Host = FindHandle((HANDLE)HandleManager::GetHandle((uintptr_t)Event))) return Host->Signaled;
    auto Header = UcPtr(Event);
    return Header ? Header->Header.SignalState : 0;
}

static LONG ChangeEvent(_KEVENT* Event, bool Set) {
    LONG PreviousState = h_KeReadStateEvent(Event);
    if (auto HostEvent = UcPtr(Event)) HostEvent->Header.SignalState = Set;
    if (auto Handle = (HANDLE)HandleManager::GetHandle((uintptr_t)Event)) Set ? SetEvent(Handle) : ResetEvent(Handle);
    return PreviousState;
}

LONG h_KeSetEvent(_KEVENT* Event, LONG /*Increment*/, BOOLEAN /*Wait*/) { return ChangeEvent(Event, true); }
LONG h_KeResetEvent(_KEVENT* Event) { return ChangeEvent(Event, false); }
void h_KeClearEvent(_KEVENT* Event) { h_KeResetEvent(Event); }

// Waits for host objects on behalf of the guest, with a timeout in guest time. Long waits show
// up in the log, as they are often deadlocks.
static NTSTATUS WaitForHostObjects(const char* Api, PVOID Object, const std::vector<HANDLE>& Handles, bool WaitAll, PLARGE_INTEGER Timeout) {
    constexpr auto kReportInterval = std::chrono::seconds(30);
    auto Start = std::chrono::steady_clock::now(), NextReport = Start + kReportInterval;
    DWORD Result = WAIT_TIMEOUT;
    GuestClock::WaitUntil(GuestClock::Deadline(UcPtr(Timeout)), [&](DWORD Ms) {
        Result = WaitForMultipleObjects((DWORD)Handles.size(), Handles.data(), WaitAll, Ms);
        if (Result == WAIT_TIMEOUT && std::chrono::steady_clock::now() >= NextReport) {
            NextReport += kReportInterval;
            auto Seconds = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - Start).count();
            Logger::Log("{YEL}\t%s: still waiting for %p after %llds{RESET}\n", Api, Object, (long long)Seconds);
        }
        return Result != WAIT_TIMEOUT;
    });
    if (Result == WAIT_TIMEOUT) return STATUS_TIMEOUT;
    if (Result == WAIT_FAILED) return STATUS_INVALID_HANDLE;
    return WaitAll ? STATUS_SUCCESS : (NTSTATUS)(Result - WAIT_OBJECT_0);
}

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

// Objects without a host object are waited for through their dispatcher header, which threads,
// processes and objects that the driver set up itself have. A thread or process object stays
// unsignaled while it runs.
static NTSTATUS WaitForHeader(PVOID Object, PLARGE_INTEGER Timeout) {
    auto Header = (_DISPATCHER_HEADER*)UcPtr(Object);
    if (!Header) {
        Gaps::Report(Gaps::Kind::Invented, "wait for an unmapped object", Gaps::Text("%p, returning success", Object));
        return STATUS_SUCCESS;
    }
    auto Signaled = [Header] { return ((volatile _DISPATCHER_HEADER*)Header)->SignalState > 0; };
    int64_t Deadline = GuestClock::Deadline(UcPtr(Timeout));
    auto TimeoutText =
        Deadline == GuestClock::kForever ? std::string("none") : std::to_string((Deadline - GuestClock::InterruptTime()) / 10000) + "ms";
    bool Done = GuestClock::WaitUntil(Deadline, [&](DWORD Ms) {
        if (Signaled()) return true;
        if (Ms) Sleep(Ms);
        return false;
    });
    Logger::Log("{GRY}\tKeWaitForSingleObject: %s %p, timeout %s -> %s{RESET}\n", DispatcherTypeName(Header->Type), Object, TimeoutText.c_str(),
        Done ? "signaled" : "timeout");
    if (!Done) return STATUS_TIMEOUT;
    ConsumeSignal(Object);
    return STATUS_SUCCESS;
}

NTSTATUS h_KeWaitForSingleObject(PVOID Object, void* /*WaitReason*/, void* /*WaitMode*/, BOOLEAN /*Alertable*/, PLARGE_INTEGER Timeout) {
    auto Handle = HandleManager::GetHandle((uintptr_t)Object);
    if (!Handle) return WaitForHeader(Object, Timeout);
    NTSTATUS Status = WaitForHostObjects("KeWaitForSingleObject", Object, { (HANDLE)Handle }, true, Timeout);
    if (Status == STATUS_SUCCESS) ConsumeSignal(Object);
    return Status;
}

NTSTATUS h_KeWaitForMultipleObjects(ULONG Count, PVOID Object[], uint32_t WaitType, _KWAIT_REASON /*WaitReason*/, uint32_t /*WaitMode*/,
    BOOLEAN /*Alertable*/, PLARGE_INTEGER Timeout, _KWAIT_BLOCK* /*WaitBlockArray*/) {
    constexpr uint32_t kWaitAll = 0;
    auto HostObjects = UcPtr(Object);
    if (!HostObjects || Count == 0 || Count > 64) return STATUS_INVALID_PARAMETER;
    std::vector<HANDLE> Handles;
    for (ULONG I = 0; I < Count; I++) {
        auto Handle = HandleManager::GetHandle((uintptr_t)HostObjects[I]);
        if (Handle) {
            Handles.push_back((HANDLE)Handle);
            continue;
        }
        auto Header = (_DISPATCHER_HEADER*)UcPtr(HostObjects[I]);
        bool Signaled = !Header || Header->SignalState > 0;
        Logger::Log("{YEL}\tKeWaitForMultipleObjects: %p is not a known object; it %s{RESET}\n", HostObjects[I],
            Signaled ? "counts as signaled" : "is not signaled");
        if (Signaled && WaitType != kWaitAll) return (NTSTATUS)I;
        if (!Signaled && WaitType == kWaitAll) { // waited for before the others
            NTSTATUS Status = WaitForHeader(HostObjects[I], Timeout);
            if (Status != STATUS_SUCCESS) return Status;
        }
    }
    if (Handles.empty()) {
        if (WaitType == kWaitAll) return STATUS_SUCCESS;
        GuestClock::SleepUntil(GuestClock::Deadline(UcPtr(Timeout)));
        return STATUS_TIMEOUT;
    }
    NTSTATUS Status = WaitForHostObjects("KeWaitForMultipleObjects", HostObjects[0], Handles, WaitType == kWaitAll, Timeout);
    if (Status >= 0 && Status < (NTSTATUS)Count) {
        for (ULONG I = 0; I < Count; I++)
            if (WaitType == kWaitAll || (NTSTATUS)I == Status) ConsumeSignal(HostObjects[I]);
    }
    return Status;
}
