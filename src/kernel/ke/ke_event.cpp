#include "kernel/ke/ke_event.h"
#include "engine/timing_spoof.h"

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
    HandleManager::Replace((uintptr_t)Event, (uintptr_t)CreateEventW(NULL, ManualReset, State, NULL));
    Logger::Log("{GRY}\tKeInitializeEvent: 0x%llx %s state=%u{RESET}\n", Event, ManualReset ? "notification" : "synchronization", State);
}

LONG h_KeSetEvent(_KEVENT* Event, LONG Increment, BOOLEAN Wait) {
    LONG PreviousState = 0;
    if (auto HostEvent = UcPtr(Event)) {
        PreviousState = HostEvent->Header.SignalState;
        HostEvent->Header.SignalState = 1;
    }
    if (auto Handle = HandleManager::GetHandle((uintptr_t)Event)) SetEvent((HANDLE)Handle);
    return PreviousState;
}

LONG h_KeResetEvent(_KEVENT* Event) {
    LONG PreviousState = 0;
    if (auto HostEvent = UcPtr(Event)) {
        PreviousState = HostEvent->Header.SignalState;
        HostEvent->Header.SignalState = 0;
    }
    if (auto Handle = HandleManager::GetHandle((uintptr_t)Event)) ResetEvent((HANDLE)Handle);
    return PreviousState;
}

void h_KeClearEvent(_KEVENT* Event) { h_KeResetEvent(Event); }

DWORD GuestTimeoutMs(const LARGE_INTEGER* HostTimeout) {
    if (!HostTimeout) return INFINITE;
    int64_t Remaining = HostTimeout->QuadPart <= 0 ? -HostTimeout->QuadPart : HostTimeout->QuadPart - GetEmulatedSystemTime();
    if (Remaining <= 0) return 0;
    return (DWORD)std::min<int64_t>((Remaining + 9999) / 10000, INFINITE - 1);
}

// Waits for host objects on behalf of the guest. The time counts as guest time, unlike the
// rest of a handler's. Long waits show up in the log, as they are often deadlocks.
static NTSTATUS WaitForHostObjects(const char* Api, PVOID Object, const std::vector<HANDLE>& Handles, bool WaitAll, PLARGE_INTEGER Timeout) {
    constexpr DWORD kReportMs = 30000;
    LARGE_INTEGER Start, End;
    QueryPerformanceCounter(&Start);
    DWORD Remaining = GuestTimeoutMs(UcPtr(Timeout)), Waited = 0, Result;
    for (;;) {
        DWORD Slice = std::min(Remaining, kReportMs);
        Result = WaitForMultipleObjects((DWORD)Handles.size(), Handles.data(), WaitAll, Slice);
        if (Remaining != INFINITE) Remaining -= Slice;
        if (Result != WAIT_TIMEOUT || Remaining == 0) break;
        Waited += Slice / 1000;
        Logger::Log("{YEL}\t%s: still waiting for %p after %us{RESET}\n", Api, Object, Waited);
    }
    QueryPerformanceCounter(&End);
    AddHandlerTime(Start.QuadPart - End.QuadPart);
    if (Result == WAIT_TIMEOUT) return STATUS_TIMEOUT;
    if (Result == WAIT_FAILED) return STATUS_INVALID_HANDLE;
    return WaitAll ? STATUS_SUCCESS : (NTSTATUS)(Result - WAIT_OBJECT_0);
}

// A satisfied wait resets synchronization events and timers.
static void ConsumeSignal(PVOID Object) {
    auto Header = (_DISPATCHER_HEADER*)UcPtr(Object);
    if (Header && (Header->Type == SynchronizationEventObject || Header->Type == SynchronizationTimerObject)) Header->SignalState = 0;
}

NTSTATUS h_KeWaitForSingleObject(PVOID Object, void* WaitReason, void* WaitMode, BOOLEAN Alertable, PLARGE_INTEGER Timeout) {
    auto Handle = HandleManager::GetHandle((uintptr_t)Object);
    if (!Handle) {
        Logger::Log("{YEL}\tKeWaitForSingleObject: %p is not a known object, returning success{RESET}\n", Object);
        return STATUS_SUCCESS;
    }
    NTSTATUS Status = WaitForHostObjects("KeWaitForSingleObject", Object, { (HANDLE)Handle }, true, Timeout);
    if (Status == STATUS_SUCCESS) ConsumeSignal(Object);
    return Status;
}

NTSTATUS h_KeWaitForMultipleObjects(ULONG Count, PVOID Object[], uint32_t WaitType, _KWAIT_REASON WaitReason, uint32_t WaitMode, BOOLEAN Alertable,
    PLARGE_INTEGER Timeout, _KWAIT_BLOCK* WaitBlockArray) {
    constexpr uint32_t kWaitAll = 0;
    auto HostObjects = UcPtr(Object);
    if (!HostObjects || Count == 0 || Count > 64) return STATUS_INVALID_PARAMETER;
    std::vector<HANDLE> Handles;
    for (ULONG I = 0; I < Count; I++) {
        auto Handle = HandleManager::GetHandle((uintptr_t)HostObjects[I]);
        if (Handle) {
            Handles.push_back((HANDLE)Handle);
        } else {
            Logger::Log("{YEL}\tKeWaitForMultipleObjects: %p is not a known object, treating it as signaled{RESET}\n", HostObjects[I]);
            if (WaitType != kWaitAll) return (NTSTATUS)I;
        }
    }
    if (Handles.empty()) return STATUS_SUCCESS;
    NTSTATUS Status = WaitForHostObjects("KeWaitForMultipleObjects", HostObjects[0], Handles, WaitType == kWaitAll, Timeout);
    if (Status >= 0 && Status < (NTSTATUS)Count) {
        for (ULONG I = 0; I < Count; I++)
            if (WaitType == kWaitAll || (NTSTATUS)I == Status) ConsumeSignal(HostObjects[I]);
    }
    return Status;
}
