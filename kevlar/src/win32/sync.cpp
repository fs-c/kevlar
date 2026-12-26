#include "win32/handles.h"

#include <algorithm>
#include <chrono>
#include <map>
#include <set>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>

// Guest-visible pseudo handles (thread ids, section and directory handles, ...) are small
// numbers, so host handles start well above them.
static constexpr uintptr_t kFirstHandle = 0x100000;

static std::mutex TableLock;
static auto& Table = *new std::unordered_map<uintptr_t, std::shared_ptr<HandleObject>>; // outlives detached threads
static uintptr_t NextHandle = kFirstHandle;

HandleObject::~HandleObject() {
    if (Fd >= 0) ::close(Fd);
}

HANDLE AddHandle(std::shared_ptr<HandleObject> Object) {
    std::lock_guard Guard(TableLock);
    uintptr_t Id = NextHandle;
    NextHandle += 4;
    Table[Id] = std::move(Object);
    return (HANDLE)Id;
}

std::shared_ptr<HandleObject> FindHandle(HANDLE H) {
    std::lock_guard Guard(TableLock);
    auto It = Table.find((uintptr_t)H);
    return It == Table.end() ? nullptr : It->second;
}

BOOL CloseHandle(HANDLE H) {
    std::shared_ptr<HandleObject> Object; // destroyed after the lock is released
    std::lock_guard Guard(TableLock);
    auto It = Table.find((uintptr_t)H);
    if (It == Table.end()) return FALSE;
    Object = std::move(It->second);
    Table.erase(It);
    return TRUE;
}

HANDLE DuplicateHandle(HANDLE H) {
    auto Object = FindHandle(H);
    return Object ? AddHandle(Object) : nullptr;
}

// ---- names ----

static std::mutex NameLock;
static auto& Names = *new std::map<std::wstring, std::weak_ptr<HandleObject>>;

HANDLE NameHandle(HANDLE H, const wchar_t* Name, bool* Existed) {
    auto New = FindHandle(H);
    std::lock_guard Guard(NameLock);
    auto Known = Names[Name].lock();
    *Existed = Known != nullptr;
    if (!Known) {
        Names[Name] = New;
        return H;
    }
    CloseHandle(H);
    return New && Known->Type == New->Type ? AddHandle(Known) : nullptr;
}

HANDLE FindNamedHandle(HANDLE Kind, const wchar_t* Name, bool* Existed) {
    auto Wanted = FindHandle(Kind);
    std::lock_guard Guard(NameLock);
    auto It = Names.find(Name);
    auto Known = It == Names.end() ? nullptr : It->second.lock();
    *Existed = Known != nullptr;
    return Known && Wanted && Known->Type == Wanted->Type ? AddHandle(Known) : nullptr;
}

// ---- creation ----

HANDLE CreateThread(SECURITY_ATTRIBUTES*, size_t, LPTHREAD_START_ROUTINE Fn, LPVOID Param, DWORD, DWORD* Tid) {
    auto Object = std::make_shared<HandleObject>(HandleType::Thread);
    HANDLE Handle = AddHandle(Object);
    if (Tid) *Tid = (DWORD)(uintptr_t)Handle;
    std::thread([Object, Fn, Param] {
        Fn(Param);
        {
            std::lock_guard Guard(Object->Lock);
            Object->Signaled = true;
        }
        Object->Changed.notify_all();
    }).detach();
    return Handle;
}

HANDLE CreateEventW(SECURITY_ATTRIBUTES*, BOOL Manual, BOOL Initial, const wchar_t*) {
    auto Object = std::make_shared<HandleObject>(HandleType::Event);
    Object->Manual = Manual;
    Object->Signaled = Initial;
    return AddHandle(Object);
}

// Whether the calling thread can stop waiting. The caller holds o.Lock.
static bool IsReady(const HandleObject& O) {
    switch (O.Type) {
    case HandleType::Semaphore: return O.Count > 0;
    case HandleType::Mutex: return O.Count == 0 || O.Owner == GetCurrentThreadId();
    default: return O.Signaled;
    }
}

// Applies the side effect of a satisfied wait. The caller holds o.Lock. True if the last owner of
// the mutex ended without releasing it.
static bool Consume(HandleObject& O) {
    if (O.Type == HandleType::Semaphore) {
        O.Count--;
    } else if (O.Type == HandleType::Mutex) {
        O.Owner = GetCurrentThreadId();
        O.Count++;
        return std::exchange(O.Abandoned, false);
    } else if (O.Type == HandleType::Event && !O.Manual) {
        O.Signaled = false;
    }
    return false;
}

HANDLE CreateMutexW(SECURITY_ATTRIBUTES*, BOOL Initial, const wchar_t*) {
    auto Object = std::make_shared<HandleObject>(HandleType::Mutex);
    if (Initial) Consume(*Object);
    return AddHandle(Object);
}

HANDLE CreateSemaphoreW(SECURITY_ATTRIBUTES*, LONG Initial, LONG Max, const wchar_t*) {
    auto Object = std::make_shared<HandleObject>(HandleType::Semaphore);
    Object->Count = Initial;
    Object->MaxCount = Max;
    return AddHandle(Object);
}

// ---- signaling ----

static BOOL SetSignaled(HANDLE H, HandleType Type, bool Value) {
    auto Object = FindHandle(H);
    if (!Object || Object->Type != Type) return FALSE;
    {
        std::lock_guard Guard(Object->Lock);
        Object->Signaled = Value;
    }
    if (Value) Object->Changed.notify_all();
    return TRUE;
}

BOOL SetEvent(HANDLE H) { return SetSignaled(H, HandleType::Event, true); }
BOOL ResetEvent(HANDLE H) { return SetSignaled(H, HandleType::Event, false); }

BOOL ReleaseMutex(HANDLE H) {
    auto Object = FindHandle(H);
    if (!Object || Object->Type != HandleType::Mutex) return FALSE;
    {
        std::lock_guard Guard(Object->Lock);
        if (!Object->Count || Object->Owner != GetCurrentThreadId()) return FALSE;
        if (--Object->Count) return TRUE;
    }
    Object->Changed.notify_all();
    return TRUE;
}

void AbandonMutexes() {
    std::vector<std::shared_ptr<HandleObject>> Mutexes;
    {
        std::lock_guard Guard(TableLock);
        for (auto& [Id, Object] : Table)
            if (Object->Type == HandleType::Mutex) Mutexes.push_back(Object);
    }
    for (auto& Object : Mutexes) {
        {
            std::lock_guard Guard(Object->Lock);
            if (!Object->Count || Object->Owner != GetCurrentThreadId()) continue;
            Object->Count = 0;
            Object->Abandoned = true;
        }
        Object->Changed.notify_all();
    }
}

BOOL ReleaseSemaphore(HANDLE H, LONG ReleaseCount, LONG* Previous) {
    auto Object = FindHandle(H);
    if (!Object || Object->Type != HandleType::Semaphore || ReleaseCount <= 0) return FALSE;
    {
        std::lock_guard Guard(Object->Lock);
        if (Object->MaxCount && Object->Count + ReleaseCount > Object->MaxCount) return FALSE;
        if (Previous) *Previous = (LONG)Object->Count;
        Object->Count += ReleaseCount;
    }
    Object->Changed.notify_all();
    return TRUE;
}

// ---- waiting ----

DWORD WaitForSingleObject(HANDLE H, DWORD Ms) {
    auto Object = FindHandle(H);
    if (!Object) return WAIT_FAILED;
    std::unique_lock Guard(Object->Lock);
    auto Ready = [&] { return IsReady(*Object); };
    if (Ms == INFINITE) Object->Changed.wait(Guard, Ready);
    else if (!Object->Changed.wait_for(Guard, std::chrono::milliseconds(Ms), Ready)) return WAIT_TIMEOUT;
    return Consume(*Object) ? WAIT_ABANDONED : WAIT_OBJECT_0;
}

void AwaitSignal(HANDLE H, DWORD Ms) {
    auto Object = FindHandle(H);
    if (!Object) return;
    std::unique_lock Guard(Object->Lock);
    Object->Changed.wait_for(Guard, std::chrono::milliseconds(Ms), [&] { return IsReady(*Object); });
}

DWORD WaitForMultipleObjects(DWORD Count, const HANDLE* Handles, BOOL All, DWORD Ms) {
    if (Count == 1) return WaitForSingleObject(Handles[0], Ms); // which does not poll
    std::vector<std::shared_ptr<HandleObject>> Objects;
    for (DWORD I = 0; I < Count; I++) {
        Objects.push_back(FindHandle(Handles[I]));
        if (!Objects.back()) return WAIT_FAILED;
    }
    if (Objects.empty()) return WAIT_FAILED;

    // Every lock once, also if an object is there twice, and in the same order for all threads.
    std::set<std::shared_ptr<HandleObject>> Distinct(Objects.begin(), Objects.end());

    auto Deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(Ms);
    for (;;) {
        if (All) {
            std::vector<std::unique_lock<std::mutex>> Guards;
            for (auto& Object : Distinct) Guards.emplace_back(Object->Lock);
            if (std::all_of(Distinct.begin(), Distinct.end(), [](auto& Object) { return IsReady(*Object); })) {
                bool Abandoned = false;
                for (auto& Object : Objects) Abandoned |= Consume(*Object);
                return Abandoned ? WAIT_ABANDONED : WAIT_OBJECT_0;
            }
        } else {
            for (DWORD I = 0; I < Count; I++) {
                std::lock_guard Guard(Objects[I]->Lock);
                if (IsReady(*Objects[I])) {
                    return (Consume(*Objects[I]) ? WAIT_ABANDONED : WAIT_OBJECT_0) + I;
                }
            }
        }
        if (Ms != INFINITE && std::chrono::steady_clock::now() >= Deadline) return WAIT_TIMEOUT;
        Sleep(1);
    }
}

DWORD GetCurrentThreadId() { return (DWORD)syscall(SYS_gettid); }
