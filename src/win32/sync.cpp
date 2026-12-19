#include "win32/handles.h"

#include <chrono>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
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

HANDLE AddHandle(std::shared_ptr<HandleObject> object) {
    std::lock_guard Guard(TableLock);
    uintptr_t id = NextHandle;
    NextHandle += 4;
    Table[id] = std::move(object);
    return (HANDLE)id;
}

std::shared_ptr<HandleObject> FindHandle(HANDLE h) {
    std::lock_guard Guard(TableLock);
    auto it = Table.find((uintptr_t)h);
    return it == Table.end() ? nullptr : it->second;
}

BOOL CloseHandle(HANDLE h) {
    std::shared_ptr<HandleObject> object; // destroyed after the lock is released
    std::lock_guard Guard(TableLock);
    auto it = Table.find((uintptr_t)h);
    if (it == Table.end()) return FALSE;
    object = std::move(it->second);
    Table.erase(it);
    return TRUE;
}

// ---- creation ----

HANDLE CreateThread(SECURITY_ATTRIBUTES*, size_t, LPTHREAD_START_ROUTINE fn, LPVOID param, DWORD, DWORD* tid) {
    auto object = std::make_shared<HandleObject>(HandleType::Thread);
    HANDLE handle = AddHandle(object);
    if (tid) *tid = (DWORD)(uintptr_t)handle;
    std::thread([object, fn, param] {
        fn(param);
        {
            std::lock_guard Guard(object->Lock);
            object->Signaled = true;
        }
        object->Changed.notify_all();
    }).detach();
    return handle;
}

HANDLE CreateEventW(SECURITY_ATTRIBUTES*, BOOL manual, BOOL initial, const wchar_t*) {
    auto object = std::make_shared<HandleObject>(HandleType::Event);
    object->Manual = manual;
    object->Signaled = initial;
    return AddHandle(object);
}

// Whether the calling thread can stop waiting. The caller holds o.Lock.
static bool IsReady(const HandleObject& o) {
    switch (o.Type) {
    case HandleType::Semaphore: return o.Count > 0;
    case HandleType::Mutex: return o.Count == 0 || o.Owner == GetCurrentThreadId();
    default: return o.Signaled;
    }
}

// Applies the side effect of a satisfied wait. The caller holds o.Lock.
static void Consume(HandleObject& o) {
    if (o.Type == HandleType::Semaphore) {
        o.Count--;
    } else if (o.Type == HandleType::Mutex) {
        o.Owner = GetCurrentThreadId();
        o.Count++;
    } else if (o.Type == HandleType::Event && !o.Manual) {
        o.Signaled = false;
    }
}

HANDLE CreateMutexW(SECURITY_ATTRIBUTES*, BOOL initial, const wchar_t*) {
    auto object = std::make_shared<HandleObject>(HandleType::Mutex);
    if (initial) Consume(*object);
    return AddHandle(object);
}

HANDLE CreateSemaphoreW(SECURITY_ATTRIBUTES*, LONG initial, LONG max, const wchar_t*) {
    auto object = std::make_shared<HandleObject>(HandleType::Semaphore);
    object->Count = initial;
    object->MaxCount = max;
    return AddHandle(object);
}

// ---- signaling ----

static BOOL SetSignaled(HANDLE h, HandleType type, bool value) {
    auto object = FindHandle(h);
    if (!object || object->Type != type) return FALSE;
    {
        std::lock_guard Guard(object->Lock);
        object->Signaled = value;
    }
    if (value) object->Changed.notify_all();
    return TRUE;
}

BOOL SetEvent(HANDLE h) { return SetSignaled(h, HandleType::Event, true); }
BOOL ResetEvent(HANDLE h) { return SetSignaled(h, HandleType::Event, false); }

BOOL ReleaseMutex(HANDLE h) {
    auto object = FindHandle(h);
    if (!object || object->Type != HandleType::Mutex) return FALSE;
    {
        std::lock_guard Guard(object->Lock);
        if (!object->Count || object->Owner != GetCurrentThreadId()) return FALSE;
        if (--object->Count) return TRUE;
    }
    object->Changed.notify_all();
    return TRUE;
}

BOOL ReleaseSemaphore(HANDLE h, LONG release_count, LONG* previous) {
    auto object = FindHandle(h);
    if (!object || object->Type != HandleType::Semaphore || release_count <= 0) return FALSE;
    {
        std::lock_guard Guard(object->Lock);
        if (object->MaxCount && object->Count + release_count > object->MaxCount) return FALSE;
        if (previous) *previous = (LONG)object->Count;
        object->Count += release_count;
    }
    object->Changed.notify_all();
    return TRUE;
}

// ---- waiting ----

DWORD WaitForSingleObject(HANDLE h, DWORD ms) {
    auto object = FindHandle(h);
    if (!object) return WAIT_FAILED;
    std::unique_lock Guard(object->Lock);
    auto ready = [&] { return IsReady(*object); };
    if (ms == INFINITE) object->Changed.wait(Guard, ready);
    else if (!object->Changed.wait_for(Guard, std::chrono::milliseconds(ms), ready)) return WAIT_TIMEOUT;
    Consume(*object);
    return WAIT_OBJECT_0;
}

DWORD WaitForMultipleObjects(DWORD count, const HANDLE* handles, BOOL all, DWORD ms) {
    std::vector<std::shared_ptr<HandleObject>> objects;
    for (DWORD i = 0; i < count; i++) {
        objects.push_back(FindHandle(handles[i]));
        if (!objects.back()) return WAIT_FAILED;
    }
    if (objects.empty()) return WAIT_FAILED;

    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    for (;;) {
        if (all) {
            // Take every lock without deadlocking, then test and consume atomically.
            std::vector<std::unique_lock<std::mutex>> guards;
            bool ready = true;
            for (auto& object : objects) {
                std::unique_lock guard(object->Lock, std::try_to_lock);
                if (!guard || !IsReady(*object)) {
                    ready = false;
                    break;
                }
                guards.push_back(std::move(guard));
            }
            if (ready) {
                for (auto& object : objects) Consume(*object);
                return WAIT_OBJECT_0;
            }
        } else {
            for (DWORD i = 0; i < count; i++) {
                std::lock_guard Guard(objects[i]->Lock);
                if (IsReady(*objects[i])) {
                    Consume(*objects[i]);
                    return WAIT_OBJECT_0 + i;
                }
            }
        }
        if (ms != INFINITE && std::chrono::steady_clock::now() >= deadline) return WAIT_TIMEOUT;
        Sleep(1);
    }
}

DWORD GetCurrentThreadId() { return (DWORD)syscall(SYS_gettid); }
