#pragma once
// Handle table shared by sync.cpp and file.cpp.
#include "win32/win32.h"

#include <condition_variable>
#include <memory>
#include <mutex>

enum class HandleType { Thread, Event, Mutex, Semaphore, File };

struct HandleObject {
    explicit HandleObject(HandleType ObjectType) : Type(ObjectType) {}
    ~HandleObject();
    HandleObject(const HandleObject&) = delete;
    HandleObject& operator=(const HandleObject&) = delete;

    const HandleType Type;
    std::mutex Lock;
    std::condition_variable Changed;
    bool Manual = false;    // event: stays signaled after a wait
    bool Signaled = false;  // thread, event, file
    int64_t Count = 0;      // semaphore, or how often the owner holds the mutex
    DWORD Owner = 0;        // mutex: thread id
    bool Abandoned = false; // mutex: its owner ended
    int64_t MaxCount = 0;   // semaphore
    int Fd = -1;            // file
    bool Directory = false; // file
};

HANDLE AddHandle(std::shared_ptr<HandleObject> Object);
std::shared_ptr<HandleObject> FindHandle(HANDLE H);
// Returns once a wait for the object would succeed, but leaves the signal there; at the latest after Ms.
void AwaitSignal(HANDLE H, DWORD Ms);
