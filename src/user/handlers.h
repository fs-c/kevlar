#pragma once
// Shared by the handlers of Win32 functions. They run on the guest thread's host thread, so
// blocking there blocks only that thread.
#include "nt/common.h"
#include "user/process.h"
#include "win32/text.h"

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>

namespace User {

// Objects the host's handle table does not know.
struct Object {
    enum class Kind { Process, Thread, Device, Pipe, Snapshot, Service, ServiceManager, Token, Search, Socket, Other } Type;
    uint64_t Pid = 0, Tid = 0;                  // process, thread
    ThreadContext* Thread = nullptr;            // if it is emulated
    uint32_t Access = 0;                        // what the drivers' callbacks left of it
    uint64_t Device = 0, File = 0;              // device: guest addresses
    std::string Name;                           // service
    std::vector<std::vector<uint8_t>> Messages; // pipe: what the client still has to send
    bool Connected = false;
    std::vector<uint64_t> Items; // snapshot
    size_t Next = 0;
};
HANDLE AddObject(Object Value);
std::shared_ptr<Object> FindObject(HANDLE Handle);
bool CloseObject(HANDLE Handle);

void SetLastError(uint32_t Error);
uint32_t GetLastError();
template <typename T> T Fail(uint32_t Error, T Result) {
    SetLastError(Error);
    return Result;
}
uint32_t ErrorOf(NTSTATUS Status);

std::wstring TextOf(const wchar_t* Guest);
std::wstring TextOf(const char* Guest);
std::wstring NtPathOf(std::wstring Path); // "\??\C:\..."
template <typename T> void Store(void* Guest, T Value) {
    if (Guest) memcpy(UcBuffer(Guest, sizeof(Value)), &Value, sizeof(Value));
}

// Copies a text with its terminator.
template <typename Char> void CopyText(Char* Guest, const std::basic_string<Char>& Text) {
    size_t Bytes = (Text.size() + 1) * sizeof(Char);
    memcpy(UcBuffer(Guest, Bytes), Text.c_str(), Bytes);
}

// Null if that is not possible, or the process ends.
ThreadContext* StartThread(uint64_t Routine, uint64_t First, uint64_t Second = 0, bool Suspended = false);
// Waits like WaitForSingleObject; ends early when the program does.
uint32_t WaitFor(uint32_t Count, const HANDLE* Handles, bool All, uint32_t Milliseconds);
void WaitForEnd();

void RegisterKernel32();
void RegisterFiles();
void RegisterServices();

}

template <typename F> void AddHandler(const char* Name, F Handler) { Provider::AddFuncImpl(Name, +Handler); }
