#pragma once
// Sends requests to the dispatch routines of drivers, as the I/O manager does for user mode, and
// owns the IRPs and file objects they get.

#include "env/drivers.h"
#include "win32/win32.h"

#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace IoManager {

enum Major : uint8_t { kCreate = 0x00, kClose = 0x02, kRead = 0x03, kWrite = 0x04, kDeviceControl = 0x0E, kCleanup = 0x12 };

// A buffer of a request: user-mode memory of the calling thread's process or, for requests that
// no program sends, host memory.
struct Buffer {
    uint64_t Guest = 0;
    void* Host = nullptr;
    uint32_t Size = 0;
};

struct Request {
    uint64_t Device = 0, File = 0; // guest addresses
    uint8_t Major = kCreate;
    uint32_t Code = 0; // of a device control request
    int64_t Offset = 0;
    Buffer In, Out;
    uint64_t Tag = 0;      // for Cancel
    int LimitSeconds = 0;  // how long to wait for the driver; 0: until the calling process ends
    bool ByKernel = false; // a driver sends it, with buffers that may be in kernel memory
};

struct Result {
    NTSTATUS Status = 0;
    uint64_t Information = 0;
    bool TimedOut = false;
};

// Runs the driver's dispatch routine in the context of the calling thread, and waits until the
// request is completed. If Later is given and the driver leaves the request pending, returns
// STATUS_PENDING at once, and Later is called in the context of the process on completion.
Result Send(const Request& Request, std::function<void(const Result&)> Later = nullptr);

// A driver completed the request: the output goes back to who sent it.
void Complete(uint64_t Address);

// Cancels requests that drivers have, as when their thread ends: calls the cancel routines, which
// complete them. 0 means any. False if there are none.
struct Selection {
    uint64_t File = 0, Pid = 0, Tid = 0;
    uint64_t Tag = 0; // what Request::Tag was
};
bool Cancel(const Selection& Which);
void Forget(uint64_t Pid); // the process is gone: requests that drivers still have go nowhere

uint64_t AllocateFileObject(uint64_t Device, const std::wstring& Name = L"");

// A driver's dispatch routines by major function ("create", "device_control", ...).
std::vector<std::pair<const char*, uint64_t>> DispatchRoutines(const Drivers::Driver& Driver);
// The same as JSON, and logs them.
std::string DispatchRoutinesJson(const Drivers::Driver& Driver);

}
