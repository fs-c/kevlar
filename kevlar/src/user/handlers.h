#pragma once
// Shared by the handlers of Win32 functions. They run on the guest thread's host thread, so
// blocking there blocks only that thread.
#include "kernel/handlers.h"
#include "kernel/mm/shared_section.h"
#include "user/pipes.h"
#include "user/process.h"
#include "user/security.h"
#include "win32/text.h"

#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>

namespace User {

// Objects the host's handle table does not know.
struct Object {
    enum class Kind { Process, Thread, Device, SystemDevice, Pipe, Snapshot, Service, ServiceManager, Token, Search, Socket, Section, Other } Type;
    uint64_t Pid = 0, Tid = 0;       // process, thread
    ThreadContext* Thread = nullptr; // if it is emulated
    Process* Target = nullptr;       // process: if it runs a program
    uint64_t Device = 0, File = 0;   // device: guest addresses
    bool Overlapped = false;         // device: requests with an OVERLAPPED do not wait
    std::string Name;                // service, system device
    std::shared_ptr<Pipes::End> Pipe;
    std::shared_ptr<SharedSections::Section> Section;
    std::shared_ptr<Security::Token> Token;
    std::vector<uint64_t> Items; // snapshot
    size_t Next = 0;
    int Handles = 0; // to it
};
// Handles are for the current process, and for those that inherit them. Handles of the host's
// table (events, files, ...) serve programs too, once Own says whose they are.
constexpr uint32_t kAllAccess = 0x1FFFFF;
HANDLE AddObject(Object Value, bool Inherit = false, uint32_t Access = kAllAccess);
HANDLE AddKernelObject(Object Value); // for drivers, which can use it in any process
HANDLE Own(HANDLE Host, bool Inherit = false);
bool IsOwn(HANDLE Handle);                         // false if it is one of other processes
std::shared_ptr<Object> FindObject(HANDLE Handle); // null if it is not one for the current process
// The access that the current process has through a handle, of which drivers can take away some.
// Nothing if it does not have the handle. Others that inherited it have access of their own.
std::optional<uint32_t> AccessOf(HANDLE Handle);
void SetAccess(HANDLE Handle, uint32_t Access);
std::vector<HANDLE> HandlesOf(uint64_t Pid);
bool CloseObject(HANDLE Handle); // of either sort; false if the process does not have it
void CloseHandles(uint64_t Pid); // of a process that ends
void InheritHandles(uint64_t From, uint64_t To);
bool SetInherit(HANDLE Handle, bool Inherit);
bool GetInherit(HANDLE Handle);
// A handle to the same object for a process, with the same access unless one is given. Null if the
// current process does not have the handle. Drivers see it if it is one to a process or a thread.
HANDLE Duplicate(HANDLE Handle, uint64_t Pid, std::optional<uint32_t> Access, bool Inherit);
// Shows the drivers' callbacks a new handle of the current process to an EPROCESS or ETHREAD, or one
// that is duplicated from a process to another. What they leave of the access.
uint32_t AskDrivers(uint64_t Object, bool Thread, uint32_t Access, uint64_t FromPid = 0, uint64_t ToPid = 0);
bool Inherits(const void* SecurityAttributes); // of the guest; can be null

// Events, mutexes and semaphores that processes and drivers find by name. Takes New, unless there
// is one with the name; the last error says which. Null if it is of another kind.
HANDLE CreateNamed(const std::wstring& Path, const void* SecurityAttributes, HANDLE New);
std::wstring ObjectName(const std::wstring& Path); // what is left of "Global\X", "\BaseNamedObjects\X": X
// Opens one of the same kind as Kind, which is closed.
HANDLE OpenNamed(const std::wstring& Path, HANDLE Kind, bool Inherit);

// The id of the program's process that a process handle names. 0, with the last error set, if it
// names none, does not give this access, or names a process that runs no program.
uint64_t ProcessOf(HANDLE Handle, uint32_t Access);
// The emulated thread that a handle names; null if it names none.
ThreadContext* ThreadOf(HANDLE Handle);

// Text that the current process writes to the console.
void Print(const std::string& Text);

void SetLastError(uint32_t Error);
uint32_t GetLastError();
template <typename T> T Fail(uint32_t Error, T Result) {
    SetLastError(Error);
    return Result;
}
uint32_t ErrorOf(NTSTATUS Status);

std::wstring TextOf(const wchar_t* Guest);
std::wstring TextOf(const char* Guest);     // in code page 1252, as for all functions that end in A
std::string AnsiOf(std::wstring_view Text); // the other way around
std::wstring NtPathOf(std::wstring Path);   // "\??\C:\..."
std::wstring CurrentDirectory();            // without a backslash at the end, except of a drive's root
void SetCurrentDirectory(const std::wstring& Path);
// The host's file of a program: from the guest's files, or the DLL directory for System32. Empty
// if there is none.
std::string ProgramFile(const std::wstring& Path);
template <typename T> void Store(void* Guest, T Value) {
    if (Guest) memcpy(UcOutput(Guest, sizeof(Value)), &Value, sizeof(Value));
}

// Copies a text with its terminator.
template <typename Char> void CopyText(Char* Guest, const std::basic_string<Char>& Text) {
    size_t Bytes = (Text.size() + 1) * sizeof(Char);
    memcpy(UcBuffer(Guest, Bytes), Text.c_str(), Bytes);
}

// Of the current process. Null if that is not possible, or the process ends.
ThreadContext* StartThread(uint64_t Routine, uint64_t First, uint64_t Second = 0, bool Suspended = false);
// Waits like WaitForSingleObject; ends early when the program does.
uint32_t WaitFor(uint32_t Count, const HANDLE* Handles, bool All, uint32_t Milliseconds);
// The same for waits that end when an APC arrives: it runs, and the result is kUserApc. Count can be 0.
constexpr uint32_t kUserApc = 0xC0;
uint32_t WaitAlertably(uint32_t Count, const HANDLE* Handles, bool All, uint32_t Milliseconds);
// Before runs on the thread first and can change what is called: nothing if the routine is 0 then.
using BeforeApc = std::function<void(uint64_t& Routine, std::array<uint64_t, 4>& Arguments)>;
bool QueueApc(ThreadContext& Thread, uint64_t Routine, const std::array<uint64_t, 4>& Arguments, BeforeApc Before = {});
bool RunApcs(); // of the current thread; false if there were none
void ForgetApcs(uint64_t Tid);
void WaitForEnd();
// The path of a module, of the program for 0. Returns its length; 0, with the last error set, if there is none.
uint32_t ModuleFileName(uint64_t Base, std::wstring& Path);

// The path of the program that a command line names; empty if there is none.
std::wstring ProgramOf(const std::wstring& CommandLine);
void ServiceEnded(const Process& P); // a process ends, which can have been a service

void RegisterKernel32();
void RegisterNtdll();
void RegisterProcesses();
void RegisterModules();
void RegisterLoaderCalls();
void RegisterThreadPool();
void RegisterResources();
void RegisterConsole();
void RegisterExceptions();
void RegisterApcs();
void RegisterSections();
void RegisterFiles();
void RegisterAdvapi();
void RegisterServices();

}

struct Overlapped { // OVERLAPPED
    uint64_t Status, Transferred, Offset;
    HANDLE Event;
};

namespace User {
// Also on the thread of a driver or another program, for which a bad address of the one that
// waits must not be an error. Does nothing without a request.
void CompleteRequest(Overlapped* Guest, uint64_t Status, uint64_t Transferred);
}

template <typename F> void AddHandler(const char* Name, F Handler) { Provider::AddFuncImpl(Name, +Handler); }
// For runs without the DLL that has the function: with it, its own code runs.
template <typename F> void AddStandIn(const char* Name, F Handler) {
    User::StandIns().insert(Name);
    Provider::AddFuncImpl(Name, +Handler);
}
