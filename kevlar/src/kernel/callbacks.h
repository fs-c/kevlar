#pragma once
// The callbacks a driver registers with the kernel, and calling them as Windows would: when a
// process or thread starts or ends, an image loads or a handle is opened. Nothing in a plain run
// causes these events; a scenario (app/scenario.h) does.
//
// Each callback runs on a guest thread of its own that belongs to the process Windows would
// run it in, and the caller waits until it returns.
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace Callbacks {

enum class Kind {
    ProcessNotify,   // PsSetCreateProcessNotifyRoutine: (ParentId, ProcessId, Create)
    ProcessNotifyEx, // ...Ex and Ex2: (Process, ProcessId, CreateInfo)
    ThreadNotify,    // PsSetCreateThreadNotifyRoutine(Ex): (ProcessId, ThreadId, Create)
    ImageNotify,     // PsSetLoadImageNotifyRoutine(Ex): (FullImageName, ProcessId, ImageInfo)
    Object,          // ObRegisterCallbacks: one per operation registration
    Registry,        // CmRegisterCallback(Ex)
    Filter,          // FltRegisterFilter
    BugCheck,        // KeRegisterBugCheck(Reason)Callback
    Shutdown,        // IoRegisterShutdownNotification
    Other,
};
const char* KindName(Kind Kind);

struct Registration {
    Kind Type = Kind::Other;
    uint64_t Routine = 0; // the pre-operation callback for Object
    uint64_t Context = 0; // passed to the routine where the kind has one
    std::string Via;      // the registering function
    uint64_t Caller = 0;  // where it was called from
    // Object callbacks
    uint64_t ObjectType = 0; // the OBJECT_TYPE, e.g. the value of PsProcessType
    uint32_t Operations = 0; // OB_OPERATION_HANDLE_CREATE 1, _DUPLICATE 2
    uint64_t PostRoutine = 0;
    uint32_t Flags = 0;  // of a thread callback: see kOnNewThread
    uint64_t Handle = 0; // what the driver unregisters with, if not Routine
    uint64_t Entry = 0;  // in the kernel's own list, see CallbackLists
    uint64_t Calls = 0;
};

// As in the kernel's list. PsCreateThreadNotifyNonSystem: only for threads of programs, and on the thread that starts.
constexpr uint32_t kOnNewThread = 1, kAllSubsystems = 2;

void Register(Registration Registration);
// Removes the registrations of a kind with this routine or handle; false if there was none.
bool Unregister(Kind Type, uint64_t RoutineOrHandle);
std::vector<Registration> List();

// The events. Each returns how many callbacks ran.
struct ProcessStart {
    uint64_t Pid = 0, Tid = 0, ParentPid = 0;
    std::wstring ImagePath, CommandLine; // NT path
    uint64_t CreatingPid = 4, CreatingTid = 8;
    int32_t CreationStatus = 0; // after the callbacks: an error if one of them denied the start
};
int ProcessStarted(ProcessStart& Start);
int ProcessEnded(uint64_t Pid, uint64_t Eprocess, uint64_t ParentPid);
// A thread's start is announced in the process that creates it, which is the thread's own if
// CreatorPid is 0.
int ThreadStarted(uint64_t Pid, uint64_t Tid, bool Create, uint64_t CreatorPid = 0);
// The same for a thread that a driver created, on the calling guest thread: its creator, or itself at its end.
int SystemThreadStarted(uint64_t Tid, uint64_t Ethread, bool Create);
int ImageLoaded(uint64_t Pid, const std::wstring& Path, uint64_t Base, uint64_t Size, bool KernelImage);

// A handle to a process (or thread) is opened or duplicated; the object callbacks may take away access
// rights. They run in the process of the caller's UnicornThread::AsProcess scope, the opener.
struct HandleOpen {
    uint64_t TargetObject = 0; // EPROCESS or ETHREAD
    bool Thread = false;
    uint32_t DesiredAccess = 0x1FFFFF;
    bool KernelHandle = false;
    bool ByDriver = false;           // the callbacks run on the calling guest thread, which can hold locks that they take
    uint64_t FromPid = 0, ToPid = 0; // of a duplicate: the processes that have the old handle and get the new one
    uint32_t GrantedAccess = 0;      // the result
};
int HandleOpened(HandleOpen& Open);

// Calls a routine of a registration, counted and logged like the callbacks above: as the
// thread whose ETHREAD is given (a thread of a process in the process table), or on a new
// system thread in the process of the caller's UnicornThread::AsProcess scope if it is 0.
// Nothing if the routine did not return.
std::optional<uint64_t> Invoke(
    const Registration& R, uint64_t Routine, uint64_t Ethread, const std::vector<uint64_t>& Args, const std::string& Event);

// summary.json: what was registered and how often it was called.
std::string Json();
// Reports callbacks that were never called as gaps.
void ReportUncalled();

}
