#pragma once
// The callbacks a driver registers with the kernel, and calling them as Windows would: when a
// process or thread starts or ends, an image loads or a handle is opened. Nothing in a plain run
// causes these events; a scenario (app/scenario.h) does.
//
// Each callback runs on a guest thread of its own that belongs to the process Windows would
// run it in, and the caller waits until it returns.
#include <cstdint>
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
const char* KindName(Kind kind);

struct Registration {
    Kind Type = Kind::Other;
    uint64_t Routine = 0;  // the pre-operation callback for Object
    uint64_t Context = 0;  // passed to the routine where the kind has one
    std::string Via;       // the registering function
    uint64_t Caller = 0;   // where it was called from
    // Object callbacks
    uint64_t ObjectType = 0; // the OBJECT_TYPE, e.g. the value of PsProcessType
    uint32_t Operations = 0; // OB_OPERATION_HANDLE_CREATE 1, _DUPLICATE 2
    uint64_t PostRoutine = 0;
    uint64_t Handle = 0;     // what the driver unregisters with, if not Routine
    uint64_t Calls = 0;
};

void Register(Registration registration);
// Removes the registrations of a kind with this routine or handle; false if there was none.
bool Unregister(Kind type, uint64_t routineOrHandle);
std::vector<Registration> List();

// The events. Each returns how many callbacks ran.
struct ProcessStart {
    uint64_t Pid = 0, Tid = 0, ParentPid = 0;
    std::wstring ImagePath, CommandLine; // NT path
    uint64_t CreatingPid = 4, CreatingTid = 8;
    int32_t CreationStatus = 0; // after the callbacks: an error if one of them denied the start
};
int ProcessStarted(ProcessStart& start);
int ProcessEnded(uint64_t pid, uint64_t eprocess, uint64_t parentPid);
int ThreadStarted(uint64_t pid, uint64_t tid, bool create);
int ImageLoaded(uint64_t pid, const std::wstring& path, uint64_t base, uint64_t size, bool kernelImage);

// A handle to a process (or thread) is opened; the object callbacks may take away access
// rights. They run in the process of the caller's UnicornThread::AsProcess scope, the opener.
struct HandleOpen {
    uint64_t TargetObject = 0; // EPROCESS or ETHREAD
    bool Thread = false;
    uint32_t DesiredAccess = 0x1FFFFF;
    bool KernelHandle = false;
    uint32_t GrantedAccess = 0; // the result
};
int HandleOpened(HandleOpen& open);

// summary.json: what was registered and how often it was called.
std::string Json();
// Reports callbacks that were never called as gaps.
void ReportUncalled();

}
