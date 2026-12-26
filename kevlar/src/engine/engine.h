#pragma once
// The emulator: engines (one per guest thread), mapped images and the calls into handlers.

#include "engine/kernel_image.h"
#include "exports/provider.h"
#include "win32/win32.h"

#include <Zydis/Zydis.h>
#include <unicorn/unicorn.h>

#include <map>
#include <unicorn/x86.h>

#include <array>
#include <atomic>
#include <compare>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

// Guest memory layout.
#define DRIVER_BASE_UC 0xFFFFF80100000000ULL // of the first driver; the others follow (env/drivers.h)
#define DRIVER_RANGE_SIZE 0x10000000ULL      // for each of them
#define DRIVERS_RANGE_SIZE (16 * DRIVER_RANGE_SIZE)
#define SENTINEL_BASE_UC 0xFFFF800000000000ULL
#define SENTINEL_RANGE_SIZE 0x100000ULL
#define POOL_BASE_UC 0xFFFFB00000000000ULL
#define STACK_BASE_UC 0xFFFFA70000000000ULL
#define STACK_SIZE_UC 0x200000ULL
#define KPCR_BASE_UC 0xFFFFF80200000000ULL
#define ETHREAD_BASE_UC 0xFFFFF80200020000ULL
#define EPROCESS_BASE_UC 0xFFFFF80200030000ULL
#define DRIVER_OBJ_BASE_UC 0xFFFFF80200040000ULL
#define OTHER_DRIVER_OBJ_BASE_UC 0xFFFFF80210000000ULL // 0x20000 for each driver after the first
#define KUSD_BASE_UC 0xFFFFF78000000000ULL
#define USER_KUSD_BASE_UC 0x7FFE0000ULL // where programs see it
#define HYPERVISOR_SHARED_PAGE_BASE_UC 0xFFFFF78000001000ULL
#define HYPERSPACE_BASE_UC 0xFFFFF70000000000ULL
#define HYPERSPACE_SIZE_UC 0x200000ULL
#define GDT_BASE_UC 0xFFFFF70000200000ULL
#define IDT_BASE_UC 0xFFFFF70000201000ULL
#define SYSMOD_BASE_UC 0xFFFFF80300000000ULL
#define SYSMOD_RANGE_SIZE 0x100000000ULL
#define USERMODE_MAPPING_BASE 0x0000000010000000ULL
#define USER_DLL_BASE_UC 0x00007FF800000000ULL // DLLs of the program (--program)
#define USER_DLL_RANGE_SIZE 0x100000000ULL
#define SENTINEL_RET_ADDR 0xDEADC0DE00000000ULL // return address of outermost guest functions

class PEFile;
namespace Drivers {
struct Driver;
}

// Address that runs a handler when the guest calls it.
struct StubEntry {
    std::string Name;
    PVOID HostFunc; // null: there is none, and calls are gaps
    Provider::Signature Info;
    std::string Module; // of a function without a handler
};

struct MemoryRegion {
    uint64_t UcBase;
    uint64_t Size;
    void* HostPtr;
    std::string Name;
    uint32_t Perms;
};

// The handlers that a guest thread is in.
struct HandlerState {
    // Guest code that a handler called.
    struct GuestCall {
        uint64_t Frame;   // where its return address is
        uint64_t Handler; // the address of the function that called it
        CONTEXT Caller;   // the registers at the start of that function
    };
    std::atomic<uint64_t> Address = 0;          // of the innermost function that the guest called, 0 if it runs code of its own
    std::atomic<const char*> Service = nullptr; // or the system service
    std::vector<GuestCall> CallList() {
        std::lock_guard Guard(Lock_);
        return Calls_;
    }
    void Enter(const GuestCall& Call) {
        std::lock_guard Guard(Lock_);
        Calls_.push_back(Call);
    }
    void Leave() {
        std::lock_guard Guard(Lock_);
        Calls_.pop_back();
    }

private:
    std::mutex Lock_; // other threads look at it, see StackWalk
    std::vector<GuestCall> Calls_;
};

namespace UnicornEmu {

// ---- options, set before Initialize() ----
extern bool DiagnosticHooksEnabled;
extern bool SehDispatchEnabled;
extern bool ModuleReadLoggingEnabled;
extern bool IntelCpuSpoofEnabled;
extern bool MsrFallbackEnabled;
extern std::string ModuleReadLogPath;

// ---- state ----
extern uc_engine* PrimaryEngine; // runs DriverEntry
extern ZydisDecoder Decoder;

extern std::shared_mutex RegionsLock;
extern std::vector<MemoryRegion> MappedRegions; // mapped into every engine that is created later

struct SysModInfo {
    uint64_t UcBase;
    uint64_t Size;
    std::string Name;
    PEFile* Pe;
};
extern std::vector<SysModInfo> MappedSysMods;
// The kernel's system services: routine RVAs in ntoskrnl by number, and the names ntdll.dll
// gives the numbers. Routines that ntoskrnl does not export are known by these names.
extern std::vector<uint64_t> KernelServiceRoutines;
extern std::map<uint32_t, std::string> SystemServiceNames;

// Addresses, unlike what FindKernelInternals returns; all 0 without a kernel image.
extern KernelInternals Internals;
extern uint64_t SystemCallAddress;                // KiSystemCall64
uint64_t ServiceAddress(const std::string& Name); // the routine of a system service in ntoskrnl, 0 if unknown
// The dispatch routine that driver objects have for all requests that the driver does not handle.
uint64_t InvalidDeviceRequest();
// The return address of the first call in a function of a system module; other addresses stay as they are.
uint64_t FirstReturnAddressIn(uint64_t Function);

// Engines can map memory for each other's threads; that is serialized.
extern std::mutex UcMapLock;
// For memory that an engine unmaps. Only for the thread that runs the engine, or if none does.
void ForgetCodePages(uc_engine* Uc, uint64_t Base, uint64_t Size);

// ---- setup ----
bool Initialize();
void Shutdown();           // call when no guest thread runs any more
uc_engine* CreateEngine(); // with all regions mapped and all hooks installed

uint64_t MapRegionPtr(uc_engine* Uc, uint64_t UcAddr, uint64_t Size, uint32_t Perms, void* HostPtr, const char* Name);
bool MapDriverImage(PEFile* Driver, uint64_t Base, const std::string& Name);
uint64_t MapSystemModule(PEFile* Module, const char* Name);
// Changes a copy of an image as if it had been linked for NewBase.
void RelocateImage(uint8_t* Image, uint64_t Size, uint64_t NewBase);
// An image without exports or code in place of a system module that the run lacks. It is a gap once a driver imports from it,
// or guest code touches it.
uint64_t AddStandIn(const std::string& Name, uint32_t ClaimedImageSize);
void ReportStandInAt(uint64_t Address, uint64_t Rip); // if there is one
bool MapKernelStructs();
bool MapKuserSharedData();

// Points the driver's imports to handlers, data exports and the exports of other drivers.
void BuildSentinelIat(const Drivers::Driver& Driver);
// Writes the values of data exports to the system modules.
void PatchSystemModuleExports();
// Connects the functions that system modules export with their handlers.
void BuildSysModFuncCache(); // after the system modules and SystemServiceNames are set
// Where drivers find a function of a system module: at its export, if the module is mapped and has it, else at a sentinel.
// HostFunc is null for a function without a handler.
uint64_t AddressOf(const std::string& Module, const std::string& FuncName, PVOID HostFunc);
uint64_t AllocateSentinel(const char* FuncName, PVOID HostFunc);
uint64_t AllocateSentinel(const char* FuncName, const Provider::Function& Function); // for one that has another name there
uint64_t AllocateSentinelWithoutHandler(const std::string& Module, const std::string& FuncName);
extern int MaxCallEvents;                   // per function, caller and result in events.jsonl; 0: no limit
std::string GetSentinelName(uint64_t Addr); // "" if there is no sentinel at that address

// Logs what the driver reads. Requires the diagnostic hooks or the module read log.
void InstallWatchpoints(uc_engine* Uc);

// ---- running guest code ----

// Runs DriverEntry with the primary engine. False if it did not return.
bool RunDriverEntry(const Drivers::Driver& Driver, NTSTATUS& OutStatus);
// Runs until the function at Rip returns to SENTINEL_RET_ADDR. False if it did not get there.
bool RunUntilReturn(uc_engine* Uc, uint64_t Rip);
// Calls a guest function from a handler, on the calling guest thread.
uint64_t CallGuest(uint64_t Function, const std::array<uint64_t, 4>& Args);
HandlerState& CurrentState(); // of the calling guest thread
// Where such a call has its return address, for the RSP that it starts with.
uint64_t GuestCallFrame(uint64_t Rsp);
// The calling guest thread continues with these registers once the current handler returned, if need be in a frame of guest
// code that called handlers which called the guest code that runs now.
void ContinueWith(const CONTEXT& Context);
// Whether the calling thread stops or continues elsewhere: a handler that called guest code has to return then.
bool IsLeaving();
bool IsUndefined(uc_engine* Uc, uint64_t Rip); // whether real processors do not know the instruction either
// Raises an exception in the caller of the current handler.
void RaiseFromHandler(uint32_t Code);
// Ends the calling guest thread once the current handler returned.
void StopCurrentThread();

// ---- helpers ----

inline bool IsDriverAddress(uint64_t Addr) { return Addr - DRIVER_BASE_UC < DRIVERS_RANGE_SIZE; }
std::string DisassembleAt(uc_engine* Uc, uint64_t Addr);
// "drv+0x1234" in the first driver, "other.sys+0x1234", "ntoskrnl.exe+0x1234" or the plain address.
std::string DescribeAddress(uint64_t Addr);
// An address together with the process whose memory it is in, to describe it after the run. Pid is 0 for kernel memory.
struct Location {
    uint64_t Address = 0, Pid = 0;
    auto operator<=>(const Location&) const = default;
};
Location LocationOf(uint64_t Addr); // for the process that the calling thread sees
// Their descriptions, most frequent first. Processes that run the same code count as one.
std::vector<std::pair<std::string, uint64_t>> DescribeByCount(const std::map<Location, uint64_t>& Counts);
// For data: also names allocations and kernel structures ("ETHREAD+0x90", "KUSER_SHARED_DATA+0x8").
std::string DescribeData(uint64_t Addr);
// The export of a system module at or just below Addr ("ntoskrnl.exe!PsProcessType+0x8"); "" if none.
std::string ExportNear(uint64_t Addr, uint64_t MaxDistance = 0x100);
// Registers, code addresses on the stack and, with diagnostic hooks, the last instructions.
void LogCpuState(uc_engine* Uc);
// Name of the handler that the calling host thread runs, or null.
const char* CurrentHandler();
// The guest address the current handler was called from, or 0.
uint64_t CurrentCaller();

}
