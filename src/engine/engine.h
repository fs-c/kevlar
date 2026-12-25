#pragma once
// The emulator: engines (one per guest thread), mapped images and the calls into handlers.

#include "exports/provider.h"
#include "win32/win32.h"

#include <Zydis/Zydis.h>
#include <unicorn/unicorn.h>

#include <map>
#include <unicorn/x86.h>

#include <array>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

// Guest memory layout.
#define DRIVER_BASE_UC 0xFFFFF80100000000ULL
#define DRIVER_RANGE_SIZE 0x10000000ULL
#define SENTINEL_BASE_UC 0xFFFF800000000000ULL
#define SENTINEL_RANGE_SIZE 0x100000ULL
#define POOL_BASE_UC 0xFFFFB00000000000ULL
#define STACK_BASE_UC 0xFFFFA70000000000ULL
#define STACK_SIZE_UC 0x200000ULL
#define KPCR_BASE_UC 0xFFFFF80200000000ULL
#define ETHREAD_BASE_UC 0xFFFFF80200020000ULL
#define EPROCESS_BASE_UC 0xFFFFF80200030000ULL
#define DRIVER_OBJ_BASE_UC 0xFFFFF80200040000ULL
#define REGISTRY_PATH_BASE_UC 0xFFFFF80200050000ULL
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

// Address that runs a handler when the guest calls it.
struct StubEntry {
    std::string Name;
    PVOID HostFunc;
    Provider::Signature Info;
};

struct MemoryRegion {
    uint64_t UcBase;
    uint64_t Size;
    void* HostPtr;
    std::string Name;
    uint32_t Perms;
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

// Engines can map memory for each other's threads; that is serialized.
extern std::mutex UcMapLock;
// For memory that an engine unmaps. Only for the thread that runs the engine, or if none does.
void ForgetCodePages(uc_engine* Uc, uint64_t Base, uint64_t Size);

// ---- setup ----
bool Initialize();
void Shutdown();           // call when no guest thread runs any more
uc_engine* CreateEngine(); // with all regions mapped and all hooks installed

uint64_t MapRegionPtr(uc_engine* Uc, uint64_t UcAddr, uint64_t Size, uint32_t Perms, void* HostPtr, const char* Name);
uint64_t MapDriverImage(PEFile* Driver, uint64_t DesiredBase);
uint64_t MapSystemModule(PEFile* Module, const char* Name);
// Changes a copy of an image as if it had been linked for NewBase.
void RelocateImage(uint8_t* Image, uint64_t Size, uint64_t NewBase);
uint64_t MapStubModule(const char* Name, uint32_t ClaimedImageSize);
bool MapKernelStructs();
bool MapKuserSharedData();

// Points the driver's imports to handlers and data exports.
void BuildSentinelIat(PEFile* Module);
// Writes the values of data exports to the system modules.
void PatchSystemModuleExports();
// Connects the functions that system modules export with their handlers.
void BuildSysModFuncCache(); // after the system modules and SystemServiceNames are set
uint64_t AllocateSentinel(const char* FuncName, PVOID HostFunc);
extern int MaxCallEvents;                   // per function, caller and result in events.jsonl; 0: no limit
std::string GetSentinelName(uint64_t Addr); // "" if there is no sentinel at that address

// Logs what the driver reads. Requires the diagnostic hooks or the module read log.
void InstallWatchpoints(uc_engine* Uc);

// ---- running guest code ----

// Runs DriverEntry. False if it did not return.
bool RunDriverEntry(uint64_t EntryPoint, NTSTATUS& OutStatus);
// Runs until the function at Rip returns to SENTINEL_RET_ADDR. False if it did not get there.
bool RunUntilReturn(uc_engine* Uc, uint64_t Rip);
// Calls a guest function from a handler, on the calling guest thread.
uint64_t CallGuest(uint64_t Function, const std::array<uint64_t, 4>& Args);
// Raises an exception in the caller of the current handler.
void RaiseFromHandler(uint32_t Code);
// Ends the calling guest thread once the current handler returned.
void StopCurrentThread();

// ---- helpers ----

inline bool IsDriverAddress(uint64_t Addr) { return Addr - DRIVER_BASE_UC < DRIVER_RANGE_SIZE; }
std::string DisassembleAt(uc_engine* Uc, uint64_t Addr);
// "drv+0x1234", "ntoskrnl.exe+0x1234" or the plain address.
std::string DescribeAddress(uint64_t Addr);
// For data: also names allocations and kernel structures ("ETHREAD+0x90", "KUSER_SHARED_DATA+0x8").
std::string DescribeData(uint64_t Addr);
// The export of a system module at or just below Addr ("ntoskrnl.exe!PsProcessType+0x8"); "" if none.
std::string ExportNear(uint64_t Addr, uint64_t MaxDistance = 0x100);
// The section of the driver that contains Addr, from the mapped image's headers.
struct DriverSection {
    std::string Name;
    uint64_t Start = 0, Size = 0;
    bool Executable = false;
};
const DriverSection* FindDriverSection(uint64_t Addr);
// Registers, code addresses on the stack and, with diagnostic hooks, the last instructions.
void LogCpuState(uc_engine* Uc);
// Name of the handler that the calling host thread runs, or null.
const char* CurrentHandler();
// The guest address the current handler was called from, or 0.
uint64_t CurrentCaller();

}
