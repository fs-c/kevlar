#pragma once
// Programs (--program): user-mode processes next to the drivers, or without any. Every process
// has its own user-mode memory (engine/memory.h) and its own state, which is kept here.
#include "user/library.h"
#include "win32/win32.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

struct ThreadContext;

namespace User {

struct Settings {
    std::string Program;                   // host path
    std::string GuestPath;                 // "C:\..."; empty: C:\Program\<file name>
    std::string Arguments;                 // after the path on the command line
    std::string PointerFile;               // "RVA<tab>DLL!Function" lines: more slots to fill (deobf/unpack.py)
    uint64_t EntryRva = 0;                 // 0: the entry point of the image
    std::vector<std::string> PipeMessages; // hex; a client sends them to the program's first pipe
};

// What a process gets from the one that starts it (CreateProcess). Programs of the command line
// have none of it.
struct Creation {
    uint64_t ParentPid = 0, CreatorTid = 0;
    std::wstring CommandLine; // the whole one; empty: from the settings
    std::wstring Environment; // texts that each end with a zero; empty: the usual one
    std::wstring Directory;   // empty: the program's
    uint32_t StartFlags = 0;  // of STARTUPINFO
    uint16_t ShowWindow = 0;
    uint64_t Standard[3] = {}; // handles for input, output and errors; 0: the console
};

struct ThreadPool; // see thread_pool.cpp

struct Process {
    Settings Options;
    Creation From;
    uint64_t Pid = 0, Tid = 0; // of the first thread
    uint64_t ParentPid = 4;
    const Library* Program = nullptr;

    // The images in the process, the program first. Their number only grows.
    mutable std::shared_mutex ModuleLock;
    std::vector<const Library*> Modules;
    // Held one after the other: while a DLL is mapped, for which drivers can wait for other threads, and while DLLs are told of
    // something, which every thread needs as it starts.
    std::recursive_mutex LoadLock, TellLock;
    // With ModuleLock: what is mapped, but its entry point did not run, in the order for that; whose entry points ran for the
    // process, the ones of them that do not want to know of threads, and what has static thread variables, by their indexes.
    std::vector<const Library*> Uninitialized;
    std::vector<const Library*> Initialized;
    std::set<const Library*> WithoutThreadCalls;
    std::vector<const Library*> WithTls;

    // Its memory (memory.cpp). A block of the heap has a size as asked for, and one that it takes.
    struct Block {
        uint64_t Size, Total;
    };
    struct Region {
        uint64_t Size;
        uint8_t* Host;
    };
    std::mutex MemoryLock;
    uint64_t HeapNext = 0, HeapEnd = 0, PagesNext = 0;
    uint32_t HeapProtection = PAGE_READWRITE;
    std::vector<uint64_t> HeapSegments;
    std::unordered_map<uint64_t, Block> Blocks;
    std::multimap<uint64_t, uint64_t> FreeBlocks; // addresses by size
    std::map<uint64_t, Region> Regions, FreeRegions;

    // What the PEB and the functions about the process show (peb.cpp).
    uint8_t* Peb = nullptr;
    uint64_t PebNext = 0;
    uint64_t Heap = 0, Parameters = 0, CommandLineA = 0, CommandLineW = 0;
    std::mutex DirectoryLock; // for the current one, which the process parameters have

    std::mutex ConsoleLock;
    std::string ConsoleLine; // written to the console, but without its end so far
    std::wstring ConsoleTitle;
    std::atomic<uint64_t> ConsoleHost = 0; // as the process set it

    std::mutex HandlerLock;
    std::vector<std::pair<uint64_t, uint64_t>> VectoredHandlers; // for exceptions: a handle and an address each
    std::atomic<uint64_t> UnhandledFilter = 0;

    std::atomic<uint64_t> TlsUsed = 0; // slots, a bit each
    std::mutex FlsLock;
    std::atomic<uint64_t> FlsUsed = 0;
    std::array<uint64_t, 64> FlsCallbacks = {};
    std::map<uint64_t, std::array<uint64_t, 64>> FlsValues; // by thread
    std::shared_ptr<ThreadPool> Pool;
    std::atomic<bool> HasPipe = false; // its first named pipe exists: the one for PipeMessages

    std::atomic<bool> Ending = false, Ended = false; // it ends: waits return early; all its threads did, and the drivers know
    std::atomic<uint64_t> LastThread = 0;            // the one that ends the process, and tells its DLLs
    std::atomic<bool> Leaving = false;               // its DLLs are told that it ends
    std::atomic<uint32_t> ExitCode = 0;
    HANDLE EndEvent = nullptr; // of the host: set once it ended
    std::atomic<int> LiveThreads = 0;
    std::atomic<int> Finishing = 0;           // threads that ended and still tell the drivers, the last one also of the process
    std::atomic<uint32_t> LastThreadCode = 0; // the exit code of the thread that ended last
};

// Maps a program and the DLLs that it imports from. Null on failure. Requires an initialized
// engine and KUSER_SHARED_DATA.
Process* Create(const Settings& Settings, const Creation& From = {});
// Announces the process to the drivers and starts its first thread, or leaves that to
// UnicornThread::Resume. Null if that is not possible, or if a driver denied it: the exit code says
// why, and the process has ended.
ThreadContext* Start(Process& P, bool Suspended = false);
void RegisterHandlers();
void AddRegistryDefaults(); // where nothing is set yet

// The process that the calling host thread is in (UnicornMem::Space()); null if it is no program.
Process* Current();
Process* Find(uint64_t Pid); // the latest with this id, also if it ended
std::vector<Process*> Processes();

// ---- of the current process, for handlers ----

std::vector<const Library*> Modules(); // the program comes first
const Library* FindModule(std::string Name);
const Library* ModuleAt(uint64_t Address);
// Loads a DLL as LoadLibrary does, unless it is there; Name can be a path. Null if there is none, or
// if a driver refuses it: *Why (if given) is the status then.
const Library* LoadModule(const std::string& Name, NTSTATUS* Why = nullptr);
void FillTeb(ThreadContext& Thread);
uint64_t PebAddress();

uint64_t HeapAllocate(uint64_t Size); // zeroed; 0 if there is no room
bool HeapRelease(uint64_t Address);   // false if it is not a block
uint64_t HeapSizeOf(uint64_t Address);
void MakeHeapExecutable();
// Zeroed, at a multiple of 64 KB. At Address if it is not 0. 0 on failure.
uint64_t AllocatePages(uint64_t Address, uint64_t Size, uint32_t Protection = PAGE_READWRITE);
bool ReleasePages(uint64_t Base);
// The same for memory that others see too: Host belongs to the caller, and UnicornMem::Untrack ends it.
uint64_t MapPages(uint64_t Address, uint64_t Size, uint8_t* Host, uint32_t Protection);
// Whether KEVLAR puts things into this range later (heap segments, TEBs and stacks, DLLs), or it is no range for programs.
bool IsReserved(uint64_t Base, uint64_t Size);
uint64_t CopyString(const std::string& Text);
uint64_t CopyString(const std::wstring& Text);

// The process's environment: texts that each end with a zero.
uint64_t EnvironmentOf(const Process& P);
std::wstring ReadEnvironmentOf(const Process& P);

bool IsEnding();

// For exceptions: what the process wants to be asked before its frames, and after them. Guest addresses.
std::vector<uint64_t> ExceptionHandlers();
uint64_t UnhandledFilter(); // 0 if there is none

// ---- the end ----

void End(Process& P, uint32_t ExitCode, bool TellDlls = false); // its threads stop; the calling one tells the DLLs before that
bool HasEnded(uint64_t Pid);
// Where the output of all programs to the console goes, besides the log. The file is created with the first line.
void SetConsoleFile(const std::string& Path);

// Whether all programs ended. Threads that did not notice are told again; a program whose threads
// do not end counts as ended after a while.
bool AllEnded();
// For the engine: a thread is about to end.
void ThreadEnded(ThreadContext& Thread);

// ---- for the files of this directory ----

// The files of images that the calling thread is about to map. The loader opens each and makes a section of it, which
// file system filters see and can refuse. Without filters nothing happens. They are closed with this.
class ImageFiles {
public:
    ImageFiles() = default;
    ~ImageFiles();
    ImageFiles(const ImageFiles&) = delete;
    ImageFiles& operator=(const ImageFiles&) = delete;

    NTSTATUS Open(const std::string& GuestPath, bool IsProgram = false);

private:
    std::vector<HANDLE> Handles_;
};

// What the loader does for threads (loader_calls.cpp), for the current process.
void AddTlsIndex(Process& P, const Library& L); // for its static thread variables, when it is mapped; also for the threads that run
void AddTlsBlocks(ThreadContext& Thread);       // for a new thread
// Runs the entry points of the mapped DLLs that run their own code and did not run yet. The one that refuses, or null.
const Library* InitializeLibraries(Process& P);
void ProgramStarts(Process& P); // on the first thread, after the DLLs
void ThreadStarts();            // on every other one
void ThreadLeaves();            // on a thread whose routine returned, or that ends itself
void ProcessLeaves();           // on the last one

bool CreatePeb(Process& P); // requires the modules
void AddLoaderEntry(Process& P, const Library& L);
void EndConsoleLine(Process& P); // the last one can lack its end

}
