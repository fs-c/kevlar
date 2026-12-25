#pragma once
// Programs (--program): user-mode processes next to the drivers, or without any. Every process
// has its own user-mode memory (engine/memory.h) and its own state, which is kept here.
#include "user/library.h"

#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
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
    std::string PointerFile;               // "RVA<tab>DLL!Function" lines: more slots to fill (tools/unpack.py)
    std::string EntryRva;                  // hex; empty: the entry point of the image
    std::vector<std::string> PipeMessages; // hex; a client sends them to the program's first pipe
};

struct Process {
    Settings Options;
    uint64_t Pid = 0, Tid = 0; // of the first thread
    uint64_t ParentPid = 4;
    const Library* Program = nullptr;

    // The images in the process, the program first. Their number only grows.
    mutable std::shared_mutex ModuleLock;
    std::vector<const Library*> Modules;
    std::recursive_mutex LoaderLock;           // while a DLL is loaded and initialized
    std::vector<const Library*> Uninitialized; // mapped, but their entry points did not run; in the order for that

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
    std::unordered_map<uint64_t, Block> Blocks;
    std::multimap<uint64_t, uint64_t> FreeBlocks; // addresses by size
    std::map<uint64_t, Region> Regions, FreeRegions;

    // What the PEB and the functions about the process show (peb.cpp).
    uint8_t* Peb = nullptr;
    uint64_t PebNext = 0;
    uint64_t Heap = 0, Parameters = 0, CommandLineA = 0, CommandLineW = 0, Environment = 0;

    std::atomic<uint64_t> TlsUsed = 0, FlsUsed = 0; // slots, a bit each
    std::atomic<uint32_t> ServiceState = 0;         // SERVICE_*, if it is a service
    std::atomic<bool> HasPipe = false;              // its first named pipe exists: the one for PipeMessages

    std::atomic<bool> Ending = false, Ended = false; // it ends: waits return early; all its threads did, and the drivers know
    std::atomic<uint32_t> ExitCode = 0;
    std::atomic<int> LiveThreads = 0;
};

// Maps a program and the DLLs that it imports from. Null on failure. Requires an initialized
// engine and KUSER_SHARED_DATA.
Process* Create(const Settings& Settings);
// Announces the process to the drivers and starts its first thread. False if that is not possible,
// or if a driver denied it; then the process has ended.
bool Start(Process& P);
void RegisterHandlers();

// The process that the calling host thread is in (UnicornMem::Space()); null if it is no program.
Process* Current();
Process* Find(uint64_t Pid); // the latest with this id, also if it ended
std::vector<Process*> Processes();

// ---- of the current process, for handlers ----

std::vector<const Library*> Modules(); // the program comes first
const Library* FindModule(std::string Name);
const Library* ModuleAt(uint64_t Address);
// Loads a DLL as LoadLibrary does, unless it is there; Name can be a path. Null if there is none.
const Library* LoadModule(const std::string& Name);
void FillTeb(ThreadContext& Thread);
uint64_t PebAddress();

uint64_t HeapAllocate(uint64_t Size); // zeroed; 0 if there is no room
bool HeapRelease(uint64_t Address);   // false if it is not a block
uint64_t HeapSizeOf(uint64_t Address);
// Zeroed, in units of 64 KB. At Address if it is not 0. 0 on failure.
uint64_t AllocatePages(uint64_t Address, uint64_t Size);
bool ReleasePages(uint64_t Base);
// Whether KEVLAR puts things into this range later (heap segments, TEBs and stacks, DLLs), or it is no range for programs.
bool IsReserved(uint64_t Base, uint64_t Size);
uint64_t CopyString(const std::string& Text);
uint64_t CopyString(const std::wstring& Text);

bool IsEnding();

// ---- the end ----

void End(Process& P, uint32_t ExitCode); // its threads stop
bool HasEnded(uint64_t Pid);
// Whether all programs ended. Threads that did not notice are told again; a program whose threads
// do not end counts as ended after a while.
bool AllEnded();
// For the engine: a thread is about to end.
void ThreadEnded(ThreadContext& Thread);

// ---- for the files of this directory ----

bool CreatePeb(Process& P); // requires the modules
void AddLoaderEntry(Process& P, const Library& L);

}
