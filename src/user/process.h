#pragma once
// The program (--program): one user-mode process next to the driver, or without one. Its DLLs are
// the real files, so export tables, forwarders and loader lists are as on Windows; calls to
// their functions end in the handlers of this directory (hooks_call.cpp, OnUserDllExec).
#include "exports/provider.h"

#include <cstdint>
#include <string>
#include <vector>

class PEFile;
struct ThreadContext;

namespace User {

struct Settings {
    std::string Program;                   // host path
    std::string GuestPath;                 // "C:\..."; empty: C:\Program\<file name>
    std::string DllDirectory = "dlls";     // the DLLs of a Windows installation
    std::string PointerFile;               // "RVA<tab>DLL!Function" lines: more slots to fill (tools/unpack.py)
    std::string EntryRva;                  // hex; empty: the entry point of the image
    std::vector<std::string> PipeMessages; // hex; a client sends them to the program's first pipe
};

struct Module {
    std::string Name; // "kernel32.dll", in lower case
    uint64_t Base = 0, Size = 0;
    PEFile* Pe = nullptr;
};

struct DllFunction {
    std::string Module, Name;
    PVOID Handler = nullptr;
    Provider::Signature Info;
    bool RunsOwnCode = false; // without a handler, the code in the DLL runs
};

// Maps the program and its DLLs. Requires an initialized engine and KUSER_SHARED_DATA.
bool Load(const Settings& Settings);
// Announces the process to the drivers and starts its first thread. False if that is not possible,
// or if a driver denied it; then the process has ended.
bool Start();
void RegisterHandlers();

// Constant once the program runs.
const DllFunction* FindFunction(uint64_t Address);
const std::vector<Module>& Modules(); // the program comes first
const Module* FindModule(std::string Name);
const Module* ModuleAt(uint64_t Address);
// Follows forwarders; 0 if there is no such export.
uint64_t FindExport(const Module& Module, const std::string& Name);

uint64_t Pid();
const std::string& GuestPath();
const std::vector<std::string>& PipeMessages();
uint64_t ParametersAddress(); // RTL_USER_PROCESS_PARAMETERS
uint64_t CommandLineA();
uint64_t CommandLineW();
uint64_t Environment();
void FillTeb(ThreadContext& Thread);

// Memory of the program, at user-mode addresses that all threads see.
uint64_t HeapAllocate(uint64_t Size); // zeroed
void HeapRelease(uint64_t Address);
uint64_t HeapSizeOf(uint64_t Address);
uint64_t AllocatePages(uint64_t Size);
uint64_t CopyString(const std::string& Text);
uint64_t CopyString(const std::wstring& Text);

void End(uint32_t ExitCode); // of the process: its threads stop
bool IsEnding();             // waits end early then
bool HasEnded();             // all its threads did, and the drivers know
uint32_t ExitCode();
// For the engine: a thread is about to end.
void ThreadEnded(ThreadContext& Thread);

}
