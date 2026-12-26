#pragma once
// Images that programs use. The DLLs are the real files of a Windows installation, so export
// tables, forwarders and loader lists are as on Windows; calls of their functions end in the
// handlers of this directory (hooks_call.cpp, OnUserDllExec).
//
// A DLL is prepared once, relocated to an address that is the same in every process and bound to
// the DLLs that it imports from, as Windows does it. Processes map the result copy-on-write.
#include "exports/provider.h"

#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

class PEFile;

namespace User {

struct DllFunction {
    std::string Module, Name;
    PVOID Handler = nullptr;
    Provider::Signature Info;
    bool RunsOwnCode = false; // without a handler, the code in the DLL runs
};

// The handler for a function of a DLL of Windows: one for this DLL only ("ntdll.dll!NtClose"), or for all functions with
// the name. Null if there is none.
const Provider::Function* HandlerOf(const std::string& Dll, const std::string& Name);
std::set<std::string>& StandIns(); // the functions whose handlers are only for runs without the DLL

struct Library {
    std::string Name;      // "kernel32.dll", in lower case
    std::string GuestPath; // "C:\Windows\System32\kernel32.dll"
    std::string HostPath;
    uint64_t Base = 0, Size = 0;
    PEFile* Pe = nullptr;
    bool IsPrivate = false;                              // not a DLL of Windows: runs its own code only, no handlers
    bool RunsOwnCode = false;                            // where there is no handler: private ones and some of Windows
    std::vector<const Library*> Imports;                 // that it needs in the same process
    std::unordered_map<std::string, uint32_t> Exports;   // RVAs by name and "#ordinal"; also of forwarders
    std::unordered_map<uint32_t, DllFunction> Functions; // by RVA, for DLLs
    int Image = -1;                                      // the prepared image, as a file in memory
};

// The system services by number, as ntdll.dll of the DLL directory calls them.
const std::map<uint32_t, std::string>& SystemServiceNames();

// The directory with the DLLs of a Windows installation: System32. Before the first Load.
void SetSystemDirectory(const std::string& HostPath);
// The host path of a file in it; empty if there is none.
std::string SystemFile(const std::string& Name);

// The host path of a module's language file ("en-US\\<module>.mui" next to it); empty if there is none.
std::string LanguageFile(const Library& Module);

// The file name that a name stands for: in lower case, with an extension, and of the DLL behind an
// API set. Empty for unknown API sets.
std::string ResolveName(const std::string& Wanted);

// The table of the API sets, as the PEB names it. Empty without apisetschema.dll.
const std::vector<uint8_t>& ApiSetMap();

// Prepares a DLL and what it imports. The names of API sets give the DLL behind them. Private DLLs
// are found next to From, the image that asks for them. Null if there is no such DLL.
const Library* LoadLibraryFile(const std::string& Wanted, const Library* From, bool Needed = true);
// The same for a certain file.
const Library* LoadLibraryAt(const std::string& HostPath, const std::string& GuestPath);

// Whether Windows has a section of the DLL since it started (\KnownDlls): processes map that, without looking at the file.
bool IsKnownDll(const Library& Library);

// A new image of a program, without its imports.
Library* OpenProgram(const std::string& HostPath, const std::string& GuestPath);

// An export, after forwarders. In is null if there is none.
struct Export {
    uint64_t Address = 0;
    const Library* In = nullptr;
};
Export FindExport(const Library& Library, const std::string& Name);

// What the import of a function by an image is bound to: the function, or without one a stub that
// reports calls, for which In is null. Dll can be the name of an API set.
Export BindImport(const Library& Importer, const std::string& Dll, const std::string& Name);

// The function of a DLL that starts at Address; null if none does.
const DllFunction* FindFunction(uint64_t Address);

struct Import {
    std::string Dll, Name; // Name can be "#ordinal"
    uint32_t Slot;         // RVA
};
std::vector<Import> ImportsOf(const uint8_t* Image, uint64_t Size);

}
