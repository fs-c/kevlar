#pragma once
// The system modules the guest sees (ntoskrnl.exe, hal.dll, ...) and their load order.
#include "nt/ntoskrnl_struct.h"
#include "win32/win32.h"

#include <cstdint>
#include <string>
#include <vector>

class PEFile;

namespace Environment {

struct SystemModule {
    std::string Name; // "ntoskrnl.exe"
    std::string Path; // "\SystemRoot\system32\ntoskrnl.exe"
    uint64_t Base = 0;
    uint32_t Size = 0;
    PEFile* Pe = nullptr; // null if only a stub is mapped
};

// Maps the system modules from a directory: the four core modules (ntoskrnl.exe, hal.dll,
// ci.dll, fltMgr.sys; stubs if there is no such file) and every other image found there.
// Builds PsLoadedModuleList for them. User-mode DLLs in the directory are not mapped, the
// guest only sees their files in \SystemRoot\System32.
void InitializeSystemModules(const std::string& Directory);

// The modules above in load order.
const std::vector<SystemModule>& SystemModules();
// Looks a module up by name, ignoring case; the extension is optional.
const SystemModule* FindSystemModule(const std::string& Name);

inline PKLDR_DATA_TABLE_ENTRY PsLoadedModuleList;

// Logs the list as a driver walking it would see it.
void LogLoadedModuleList();

}
