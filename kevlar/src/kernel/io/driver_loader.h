#pragma once
// Loads drivers and runs their DriverEntry: those of the command line before anything else runs,
// as at boot, and those that a service names when someone starts it.
#include "env/drivers.h"
#include "kernel/handlers.h"

#include <functional>
#include <string>
#include <vector>

namespace DriverLoader {

extern std::vector<uint32_t> SuccessStatuses; // DriverEntry results that count as success (--override-status)

// Maps a driver and creates its objects. Null, with the reason in the log and in Status, if it
// cannot be loaded.
Drivers::Driver* Load(const std::string& File, const DriverIdentity& Identity, NTSTATUS& Status);

// Runs DriverEntry on the calling host thread, which must not run guest code, with the primary
// engine.
void RunEntry(Drivers::Driver& D);

// Loads and starts the driver that a service's key names, as NtLoadDriver does: DriverEntry runs
// on a thread of System, and the caller waits. False from Wait ends the waiting.
NTSTATUS Start(const std::wstring& ServiceKey, const std::function<bool()>& Wait);
// Runs its DriverUnload routine, as NtUnloadDriver does.
NTSTATUS Stop(const std::wstring& ServiceKey, const std::function<bool()>& Wait);

}

NTSTATUS h_ZwLoadDriver(PUNICODE_STRING DriverServiceName);
NTSTATUS h_ZwUnloadDriver(PUNICODE_STRING DriverServiceName);
