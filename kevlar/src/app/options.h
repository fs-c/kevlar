#pragma once
// The command line and configuration files (--config), parsed into Options.
#include "engine/probes.h"
#include "engine/record.h"
#include "env/drivers.h"
#include "env/process_table.h"
#include "user/process.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

constexpr const char* kDefaultModules = "modules";
constexpr const char* kDefaultDlls = "dlls";

// A file or directory of the host that the guest gets a copy of (--file).
struct CopiedFile {
    std::string Host, Guest; // Guest: "C:\..."
};

struct Options {
    std::vector<std::string> Drivers;     // files, in load order
    std::string ModuleDirectory;          // empty: kDefaultModules, if it is there
    std::string OutputDirectory;          // empty: kevlar-out/<first driver or program>
    std::string ScenarioPath;             // empty: none
    std::string ClientCommand;            // empty: none
    std::vector<User::Settings> Programs; // --program ...
    std::string DllDirectory;             // empty: kDefaultDlls, if it is there
    std::string RegistryDirectory;        // with registry files of a Windows; empty: none
    bool KeepState = false;               // go on with the guest's files and registry that are in the output directory
    std::vector<std::string> Seeds;       // directories with vfs/ and vreg/ to copy before the run
    std::vector<CopiedFile> Files;
    std::vector<ProcessTable::Process> Processes;
    std::vector<uint32_t> OverriddenStatuses; // DriverEntry results that count as success
    std::vector<Drivers::Place> TracedRoutines;
    std::vector<Probes::Probe> AtProbes;     // --at
    std::vector<Record::Request> Recordings; // --record
    int TimeoutSeconds = 0;                  // 0: none
    int LingerSeconds = 1;
    bool Json = false;      // write events.jsonl
    bool Fold = true;       // fold repeated log lines
    bool Coverage = true;   // record which code runs
    bool DumpImage = false; // write the drivers' images as they are at the end
    int MaxCallEvents = 20; // per function, caller and result; 0: no limit
    bool Diagnostics = false;
    bool ModuleReads = false;
    bool IntelCpu = false;
    bool MsrFallback = false;
    bool Seh = true;
    bool Strict = false;                  // an exit code of its own if there are problems
    std::string Help;                     // the text that was asked for instead of a run
    std::vector<std::string> CommandLine; // as given

    // OutputDirectory, or the default for the first driver or program.
    std::string GetOutputDirectory() const;
};

// Parses the arguments after the program name. A --config file is read where it appears: one
// option per line, with or without the leading dashes; --help says more. Returns nothing
// and sets error if an argument is invalid, or there is neither a driver nor a program.
std::optional<Options> ParseOptions(const std::vector<std::string>& Args, std::string& Error);
