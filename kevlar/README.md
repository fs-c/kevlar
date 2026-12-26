# KEVLAR

KEVLAR runs Windows kernel drivers on Linux without a Windows kernel. It maps an x64 `.sys` file
into a [Unicorn](https://www.unicorn-engine.org/) engine, sets up the kernel structures a driver
expects, implements more than 400 kernel functions on the host, and runs `DriverEntry` and the
threads, timers and callbacks that it starts. Everything the driver does is logged. Several
drivers can run together, and so can [programs](#programs) that use them.

It is meant for looking at what a driver does, including packed and obfuscated ones. The driver
only gets to see emulated memory and a file system and registry in a directory of their own.

Credit to "lolz5465az" for the initial version.

## Building

Requirements: x86-64 Linux, CMake 3.28, clang, and Ninja or Make. The driver tests also need
`lld-link` (part of LLD).

```sh
cmake -S kevlar -B build -G Ninja
cmake --build build
ctest --test-dir build
```

The commands are for the top directory of the repository. Unicorn is fetched and patched (`cmake/patches`): one patch counts executed instructions for
the guest's clock, one keeps memory hooks from slowing down every write, one keeps
`IA32_APIC_BASE`, one stops mappings from slowing down, and eventually failing, once memory
was unmapped, and one counts executions of blocks in their translated code, for coverage. Two are
for speed: memory accesses only check whether to stop when they take the slow path, and most SSE
instructions become instructions of the host, which needs AVX. Zydis is used from the system if it
is installed and fetched otherwise.

| CMake option         | Default    | Meaning                                       |
| -------------------- | ---------- | --------------------------------------------- |
| `KEVLAR_BUILD_TESTS` | `ON`       | build the tests (fetches GoogleTest)          |
| `KEVLAR_SYSTEM_DEPS` | `ON`       | prefer an installed Zydis                     |
| `KEVLAR_ARCH`        | `native`   | value for `-march`                            |
| `KEVLAR_WERROR`      | `ON`       | treat compiler warnings as errors             |
| `KEVLAR_CLANG_TIDY`  | `OFF`      | run clang-tidy on every file while compiling  |

## Running

```sh
build/kevlar example.sys
build/kevlar lower.sys upper.sys     # in this order, as at boot
```

Drivers that inspect the kernel image or other system modules need the real files: pass
`--modules DIR` with the Windows system modules. Without them, the guest gets empty stand-ins.

KEVLAR runs until `DriverEntry` returned, all threads ended and no timer is pending, or until
`--timeout`. Everything it writes goes to one directory: that of `--out DIR`, or a new one for each run,
`kevlar-out/example.sys`, then `kevlar-out/example.sys-2` and so on. The last line of the log says which.

| Path           | Contents                                                              |
| -------------- | --------------------------------------------------------------------- |
| `kevlar.log`   | the log, as printed                                                   |
| `threads/`     | the same, split by thread                                             |
| `summary.json` | counts for the whole run, see below                                   |
| `events.jsonl` | calls and log messages as JSON (`--json`)                             |
| `console.txt`  | what [programs](#programs) wrote to the console                       |
| `vfs/`         | the guest's file system, `vfs/C` is `C:\`                             |
| `vreg/`        | the guest's registry, one directory per key                           |
| `modreads.tsv` | reads of system modules (`--modreads`)                                |

A run starts with a fresh file system and registry. `--file HOST=GUEST` and `--seed DIR` copy files
into them up front. KEVLAR does not start where `--out` has those of an earlier run, unless it is
told what to do with them: `--keep-state` goes on with them, or with prepared ones, and `--fresh`
removes them (`vfs/` and `vreg/`, if the directory has outputs of a run).

The exit code is 0 if `DriverEntry` succeeded, of every driver on the command line, 1 if the run
could not start, 2 if a `DriverEntry` failed or did not return, 3 if KEVLAR itself crashed, and 5 if
an output is missing or incomplete, such as on a full disk. Exit codes of programs are in
`summary.json`.

The log ends with how the run ended and with its problems, which are also in `summary.json`
(`"problems"`): what did not go as asked for, from scenario steps that failed to a program that ended
with an exception. With `--strict`, the exit code is 4 if there are any. The first Ctrl-C (or
`SIGTERM`) ends a run with all its outputs, the second one at once.

### Options

`build/kevlar --help` lists all options. The ones that shape what the driver sees:

- `--process NAME[:PID[:TID]]` adds a process. Drivers that wait for a certain program find it
  in the process list and can look it up by id.
- `--override-status CODE` treats a `DriverEntry` result as success.
- `--intel` identifies the processor as an Intel model, whatever the host is.
- `--registry DIR` adds the registry of a Windows: files such as `SOFTWARE` and `SYSTEM`, from
  `System32\config` or written by `reg save`. They are only read; what the guest changes is in
  `vreg/`.

`--config FILE` reads options from a file, one per line:

```sh
build/kevlar --config run.conf --timeout 60
```

```
driver   lower.sys
driver   upper.sys
program  client.exe
program-args  --verbose
process  game.exe:0x1000    # one that only drivers and programs see
```

Everything that can be on the command line can be in the file, and the other way around. Relative
paths in it are relative to the file.

### Programs

`--program FILE` runs an x64 program in a process of its own once the drivers have started. It
can be repeated, and works without a driver too. `--program-args`, `--program-path` (the file's
path in the guest) and the other `--program-...` options belong to the `--program` before them.

```sh
build/kevlar example.sys --program client.exe --dlls /path/to/system32
```

- The DLLs of `--dlls DIR` are mapped. `src/user` has the functions that need the system, such
  as threads, files, the registry, services, and timers and waits of the thread pool. Of all
  others, those of `ntdll.dll`, `kernelbase.dll`, `kernel32.dll`, the C and C++ runtimes and the
  DLLs for security and cryptography run their own code, down to the system calls. Functions of
  other DLLs, and the rest of the loader, heaps, thread pool and event tracing of `ntdll.dll`,
  are [gaps](#gaps), which return 0. Without a DLL, imports are bound to the functions of
  `src/user` directly.
- The DLLs that check signatures and certificates need the registry of a Windows (`--registry`),
  and run their own code with it: `WinVerifyTrust` says what it would there, except for signatures
  in catalogs, and without asking the network about revocation. Without the registry files, all
  files are trusted, which is a gap.
- DLLs hear of processes and threads that start and end, and static thread variables work, also
  those of DLLs that are loaded later.
- System calls get their numbers from the `ntdll.dll` of that directory, so they also work from
  the program's own code. They reach the handlers of the `Zw` functions for drivers, or one that
  is for programs only.
- Every process has its own address space. Drivers see the process, its threads, images and
  handles through their callbacks, and can attach to it, copy its memory and map it.
- A handle allows its process what the callbacks of drivers left of the access that was asked for,
  also when it is a duplicate. Drivers can find the object of a program's handle, duplicate it, give
  a program a new one, and walk or change the handle table of a process. Drivers and programs share
  events, by handle or by name.
- Drivers can end or suspend a program, and queue APCs to its threads. A thread stands still while a
  kernel APC runs as that thread; a user-mode APC runs once the thread waits alertably.
- Files and registry are those of the drivers: `vfs/` and `vreg/`. `\\.\Name` opens the device of
  a driver, and requests run in its dispatch routine, on the thread that sent them.
- Programs can start others with `CreateProcess`: files of `vfs/`, and those of the DLL directory
  as `C:\Windows\System32`. Processes share inherited handles, pipes, and events, mutexes and
  semaphores with names, and can read and write each other's memory. Sections with names share
  memory between processes, and with drivers. `--pipe-message HEX` stands for a client of the
  program's first pipe instead: it sends these messages and nothing else.
- A program can install a driver as a service and start it: the driver is loaded from the file
  that the program wrote and gets its own range of addresses, coverage and entry in
  `summary.json`. If a driver on the command line has the same content or file name, the service
  has that one. This is the way to run a changed or unpacked version of it.
- Once a driver attached a minifilter, the file functions of programs go through its callbacks, on
  the thread and in the process that called them. So do the images they load: a DLL that is not
  one of Windows' `KnownDLLs`, and the file of a new process, are opened and get a section, which a
  filter can refuse. A callback can hold the thread until another program answers the driver, for
  as long as that takes.
- A service can also be a program, which `StartService` runs in a process of its own. A program
  of the command line that is a service runs as if the system had started it. The services of
  Windows do not run: calls to them (RPC) fail as if they were stopped, which is a gap.
- All programs run as SYSTEM, with its token and privileges, and objects have security
  descriptors. Only named pipes refuse access because of theirs.
- What programs write to the console is in the log, line by line, and in `console.txt`. Reading
  from it finds the end of the input. Texts and messages come from the DLLs and their language
  files, `en-US/*.mui` in the DLL directory.
- Exceptions of the processor and of the program reach vectored handlers, `__try` blocks, C++
  `catch` blocks and the filter for unhandled exceptions. A program that handles none, or calls a
  function with a pointer that is not valid, ends as on Windows, with the exception's code.

`summary.json` has the programs with their exit codes under `run.programs`, also those that
others started. With more than one
driver, `drivers` has the result, dispatch routines and coverage of each; what stands at the top
level is about the first.

### Scenarios: what happens on the system

Drivers that watch the system wait for events: processes and threads that start and end,
images that load, handles that are opened, requests from their user-mode service. A scenario
makes them happen. `--scenario FILE` runs its steps once `DriverEntry` returned, each at a guest
time in seconds after that (`+N`: after the previous step):

```
# time  action         arguments
0       process-start  service.exe pid=0x2000
1       process-start  game.exe pid=0x1000 tid=0x1004 path="\Device\HarddiskVolume3\Games\game.exe"
+0.5    image-load     0x1000 "\Device\HarddiskVolume3\Games\engine.dll" size=0x200000
+0.5    handle-open    0x1000 by=0x2000 access=0x1fffff
+1      open           \\.\Example by=0x2000
+0.1    ioctl          \\.\Example 0x222004 in=00112233 out=0x100 by=0x2000
+0.1    write          \\.\Example 0102030405 by=0x2000
+1      file-open      "\Device\HarddiskVolume3\Games\save.dat" access=0x12019f disposition=3 by=0x1000
+0.1    file-write     "\Device\HarddiskVolume3\Games\save.dat" 68656c6c6f by=0x1000
+0.1    file-read      "\Device\HarddiskVolume3\Games\save.dat" 5 offset=0 io=fast by=0x1000
+0.1    file-rename    "\Device\HarddiskVolume3\Games\save.dat" "\??\C:\Games\save.bak" by=0x1000
+0.1    file-close     "\Device\HarddiskVolume3\Games\save.dat" by=0x1000
+0.1    file-open      "\Device\HarddiskVolume3\Games" options=0x21 by=0x1000
+0.1    file-list      "\Device\HarddiskVolume3\Games" pattern=*.bak by=0x1000
+5      process-exit   0x1000
```

`by=PID` runs a step in the context of that process: the callbacks and dispatch routines see it
as the current process. `process-start` calls the image, process and thread callbacks, honors a
callback that denies the start, and adds the process to the process list; `handle-open` calls
the object callbacks and reports the access they leave. `open`, `read`, `write`, `ioctl` and
`close` send IRPs to a device the driver created, by its name or symbolic link. `file-open`,
`file-read`, `file-write`, `file-query`, `file-set`, `file-rename`, `file-delete`, `file-list`
(of a directory opened with `options=0x21`), `file-map` (a section, as for `CreateFileMapping`
or an image load) and `file-close` are file system operations of the process on the guest's
files: they pass through the pre- and post-operation callbacks of the minifilters the driver
registered, which see the requesting process and can change or complete them. Reads and writes
are cached IRPs, or fast I/O (`io=fast`, sent again as an IRP when a filter refuses it) or paging
I/O (`io=paging`). `kevlar --help scenario` lists all actions. Each step's outcome is logged as `[scenario ...]`, written to `events.jsonl`
and listed in `summary.json` (`"scenario"`), including the data a request returned.

A scenario cannot react to what the driver answers. A client can: `--client COMMAND` runs
`COMMAND` with `sh` once `DriverEntry` returned. It writes steps to its standard output, one per
line as in a scenario file, where `+N` counts from now and a step without a time runs at once,
and reads one JSON object per line from its standard input: `{"event":"driver_entry",...}`
first, then `{"event":"step",...}` with the outcome of every step, its own and the scenario's,
and `{"event":"error","line":N,...}` for a line that is not a step. A client has to flush each
line it writes (`print(..., flush=True)` in Python). The run goes on while its output is open:

```sh
#!/bin/sh
read -r ready                                    # {"event":"driver_entry","returned":true,...}
printf '%s\n' 'process-start service.exe pid=0x2000'
read -r outcome                                  # {"event":"step","source":"client",...}
printf '%s\n' 'open \\.\Example by=0x2000'
read -r outcome
printf '%s\n' 'ioctl \\.\Example 0x222004 in=00112233 out=0x100 by=0x2000'
read -r outcome                                  # ... "out":"..." holds what the driver returned
```

### Gaps

Where the emulation differs from Windows, it says so. Places that invent data, ignore a
request, lack an implementation or never deliver what Windows would (APCs, callbacks that no
event triggered, devices that received no request) log a line starting with `[gap]`, the first
three times for each kind, and count it with the code involved. The end of `kevlar.log` lists all
gaps, most frequent first, and `summary.json` has them under `"gaps"` with an example and the
callers. They show what to implement next for a driver. When the driver opens standard driver
objects whose modules the run lacks, the log ends with the modules that would make them real,
and `summary.json` lists them under `"missing_modules"`:

```
7 gaps, most frequent first (details in summary.json):
       106  unimplemented port I/O: 0xe000-0xefff
        53  undelivered   APC delivery
         8  invented      unmapped memory 0xffff900012346000
         2  invented      driver object without its module
2 driver objects were made up; these modules would make them real (missing_modules in summary.json):
  Ntfs.sys             \FileSystem\Ntfs
  volmgr.sys           \Driver\volmgr
```

### Output for tools and agents

`summary.json` is written at the end of every run, also of one that could not start. It holds how the
run ended, its problems, `DriverEntry`'s result, the threads, the gaps and the modules that would make made-up driver objects real, the callbacks the driver registered and how often they were called, its
dispatch routines, the outcome of each scenario step, and every kernel function the driver
called: how often, with which results, and from where. It also counts exceptions, accesses to unmapped memory, port I/O, MSR accesses, RDTSC
and CPUID, by location. Start here to see what a driver spends its time on.

With `--json`, `events.jsonl` has one JSON object per line: each call of a kernel function with
its arguments, result and the messages its handler logged, log messages, and thread starts and
ends. Every event carries the guest thread id and the guest time in microseconds. A call with
the same function, caller and result is recorded 20 times (`--call-events`), and counted in
`summary.json` after that.

`coverage.json` and `coverage.drcov` record which of the driver's code ran. `coverage.drcov`
loads into IDA's Lighthouse plugin (File > Load File > Code coverage file) and other drcov
readers, to mark the code that ran in the disassembly. `coverage.json` lists:

- `origins`: what led to the code, with the number of functions and blocks each reached first.
  The origin is `DriverEntry` or a scenario step (`scenario line 9: ioctl ...`); threads, timers
  and APCs keep the origin of the code that started them, so a system thread that `DriverEntry`
  created counts as `DriverEntry`.
- `entry_points`: `DriverEntry`, dispatch routines, callbacks and thread start routines, how
  often each ran and when first.
- `functions`: each function that ran (from the image's unwind data), its size, how many of its
  bytes ran, how often it was called, and the guest time, thread and origin of its first run.
- `frontier`: conditional jumps of which only one side ran: the code on the other side
  (`missed`) never ran at all. Each comes with the instruction before it that set the flags
  it tests (`compare`, such as `cmp dword ptr [rcx+0x10], 0x5A5A`), how often it ran and what
  reached it first, ordered by origin. Where a request or callback turned back is where to look
  next; `--at` shows the values compared there. `origins` counts them per origin.
- `outside_images`: code that ran outside any mapped image, such as code in pool memory.

With more than one driver, the others have files of their own: `coverage-upper.sys.json`.

`summary.json` has the totals. Blocks count their own executions in the translated code, so
recording costs a few percent of the emulation speed; the guest's clock counts instructions, so
the driver sees no difference either way. `--no-coverage` turns it off.

Drivers that poll write the same lines over and over. In `kevlar.log`, a block of lines that
repeats is written twice and then counted: `(the last 10 lines repeated 94 more times)`.
`--no-fold` turns that off.

### Debugging a run

- Calls without a handler are gaps (`[gap] unimplemented ntoskrnl.exe!...`), and they return 0. A
  driver that takes a wrong turn often does so right after a gap.
- A `PLACE` in the options below is an RVA (`0x1234`, `drv+0x1234`) or an export with an offset
  (`Export+0x10`) in the first driver. Others need their file name in front: `upper.sys+0x1234`,
  `upper.sys!Export+0x10`. Logs name addresses in the same way.
- `--trace-routine PLACE` (repeatable) shows what a routine looks at. Guest threads that start
  there, which includes callbacks, dispatch routines and APCs, log each memory access outside
  their own frames and the driver's code: `[trace] read 8 at ETHREAD 0x...+0x90 = 0x0 (rip
  drv+0x1234)`. Targets are named by kernel structure, allocation, export or driver section, and
  the accesses are also written to `events.jsonl` (`"access"`). It costs little, unlike `--diag`.
- `--at "PLACE ACTION"` (repeatable) acts each time the instruction at `PLACE` is about to run.
  `log` logs the instruction with the values of its operands, and for a conditional jump whether it jumps:
  `[at 0x1234] cmp dword ptr [rcx+0x90], 0x2000: [ETHREAD+0x90] = 0x0`. `set zf=1 rcx=5`
  sets registers (`rax` ... `r15`) and flags (`cf pf af zf sf df of`), `jump PLACE` continues
  elsewhere, and `return VALUE` returns from a function that has just been called. Probes are
  code hooks, so the driver's code stays unchanged and checks of its own bytes do not see them.
  `summary.json` counts how often each ran (`"probes"`), and `log` also writes `probe` events
  with all registers to `events.jsonl`.
- `--record "ROUTINE PLACE [COUNT] [limit=N] [jumps]"` (repeatable) records each guest thread
  that gets to `ROUTINE`, from there until `PLACE` is about to run for the `COUNT`th time after
  that (1 by default), or until it ran `N` instructions: each instruction of the driver it runs
  and each memory access go to `record-<thread>.bin` (format in `src/engine/record_format.h`), with all
  registers where it calls out of the driver and comes back. The thread of DriverEntry itself is
  not recorded. In a program, the places have its file name in front, as in
  `"service.exe+0x1234 service.exe+0x1234 2"` for two rounds of a loop; the DLLs of Windows count
  as outside, and the log says where the image is. With `jumps`, only jumps, calls and returns are
  written, each with where it went, and no memory accesses: a file of an eighth of the size, which
  is enough for `deobf`. The rest is slow and large: the thread that DriverEntry of the
  reference driver starts runs 1.25 billion instructions before it first gets to `drv+0x13e5`,
  5 minutes and 12.7 GB. `kevlar-provenance RECORD [--slice FILE] [REGISTER...]` (built next
  to `kevlar`) follows the registers at its end back to where their values enter: registers at
  the thread's start, memory that the thread did not write, results of kernel functions and of
  instructions such as `rdtsc` or `smsw`, constants, and volatile registers (`rax rcx rdx r8-r11
  xmm0-5`) that a kernel function kept, which KEVLAR's handlers do and Windows need not. It is a
  dynamic slice: it holds for that run, and arithmetic that mixes values in and out again (as
  the protector's does) shows up as a dependence. `--slice` writes the instructions it went
  through.
- `--dump-image` writes each driver's image as it is at the end of the run to `image/`, as a PE
  file that disassemblers load: what the driver unpacked or decrypted, and the data it wrote,
  with the sections where they lie in memory, the image base where it was mapped, and the
  imports of the file. Load `coverage.drcov` onto it, as the module names match.
  `image/<driver>.pointers.tsv` lists every value in the image that points to a kernel function
  or export, including the ones the driver looked up itself.
- `--diag` logs every call with its arguments, reads of kernel structures and system modules, the
  registers at every exception, and the last instructions before a failure. Expect it to be an
  order of magnitude slower; a large driver may not get through `DriverEntry`.

## Layout

| Directory          | Contents                                                             |
| ------------------ | -------------------------------------------------------------------- |
| `src/app`          | command line options, scenarios                                      |
| `src/base`         | logging, `events.jsonl`, JSON                                        |
| `src/engine`       | the emulator: CPU state, hooks, memory, threads, exceptions          |
| `src/env`          | what the guest finds: processes, files, registry, modules, structures |
| `src/exports`      | the table of handlers by name; exported variables                    |
| `src/kernel`       | the handlers, by kernel component (`ke`, `mm`, `io`, ...); callbacks |
| `src/nt`           | Windows kernel types and status codes                                |
| `src/pe`           | PE images                                                            |
| `src/user`         | programs: processes, DLLs, the Win32 functions that need the system  |
| `src/win32`        | the Win32 functions that handlers use, implemented on POSIX          |
| `tests/unit`       | unit tests                                                           |
| `tests/drivers`    | small drivers that are compiled and run by the tests                 |
| `tests/programs`   | the same for programs                                                |
| `tools`            | the comment checker, `compare_runs.py`, `kevlar-provenance`          |

### Adding a kernel function

Write a handler in the matching file below `src/kernel` and register it at the end of that file:

```cpp
static NTSTATUS h_KeExample(PULONG Value) {
    auto HostValue = UcPtr(Value); // arguments are guest addresses
    if (!HostValue) return STATUS_INVALID_PARAMETER;
    *HostValue = 42;
    return STATUS_SUCCESS;
}

void Kernel::RegisterKeMisc() {
    AddHandler("KeExample", h_KeExample);
    // ...
}
```

A name can have one handler: KEVLAR stops at the start if there are two. A new file's function is
declared in `src/kernel/handlers.h` and called in `src/kernel/handlers.cpp`.

Handlers run on the guest thread that made the call. `UnicornEmu::CallGuest()` calls back into
the driver and `UnicornEmu::RaiseFromHandler()` raises an exception in it. One that has to
wait does so with `GuestClock::WaitUntil()`. Otherwise time stands still for everybody, until
KEVLAR lists it as a problem (`blocks without the clock`).

The sources are compiled with `-fshort-wchar`, as `wchar_t` has two bytes on Windows. The C
library's wide character functions do not work with that; `src/win32` has replacements.

### Code style

`cmake --build build --target lint` checks the code with the tools below (those that are
installed). The tests include the quick checks: formatting and comments.

- Formatting: `clang-format` (18 or later) with `.clang-format`. `clang-format -i <files>`
  applies it. Tables whose layout carries meaning sit between `// clang-format off: <reason>`
  and `// clang-format on`.
- Static analysis and names: `clang-tidy` with `.clang-tidy`. Names are PascalCase, as in the
  Windows kernel, for types, functions, variables, parameters and members; private members end
  in `_`, constants start with `k` (`kMaxLines`), macros are in capitals, and a handler is
  `h_` followed by the function it implements (`h_KeSetEvent`). The declarations in `src/win32`
  and `src/nt` keep Windows' own names. Suppressions name the check and the reason:
  `// NOLINT(check): reason`.
- Comments: `tools/lint_comments.py`.
  - A comment says what the code cannot: why it is so, what Windows does, which case it
    handles. Comments are sentences, after `// `.
  - Every header starts with a comment that says what it contains.
  - `/* */` is only for short annotations within a line, such as the name of a constant:
    `1 /* FILE_OPEN */`.
  - No TODO or FIXME: where the emulation falls short of Windows, the code reports it with
    `Gaps::Report()` (see [Gaps](#gaps)) or a comment explains the limitation. Handlers do not
    compile with unused parameters: either the call reports that it ignores one, or the
    parameter's name is in a comment, `ULONG /*Tag*/`, as ignoring it makes no difference.
  - No commented-out code and no register comments from a decompiler (`// rdi`); code taken
    from a disassembly is rewritten with names that say what things are.

The Windows header copies `src/nt/nt_define.h` and `src/nt/ntoskrnl_struct.h` are left as they
are (`.clang-format-ignore`). Compiler warnings (`-Wall -Wextra`) are errors unless
`-DKEVLAR_WERROR=OFF` is given.

## Limitations

- Kernel structures and version numbers are those of Windows 11 24H2 (build 26100).
- There are no interrupts and no IRQLs, except that a thread with a fast mutex is at `APC_LEVEL`.
  APCs to threads that a driver created stay queued, and so do user-mode APCs to threads that run no
  program.
- Only programs and scenarios send requests to the driver and trigger its process and image
  callbacks; thread and object callbacks also see the threads and handles of drivers, and
  minifilter callbacks their file I/O. Registry and other callbacks are recorded but never called.
- `RtlWalkFrameChain` finds the frames of drivers. KEVLAR does not run the kernel's own code, so one
  address in the function that a driver called stands for all frames of the kernel there, and
  the frames below a thread's start routine are missing.
- The processes of `--process` and of scenarios are entries in a list. They have no address
  space, PEB or modules; the images a scenario loads exist only in the callbacks' arguments.
- Programs are x64 only. There are no windows, no console input and no network. Files and
  registry keys can be opened whatever their descriptors say.
- Functions that end in `A` use code page 1252. Without the DLLs of Windows, only that one, 437 and
  UTF-8 can be converted; others are taken as 1252, which is a gap.
- What a program writes to a mapped file reaches the file when the view is flushed or unmapped.
- Protections, guard pages included, apply to user memory and to mappings of MDLs that have
  addresses of their own (user memory, and pages of `MmAllocatePagesForMdl`). All other kernel
  memory can be read, written and executed. Copy-on-write pages belong to one process anyway and
  count as writable ones.
- Minifilters are attached to one volume, `C:` (`\Device\HarddiskVolume3`, NTFS). They see
  create, read, write, query and set information, directory listings, cleanup, close and section
  synchronization, from scenarios, programs and the drivers' own `Zw*` and `Flt*` file functions. A
  filter that pends an operation is waited for. They do not see queries by path
  (`GetFileAttributes`), or the pages of mapped files as they are read and written. Other
  operations (file system controls, locks, EAs, ...) are never sent; registering for them is reported.
- The PCI bus holds the devices of a typical Intel desktop chipset. Configuration space works,
  through the ports, the HAL and the memory window that PCIEXBAR announces, and so do the SMBus
  with two DDR4 modules (SPD EEPROMs, temperature sensors), the SATA controller's task file and
  AHCI registers with one disk, and the identification and status registers of the other
  controllers. Device registers without a model keep what was written
  (a gap). Nothing the devices would start runs: no DMA, AHCI command lists, USB transfers,
  management engine messages or audio codec commands (gaps).
- Ordinary guest memory gets physical addresses that map back to the same bytes. Views of the
  local APIC (xAPIC registers, a timer that counts but never interrupts), the I/O APIC (all
  entries masked), the HPET (a counter that runs with the guest's clock, timers that never
  interrupt), PCI memory BARs and PCI Express configuration space reach the device registers;
  other physical addresses that no guest memory uses map to zero pages (a gap).
- Driver objects of standard drivers whose modules the run lacks (`\Driver\disk`, ...) are made
  up when first opened (a gap); their dispatch routines fail every request.
- A read of unmapped memory raises an access violation inside an exception handler. Outside one,
  where Windows would crash, it reads zeroes and a write is dropped; the page is unmapped again
  after the instruction, so the next access behaves the same (a gap). In the same way, a write to
  a protected page is dropped, and a guard page only loses its guard.
- Emulated code can detect the emulation in many ways. Timing is not one of them, see below.
- Code that one thread changes through another mapping of its pages (a view of physical
  memory, for instance) can keep running in its old form on other threads.

## Time

The guest's time does not come from the host's clock. Each executed instruction takes one cycle
at 3 GHz, a call of a kernel function takes 1000, RDTSC 25 and CPUID between 120 and 199.
RDTSC, `KeQueryPerformanceCounter`, `KUSER_SHARED_DATA`, the hypervisor's reference TSC page
and the timeouts of waits and timers all derive from that count, so they agree with each other
and with the amount of code that ran, however slowly it was emulated. A timing check sees a
fast machine.

When all guest threads wait, time skips to the next timeout, so sleeping takes no real time (in
an endless loop, 10 ms from the 1000th time on). A thread that only gets no processor of the
host does not count as waiting: how busy the host is makes no difference to the guest. A client
(`--client`) is outside: once the guest did nothing for 10 ms, time also skips while it thinks.
