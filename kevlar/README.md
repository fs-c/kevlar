# KEVLAR

KEVLAR runs Windows kernel drivers on Linux without a Windows kernel. It maps an x64 `.sys` file into a
[Unicorn](https://www.unicorn-engine.org/) engine, sets up the kernel structures that a driver expects, implements
kernel functions on the host, and runs `DriverEntry` and the threads, timers and callbacks that it starts. Several
drivers can run together, and so can [programs](#programs) that use them. Everything they do is logged.

It is meant for looking at what a driver does, including packed and obfuscated ones. The guest only gets to see
emulated memory, and a file system and registry in a directory of their own.

New here? [You have a driver: do this](../docs/getting-started.md). The commands below are for the top directory of
the repository, with KEVLAR built in `build` ([how](../README.md#building)).

| More about | |
| --- | --- |
| making things happen | [docs/scenarios.md](docs/scenarios.md) |
| what a run writes | [docs/output.md](docs/output.md) |
| what does not work as on Windows | [docs/limitations.md](docs/limitations.md) |
| changing KEVLAR | [CONTRIBUTING.md](../CONTRIBUTING.md) |

## Running

```sh
build/kevlar example.sys
build/kevlar --modules modules lower.sys upper.sys     # in this order, as at boot
```

A run ends when `DriverEntry` returned, all threads ended and no timer is pending; with programs, when all of these
ended; or at `--timeout`. The first Ctrl-C (or `SIGTERM`) ends it with all its outputs too, the second one at once.

The log ends with a list of *problems*: what did not go as it was asked for, such as a scenario step that failed or a
program that crashed. After them come the [*gaps*](docs/output.md#gaps): where KEVLAR differed from Windows. Neither
changes the exit code, unless `--strict` is given.

| Exit code | Meaning |
| --- | --- |
| 0 | every `DriverEntry` succeeded; also after a timeout |
| 1 | the run could not start |
| 2 | a `DriverEntry` failed or did not return |
| 3 | KEVLAR crashed |
| 4 | with `--strict`: there are problems, or gaps that were not accepted |
| 5 | an output is missing or incomplete, such as on a full disk |
| 130, 143 | ended by Ctrl-C or `SIGTERM` |

Exit codes of programs are in `summary.json`.

### Outputs and state

Each run writes to a directory of its own: `kevlar-out/example.sys`, then `kevlar-out/example.sys-2`, or that of
`--out`. `kevlar-out/latest` is a link to the newest without `--out`. Start with the end of `kevlar.log`, then read
`summary.json`.

The directory also has the guest's file system (`vfs/`) and registry (`vreg/`). Each run starts with new ones, and
removes all that an earlier run left in its `--out`; `--keep-state` goes on with its files and registry instead.
KEVLAR does not start where that would destroy something of yours: files in `vfs/` or `vreg/` that were changed after
the run, or, in a directory that is not of a run, files with the names of its outputs. Other files stay as they are. To
give the guest files of your own, use `--file` or `--seed`.

## Options

`build/kevlar --help` has all of them. This is what they are for:

| To | |
| --- | --- |
| give the driver the real kernel and other drivers | `--modules`, with files of Windows 11 24H2 in one flat directory |
| give it files, or the state of another run | `--file`, `--seed` |
| give it the registry of a Windows | `--registry` |
| let it find a process that it waits for | `--process` |
| run its service or client | `--program`, `--dlls` |
| send it requests, start processes, open handles | `--scenario`, `--client` |
| go on although `DriverEntry` fails | `--override-status` |
| be sure that it ends | `--timeout` |
| have a script notice what went wrong | `--strict`, `--accept-gap` |
| have all calls and messages as JSON | `--json` |
| see why it takes a branch | `--at`, `--trace-routine` |
| get the unpacked image | `--dump-image` |

`--config FILE` reads options from a file, one per line. Paths in it are relative to the file.

```conf
driver   lower.sys
driver   upper.sys
program  client.exe
program-args  --verbose
process  game.exe:0x1000    # one that only drivers and programs see
```

## Programs

`--program FILE` runs an x64 program in a process of its own once the drivers have started. It can be repeated, and
works without a driver too. The options `--program-args`, `--program-path` and so on belong to the `--program` before
them.

```sh
build/kevlar example.sys --program client.exe --dlls /path/to/System32
```

- **DLLs** come from `--dlls`. Some of them run their own code, down to the system calls: `ntdll.dll`,
  `kernelbase.dll`, `kernel32.dll`, the C and C++ runtimes and those for security and cryptography. Functions of
  others are [gaps](docs/output.md#gaps), unless KEVLAR implements them. Without a DLL, KEVLAR's functions stand in
  for it. A program that makes system calls itself needs `ntdll.dll`, which has their numbers. Texts come from the
  language files, `en-US/*.mui` in the same directory.
- **Signatures** are only checked with `--registry`. Without it, all files are trusted, which is a gap.
- **Drivers** see the programs, their threads, images and handles through their callbacks. They can attach to a
  process, map and copy its memory, change its handles, suspend and end it, and queue APCs to its threads. The file
  functions of programs go through minifilters. `\\.\Name` opens the device of a driver.
- **Files, registry, events and sections** are shared by programs and drivers.
- **Programs can start others**, from the guest's files or from those of `--dlls`. Handles are inherited, and pipes
  and objects with names work between them. `--pipe-message` stands for a client of the program's first pipe.
- **Services**: a program can install a driver or a program as a service, and start it. If a driver of the command
  line has the same name or content as the file, it is used instead: this is the way to run an unpacked version of it.
  A program of the command line that is a service runs as if the system had started it.
- **Rights**: all programs run as SYSTEM.
- **Console**: what programs print is in the log and in `console.txt`. They find the end of the input when they read.
- **Exceptions** reach vectored handlers, `__try` and `catch` blocks, and the filter for unhandled ones. Without a
  handler, the program ends with the code of the exception, which is a problem of the run.

## No gaps left

What a run shows can be relied on once it has no [gaps](docs/output.md#gaps). A driver that takes a wrong turn often
does so right after one. To get rid of them:

1. **Supply what is missing**: the files that `missing` gaps and `missing_modules` name, with `--modules`, `--dlls`,
   `--registry` or `--file`.
2. **Implement what is `unimplemented`**: [adding a kernel function](../CONTRIBUTING.md#adding-a-kernel-function) is
   often a few lines. `failed` is a mistake in KEVLAR.
3. **Accept what makes no difference**, once you know why it does not, with `--accept-gap "KIND KEY"`. A configuration
   file has room for the reason:

```conf
driver      example.sys
strict
accept-gap  "ignored raised IRQLs"    # nothing else runs that it would have to keep out
```

With `--strict`, a run then fails as soon as there is a new one. The log also names accepted gaps that did not occur, so
that they can go.

What drivers registered for and nothing in the run caused is no gap. The end of the log and `not_reached` in
`summary.json` list it: a [scenario or client](docs/scenarios.md) can make it happen.

## Looking closer

- `--at "PLACE log"` shows an instruction with the values of its operands each time it runs. It can also set registers
  and flags (`set zf=1 rcx=5`), go on elsewhere (`jump PLACE`), or return from a function that was just called
  (`return 0`). The driver's code stays as it is, so checks of its own bytes find nothing.
- `--trace-routine PLACE` logs what a callback, a dispatch routine or a thread reads and writes, apart from its own
  stack and code. Targets have names: `ETHREAD+0x90`.
- `--record "ROUTINE PLACE"` writes each instruction and memory access of a thread to a file, from when it gets to
  `ROUTINE` until `PLACE` runs. That is slow, and the files are large: `limit=N` ends it after `N` instructions, and
  `jumps` leaves out all but where jumps went, which is enough for deobf. For a whole recording, `kevlar-provenance
  record-4100.bin rax` says where the last value of a register came from.
- `--dump-image` writes the driver as it is in memory at the end: unpacked, with the data that it wrote.
- `--diag` logs each call with its arguments, and the last instructions before a failure. It is very slow.

A `PLACE` is an RVA (`0x1234`, `drv+0x1234`) or an export (`Export+0x10`) of the first driver. Others need the file's
name: `upper.sys+0x1234`, `upper.sys!Export`. Logs write addresses the same way. `--record` also takes places in
programs and their DLLs. `--trace-routine` and `--record` do not see the thread that runs `DriverEntry`; `--at` does.

`kevlar/tools/compare_runs.py A B` says what two runs did differently.

## Time

The guest's time comes from the number of instructions that ran, not from the host's clock: one cycle each at 3 GHz,
and fixed costs for calls of the kernel, `rdtsc` and `cpuid`. All sources of time agree with each other, however slow
the emulation is, and a check of timing sees a fast machine. How busy the host is makes no difference either. Once all
threads of the guest wait, time skips to the next timeout: a driver that sleeps for a minute does so in milliseconds.
`--timeout` and `--linger` are in seconds of the host, the times of scenarios in seconds of the guest.
