# KEVLAR

KEVLAR runs Windows kernel drivers on Linux without a Windows kernel. It maps an x64 `.sys` file
into a [Unicorn](https://www.unicorn-engine.org/) engine, sets up the kernel structures a driver
expects, implements almost 400 kernel functions on the host, and runs `DriverEntry` and the
threads, timers and callbacks that it starts. Everything the driver does is logged.

It is meant for looking at what a driver does, including packed and obfuscated ones. The driver
only gets to see emulated memory and a file system and registry in a directory of their own.

## Building

Requirements: x86-64 Linux, CMake 3.28, clang, and Ninja or Make. The driver tests also need
`lld-link` (part of LLD).

```sh
cmake -B build -G Ninja
cmake --build build
ctest --test-dir build
```

Unicorn and Zydis are used from the system if they are installed and fetched otherwise.

| CMake option         | Default    | Meaning                                       |
| -------------------- | ---------- | --------------------------------------------- |
| `KEVLAR_BUILD_TESTS` | `ON`       | build the tests (fetches GoogleTest)          |
| `KEVLAR_SYSTEM_DEPS` | `ON`       | prefer installed copies of Unicorn and Zydis  |
| `KEVLAR_ARCH`        | `native`   | value for `-march`                            |

## Running

```sh
build/kevlar example.sys
```

Drivers that inspect the kernel image or other system modules need the real files: pass
`--modules DIR` with the Windows system modules. Without them, the guest gets empty stand-ins.

KEVLAR runs until `DriverEntry` returned, all threads ended and no timer is pending, or until
`--timeout`. Everything it writes goes to one directory, `kevlar-out/<driver>` by default:

| Path           | Contents                                                              |
| -------------- | --------------------------------------------------------------------- |
| `kevlar.log`   | the complete log, as printed                                          |
| `threads/`     | the same, split by thread                                             |
| `vfs/`         | the guest's file system, `vfs/C` is `C:\`                             |
| `vreg/`        | the guest's registry, one directory per key                           |
| `modreads.tsv` | reads of system modules (`--modreads`)                                |

`vfs/` and `vreg/` are kept between runs, so files and registry values can be put there up front.

The exit code is 0 if `DriverEntry` succeeded, 1 if the run could not start, 2 if `DriverEntry`
failed or did not return, and 3 if KEVLAR itself crashed.

### Options

`build/kevlar --help` lists all options. The ones that shape what the driver sees:

- `--process NAME[:PID[:TID]]` adds a process. Drivers that wait for a certain program find it
  in the process list and can look it up by id.
- `--override-status CODE` treats a `DriverEntry` result as success.
- `--intel` identifies the processor as an Intel model, whatever the host is.

`--config FILE` reads options from a file, one per line:

```sh
build/kevlar --config driver.conf --timeout 60 example.sys
```

### Debugging a run

- The log names calls without a handler (`Import without a handler`, `No handler for`), and they
  return 0. A driver that takes a wrong turn often does so right after one of these.
- `--diag` logs every call with its arguments, reads of kernel structures, and the last
  instructions before a failure. Expect it to be an order of magnitude slower.

## Layout

| Directory          | Contents                                                             |
| ------------------ | -------------------------------------------------------------------- |
| `src/app`          | command line options                                                 |
| `src/engine`       | the emulator: CPU state, hooks, memory, threads, exceptions          |
| `src/env`          | what the guest finds: processes, files, registry, modules, structures |
| `src/exports`      | which handler implements which kernel function; exported variables   |
| `src/kernel`       | the handlers, by kernel component (`ke`, `mm`, `io`, ...)            |
| `src/nt`           | Windows kernel types and status codes                                |
| `src/pe`           | PE images                                                            |
| `src/win32`        | the Win32 functions that handlers use, implemented on POSIX          |
| `src/diagnostics`  | event recording for `--diag`                                         |
| `tests/unit`       | unit tests                                                           |
| `tests/drivers`    | small drivers that are compiled and run by the tests                 |

### Adding a kernel function

Write a handler in the matching file below `src/kernel` and register it in
`src/exports/ntoskrnl_provider.cpp`:

```cpp
NTSTATUS h_KeExample(PULONG Value) {
    auto HostValue = UcPtr(Value); // arguments are guest addresses
    if (!HostValue) return STATUS_INVALID_PARAMETER;
    *HostValue = 42;
    return STATUS_SUCCESS;
}

Provider::AddFuncImpl("KeExample", h_KeExample);
```

Handlers run on the guest thread that made the call. `UnicornEmu::CallGuest()` calls back into
the driver and `UnicornEmu::RaiseFromHandler()` raises an exception in it.

The sources are compiled with `-fshort-wchar`, as `wchar_t` has two bytes on Windows. The C
library's wide character functions do not work with that; `src/win32` has replacements.

## Limitations

- Kernel structures and version numbers are those of Windows 11 24H2 (build 26100).
- There are no interrupts and no IRQLs, and APCs are not delivered.
- Nothing sends requests to the driver: its dispatch routines, process and image callbacks, and
  minifilter callbacks are registered but never called.
- Processes are entries in a list. They have no address space, PEB or modules.
- The minifilter functions that read files or query volumes return empty data.
- Emulated code can detect the emulation, for instance through timing.
