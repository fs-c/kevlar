# KEVLAR (Linux port)

KEVLAR is a Unicorn-based x64 Windows kernel-driver emulator. It maps a `.sys` image at a
synthetic kernel base, builds enough of a Windows kernel environment for it, resolves imports to
host implementations/stubs, and runs `DriverEntry` without loading the driver on the host.

This directory is the Linux port of the KEVLAR source release, plus the compatibility layer and
driver-run fixes needed to run `example.sys`.

## Requirements

- Linux x86_64
- `clang++` with C++20 support
- Python 3 with the `unicorn` Python package (2.1.4; its `include/` and `lib/libunicorn.so.2`
  are used by the build)
- Bundled `extern/Zydis` static library

The build script locates Unicorn through `python3 -c 'import unicorn'`. Override `CXX`, `UC_INC`,
or `UC_LIB` if needed.

## Build

```sh
cd kevlar
./build.sh
```

This produces `build/kevlar`. `build/` is generated output and is ignored by git.

## Run

From this directory:

```sh
./build/kevlar ../example.sys
```

Or from the repository root:

```sh
kevlar/build/kevlar example.sys
```

KEVLAR writes its log and virtual filesystem/registry state next to the executable:

- `build/kevlar.log`
- `build/Example/vfs/`
- `build/Example/vreg/`
- `build/threads/` (per-thread logs when a driver spawns threads)

The process stays alive while spawned driver threads are running. Use `timeout` or `Ctrl-C` for a
bounded run. `KEVLAR_PAUSE=1` keeps the original pause prompt behavior.

## Options

| Option | Meaning |
|---|---|
| `--diag` | Enable diagnostic hooks and verbose logging (slow) |
| `--no-seh` | Disable SEH dispatch |
| `--modreads` | Log module reads |
| `--intel` | Enable Intel CPU spoofing |
| `--vgk-override` | Override VGK `STATUS_ACCESS_DENIED` |
| `--msr-fallback` | Install per-instruction `rdmsr`/`wrmsr` fallback (slow; off by default) |
| `--devirt` | Upstream devirtualization flag; currently a no-op in the released source |

## Layout

- `KEVLAR/` — original KEVLAR driver emulator source (API handlers, hooks, loader, diagnostics)
- `libs/` — bundled Logger, PEMapper, and SymParser helpers
- `port/` — Linux/Win32 compatibility layer (`win32_compat.*`)
- `extern/Zydis/` — vendored Zydis headers and static library
- `build.sh` — Linux build script
- `build/` — generated executable and runtime files (ignored)

## Current status

Verified with `example.sys`:

- `DriverEntry` returns `0x0` and logs `DriverEntry completed successfully`.
- Example creates `\Device\Example` and `\DosDevices\Example`, registers/starts its filter, and
  spawns its worker thread (thread 256).
- `ZwOpenFile` on `\SystemRoot\system32\{ntoskrnl.exe,hal.dll,drivers\fltMgr.sys,ci.dll}` is
  backed by `build/`; `IoQueryFileDosDeviceName` returns a guest `OBJECT_NAME_INFORMATION`.
- `MmCopyMemory` copies the requested bytes from mapped system modules.
- `\Driver` and `\FileSystem` directory enumeration returns synthetic entries; `ObOpenObjectByName`
  / `ObReferenceObjectByHandle` return guest driver objects for the scanned driver names.
- The synthetic process list contains System (PID 4), `Service.exe` (PID 4100), and
  `Game.exe` (PID 4096); Example looks up, suspends, and resumes the latter two.
- The worker thread exercises `\??\` open, process enumeration, module scanning, port I/O, and
  random/mutex loops, and remains alive.

Known gaps to be aware of when interpreting traces:

- Filter callbacks registered with `FltRegisterFilter` are not dispatched by the emulator; the
  filter-manager routines resolved through `FltGetRoutineAddress` are implemented but are only
  reached if the driver calls them directly.
- `FltReadFile` / `FltQueryInformationFile` zero-fill output; `FltGetVolumeProperties`,
  `FltGetDiskDeviceObject`, and `FltGetVolumeFromInstance` remain minimal.
- `PsGetProcessPeb`, `PsGetProcessWow64Process`, `ObQueryNameString`, and `ZwQueryDirectoryFile`
  are not populated with real PEB/WoW64/file data.
- `\??\` opens the VFS root as a directory handle; `ZwCreateSection` on it yields an empty
  section.
- `ci.dll` is a placeholder, not a real Windows code-integrity module.
- `--devirt` is a no-op flag in the released KEVLAR source.
