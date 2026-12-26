# Scenarios and clients

Drivers that watch the system wait for events: processes and threads that start and end, images that load, handles
that are opened, requests from their service. A scenario makes them happen.

## Scenarios

`--scenario FILE` runs the steps in a file once `DriverEntry` returned. Each has a time in seconds of the guest after
that; `+N` is `N` seconds after the previous step.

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

`by=PID` runs a step in that process: the driver sees it as the current one. The process has to be there, from an
earlier `process-start`, `--process` or `--program`. Without `by`, it is System.

`kevlar --help scenario` has the arguments of all actions. This is what they do:

| Actions | What the driver sees |
| --- | --- |
| `process-start`, `process-exit`, `thread-start`, `thread-exit`, `image-load` | its callbacks for processes, threads and images. It can refuse the start of a process |
| `handle-open` | its object callbacks for a handle to a process or thread. The outcome has the access that they left |
| `open`, `close`, `ioctl`, `read`, `write` | requests to its device, by the device's name or a symbolic link |
| `file-open`, `file-close`, `file-read`, `file-write`, `file-query`, `file-set`, `file-rename`, `file-delete`, `file-list`, `file-map` | operations on the guest's files, which go through its minifilter |

- A device or file has to be opened before other steps use it, with the same `by`. Later steps name a file by the path
  that it was opened with, also after a `file-rename`.
- `file-read` and `file-write` are cached IRPs. With `io=fast` they are fast I/O, and an IRP again if a filter refuses
  that; with `io=paging` they are paging I/O.
- `file-list` needs a directory that was opened with `options=0x21`. `file-map` makes a section, as for a mapped file
  or, with `image=1`, for an image that loads.

Each outcome is in the log (`[scenario ...]`), in `scenario` of `summary.json` and in `events.jsonl`, with the data
that a request returned. A step that could not run is a problem of the run. One that the driver refused is not: its
outcome has the status.

## Clients

A scenario cannot react to what the driver answers. A client can. `--client COMMAND` runs `COMMAND` with `sh` once
`DriverEntry` returned, next to the scenario if there is one. The client

- writes steps to its standard output, one per line. `+N` counts from now, and a step without a time runs at once. It
  has to flush each line: `print(..., flush=True)` in Python.
- reads one JSON object per line from its standard input: `{"event":"driver_entry",...}` first, then
  `{"event":"step",...}` with the outcome of each step, its own and the scenario's (`"source"` says which), and
  `{"event":"error","line":N,...}` for a line that is no step.

The run goes on while the client's output is open. The guest does not wait for the client: when it has nothing to do
for 10 ms, its time skips to the next timeout, also while the client thinks.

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

Both examples run as they are with `build/tests/example.sys`, a driver of KEVLAR's tests.
