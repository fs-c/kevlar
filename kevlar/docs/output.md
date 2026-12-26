# What a run writes

Everything goes to one directory: that of `--out`, or a new one below `kevlar-out/`. Start with the end of
`kevlar.log`, then read `summary.json`.

| File | Contents |
| --- | --- |
| `kevlar.log` | the log, as printed |
| `threads/thread*.log` | the same, one file for each thread |
| `summary.json` | the whole run in one JSON object: [below](#summaryjson) |
| `events.jsonl` | with `--json`: each call, message and event in order: [below](#eventsjsonl) |
| `coverage.json` | which code of the first driver ran, and where it turned back: [below](#coverage) |
| `coverage.drcov` | the same for disassemblers, such as IDA with Lighthouse |
| `coverage-*.json`, `coverage-*.drcov` | the same for each other driver: `coverage-upper.sys.json` |
| `console.txt` | what programs printed |
| `record-*.bin` | with `--record`: a thread, instruction by instruction: [below](#recordings) |
| `image/*.sys` | with `--dump-image`: each driver as it is in memory at the end, as a PE file |
| `image/*.pointers.tsv` | the values in that image that lead to functions: RVA, tab, `DLL!Function` |
| `modreads.tsv` | with `--modreads`: what drivers read of system modules, and from where |
| `vfs/` | the guest's file system: `vfs/C` is `C:\` |
| `vreg/` | the guest's registry: a directory for each key, a file for each value |

Addresses in a driver are written as `drv+0x1234` for the first one, and with the file's name for others:
`upper.sys+0x1234`. The number is the RVA.

Drivers that poll write the same lines again and again. In the log, a block of lines that repeats is written twice and
then counted; `--no-fold` turns that off.

## summary.json

It is there from the start of a run, where `run.end` is `running`. If that is still so later, the run was killed. A
run that KEVLAR did not survive has only the first five members, one that could not start only the first six.

| Member | Contents |
| --- | --- |
| `made` | what the file was made by: KEVLAR's version and commit, and the command line |
| `run` | how it ended (`end`), the exit code, how long it took, and the outcome of `programs` and of the `client` |
| `problems` | what did not go as asked for: [below](#problems) |
| `files` | the outputs. The next run with the same `--out` removes these |
| `prepared` | what was in `vfs/` and `vreg/` and is not of a run. The next run does not remove it |
| `drivers` | each driver: its file with SHA-256, base and size, the result of `DriverEntry`, dispatch routines, coverage |
| `driver_entry`, `dispatch`, `coverage` | the same for the first driver |
| `threads` | the guest's threads, where they started, and how they ended |
| `callbacks` | what drivers registered to be called for, from where, and how often that happened |
| `apcs` | APCs by routine: how many were queued, and what became of them |
| `scenario` | the outcome of each step of the [scenario and the client](scenarios.md) |
| `calls` | each function that was called: how often, from where, and with which results |
| `counts` | exceptions, unmapped accesses, port I/O, MSRs, `rdtsc`, `cpuid` and the like, by place |
| `gaps` | where KEVLAR differs from Windows: [below](#gaps) |
| `not_reached` | what drivers registered for and nothing in the run caused: callbacks, file operations, requests to devices |
| `missing_modules` | files for `--modules` that would make driver objects real which KEVLAR made up |
| `probes` | how often each `--at` ran |
| `recordings` | the files of `--record`, of what they are, and whether they are complete |

`run.end` is `idle` (nothing left to run), `exit` (all programs ended), `timeout`, `interrupted`, `failed` (it did not
start), `crashed` or `running`.

## Problems

Problems are what you have to know before you trust the results: a step of a scenario that could not run, a program
that crashed, a place that no thread came to, an output that is not complete. The log lists them at its end. Each has
a `kind` that scripts can rely on ([`problems.h`](../src/base/problems.h) has all), a `text`, and a `count`. With
`--strict`, the exit code is 4 if there are any, or gaps that were not accepted.

## Gaps

Where the emulation differs from Windows, it says so, and goes on. The log has a line that starts with `[gap]` for the
first few times of each, and a list of all at its end, the most frequent first.

| Kind | Meaning |
| --- | --- |
| `unimplemented` | there is no implementation: the driver gets an error, zeroes or nothing |
| `invented` | made-up data, such as a driver object without its module, or unmapped memory that reads as zeroes |
| `ignored` | a request that succeeds without an effect |
| `undelivered` | something that Windows would do and KEVLAR never does: an interrupt, some APCs, a registry callback |
| `missing` | a file or module that the run lacks, once a driver or program needs it: it imports from it, opens it or reads it |
| `failed` | a mistake in KEVLAR: a handler threw an exception. It is a problem, too |

In `summary.json`, each has a `key`, an `example` and its `callers`, and `accepted` if `--accept-gap` names it. Those
right before the place where a driver gives up matter most, but the goal is to have
[none left](../README.md#no-gaps-left).

## events.jsonl

One JSON object per line, in order. Each has a number (`seq`), the guest's time in microseconds (`t`), the guest's
thread (`tid`) and a `kind`:

| Kind | One for each |
| --- | --- |
| `call` | call of a function, with arguments, result, caller, and what its handler logged |
| `log` | other line of the log |
| `gap` | gap that is logged |
| `driver_entry` | `DriverEntry` that ended |
| `thread_start`, `thread_end` | thread |
| `callback_registered`, `callback` | callback that a driver registers, and that KEVLAR calls |
| `apc` | APC that was delivered |
| `scenario` | step of the scenario or client, with its outcome |
| `probe` | `--at "PLACE log"` that ran, with all registers |
| `access` | memory access of a thread that `--trace-routine` follows |

The same function with the same caller and result is only written 20 times and then counted in `summary.json`:
`--call-events` changes that.

## Coverage

`coverage.json` says which blocks of a driver ran, and what led there:

- `origins`: what reached code first, and how much of it. An origin is `DriverEntry` or a step of the scenario or
  client. Threads, timers and APCs have the origin of the code that started them. What programs cause is `unknown`.
- `entry_points`: `DriverEntry`, dispatch routines, callbacks and thread starts, and how often each ran.
- `functions`: each function that ran, by the unwind data of the file, and how much of it.
- `frontier`: conditional jumps of which only one side ever ran, with the comparison before them, and the code that
  was missed. This is where to look for what the driver wants. It leaves out jumps whose other side was reached in
  some other way. In obfuscated code, many of them can never go the other way.
- `outside_images`: code outside of the drivers, such as in pool memory or in programs.

`totals` has the sums, which are also in `summary.json`. Coverage costs little; `--no-coverage` turns it off.

## Recordings

[`record_format.h`](../src/engine/record_format.h) defines the files. `kevlar-provenance` and deobf read them. A
second recording of the same thread is `record-4100-2.bin`.
