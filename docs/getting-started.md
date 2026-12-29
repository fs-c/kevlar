# You have a driver: do this

Build KEVLAR first ([README](../README.md#building)). The commands here are for the top directory of the repository.
They use small drivers that are built with KEVLAR's tests, so you can try them as they are. Then put the file of your
own driver in their place.

## 1. Run it

```sh
build/kevlar --timeout 120 --json --dump-image build/tests/example.sys
```

The last line of the log says where the outputs are: `kevlar-out/example.sys`, and `kevlar-out/example.sys-2` after
the next run. `kevlar-out/latest` leads to the newest. `--out DIR` takes a directory of your choice. `--json` adds
`events.jsonl`, with every call and log message for scripts, and `--dump-image` the driver as it was in memory at the end.

A real driver looks at the kernel and at other drivers, and needs their files. Put these of a Windows 11 24H2 into one
directory: `ntoskrnl.exe`, `hal.dll`, `ci.dll` and `ntdll.dll` from `C:\Windows\System32`, and `fltMgr.sys` and
`Ntfs.sys` from `drivers` below it. Without them, KEVLAR makes do with empty stand-ins, and says so.

```sh
build/kevlar --timeout 120 --json --dump-image --modules /path/to/modules driver.sys
```

## 2. Read the outcome

1. **The end of the log**, which is also in `kevlar.log`: how the run ended, then its *problems* and its *gaps*. A
   problem is something that did not go as you asked. A gap is a place where KEVLAR differs from Windows: if the
   driver gives up early, look at the gaps right before that. The goal is to have
   [none left](../kevlar/README.md#no-gaps-left). `example.sys` has one: `ntoskrnl.exe` is missing, as there was no
   `--modules`.
2. **`summary.json`**: `driver_entry` is the driver's result. `callbacks` and `dispatch` say what it waits for, and
   where in the driver: `drv+0x1234` is RVA `0x1234`. `missing_modules` lists files to add to those of `--modules`.
3. **`coverage.json`**: `frontier` lists the comparisons where the driver turned back. `coverage.drcov` shows in a
   disassembler what ran. Load it onto `image/example.sys`, which `--dump-image` wrote.

[Outputs](../kevlar/docs/output.md) describes all files.

## 3. Make something happen

Most drivers wait for requests and for processes. The end of the log of step 1 lists what never came: for this one,
requests to `\Device\Example`. A scenario sends some:

```sh
cat >build/events.txt <<'END'
1     process-start  client.exe pid=0x2000
+0.5  open           \\.\Example by=0x2000
+0.1  ioctl          \\.\Example 0x222004 in=00112233 out=0x100 by=0x2000
END
build/kevlar --timeout 120 --json --scenario build/events.txt build/tests/example.sys
```

The log and `scenario` in `summary.json` have the outcome of each step, with the bytes that came back. Which control
codes and processes a driver knows is in its comparisons: look at the frontier again after each run.
[Scenarios](../kevlar/docs/scenarios.md) has the other events, and scripts that react to the answers.

To see the values at a comparison, or to make it go the other way:

```sh
build/kevlar --at "ProbeCompare log" --at "ProbeCompare+6 set zf=1" build/tests/probes.sys
```

A place is an RVA such as `0x1234`, or an exported name as here.

## 4. Run it with its service

```sh
build/kevlar --timeout 120 --json build/tests/system.sys --program build/tests/device.exe
```

The program runs once the driver has started, and the run ends when all programs have. A service does not end by
itself, so keep `--timeout`. `run.programs` in `summary.json` has the exit codes: 42 is what `device.exe` ends with if
all went well. What programs print is in `console.txt`, but this one prints nothing, so there is none.

A real program needs the DLLs of a Windows, and its registry files if it checks signatures: `SOFTWARE` and `SYSTEM`
from `System32\config`.

```sh
build/kevlar --timeout 120 --json --modules /path/to/modules --dlls /path/to/System32 --registry /path/to/config driver.sys --program service.exe
```

Windows, sockets and the ports of minifilters do not work: see [limitations](../kevlar/docs/limitations.md).

## 5. Read an obfuscated function

In a protected driver, `dispatch` and `callbacks` lead to code that no disassembler makes sense of.
[deobf](../deobf/README.md) writes such functions as C. It has a [setup](../deobf/README.md#setup) of its own. Then, with
the output of step 1:

```sh
deobf/bin/deobf survey --run kevlar-out/driver.sys /path/to/driver.sys
deobf/bin/deobf go /path/to/driver.sys 0x1400
```

Give both the file of the driver that you ran, not the one in `image/`: that is for [packed](../deobf/README.md#packed-programs)
drivers.

1. `survey` lists the functions. What Windows calls is at the top, such as the dispatch routines, and `protected` says
   that a function needs deobf.
2. `go` writes one of them, here the one at `0x1400`, and compares that with the code. It takes up to 10 minutes, and
   the same command goes on from there. The last lines say where the C is, what is missing in it, and what to do next.
   Read the comment at the top of the C first: it says what was taken for granted.

If jumps stay open, a run in which the function is called can show where they go. `go` writes the options for that:

```sh
build/kevlar --timeout 600 --modules /path/to/modules --config deobf-out/driver.sys/record.conf --scenario build/events.txt driver.sys
```

Then use `deobf go --run DIR` with the output of this run. That of step 1 would not help: only runs with such options
record where jumps go.
