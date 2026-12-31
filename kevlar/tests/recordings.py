"""Reads the outputs of KEVLAR with what deobf reads them with, such as deobf/deobf/program/recorded.py: that the two agree on their form.

From the environment, as for runs.sh: KEVLAR, MODULES, BIN and OUT. Exits with 77 if deobf is not there."""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

DEOBF = Path(__file__).resolve().parents[2] / "deobf"
if not (DEOBF / "deobf" / "program" / "recorded.py").exists():
    print("there is no deobf to read the recordings with")
    sys.exit(77)
sys.dont_write_bytecode = True
sys.path.insert(0, str(DEOBF))

from deobf.program import recorded  # noqa: E402

KEVLAR, MODULES, BIN, OUT = (Path(os.environ[name]) for name in ("KEVLAR", "MODULES", "BIN", "OUT"))
DRIVER, PROGRAM, OTHER, CALLER = BIN / "threads.sys", BIN / "rounds.exe", BIN / "locks.exe", BIN / "direct.exe"


def run(name, *args):
    """The output directory of a run, and its summary."""
    out = OUT / name
    done = subprocess.run([KEVLAR, "--modules", MODULES, "--out", out, "--timeout", "30", "--linger", "0", *args], stdout=subprocess.DEVNULL, check=False)
    assert done.returncode == 0, done
    return out, json.loads((out / "summary.json").read_text())


def files(recordings):
    return [recording.path.name for recording in recordings]


shutil.rmtree(OUT, ignore_errors=True)

# Two processes of a program that has the same addresses in both, and another one: ten rounds of a loop.
everything, jumps = "rounds.exe!Round rounds.exe!Never", "rounds.exe!Round rounds.exe!Never jumps"
out, summary = run("programs", "--program", PROGRAM, "--program", PROGRAM, "--program", OTHER, "--record", everything, "--record", jumps, "--record", "locks.exe+0x1000 0xffffff0")
found = recorded.find(out, PROGRAM)
assert files(found) == ["record-4100-2.bin", "record-4100.bin", "record-4108-2.bin", "record-4108.bin"], found
assert {recording.base for recording in found} == {0x140000000}
assert files(recorded.find(out, OTHER)) == ["record-4116.bin"]
try:
    recorded.find(out)
    raise AssertionError("it did not ask which program is meant")
except ValueError as error:
    assert "locks.exe, rounds.exe" in str(error), error
with_jumps, whole = (recorded.merged([recording for recording in found if recording.only_jumps == only]) for only in (True, False))
assert with_jumps == whole, (with_jumps, whole)
left, branches, returns = ([sorted(seen.values()) for _, seen in sorted(kind.items())] for kind in whole[:3])
assert branches == [[10, 10], [2, 18]], whole  # in both processes: whether a number is odd, and whether there is another round
assert sorted(map(sum, left)) == [2, 10] and list(map(sum, returns)) == [10], whole  # calls of ExitProcess and Sleep; the other rounds
begins = [state.registers["rcx"] for thread in recorded.states([recording for recording in found if not recording.only_jumps], 0) for states in thread.values() for state in states[:1]]
assert begins[0] == 0, begins  # the number of the first round

# A program that calls a function of a DLL that is there, and others that are only known by name.
out, summary = run("names", "--dlls", BIN / "dlls", "--program", CALLER, "--record", "direct.exe+0x1000 0xffffff0 jumps")
named = set(recorded.functions([recorded.merged(recorded.find(out, CALLER))[0]]).values())
assert {"ntdll.dll!RtlAnswer", "GetProcAddress"} <= named, named

# A thread of a driver, next to a program.
_, summary = run("first", DRIVER)
routine = next(thread["start"] for thread in summary["threads"])
out, summary = run("driver", DRIVER, "--program", PROGRAM, "--record", f"{routine} 0xffffff0", "--record", everything)
drivers = recorded.find(out, DRIVER)
assert drivers == recorded.find(out) and drivers and not set(files(drivers)) & set(files(recorded.find(out, PROGRAM))), drivers
assert drivers[0].base == int(summary["drivers"][0]["base"], 16)
assert any(recorded.merged(drivers)[:3])
assert {item["file"] for item in summary["recordings"]} == {path.name for path in out.glob("record-*.bin")}
try:
    recorded.find(out, OTHER)
    raise AssertionError("it took recordings of another file")
except ValueError as error:
    assert "another file" in str(error), error

# What `deobf survey` and `deobf go` take from runs. They need the packages of deobf, which `mise run setup` installs.
if not (DEOBF / ".venv/bin/python").exists():
    print("ok, but deobf is not set up: its commands were not tried")
    sys.exit(0)


def deobf(command, *args):
    done = subprocess.run([DEOBF / "bin/deobf", command, "--out", OUT / "deobf", *args], env={**os.environ, "DEOBF_CACHE": str(OUT / "cache")}, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    return done.stdout


said = deobf("survey", "--run", out, DRIVER)
assert re.search(rf"^{routine.rpartition('+')[2]} .* thread start routine ", said, re.MULTILINE), said
said = deobf("go", "--run", OUT / "programs", PROGRAM, "Round")
assert " is complete\n" in said and re.search(r"checks .* 3 of 3 blocks, 0 differ; [1-9][0-9]* jumps, 0 differ\n", said), said
print("ok")
