#!/usr/bin/env python3
"""Measures how much work deobf takes for some real functions, and whether it still finds the same.

Usage: speed.py record [--code DIR] [--jobs N] [--slow] [--only NAME]... -o FILE
       speed.py compare OLD NEW
       speed.py prepare SAMPLE FILE RVA

record runs the commands of "speed" in samples/samples.json and writes the instructions that each took
in user mode, as `perf stat` counts them, with those of opt and clang. That number hardly
depends on what else the machine does (0.1%), unlike seconds, so the commands can run next to each other. With
--code, it runs the deobf package in DIR, such as that of a worktree of another commit; --slow adds the
commands that take minutes.

The commands run with --no-cache: all of their work is measured, also what they would else look up.

compare lists the ratio for each command, and fails if one gives something else than before. A
change that is only to make deobf faster changes nothing of that.

Each command starts from a file in samples/speed/, which is not in git: resolve finds other things after
a change, and what comes after it should be measured on its own. prepare makes a file of jumps fit for
that: `read` gives up callees after two minutes, and what it writes depends on which. So it lists those that take
more than 5 seconds as given up in the file, and the others are far from the limit.
"""

import argparse
import concurrent.futures
import hashlib
import json
import math
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from baseline import ROOT, SAMPLES, sample

LIMIT = 1800  # seconds
QUICK = 5  # seconds of work for a callee


def run(code, command, path, directory):
    """(instructions, seconds, hash of the output) of a command, or why there are none."""
    out, counted = Path(directory) / "out", Path(directory) / "counted"
    places = {"SAMPLE": str(path), "OUT": str(out)}
    arguments = [places.get(a, str(SAMPLES / "speed" / a[1:]) if a.startswith("@") else a) for a in command]
    environment = {**os.environ, "PYTHONPATH": str(code), "PYTHONHASHSEED": "0"}
    started = time.time()
    try:
        done = subprocess.run(["perf", "stat", "-x", ",", "-e", "instructions:u", "-o", counted, sys.executable, "-m", "deobf", "--no-cache", *arguments],
                              env=environment, cwd=code, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=LIMIT)
    except subprocess.TimeoutExpired:
        return f"took more than {LIMIT} s"
    if not out.exists():
        return (done.stdout.strip().splitlines() or [f"exit code {done.returncode}"])[-1]
    fields = [line.split(",") for line in counted.read_text(encoding="utf-8").splitlines() if "instructions" in line]
    if not fields or not fields[0][0].isdecimal():
        return "perf counted nothing: see /proc/sys/kernel/perf_event_paranoid"
    return int(fields[0][0]), time.time() - started, hashlib.sha256(found_in(out.read_bytes())).hexdigest()


def found_in(output):
    """What a command wrote, but for what a file of jumps says of how it was made: that has the version of the code."""
    if not output.startswith(b"{"):
        return output
    return json.dumps({key: value for key, value in json.loads(output).items() if key != "made"}).encode()


def measure(work):
    code, name, command, path = work
    with tempfile.TemporaryDirectory() as directory:
        found = run(code, command, path, directory)
    if isinstance(found, str):
        return name, {"failed": found}
    return name, {"instructions": found[0], "seconds": round(found[1], 1), "output": found[2]}


def record(args):
    code, work = Path(args.code).resolve(), []
    for name, entry in json.loads((SAMPLES / "samples.json").read_text(encoding="utf-8")).items():
        chosen = {n: c for speed in ("speed", "slow") if speed == "speed" or args.slow or args.only for n, c in entry.get(speed, {}).items() if not args.only or n in args.only}
        if chosen:
            path = sample(name, entry)
            work += [(code, n, command.split(), path) for n, command in chosen.items()]
    out = {}
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        for name, found in pool.map(measure, work):
            out[name] = found
            print(f"{name:16} " + (found.get("failed") or f"{found['instructions'] / 1e9:8.1f} G instructions, {found['seconds']} s"), flush=True)
    args.output.write_text(json.dumps(out, indent=1), encoding="utf-8")
    return int(any("failed" in found for found in out.values()))


def compare(args):
    old, new = (json.loads(path.read_text(encoding="utf-8")) for path in (args.old, args.new))
    ratios, wrong = [], 0
    for name in [n for n in old if n in new]:
        a, b = old[name], new[name]
        if "failed" in a or "failed" in b:
            wrong += "failed" in b
            print(f"{name:16} " + "; ".join(f"{which}: {found['failed']}" for which, found in (("old", a), ("new", b)) if "failed" in found))
            continue
        ratios.append(b["instructions"] / a["instructions"])
        same = a["output"] == b["output"]
        wrong += not same
        print(f"{name:16} {a['instructions'] / 1e9:8.1f} G -> {b['instructions'] / 1e9:8.1f} G  {ratios[-1]:6.1%}" + ("" if same else "  gives something else"))
    if ratios:
        print(f"{'mean':16} {'':25} {math.exp(sum(map(math.log, ratios)) / len(ratios)):6.1%}")
    return int(bool(wrong))


def prepare(args):
    from deobf.program.image import Image
    from deobf.program.jumps import JumpsFile
    from deobf.reading import read

    image, read.CALLEE_PATIENCE, given_up = Image(str(args.sample)), QUICK, None
    while True:  # without some callees, it looks at others
        jumps = JumpsFile.load(args.file)
        if given_up is not None and given_up <= jumps.given_up:
            return 0
        reader, *_ = read.read(image, jumps, args.rva, image.imports)
        given_up = reader.summaries.given_up | reader.resolver.given_up
        jumps.given_up |= given_up
        jumps.save(args.file)
        print(f"{args.file.name}: {len(jumps.given_up)} callees given up", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    recording = commands.add_parser("record")
    recording.add_argument("--code", default=ROOT, help="directory that has the deobf package")
    recording.add_argument("--jobs", type=int, default=6)
    recording.add_argument("--slow", action="store_true", help="the commands that take minutes, too")
    recording.add_argument("--only", action="append", metavar="NAME", help="only this command; repeatable")
    recording.add_argument("-o", "--output", type=Path, required=True)
    comparing = commands.add_parser("compare")
    comparing.add_argument("old", type=Path)
    comparing.add_argument("new", type=Path)
    preparing = commands.add_parser("prepare")
    preparing.add_argument("sample", type=Path)
    preparing.add_argument("file", type=Path)
    preparing.add_argument("rva", type=lambda v: int(v, 16))
    args = parser.parse_args()
    return {"record": record, "compare": compare, "prepare": prepare}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
