#!/usr/bin/env python3
"""Compares what deobf finds in the real samples between two versions of it.

Usage: baseline.py record [--set quick|full|huge] [--texts DIR] [--code DIR] [--jobs N] [--repeat N] -o FILE
       baseline.py compare OLD NEW
       baseline.py accept --reason WHY NEW

record runs resolve, then check-lift and trace on each function that samples/samples.json lists in a
set, the slowest first, and writes what they found to FILE. quick has many small functions, full
the slow ones, and huge two that take as long as the largest of full and reach nothing that it
does not, but from other entries. With --code, it runs the deobf package in DIR, such as
that of a worktree of another commit. Each function has a limit by the clock (LIMITS), so whether it
is finished can depend on how busy the machine is: record does everything --repeat times (2), and where
the results differ, the site is unstable, which compare counts but does not judge.

With --texts, it is about what read makes of the functions of quick, for a change that is only to that: it leaves out
check-lift and trace, does everything once and with fewer runs, and writes the texts to DIR. It names those that are not as they were in
DIR, and keeps what was there as NAME.before.c.

compare says what NEW lost and gained against OLD. There is no ground truth for the samples, so
  conflict   both are proven and cannot both be right, check-lift finds a new difference, a run
             of the function (trace) went where NEW rules it out, or what read makes of it does
             something else (check-read; only recorded for quick)
  lost       proven before and now open, wider, or not reached; or the function no longer finishes
  gained     the other way around: worth checking, as a wrong proof looks like this too
  slower     by more than half and 5 s
A conflict or a loss is a failure (exit code 1). A loss may be right, where the proof was not:
accept makes NEW the baseline of its set, samples/baselines/SET.json, and keeps WHY in it.

The samples are not in git, and neither are the baselines; see samples/README.md.
"""

import argparse
import collections
import concurrent.futures
import datetime
import functools
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"
LIMITS = {"quick": 45, "full": 1500, "huge": 1500}  # seconds for resolve, and for check-lift, of one function
OPEN = "open"


@functools.cache  # they are large
def checked(path, sha256):
    """Whether a file has a hash."""
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest() == sha256


def sample(name, entry):
    """The path of a sample, checked against its hash."""
    path = SAMPLES / name
    if not path.exists():
        raise SystemExit(f"{path} is missing: see samples/README.md")
    if not checked(path, entry["sha256"]):
        raise SystemExit(f"{path} is not the file that samples.json describes")
    return path


def run(code, limit, *arguments, apart=False):
    """(exit code or None after limit seconds, output, seconds) of a command of deobf. apart: to leave out what it says on stderr, if there is more."""
    environment = {**os.environ, "PYTHONPATH": str(code), "PYTHONDONTWRITEBYTECODE": "1"}
    started = time.time()
    try:
        done = subprocess.run([sys.executable, "-m", "deobf", *map(str, arguments)], env=environment, cwd=code,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE if apart else subprocess.STDOUT, text=True, timeout=limit)
    except subprocess.TimeoutExpired:
        return None, "", limit
    return done.returncode, done.stdout or done.stderr or "", time.time() - started


def source(code, module):
    """The file of a module of deobf in that version of it, or None: some have them in packages."""
    return next((code / "deobf").rglob(f"{module}.py"), None)


def look_at(code, path, rva, limit, lift_jobs, reads=False, texts=None):
    """What deobf finds in one function. texts: the directory for what read makes of it, to do only that."""
    parallel = ["--jobs", lift_jobs] if lift_jobs > 1 and '"--jobs"' in source(code, "check_lift").read_text(encoding="utf-8") else []
    with tempfile.TemporaryDirectory() as directory:
        out = Path(directory) / "jumps.json"
        status, text, seconds = run(code, limit, "resolve", "--quiet", "--json", out, path, rva)
        if status is None or not out.exists():
            return {"finished": False, "why": "timeout" if status is None else text.strip().splitlines()[-1:], "seconds": round(seconds, 1)}
        found = json.loads(out.read_text(encoding="utf-8"))
        sites = {s: [j["status"], sorted(j["targets"])] for kind in ("jumps", "indirect_calls") for s, j in found[kind].items()}
        resolved = {"finished": True, "seconds": round(seconds, 1), "blocks": len(found["leaders"]), "sites": sites, "one_way": found["one_way"]}
        if texts:
            return {**resolved, "read": check_read(code, path, out, rva, 20), "text": write_text(code, path, out, rva, texts)}
        status, text, lift_seconds = run(code, limit, "check-lift", "--trials", "4", *parallel, path, out, rva)
        traced = trace(code, path, out, rva, Path(directory) / "run.json") if source(code, "trace") else None
        read = check_read(code, path, out, rva) if reads and source(code, "check_read") else None
    # A unit that differs after reading an undefined flag is not a mistake (see check_lift.py).
    differ = [m.group(1) for m in re.finditer(r"^([tc]_[0-9a-f]+) \((?!.*\[reads undefined)", text, re.M)]
    checked = re.search(r"(\d+) checked in", text)
    # What the function does when it runs is the only truth there is, for the ways that the runs take.
    return {
        **resolved,
        "lift": {"exit": status, "checked": int(checked.group(1)) if checked else 0, "differ": sorted(set(differ)), "seconds": round(lift_seconds, 1)},
        **({"trace": traced} if traced else {}), **({"read": read} if read else {}),
    }


def trace(code, path, jumps, rva, out):
    """What runs of the function say of what resolve found: {"wrong": sites that went where it
    rules out, "ran": how many of the computed jumps and calls ran}."""
    status, text, _ = run(code, 120, "trace", "--runs", "100", "--seconds", "20", "-o", out, path, jumps, rva)
    if status not in (0, 3):  # 3: no run returned, or the function is not in the file
        return {"wrong": [], "ran": 0, "failed": text.strip().splitlines()[-1:]}
    status, text, _ = run(code, 60, "check-jumps", "compare", "--json", jumps, out, apart=True)
    if status not in (0, 1, 3, 4):  # 3: some that ran are open. Where they were not, compare says that they are lost
        return {"wrong": [], "ran": 0, "failed": text.strip().splitlines()[-1:]}
    said = json.loads(text) if status != 4 else {"wrong_targets": [], "wrong_one_way": []}  # 4: nothing ran that could be compared
    return {"wrong": sorted(w["site"] for w in said["wrong_targets"] + said["wrong_one_way"]), "ran": len(json.loads(out.read_text(encoding="utf-8"))["targets"])}


def check_read(code, path, jumps, rva, runs=40):
    """How runs of what read makes of the function compare: {"same": how many, "differ": how many}, or
    {"failed": why}."""
    status, text, _ = run(code, 120, "check-read", "--runs", runs, "--jobs", "8", path, jumps, rva)  # hashes that read searches take minutes with one thread
    if status not in (0, 1, 3, 4) or not (ends := re.search(rf"^{rva}: (.*)$", text, re.M)):
        return {"failed": "timeout" if status is None else text.strip().splitlines()[-1:]}
    return {what: int(m[1]) if (m := re.search(rf"(\d+) {what}\b", ends[1])) else 0 for what in ("same", "differ")}


def write_text(code, path, jumps, rva, directory):
    """Has read write the text of a function to a directory, and says whether it is "new", "changed" or the "same" as there, or {"failed": why}."""
    out = directory / f"{path.stem}-{rva}.c"
    before = out.read_bytes() if out.exists() else None
    status, said, _ = run(code, 120, "read", "-o", out, path, jumps, rva)
    if status not in (0, 3):  # 3: something is missing in it, which it says
        return {"failed": "timeout" if status is None else said.strip().splitlines()[-1:]}
    if before is None or before == out.read_bytes():
        return "new" if before is None else "same"
    out.with_suffix(".before.c").write_bytes(before)
    return "changed"


def merge(runs):
    """One result of several runs of the same function: "unstable" has the sites that differ."""
    done = [r for r in runs if r["finished"]]
    if len(done) < len(runs):
        return {**(done or runs)[0], "finished": bool(done), "unstable": ["everything"] if done else []}
    first, unstable = done[0], set()
    for other in done[1:]:
        for key in ("sites", "one_way"):
            unstable |= {s for s in first[key].keys() | other[key].keys() if first[key].get(s) != other[key].get(s)}
    return {**first, "unstable": sorted(unstable), "seconds": min(r["seconds"] for r in done)}


def record(args):
    manifest = json.loads((SAMPLES / "samples.json").read_text(encoding="utf-8"))
    code = args.code.resolve()
    if args.texts:
        args.texts = args.texts.resolve()  # the commands run in the directory of the code
        args.texts.mkdir(parents=True, exist_ok=True)
    work = [(name, sample(name, entry), rva) for name, entry in manifest.items() for rva in entry.get("functions", {}).get(args.set, [])]
    # The slowest first, by the accepted baseline, so that none of them is left for the end.
    accepted = SAMPLES / "baselines" / f"{args.set}.json"
    known = json.loads(accepted.read_text(encoding="utf-8"))["functions"] if accepted.exists() else {}
    work.sort(key=lambda w: -known.get(f"{w[0]} {w[2]}", {}).get("seconds", 1e9))
    runs = collections.defaultdict(list)
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        futures = {pool.submit(look_at, code, path, rva, args.limit or LIMITS[args.set], 1 if args.set == "quick" else 6, args.set == "quick", args.texts): (name, rva) for _ in range(args.repeat) for name, path, rva in work}
        for number, future in enumerate(concurrent.futures.as_completed(futures), 1):
            name, rva = futures[future]
            runs[f"{name} {rva}"].append(future.result())
            if sys.stderr.isatty() or number % 50 == 0:
                print(f"{number} of {len(futures)}", end="\r" if sys.stderr.isatty() else "\n", file=sys.stderr, flush=True)
    git = lambda *a: subprocess.run(["git", *a], cwd=code, capture_output=True, text=True).stdout.strip()
    version = git("rev-parse", "--short", "HEAD") + ("-dirty" if git("status", "--porcelain", "deobf", "native") else "")
    data = {"set": args.set, "version": version, "date": datetime.date.today().isoformat(), "functions": {key: merge(runs[key]) for key in sorted(runs)}}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    functions = data["functions"].values()
    sites = [site for f in functions if f["finished"] for site in f["sites"].values()]
    print(f"{version}: {sum(f['finished'] for f in functions)} of {len(functions)} functions finished; "
          f"{sum(s[0] == 'proven' for s in sites)} of {len(sites)} computed jumps and calls proven; "
          + ("" if args.texts else f"{sum(f['lift']['checked'] for f in functions if f['finished'])} units checked, "
          f"{sum(len(f['lift']['differ']) for f in functions if f['finished'])} differ; "
          f"{sum(f.get('trace', {}).get('ran', 0) for f in functions)} jumps ran, {sum(len(f.get('trace', {}).get('wrong', ())) for f in functions)} of them where they cannot; ") +
          f"read: {sum(bool(f.get('read', {}).get('same')) for f in functions)} functions do the same, {sum(bool(f.get('read', {}).get('differ')) or 'failed' in f.get('read', {}) for f in functions)} not; "
          f"{sum(len(f['unstable']) for f in functions)} unstable sites")
    return told(args.texts, data["functions"]) if args.texts else 0


def told(directory, functions):
    """Says what became of the texts in a directory. The exit code: whether some could not be written."""
    became = collections.defaultdict(list)
    for key, found in functions.items():
        text = found.get("text", {"failed": "resolve does not finish"})
        became["failed" if isinstance(text, dict) else text].append(key)
        if text not in ("new", "same"):
            print(f"{key}: {text}")
    print(f"{directory}: " + ", ".join(f"{len(keys)} {what}" for what, keys in sorted(became.items())))
    return int("failed" in became)


def judge(old, new):
    """What became of a computed jump or call, or None if nothing did."""
    if old == new:
        return None
    settled = ("proven", "import", "pointer")
    if old is None:
        return "gained" if new[0] in settled else None
    if new is None:
        return "lost" if old[0] in settled else None
    if old[0] == "proven" and new[0] == "proven":
        a, b = set(old[1]), set(new[1])
        return "gained" if b < a else "lost" if a < b else "conflict"
    if old[0] in settled and new[0] in settled:
        return "conflict"
    if old[0] in settled or new[0] in settled:
        return "lost" if old[0] in settled else "gained"
    return None  # open for another reason


def compare(old, new):
    """[(what, function, text)]"""
    out = []
    show = lambda s: "not reached" if s is None else f"{s[0]} {' '.join(map(hex, s[1]))}".strip()
    for key in sorted(old["functions"].keys() | new["functions"].keys()):
        a, b = old["functions"].get(key), new["functions"].get(key)
        if a is None or b is None:
            out.append(("lost" if b is None else "gained", key, "only in one of the two files"))
            continue
        if a["finished"] != b["finished"]:
            out.append(("lost" if a["finished"] else "gained", key, "does not finish" if a["finished"] else "finishes now"))
        if not a["finished"] or not b["finished"]:
            continue
        unstable = set(a["unstable"]) | set(b["unstable"])
        if "everything" in unstable:
            out.append(("unstable", key, "finishes only sometimes"))
            continue
        for site in sorted(a["sites"].keys() | b["sites"].keys(), key=lambda s: int(s, 16)):
            x, y = a["sites"].get(site), b["sites"].get(site)
            if what := judge(x, y):
                out.append(("unstable" if site in unstable else what, key, f"{site}: {show(x)} -> {show(y)}"))
        for site in sorted(a["one_way"].keys() | b["one_way"].keys(), key=lambda s: int(s, 16)):
            x, y = a["one_way"].get(site), b["one_way"].get(site)
            if x != y:
                what = "gained" if x is None else "lost" if y is None else "conflict"
                out.append(("unstable" if site in unstable else what, key, f"{site}: one-way {x and hex(x)} -> {y and hex(y)}"))
        lifted = "lift" in a and "lift" in b  # not with --texts
        if lifted and (worse := set(b["lift"]["differ"]) - set(a["lift"]["differ"])):
            out.append(("conflict", key, f"check-lift: {' '.join(sorted(worse))} differ"))
        before, now = a.get("trace", {}), b.get("trace", {})
        if worse := set(now.get("wrong", ())) - set(before.get("wrong", ())):
            out.append(("conflict", key, f"trace: {' '.join(sorted(worse))} went where resolve rules it out"))
        if "failed" in now and "failed" not in before:
            out.append(("lost", key, f"trace does not finish: {now['failed']}"))
        before, now = a.get("read", {}), b.get("read", {})
        if now.get("differ") and not before.get("differ"):
            out.append(("conflict", key, "check-read: what read makes of it does something else"))
        if "failed" in now and "failed" not in before:
            out.append(("lost", key, f"check-read: {now['failed']}"))
        if lifted and a["lift"]["exit"] == 0 and b["lift"]["exit"] not in (0, 1, 4):
            out.append(("lost", key, "check-lift does not finish"))
        if b["seconds"] > 1.5 * a["seconds"] + 5:
            out.append(("slower", key, f"{a['seconds']} s -> {b['seconds']} s"))
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    recording = commands.add_parser("record")
    recording.add_argument("--set", default="quick")
    recording.add_argument("--code", type=Path, default=ROOT)
    recording.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) * 5 // 8))
    recording.add_argument("--texts", type=Path, metavar="DIR", help="only look at what read makes of the functions, and write that here")
    recording.add_argument("--repeat", type=int, help="2 if not given, and 1 with --texts")
    recording.add_argument("--limit", type=int, help="seconds for resolve, and for check-lift, of one function")
    recording.add_argument("-o", "--output", type=Path, required=True)
    comparing = commands.add_parser("compare")
    comparing.add_argument("old", type=Path)
    comparing.add_argument("new", type=Path)
    accepting = commands.add_parser("accept")
    accepting.add_argument("--reason", required=True)
    accepting.add_argument("new", type=Path)
    args = parser.parse_args()
    if args.command == "record":
        if args.set not in LIMITS and not args.limit:
            parser.error("a set of its own needs --limit")
        args.repeat = args.repeat or (1 if args.texts else 2)
        if args.texts and (args.repeat > 1 or args.set != "quick"):
            parser.error("--texts is for the functions of quick, once each")
        return record(args)
    new = json.loads(args.new.read_text(encoding="utf-8"))
    if args.command == "accept":
        target = SAMPLES / "baselines" / f"{new['set']}.json"
        history = json.loads(target.read_text(encoding="utf-8")).get("history", []) if target.exists() else []
        new["history"] = [*history, {"version": new["version"], "date": new["date"], "reason": args.reason}]
        target.parent.mkdir(exist_ok=True)
        target.write_text(json.dumps(new, indent=1) + "\n", encoding="utf-8")
        print(f"{target} is of {new['version']} now")
        return 0
    old = json.loads(args.old.read_text(encoding="utf-8"))
    found = compare(old, new)
    for what in ("conflict", "lost", "gained", "slower", "unstable"):
        for _, key, text in (f for f in found if f[0] == what):
            print(f"{what:8}  {key}  {text}")
    counts = collections.Counter(what for what, _, _ in found)
    print(f"{old['version']} -> {new['version']}: {dict(counts) or 'no change'}")
    return int(bool(counts["conflict"] or counts["lost"]))


if __name__ == "__main__":
    sys.exit(main())
