#!/usr/bin/env python3
"""Compares two KEVLAR runs: what the drivers and programs did differently, from their output directories.

Usage: compare_runs.py [--json] [--all] A B

A and B are output directories (--out). Compares summary.json (how the runs, their programs and
clients ended, problems, drivers with their dispatch routines, scenario steps, callbacks, threads,
APCs, gaps, what was never reached, kernel calls, port I/O, MSR and other counts), the coverage
of each driver (code that ran in only one run), and, if both runs were made with --json,
events.jsonl: for each thread, the first kernel call where the runs part ways.

Counts depend on how long a run lasted. Kernel calls are compared as rates per guest second,
and only changes by more than a factor of two are listed unless --all is given.

Prints the differences as text, or as one JSON object with --json. Exits with 0 if the runs
did the same, 1 if they differ and 2 if a directory cannot be read.
"""

import json
import struct
import sys
from pathlib import Path


def load_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def load_drcov(path):
    """The block offsets in a drcov file, or None."""
    try:
        data = path.read_bytes()
    except OSError:
        return None
    marker = data.find(b"BB Table:")
    if marker < 0:
        return None
    end = data.index(b"\n", marker)
    count = int(data[marker:end].split()[2])
    body = data[end + 1:end + 1 + 8 * count]
    return {offset for offset, _, _ in struct.iter_unpack("<IHH", body)}


def load_calls(path):
    """The kernel calls in events.jsonl as {tid: [event, ...]}, or None without the file."""
    if not path.exists():
        return None
    threads = {}
    with path.open(encoding="utf-8") as file:
        for line in file:
            if '"kind":"call"' not in line:
                continue
            event = json.loads(line)
            threads.setdefault(event.get("tid"), []).append(event)
    return threads


class Driver:
    """What a run says of one driver, and its coverage."""

    def __init__(self, directory, index, summary):
        self.summary, self.name = summary, Path(summary.get("path", "")).name
        file = f"coverage-{summary.get('name')}" if index else "coverage"
        self.coverage = load_json(directory / f"{file}.json")
        self.blocks = load_drcov(directory / f"{file}.drcov")

    def entry(self):
        entry = self.summary.get("driver_entry", {})
        return entry.get("name") or entry.get("status") if entry.get("returned") else "did not return"


class Run:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.summary = load_json(self.directory / "summary.json")
        if self.summary is None:
            raise ValueError(f"{self.directory}: no readable summary.json")
        self.drivers = {}
        for index, summary in enumerate(self.section("drivers", [])):
            driver = Driver(self.directory, index, summary)
            self.drivers[driver.name] = driver
        self.calls = load_calls(self.directory / "events.jsonl")

    def section(self, name, default=None):
        value = self.summary.get(name)
        return default if value is None else value

    def guest_seconds(self):
        return self.summary.get("run", {}).get("guest_seconds") or 0


class Report:
    """Differences by section: text lines for people, items for --json."""

    def __init__(self):
        self.sections = {}

    def add(self, section, text, **item):
        entry = self.sections.setdefault(section, {"lines": [], "items": []})
        entry["lines"].append(text)
        entry["items"].append(dict(item, text=text))

    def empty(self):
        return not self.sections


def by_key(items, key):
    return {key(item): item for item in items or []}


def counted(items, key):
    """The items by key and how many there were of it before."""
    result, seen = {}, {}
    for item in items:
        seen[key(item)] = seen.get(key(item), -1) + 1
        result[key(item), seen[key(item)]] = item
    return result


def compare_mapping(report, section, a, b, describe, fields):
    """Reports keys only in one mapping and changes in the given fields of common keys."""
    for key in sorted(set(a) | set(b), key=str):
        if key not in b:
            report.add(section, f"only in A: {describe(key)}", key=str(key), only="A")
        elif key not in a:
            report.add(section, f"only in B: {describe(key)}", key=str(key), only="B")
        else:
            for field in fields:
                if a[key].get(field) != b[key].get(field):
                    report.add(section, f"{describe(key)}: {field} {a[key].get(field)} -> {b[key].get(field)}",
                               key=str(key), field=field, a=a[key].get(field), b=b[key].get(field))


def compare_run(report, a, b):
    run_a, run_b = a.section("run", {}), b.section("run", {})
    for field in ("driver", "end", "exit_code"):
        if run_a.get(field) != run_b.get(field):
            report.add("run", f"{field}: {run_a.get(field)} -> {run_b.get(field)}", field=field, a=run_a.get(field), b=run_b.get(field))
    programs_a, programs_b = (counted(run.get("programs", []), lambda p: p.get("path")) for run in (run_a, run_b))
    compare_mapping(report, "run", programs_a, programs_b, lambda k: f"program {k[0]}" + (f" ({k[1] + 1})" if k[1] else ""), ("ended", "exit_code"))
    client = lambda run: {"client": run["client"]} if run.get("client") else {}
    compare_mapping(report, "run", client(run_a), client(run_b), lambda k: "the client", ("exit_code", "error"))


def compare_problems(report, a, b):
    problems = lambda run: by_key(run.section("problems", []), lambda p: (p.get("kind"), p.get("text")))
    compare_mapping(report, "problems", problems(a), problems(b), ": ".join, ())


def driver_pairs(a, b):
    """The drivers that both runs have, by name, or those of two runs of one driver whatever their names are."""
    if len(a.drivers) == len(b.drivers) == 1:
        return [(*a.drivers.values(), *b.drivers.values())]
    return [(driver, b.drivers[name]) for name, driver in a.drivers.items() if name in b.drivers]


def compare_drivers(report, a, b):
    pairs = driver_pairs(a, b)
    for run, drivers, index in (("A", a.drivers, 0), ("B", b.drivers, 1)):
        for name in drivers.keys() - {pair[index].name for pair in pairs}:
            report.add("drivers", f"only in {run}: {name}", key=name, only=run)
    for driver_a, driver_b in pairs:
        name = driver_a.name
        if driver_a.summary.get("sha256") != driver_b.summary.get("sha256"):
            report.add("drivers", f"{name}: it is another file" + (f", {driver_b.name}" if driver_b.name != name else ""), key=name)
        for field, value_a, value_b in (("DriverEntry", driver_a.entry(), driver_b.entry()),
                                        ("unloaded", driver_a.summary.get("unloaded"), driver_b.summary.get("unloaded"))):
            if value_a != value_b:
                report.add("drivers", f"{name}: {field} {value_a} -> {value_b}", key=name, field=field, a=value_a, b=value_b)
        dispatch_a, dispatch_b = driver_a.summary.get("dispatch", {}), driver_b.summary.get("dispatch", {})
        for major in sorted(set(dispatch_a) | set(dispatch_b)):
            if dispatch_a.get(major) != dispatch_b.get(major):
                report.add("drivers", f"{name}: {major} {dispatch_a.get(major)} -> {dispatch_b.get(major)}", key=name, major=major,
                           a=dispatch_a.get(major), b=dispatch_b.get(major))


def compare_scenario(report, a, b):
    steps_a = by_key(a.section("scenario", []), lambda s: (s.get("line"), s.get("step")))
    steps_b = by_key(b.section("scenario", []), lambda s: (s.get("line"), s.get("step")))
    for key in sorted(set(steps_a) | set(steps_b), key=lambda k: (k[0] or 0, k[1] or "")):
        line, step = key
        name = f"line {line}: {step}"
        if key not in steps_b or key not in steps_a:
            report.add("scenario", f"only in {'A' if key in steps_a else 'B'}: {name}", line=line, only="A" if key in steps_a else "B")
            continue
        sa, sb = steps_a[key], steps_b[key]
        for field in sorted((set(sa) | set(sb)) - {"line", "step", "seconds"}):
            if sa.get(field) != sb.get(field):
                report.add("scenario", f"{name}: {field} {sa.get(field)} -> {sb.get(field)}", line=line, field=field, a=sa.get(field), b=sb.get(field))


def compare_registrations(report, a, b):
    key = lambda c: (c.get("type"), c.get("routine"), c.get("object_type"))
    describe = lambda k: f"{k[0]} callback {k[1]}" + (f" ({k[2]})" if k[2] else "")
    compare_mapping(report, "callbacks", by_key(a.section("callbacks", []), key), by_key(b.section("callbacks", []), key), describe, ("calls",))
    apcs = lambda run: by_key(run.section("apcs", []), lambda x: x.get("kernel_routine"))
    compare_mapping(report, "apcs", apcs(a), apcs(b), lambda k: f"APCs with kernel routine {k}", ("queued", "delivered", "removed", "run_down", "undelivered"))


def compare_threads(report, a, b):
    def by_start(run):
        result = {}
        for thread in run.section("threads", []):
            result.setdefault(thread.get("start"), []).append(thread.get("state"))
        return result

    threads_a, threads_b = by_start(a), by_start(b)
    for start in sorted(set(threads_a) | set(threads_b)):
        states_a, states_b = sorted(threads_a.get(start, [])), sorted(threads_b.get(start, []))
        if states_a != states_b:
            summary = lambda states: f"{len(states)} ({', '.join(states)})" if states else "none"
            report.add("threads", f"threads starting at {start}: {summary(states_a)} -> {summary(states_b)}", start=start, a=states_a, b=states_b)


def compare_gaps(report, a, b):
    gaps = lambda run: by_key(run.section("gaps", []), lambda g: g.get("key"))
    gaps_a, gaps_b = gaps(a), gaps(b)
    for key in sorted(set(gaps_a) | set(gaps_b)):
        if key not in gaps_b or key not in gaps_a:
            run, gap = ("A", gaps_a[key]) if key in gaps_a else ("B", gaps_b[key])
            accepted = "accepted, " if gap.get("accepted") else ""
            report.add("gaps", f"only in {run}: {gap.get('kind')} {key} ({accepted}{gap.get('count')}x, e.g. {gap.get('example')})", key=key, only=run)
        elif bool(gaps_a[key].get("accepted")) != bool(gaps_b[key].get("accepted")):
            report.add("gaps", f"accepted only in {'A' if gaps_a[key].get('accepted') else 'B'}: {gaps_a[key].get('kind')} {key}", key=key, field="accepted")


def compare_not_reached(report, a, b):
    entries = lambda run: by_key(run.section("not_reached", []), lambda e: (e.get("kind"), e.get("key")))
    compare_mapping(report, "not_reached", entries(a), entries(b), " ".join, ())


def rate(count, seconds):
    return count / seconds if seconds else float(count)


def compare_calls(report, a, b, everything):
    calls_a = by_key(a.section("calls", []), lambda c: c.get("fn"))
    calls_b = by_key(b.section("calls", []), lambda c: c.get("fn"))
    seconds_a, seconds_b = a.guest_seconds(), b.guest_seconds()
    for name in sorted(set(calls_a) | set(calls_b)):
        if name not in calls_b or name not in calls_a:
            run, call = ("A", calls_a[name]) if name in calls_a else ("B", calls_b[name])
            callers = ", ".join(c["at"] for c in call.get("callers", [])[:3])
            report.add("calls", f"only in {run}: {name} ({call.get('count')}x, from {callers})", fn=name, only=run)
            continue
        ca, cb = calls_a[name], calls_b[name]
        results = lambda call: {result_class(r) for r in call.get("results", [])}
        for result in sorted(results(ca) ^ results(cb), key=str):
            run = "A" if result in results(ca) else "B"
            report.add("calls", f"{name}: result {result} only in {run}", fn=name, result=result, only=run)
        callers = lambda call: {c.get("at") for c in call.get("callers", [])}
        for caller in sorted(callers(ca) ^ callers(cb), key=str):
            run = "A" if caller in callers(ca) else "B"
            report.add("calls", f"{name}: called from {caller} only in {run}", fn=name, caller=caller, only=run)
        rate_a, rate_b = rate(ca.get("count", 0), seconds_a), rate(cb.get("count", 0), seconds_b)
        changed = ca.get("count") != cb.get("count") if everything else max(rate_a, rate_b) > 2 * min(rate_a, rate_b)
        if changed:
            report.add("calls", f"{name}: {ca.get('count')}x ({rate_a:.4g}/s) -> {cb.get('count')}x ({rate_b:.4g}/s)",
                       fn=name, a=ca.get("count"), b=cb.get("count"))


def compare_counts(report, a, b):
    counts_a, counts_b = a.section("counts", {}), b.section("counts", {})
    for category in sorted(set(counts_a) | set(counts_b)):
        top = lambda counts: {item.get("what"): item.get("count") for item in (counts.get(category) or {}).get("top", [])}
        top_a, top_b = top(counts_a), top(counts_b)
        for what in sorted(set(top_a) ^ set(top_b), key=str):
            run = "A" if what in top_a else "B"
            report.add("counts", f"{category}: {what} only in {run} ({(top_a if run == 'A' else top_b)[what]}x)", category=category, what=what, only=run)


def compare_coverage(report, a, b):
    """Of one driver in two runs."""
    if not a.coverage or not b.coverage:
        if bool(a.coverage) != bool(b.coverage):
            report.add("coverage", f"{a.name}: coverage was recorded only in {'A' if a.coverage else 'B'}")
        return
    functions = lambda run: by_key(run.coverage.get("functions", []), lambda f: f.get("rva"))
    functions_a, functions_b = functions(a), functions(b)
    for rva in sorted(set(functions_a) ^ set(functions_b), key=lambda r: int(r, 16)):
        run, function = ("A", functions_a[rva]) if rva in functions_a else ("B", functions_b[rva])
        role = f", {function['role']}" if function.get("role") else ""
        first = function.get("first", {})
        report.add("coverage", f"{a.name}: function {rva} ran only in {run}{role} (first through {first.get('origin')}, thread {first.get('tid')})",
                   rva=rva, only=run, origin=first.get("origin"))
    entries = lambda run: by_key(run.coverage.get("entry_points", []), lambda e: e.get("rva"))
    entries_a, entries_b = entries(a), entries(b)
    for rva in sorted(set(entries_a) | set(entries_b), key=lambda r: int(r, 16)):
        ea, eb = entries_a.get(rva, {}), entries_b.get(rva, {})
        if bool(ea.get("executions")) != bool(eb.get("executions")):
            role = ea.get("role") or eb.get("role")
            report.add("coverage", f"{a.name}: {role} {rva} ran {ea.get('executions', 0)}x -> {eb.get('executions', 0)}x", rva=rva, a=ea.get("executions", 0), b=eb.get("executions", 0))
    origins = lambda run: by_key(run.coverage.get("origins", []), lambda o: o.get("origin"))
    compare_mapping(report, "coverage", origins(a), origins(b), lambda k: f"code of {a.name} first reached through {k}", ("new_functions", "new_blocks"))
    if a.blocks is not None and b.blocks is not None and a.blocks != b.blocks:
        only_a, only_b = sorted(a.blocks - b.blocks), sorted(b.blocks - a.blocks)
        sample = lambda blocks: ", ".join(hex(x) for x in blocks[:8]) + (", ..." if len(blocks) > 8 else "")
        if only_a:
            report.add("coverage", f"{a.name}: {len(only_a)} blocks ran only in A: {sample(only_a)}", only="A", blocks=[hex(x) for x in only_a])
        if only_b:
            report.add("coverage", f"{a.name}: {len(only_b)} blocks ran only in B: {sample(only_b)}", only="B", blocks=[hex(x) for x in only_b])


def result_class(event):
    """What a call's result means for comparing runs: its status, or its value, except that
    addresses (where allocations happened to land) only count as non-null."""
    if event.get("status"):
        return event["status"]
    try:
        value = int(event.get("ret", "0"), 16)
    except (TypeError, ValueError):
        return event.get("ret")
    return "an address" if value >= 1 << 32 else hex(value)


def describe_call(event):
    result = event.get("status") or event.get("ret")
    return f"{event.get('fn')} from {event.get('caller')} -> {result} (t={event.get('t')} us)"


def compare_events(report, a, b):
    if a.calls is None or b.calls is None:
        if (a.calls is None) != (b.calls is None):
            report.add("divergence", f"events.jsonl exists only in {'B' if a.calls is None else 'A'} (run both with --json)")
        return
    key = lambda event: (event.get("fn"), event.get("caller"), result_class(event))
    for tid in sorted(set(a.calls) | set(b.calls), key=lambda t: (t is None, t or 0)):
        calls_a, calls_b = a.calls.get(tid, []), b.calls.get(tid, [])
        if not calls_a or not calls_b:
            run = "A" if calls_a else "B"
            report.add("divergence", f"thread {tid}: calls only in {run}", tid=tid, only=run)
            continue
        index = next((i for i, (ea, eb) in enumerate(zip(calls_a, calls_b)) if key(ea) != key(eb)), None)
        if index is None:
            if len(calls_a) != len(calls_b):
                longer, run = (calls_a, "A") if len(calls_a) > len(calls_b) else (calls_b, "B")
                shorter = min(len(calls_a), len(calls_b))
                report.add("divergence", f"thread {tid}: the same {shorter} calls, then {run} goes on with {describe_call(longer[shorter])}",
                           tid=tid, index=shorter, only=run)
            continue
        before = f" after {describe_call(calls_a[index - 1])}" if index else " at its first call"
        report.add("divergence", f"thread {tid}: call {index + 1} differs{before}:\n    A: {describe_call(calls_a[index])}\n    B: {describe_call(calls_b[index])}",
                   tid=tid, index=index, a=calls_a[index], b=calls_b[index])


SECTIONS = ("run", "problems", "drivers", "scenario", "callbacks", "apcs", "threads", "gaps", "not_reached", "calls", "counts", "coverage", "divergence")


def main(arguments):
    as_json = "--json" in arguments
    everything = "--all" in arguments
    paths = [a for a in arguments if not a.startswith("--")]
    if len(paths) != 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    try:
        a, b = Run(paths[0]), Run(paths[1])
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2

    report = Report()
    compare_run(report, a, b)
    compare_problems(report, a, b)
    compare_drivers(report, a, b)
    compare_scenario(report, a, b)
    compare_registrations(report, a, b)
    compare_threads(report, a, b)
    compare_gaps(report, a, b)
    compare_not_reached(report, a, b)
    compare_calls(report, a, b, everything)
    compare_counts(report, a, b)
    for pair in driver_pairs(a, b):
        compare_coverage(report, *pair)
    compare_events(report, a, b)

    if as_json:
        result = {"a": str(a.directory), "b": str(b.directory), "guest_seconds": [a.guest_seconds(), b.guest_seconds()]}
        result["differences"] = {name: report.sections[name]["items"] for name in SECTIONS if name in report.sections}
        print(json.dumps(result, indent=1))
    else:
        print(f"A: {a.directory} ({a.guest_seconds():.4g} guest s)\nB: {b.directory} ({b.guest_seconds():.4g} guest s)")
        if report.empty():
            print("\nNo differences.")
        for name in SECTIONS:
            if name in report.sections:
                print(f"\n{name}:")
                for line in report.sections[name]["lines"]:
                    print(f"  {line}")
    return 1 if not report.empty() else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
