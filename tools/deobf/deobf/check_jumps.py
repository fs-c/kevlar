"""Checks what resolve found against a KEVLAR run of the driver.

Usage: python -m deobf check-jumps probes JUMPS [-o FILE]
       python -m deobf check-jumps compare [--json] JUMPS RUN

probes writes a KEVLAR config file (--config) with a probe that logs each jump of JUMPS, a file
from resolve --json: the computed jumps and calls to registers and the conditional jumps
it found to go only one way. Run KEVLAR with it and --json, as in

    kevlar --config probes.conf --json --out RUN driver.sys

compare reads RUN, the output directory of that run (kevlar.log, events.jsonl), and compares
the targets each computed jump or call went to with the ones found, and the sides each one-way
jump took with the one found. A probe logs the first 200 times it runs, so later targets are not
seen.

Prints the comparison as text, or as one JSON object with --json. Exits with 0 if the run did
nothing that the jumps rule out, 1 if it did and 2 if a file cannot be read.
"""

import argparse
import collections
import json
import re
import sys
from pathlib import Path

MAPPED = re.compile(r"Mapped 'DriverImage' at (0x[0-9a-fA-F]+) \(size (0x[0-9a-fA-F]+)\)")
TRANSFER = re.compile(r"(?:jmp|call) (r\w+)$")


def write_probes(jumps, out):
    sites = list(jumps["jumps"]) + list(jumps.get("indirect_calls", {})) + list(jumps["one_way"])
    out.write("# from check-jumps probes: log every jump that resolve found\n")
    for site in sites:
        out.write(f"at {site} log\n")
    return len(sites)


def driver_range(run):
    with open(run / "kevlar.log", encoding="utf-8", errors="replace") as file:
        for line in file:
            if match := MAPPED.match(line):
                base = int(match.group(1), 16)
                return base, base + int(match.group(2), 16)
    raise ValueError(f"{run / 'kevlar.log'} does not say where the driver was mapped")


def observe(run):
    """What each probed jump did: the targets of computed jumps, the sides of conditional ones."""
    base, end = driver_range(run)
    targets = collections.defaultdict(collections.Counter)
    sides = collections.defaultdict(collections.Counter)
    with open(run / "events.jsonl", encoding="utf-8") as file:
        for line in file:
            if '"probe"' not in line:
                continue
            event = json.loads(line)
            if event.get("kind") != "probe":
                continue
            site = int(event["rva"], 16)
            if "jumps" in event:
                sides[site][event["jumps"]] += 1
            elif match := TRANSFER.match(event["instruction"].strip()):
                value = int(event["registers"][match.group(1)], 16)
                targets[site][value - base if base <= value < end else f"outside the driver: {value:#x}"] += 1
    return targets, sides


def compare(jumps, targets, sides):
    result = {"counts": collections.Counter(), "wrong_targets": [], "wrong_one_way": [], "one_target_seen": [], "unresolved_seen": []}
    counts = result["counts"]
    for site, seen in sorted(targets.items()):
        calls = jumps.get("indirect_calls", {})
        jump, kind = (calls[hex(site)], "calls") if hex(site) in calls else (jumps["jumps"].get(hex(site)), "jumps")
        if jump is None:
            continue
        found, status = set(jump["targets"]), jump["status"]
        observed = {hex(t) if isinstance(t, int) else t: n for t, n in seen.items()}
        if status == "import":
            outside = all(isinstance(t, str) for t in seen)
            counts["imports that left the driver" if outside else "imports that went into the driver"] += 1
            if not outside:
                result["wrong_targets"].append({"site": hex(site), "found": status, "seen": observed})
        elif status == "pointer":  # wherever it goes, it leaves the function
            counts["tail calls through a pointer that ran"] += 1
        elif status not in ("proven", "partial"):
            counts[f"unresolved {kind} that ran"] += 1
            result["unresolved_seen"].append({"site": hex(site), "status": status, "seen": observed})
        elif set(seen) <= found:
            counts[f"{kind}: {len(found)} targets found, {len(seen)} seen"] += 1
            if len(found) > len(seen):
                result["one_target_seen"].append({"site": hex(site), "found": sorted(map(hex, found)), "seen": observed})
        else:
            counts[f"{kind}: targets seen that were not found"] += 1
            result["wrong_targets"].append({"site": hex(site), "found": sorted(map(hex, found)), "seen": observed})
    for site, seen in sorted(sides.items()):
        if hex(site) not in jumps["one_way"]:
            continue
        if len(seen) == 1:
            counts["one-way jumps that went one way"] += 1
        else:
            counts["one-way jumps that went both ways"] += 1
            result["wrong_one_way"].append({"site": hex(site), "seen": {str(k).lower(): v for k, v in seen.items()}})
    result["one_target_seen"].sort(key=lambda item: -sum(item["seen"].values()))
    return result


def print_text(result):
    for what, count in sorted(result["counts"].items()):
        print(f"{count:7}  {what}")
    for title, key in (("Targets seen that were not found", "wrong_targets"), ("One-way jumps that went both ways", "wrong_one_way")):
        if result[key]:
            print(f"\n{title}:")
            for item in result[key]:
                print(f"  {item}")
    if result["one_target_seen"]:
        print("\nFound more targets than seen, most runs first (a condition that did not change, or a target that never occurs):")
        for item in result["one_target_seen"][:20]:
            print(f"  {item['site']}: found {' '.join(item['found'])}, seen {item['seen']}")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="deobf check-jumps", description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    probes = commands.add_parser("probes")
    probes.add_argument("jumps", type=Path)
    probes.add_argument("-o", "--output", type=Path)
    check = commands.add_parser("compare")
    check.add_argument("--json", action="store_true")
    check.add_argument("jumps", type=Path)
    check.add_argument("run", type=Path)
    args = parser.parse_args(argv)
    try:
        jumps = json.loads(args.jumps.read_text(encoding="utf-8"))
        if args.command == "probes":
            if args.output:
                with open(args.output, "w", encoding="utf-8") as out:
                    count = write_probes(jumps, out)
                print(f"{count} probes in {args.output}")
            else:
                write_probes(jumps, sys.stdout)
            return 0
        targets, sides = observe(args.run)
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 2
    result = compare(jumps, targets, sides)
    if args.json:
        print(json.dumps(result, indent=1))
    else:
        print_text(result)
    return int(bool(result["wrong_targets"] or result["wrong_one_way"]))

