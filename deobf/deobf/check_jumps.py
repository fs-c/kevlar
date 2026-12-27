"""Checks what resolve found against runs of the program.

Usage: python -m deobf check-jumps probes JUMPS [-o FILE]
       python -m deobf check-jumps compare [--json] JUMPS RUN

RUN is a file that `deobf trace` wrote, of functions run on their own, or the output directory of
a KEVLAR run of a driver, or of a program with --record. In a run of both, the jumps are taken to be of
the driver, unless --image FILE says which file they are of: the one that ran, or one with the same code.

probes is for KEVLAR. It writes a KEVLAR config file (--config) with a probe that logs each jump of JUMPS, a file
from resolve: the computed jumps and calls to registers and the conditional jumps
it found to go only one way. Run KEVLAR with it and --json, as in

    kevlar --config probes.conf --json --out RUN driver.sys

Without probes, a KEVLAR run shows the same of the threads that it recorded (--record).

compare compares the targets each computed jump or call went to with the ones found, and the sides
each one-way jump took with the one found. Of a KEVLAR run, it reads the recordings and events.jsonl; a
probe logs the first 200 times it runs, so later targets are not seen. A jump that resolve left
open rules nothing out: where it went is listed, to go on from.

Prints the comparison as text, or as one JSON object with --json. Exits with 1 if the run did something that
the jumps rule out, and with 4 if it has none of them, or only ones that are open.
"""

import collections
import json
import re
import sys
from pathlib import Path

import pefile

from . import cli, recorded
from .image import Image
from .jumps import JumpsFile, write

TRANSFER = re.compile(r"(?:jmp|call) (r\w+)$")


def probes_of(jumps):
    """What probes says, for KEVLAR's --config, and how many probes that has."""
    sites = [*jumps.jumps(), *jumps.indirect_calls, *jumps.one_way()]
    return "# from check-jumps probes: log every jump that resolve found\n" + "".join(f"at {site:#x} log\n" for site in sites), len(sites)


def observe(run, jumps, program=None):
    """What each probed or recorded jump did: the targets of computed jumps, the sides of conditional ones. program: the
    file that they are of, or None for the driver."""
    targets = collections.defaultdict(collections.Counter)
    sides = collections.defaultdict(collections.Counter)
    if recordings := recorded.find(run, program):
        recorded_targets, sides, rets, _ = recorded.merged(recordings)
        targets.update(recorded_targets)
        found, one_way = jumps.jumps(), jumps.one_way()
        # Of a return, resolve only has where it goes if that is no caller.
        targets.update({site: seen for site, seen in rets.items() if site in found and found[site].status in ("proven", "settled")})
        sides = collections.defaultdict(collections.Counter, {site: seen for site, seen in sides.items() if site in one_way})
        targets = collections.defaultdict(collections.Counter, {site: targets[site] for site in targets.keys() & {*found, *jumps.indirect_calls}})
        if not (run / "events.jsonl").exists():
            return targets, sides
    place = recorded.places_of(run, program)[0]
    base, end = place.base, place.base + place.size
    if not (run / "events.jsonl").exists():
        raise ValueError(f"{run} has neither recordings of {place.name} nor events.jsonl with what probes logged")
    with open(cli.regular(run / "events.jsonl"), encoding="utf-8") as file:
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


def read_trace(path):
    """What `deobf trace` wrote, as observe() gives it. A side is where the jump went."""
    data = json.loads(cli.regular(path).read_text(encoding="utf-8"))
    if data.get("kind") != "deobf trace":
        raise ValueError(f"{path} is not from deobf trace")
    number = lambda where: int(where, 16) if where.startswith("0x") else where
    return tuple({int(site, 16): {number(where): n for where, n in seen.items()} for site, seen in data[what].items()} for what in ("targets", "sides"))


class Compared(cli.Result, collections.namedtuple("Compared", "counts wrong_targets wrong_one_way one_target_seen unresolved_seen")):
    """What compare() found. counts: a Counter of what jumps did; the others: [{"site", "found": what the file says, "seen": {where: how often}}] of
    those that went elsewhere than it says, of those of which it has more than were seen, and of those that it leaves open."""

    @property
    def differs(self):
        return len(self.wrong_targets) + len(self.wrong_one_way)

    @property
    def compared(self):
        return self.counts.total() - len(self.unresolved_seen)

    @property
    def why(self):
        return f"{len(self.unresolved_seen)} jumps that ran are open" if self.unresolved_seen and self.compared else None


def compare(jumps, targets, sides):
    result = Compared(collections.Counter(), [], [], [], [])
    counts, calls, computed, one_way = result.counts, jumps.indirect_calls, jumps.jumps(), jumps.one_way()
    for site, seen in sorted(targets.items()):
        jump, kind = (calls[site], "calls") if site in calls else (computed.get(site), "jumps")
        observed = {hex(t) if isinstance(t, int) else t: n for t, n in seen.items()}
        if jump is None:
            if set(seen) - {"back"}:  # a ret of trace, which resolve takes to return to the caller
                result.wrong_targets.append({"site": hex(site), "found": "the function's caller", "seen": observed})
            continue
        found, status = set(jump.targets), jump.status
        if status == "import":
            outside = all(isinstance(t, str) for t in seen)
            counts["imports that left the driver" if outside else "imports that went into the driver"] += 1
            if not outside:
                result.wrong_targets.append({"site": hex(site), "found": status, "seen": observed})
        elif status == "pointer":  # wherever it goes, it leaves the function
            counts["tail calls through a pointer that ran"] += 1
        elif status == "call" and not found and all(isinstance(t, str) for t in seen):
            counts["jumps that are calls of functions outside"] += 1
        elif status == "returns" and set(seen) <= found | {"back"}:
            counts["returns that went to a call of the function's chunks, or to its caller"] += 1
        elif status == "partial" and not set(seen) <= found:
            counts[f"partial {kind} that went to a place that was not known"] += 1
            result.unresolved_seen.append({"site": hex(site), "status": status, "found": sorted(map(hex, found)), "seen": observed})
        elif status not in ("proven", "settled", "call", "partial"):
            counts[f"unresolved {kind} that ran"] += 1
            result.unresolved_seen.append({"site": hex(site), "status": status, "seen": observed})
        elif set(seen) <= found:
            counts[f"{kind}: {len(found)} targets found, {len(seen)} seen"] += 1
            if len(found) > len(seen):
                result.one_target_seen.append({"site": hex(site), "found": sorted(map(hex, found)), "seen": observed})
        else:
            counts[f"{kind}: targets seen that were not found"] += 1
            result.wrong_targets.append({"site": hex(site), "found": sorted(map(hex, found)), "seen": observed})
    for site, seen in sorted(sides.items()):
        if site not in one_way:
            continue
        # KEVLAR says whether it jumped, trace where to.
        if len(seen) == 1 and all(isinstance(side, bool) or side == one_way[site] for side in seen):
            counts["one-way jumps that went one way"] += 1
        else:
            counts["one-way jumps that went another way"] += 1
            result.wrong_one_way.append({"site": hex(site), "found": hex(one_way[site]), "seen": {str(k).lower() if isinstance(k, bool) else hex(k): v for k, v in seen.items()}})
    result.one_target_seen.sort(key=lambda item: -sum(item["seen"].values()))
    return result


def print_text(result):
    for what, count in sorted(result.counts.items()):
        print(f"{count:7}  {what}")
    for title, items in (("Targets seen that were not found", result.wrong_targets), ("One-way jumps that went another way", result.wrong_one_way), ("Left open, and where they went", result.unresolved_seen)):
        if items:
            print(f"\n{title}:")
            for item in items:
                print(f"  {item}")
    if result.one_target_seen:
        print("\nFound more targets than seen, most runs first (a condition that did not change, or a target that never occurs):")
        for item in result.one_target_seen[:20]:
            print(f"  {item['site']}: found {' '.join(item['found'])}, seen {item['seen']}")


def main(argv=None):
    parser = cli.parser("check-jumps", __doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    probes = commands.add_parser("probes", help="write probes for a run in KEVLAR", **cli.EPILOG)
    probes.add_argument("jumps", **cli.JUMPS)
    probes.add_argument("-o", "--output", **cli.out("where to write the probes, a file for KEVLAR's --config (stdout)"))
    check = commands.add_parser("compare", help="compare JUMPS with where a run went", **cli.EPILOG)
    check.add_argument("--json", action="store_true", help="print the result as JSON")
    check.add_argument("--image", type=Path, metavar="FILE", help="the driver or program that JUMPS are of, for a run with several")
    check.add_argument("jumps", **cli.JUMPS)
    check.add_argument("run", type=Path, help="the output directory of a KEVLAR run with these probes or with --record, or what trace wrote")
    args = parser.parse_args(argv)
    try:
        jumps = JumpsFile.load(args.jumps, Image(args.image) if args.command == "compare" and args.image else None)
        if args.command == "probes":
            text, count = probes_of(jumps)
            if args.output:
                write(args.output, text)
                print(f"{count} probes in {args.output}")
            else:
                sys.stdout.write(text)
            if not count:
                print(f"{args.jumps} has no jumps to probe", file=sys.stderr)
            return cli.DONE if count else cli.NOTHING
        targets, sides = read_trace(args.run) if args.run.is_file() else observe(args.run, jumps, args.image)
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return cli.BAD_INPUT
    result = compare(jumps, targets, sides)
    if args.json:
        print(json.dumps(result._asdict(), indent=1))
    else:
        print_text(result)
    if not result.differs and not result.compared:
        why = f"the {still_open} jumps that ran are open" if (still_open := len(result.unresolved_seen)) else f"{args.run} has neither probes (check-jumps probes) nor recordings (--record) of a jump of {args.jumps}"
        print(f"nothing was compared: {why}", file=sys.stderr)
    return cli.ended(result, differs=result.differs, compared=result.compared)

