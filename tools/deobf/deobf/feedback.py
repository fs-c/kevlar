"""Goes on resolving a function from what LLVM finds out about its lift.

Usage: python -m deobf feedback [--rounds N] [--jobs N] -o FILE DRIVER JUMPS RVA

resolve looks at a few blocks at a time, so a jump whose target depends on values from further
back stays open. The lift has the whole function: after -O2, the address that such a jump
passes to @jump_unresolved can be one of a few constants. This lifts the function at RVA (with
everything checked, as lift does by default), reads those constants, adds them as targets of the
jump (status "partial"), and lets resolve go on from there; and again, until a round finds
nothing new.

No target rests on LLVM alone: lift compares the address of a "partial" jump with its targets, and
where it is none of them calls @jump_unresolved, as before. Where LLVM proves that this cannot
happen, the call is gone; where code found later adds a way into the jump with another target,
the call is back, and the next round finds it. Where the last round shows that the address is
always one of the targets, the jump is written as proven ("lifted": true, for a later run to
look at again).

JUMPS is a file from resolve --json or points -o. FILE is written as points -o writes it: with
the presumptions of JUMPS, which are of blocks and stay (lift checks them). Blocks that are new
were not looked at by points. Exits with 0 if no jump of the function is left open, 1 if one is
and 2 if a file cannot be read.
"""

import argparse
import json
import re
import sys
from pathlib import Path

import pefile

from . import analysis, conditions, lift, plugin, points
from .image import Image

MOST = 16  # targets of one jump
NUMBER = re.compile(r"-?\d+$")
OPERATIONS = {
    "add": lambda a, b: a + b, "sub": lambda a, b: a - b, "xor": lambda a, b: a ^ b,
    "or": lambda a, b: a | b, "and": lambda a, b: a & b,
}


def constants(definitions, value, above=(), computed=False):
    """All that an i64 of LLVM IR can be, where that is a choice of a few constants, else None.
    above has the values that this one is an operand of, computed whether arithmetic is between."""
    if NUMBER.match(value):
        return {int(value) % 2**64}
    if value in above:
        # Round a loop of phis and selects nothing new comes in; through arithmetic it does.
        return None if computed else set()
    text = definitions.get(value, "")
    above = (*above, value)
    if m := re.match(r"select i1 [^,]+, i64 (\S+), i64 (\S+?)(?:,|$)", text):
        parts = m.groups()
    elif text.startswith("phi i64 "):
        parts = re.findall(r"\[ (\S+), %", text)
    elif (m := re.match(r"(\w+) (?:(?:nuw|nsw|disjoint) )*i64 (\S+), (\S+?)(?:,|$)", text)) and m.group(1) in OPERATIONS:
        a, b = (constants(definitions, part, above, True) for part in m.groups()[1:])
        if a is None or b is None or len(a) * len(b) > MOST:
            return None
        return {OPERATIONS[m.group(1)](x, y) % 2**64 for x in a for y in b}
    else:
        return None
    out = set()
    for part in parts:
        found = constants(definitions, part, above, computed)
        if found is None:
            return None
        out |= found
    return out if len(out) <= MOST else None


def open_jumps(ir):
    """{site: all values that a jump left open can go to, or None where they are not known} for
    the calls of @jump_unresolved in an optimized lift."""
    body = re.search(r"^define void @sub_\w+\(.*?^}", ir, re.S | re.M).group(0)
    definitions = dict(re.findall(r"^\s+(%[\w.$-]+) = (.*)$", body, re.M))
    out = {}
    for value, site in re.findall(r"call void @jump_unresolved\(ptr[^,]*, i64 (\S+), i64 (\d+)\)", body):
        found, site = constants(definitions, value), int(site)
        known = out.get(site, set())
        out[site] = None if found is None or known is None else known | found
    return out


def look(image, path, rva):
    """The jumps that the lift of a file leaves open, as open_jumps gives them."""
    jumps = json.loads(path.read_text(encoding="utf-8"))
    for jump in jumps["jumps"].values():
        if jump.get("lifted"):  # shown for the code that was known then
            jump["status"] = "partial"
    function = lift.Function(image, analysis.load(image, path), jumps, rva)
    ir = function.lift()
    return open_jumps(plugin.optimize(ir, outline=False)), len(function.blocks()), function.failed


def go_on(image, path, found, output, jobs):
    """Adds {site: targets} to a file's analysis, lets resolve go on, and writes the result."""
    old = json.loads(path.read_text(encoding="utf-8"))
    resolver = analysis.load(image, path)
    before = set(resolver.blocks)
    changed = resolver.go_on({
        leader: targets for leader, block in resolver.blocks.items()
        if block.kind == "jump" and (targets := found.get(block.site))
    }, jobs)
    if old.get("conditions"):
        conditions.find(resolver, jobs, changed)
    analysis.save(resolver, output)
    data = points.carry(old, json.loads(output.read_text(encoding="utf-8")))
    points.settle_presumed(resolver, data)
    output.write_text(json.dumps(data, indent=1), encoding="utf-8")
    return len(resolver.blocks.keys() - before)


def close(path, left, base):
    """Writes the "partial" jumps as proven whose address is always one of their targets, by the
    lift of all that was found (left, from look). The sites of those that are not."""
    data = json.loads(path.read_text(encoding="utf-8"))
    for site, jump in data["jumps"].items():
        values = left.get(int(site, 16), set())
        if jump["status"] == "partial" and values is not None and {v - base for v in values} <= set(jump["targets"]):
            jump.update(status="proven", lifted=True)
            left.pop(int(site, 16), None)
    path.write_text(json.dumps(data, indent=1), encoding="utf-8")
    return sorted(left)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="deobf feedback", description=__doc__.split("\n")[0])
    parser.add_argument("driver")
    parser.add_argument("jumps", type=Path)
    parser.add_argument("rva", type=lambda v: int(v, 16))
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        image = Image(args.driver)
        args.output.write_text(args.jumps.read_text(encoding="utf-8"), encoding="utf-8")
        for number in range(1, args.rounds + 1):
            left, blocks, failed = look(image, args.output, args.rva)
            known = json.loads(args.output.read_text(encoding="utf-8"))["jumps"]
            found = {}
            for site, values in sorted(left.items()):
                targets = {v - image.base for v in values or ()}
                new = targets - set(known.get(hex(site), {}).get("targets", ()))
                if new and all(image.is_code(t) for t in targets):
                    found[site] = sorted(targets)
                elif targets and not new:
                    continue  # the switch of lift that no value gets past
                print(f"round {number}: {site:#x} " + (f"goes to {' '.join(map(hex, sorted(targets)))}" if targets else "is open"))
            print(f"round {number}: {blocks} blocks, {len(failed)} not lifted, {len(left)} jumps open, {len(found)} with new targets", flush=True)
            if not found:
                open_sites = close(args.output, left, image.base)
                print(f"left open: {' '.join(map(hex, open_sites)) or 'none'}")
                return int(bool(open_sites))
            added = go_on(image, args.output, found, args.output, args.jobs)
            print(f"round {number}: resolve went on: {added} new blocks", flush=True)
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return 2
    print(f"still finding targets after {args.rounds} rounds")
    return 1
