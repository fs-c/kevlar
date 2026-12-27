"""Where the condition of each presumed branch comes from.

Usage: python -m deobf origins [--all] DRIVER JUMPS RVA

Lifts the function with its presumptions checked, runs -O2 on it without outlining, and then
the LLVM pass deobf-origins (native/Origins.cpp), which follows each condition back through
the values, stores, loads and phis it is computed from to what the function does not compute
itself: the registers and memory at the entry (the caller's stack, the frame below rsp before
the function wrote it, globals, memory through pointers), what calls changed or returned.

Prints one line for each kind of origins, with how many branches have it; with --all, a line
for each branch too. A value that a phi merges from several ways counts with all of them, so
where many ways meet, a condition comes from much that it does not depend on on any one way.
"""

import collections
import re
import sys
import tempfile
from pathlib import Path

import pefile

from ..base import cli, plugin
from ..program.image import Image
from ..program.jumps import JumpsFile
from ..resolving import analysis
from . import lift


def register(offset):
    return lift.REGISTERS[offset // lift.STATE_SLOT]


def readable(origin):
    return re.sub(r"reg 0x([0-9A-F]+)", lambda m: "reg " + register(int(m.group(1), 16)), origin)


def kind(origin):
    o = origin.lstrip("*")
    if " after " in o:
        return "changed by " + re.sub(r"@.*", "", o.split(" after ")[1])
    if o.startswith("result "):
        return "returned by " + re.sub(r"@.*", "", o.split()[1])
    if o.startswith("reg "):
        return o.split()[1] + " at the entry"
    if o.startswith("stack "):
        return "the caller's stack" if not o.split()[1].startswith("-") else "the frame before it was written"
    if o.startswith("global "):
        return "a global"
    return "memory through a pointer"


def trace(ir):
    """{leader: [origins]} for the presumed branches of lifted IR."""
    with tempfile.TemporaryDirectory() as directory:
        source, out = Path(directory) / "in.ll", Path(directory) / "origins.tsv"
        source.write_text(plugin.optimize(ir, outline=False))
        rsp = lift.REGISTERS.index("rsp") * lift.STATE_SLOT
        plugin.run(["opt", f"-load-pass-plugin={plugin.library(plugin.ORIGINS)}", "-passes=deobf-origins", f"-deobf-origins-rsp={rsp}",
                        f"-deobf-origins-out={out}", "-disable-output", source], check=True)
        rows = [line.rstrip("\n").split("\t") for line in out.read_text().splitlines()]
    return {int(leader, 16): [readable(o) for o in origins] for leader, *origins in rows}


def main(argv=None):
    parser = cli.parser("origins", __doc__)
    parser.add_argument("driver", **cli.PROGRAM)
    parser.add_argument("jumps", **cli.JUMPS)
    parser.add_argument("rva", **cli.RVA)
    parser.add_argument("--all", action="store_true", help="print each branch's origins too")
    args = parser.parse_args(argv)
    try:
        image = Image(args.driver)
        jumps = JumpsFile.load(args.jumps, image)
        jumps.need(args.rva)
        resolver = analysis.resolver_of(image, jumps)
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return cli.BAD_INPUT
    plugin.need("opt", plugin.ORIGINS)
    function = lift.Function(image, resolver, jumps, args.rva)
    origins = trace(function.lift())
    groups = collections.Counter()
    for leader, found in sorted(origins.items()):
        kinds = tuple(sorted({kind(o) for o in found}))
        groups[kinds] += 1
        if args.all:
            print(f"{leader:#x}: {len(found)}: " + ", ".join(sorted(found)[:20]) + (" ..." if len(found) > 20 else ""))
    print(f"{len(origins)} presumed branches")
    for kinds, count in groups.most_common():
        print(f"{count:4}  " + ", ".join(kinds))
    return cli.DONE
