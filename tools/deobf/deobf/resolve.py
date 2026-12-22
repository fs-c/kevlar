"""Finds where the computed jumps and calls of an obfuscated driver go.

Usage: python -m deobf resolve [--all] [--calls] [--exact] [--conditions] [--jobs N] [--json FILE]
                               [--quiet] [--timeout MS] [--limit N] DRIVER [RVA...]

Follows the code from each RVA, and with --all from each function in the exception directory
(.pdata). At a jump or call to a register or to memory, it runs the basic block that computes
the address symbolically and asks a solver for every possible target. Registers, flags and
memory are unknown at the start of a block, so a jump counts as resolved only if it has no
other target whatever came before. If one block does not suffice, the paths of blocks that lead
there are included, up to 6 blocks and 16 paths. Conditional jumps are checked the same way,
for sides that can never be taken.

The targets can include ones that never occur (see README.md), never fewer than occur, given
these assumptions: the code does not change itself, stores through unknown pointers do not hit
the current stack frame, CR0 has paging and protection enabled, as in any 64-bit kernel, and
Triton's semantics are right for the instructions involved.

--exact then looks again at each branch and computed jump that can go more than one way with
exact products, which the solver mostly cannot handle, so it gets EXACT_TIMEOUT for each side.
--conditions then looks, for each computed jump with two targets, for the value in its block
that decides between them, and proves it (see conditions.condition): lift then branches on that
value, and the instructions that compute the address from it drop out.

--calls also follows the calls, direct and resolved, to the functions they go to. --jobs
explores from that many entries at once, in separate processes; code that several entries reach
is then looked at once for each. With one entry, --jobs does --exact and --conditions in that
many. --quiet leaves out the line for each jump and call, --limit stops after N blocks from one
entry (with --all, --calls or --jobs) or in all. --json writes what was found for the other
commands (see analysis.py). Exits with 0 if all jumps and calls were resolved, 1 if not and 2 if
the driver cannot be read.
"""

import argparse
import collections
import sys

import pefile

from . import analysis
from .conditions import proven
from .image import Image
from .resolver import DONE, Resolver, explore_all


def main(argv=None):
    parser = argparse.ArgumentParser(prog="deobf resolve", description=__doc__.split("\n")[0])
    parser.add_argument("driver")
    parser.add_argument("rva", nargs="*", type=lambda v: int(v, 16))
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--json", metavar="FILE")
    parser.add_argument("--calls", action="store_true")
    parser.add_argument("--exact", action="store_true")
    parser.add_argument("--conditions", action="store_true")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--timeout", type=int, default=500)
    parser.add_argument("--limit", type=int, default=0)
    args = parser.parse_args(argv)
    try:
        image = Image(args.driver)
    except (OSError, pefile.PEFormatError) as error:
        print(f"cannot read {args.driver}: {error}", file=sys.stderr)
        return 2
    # The largest first, so that the last ones to finish are small.
    sizes = image.functions()
    entries = sorted(set(args.rva) | (set(sizes) if args.all else set()), key=lambda e: -sizes.get(e, 0))
    if not entries:
        parser.error("give RVAs or --all")
    options = {"exact": args.exact, "conditions": args.conditions}
    if args.jobs > 1 and len(entries) > 1 or args.all or args.calls:
        resolver = explore_all(args.driver, image, entries, args.timeout, args.limit, args.jobs, args.calls, options)
    else:
        resolver = Resolver(image, args.timeout, args.limit)
        resolver.explore(entries)
        resolver.finish(**options, jobs=args.jobs)
    jumps, calls = resolver.sites("jmp"), resolver.sites("call")
    if not args.quiet:
        for site, (targets, status) in [*jumps.items(), *calls.items()]:
            insn = image.insn(site)
            print(f"{site:#x} {insn.mnemonic} {insn.ops}: {' '.join(map(hex, targets)) or '?'} ({status})")
    kinds = collections.Counter(b.kind for b in resolver.blocks.values())
    count = lambda sites: dict(collections.Counter(len(t) if s == "proven" else s for t, s in sites.values()))
    if args.limit and len(resolver.blocks) >= args.limit:
        print("stopped at --limit")
    print(f"{len(resolver.blocks)} blocks, they end with: {dict(kinds)}")
    print(f"{len(jumps)} computed jumps by number of targets: {count(jumps)}")
    print(f"{len(calls)} computed calls by number of targets: {count(calls)}")
    print(f"{len(resolver.one_way())} conditional jumps that always go the same way")
    if args.exact:
        print(f"{len(resolver.exactly)} branches and jumps looked at again with exact products")
    if args.conditions:
        print(f"{len(proven(resolver))} of {len(resolver.two_way())} blocks with a two-way computed jump have a proven condition")
    if resolver.failed:
        print(f"{len(resolver.failed)} entries failed: " + ", ".join(f"{e:#x} ({m})" for e, m in sorted(resolver.failed.items())))
    print(f"{len(resolver.calls)} called functions, instructions treated as unknown: {dict(resolver.havocked)}")
    if args.json:
        analysis.save(resolver, args.json)
    return int(bool(resolver.failed) or any(s not in (*DONE, "returns") for _, s in [*jumps.values(), *calls.values()]))
