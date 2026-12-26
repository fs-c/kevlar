"""Finds where the computed jumps and calls of an obfuscated driver go.

Usage: python -m deobf resolve [--all] [--calls] [--exact] [--conditions] [--jobs N] [-o FILE]
                               [--quiet] [--timeout MS] [--limit N] [--patience S] [--callee-patience S] [--stop-after S]
                               [--presume] [--presume-multi] DRIVER [RVA...]
       python -m deobf resolve --from FILE [-o FILE] [...] DRIVER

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
entry (with --all, --calls or --jobs) or in all. -o writes what was found for the other
commands (see analysis.py).

Most functions take seconds, but one with many hashes or loops can take hours, and then what is
known so far is mostly enough to go on with. --stop-after stops each entry after S seconds, and
Ctrl-C stops at once: both still write that file, with the jumps that were not looked at as "out of
time". --from goes on from such a file, with its entries. A solver query that is running ends
first, which --timeout limits. What points presumed in such a file stays. In a file from before files had "stale" (see jumps.py),
all proofs are looked at again.

--presume takes a computed jump that cannot be proven to go where every one of 2^33 values of
its one input goes, along the paths into it (points.presume_jump), --presume-multi also where
it has several inputs; summaries then rest on those presumptions too, for callees. That is an
assumption, as points makes: the JSON lists them as points -o does, lift checks each where the
jump is and the registers that such a callee gives back after each call of it, and stops where
one does not hold.

Exits with 3 if a jump or call is left open, if it was stopped, or if the code runs into bytes that are none.
"""

import collections
import contextlib
import signal
import sys
import threading

import pefile

from . import analysis, cli, plugin, points, progress, remembered
from .image import Image
from .jumps import JumpsFile
from .resolver import DONE, Clock, Resolver, explore_all


@contextlib.contextmanager
def stopped_by_interrupt(resolver):
    """Ctrl-C ends the search in time to write what it found; a second one ends the program."""
    def stop(*_):
        resolver.clock.stop()
        signal.signal(signal.SIGINT, before)
        print("stopping: again to leave without writing what was found", file=sys.stderr, flush=True)

    if threading.current_thread() is not threading.main_thread():
        yield
        return
    before = signal.signal(signal.SIGINT, stop)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, before)


def not_looked_at(file):
    """What was not looked at for a file of a resolver that was stopped."""
    late, missing = file.not_looked_at()
    if not late and not missing:
        return "not all that was found was looked at again"
    return f"{late} jumps and calls and {missing} known blocks were not looked at"


Resolved = collections.namedtuple("Resolved", "file resolver")


def resolve(image, entries=(), start=None, *, calls=False, apart=False, exact=False, conditions=False, presume=False, presume_multi=False, timeout=500,
            limit=0, stop_after=None, patience=None, callee_patience=None, jobs=1, interrupt=False, tell=None, options=None):
    """Follows the code from some entries, or goes on from start, a JumpsFile: (the JumpsFile of all that is known then, the Resolver).

    The options are those of the command. apart: to look at each entry on its own, as with calls or several jobs. interrupt: whether
    Ctrl-C ends the search, with what was found until then. tell: called with a line of text where an entry is done, or something was found.
    options: what the file is to say that it was made with, if not these."""
    made = analysis.made(image, "resolve", analysis.given(resolve, vars()) if options is None else options, *[start] * bool(start))
    tell = tell or (lambda text: None)
    apart = not start and (apart or calls or jobs > 1 and len(entries) > 1)
    if presume := presume or presume_multi:
        plugin.need("clang")
        presume = {"bits": 32, "multi_bits": 26, "multi": presume_multi, "threads": 1 if apart else jobs}
    if apart:
        sizes = image.functions()  # the largest first, so that the last ones to finish are small
        more = {"presume": presume or None, "exact": exact, "conditions": conditions, "patience": patience, "callee_patience": callee_patience, "stop_after": stop_after}
        resolver = explore_all(image, sorted(entries, key=lambda e: -sizes.get(e, 0)), timeout, limit, jobs, calls, more, tell)
    else:
        resolver = analysis.resolver_of(image, start, timeout) if start else Resolver(image, timeout)
        resolver.presume = presume or resolver.presume
        resolver.limit, resolver.patience, resolver.callee_patience, resolver.clock = limit, patience, callee_patience, Clock(stop_after)
        if start and start.stale is None:
            resolver.stale = resolver.results.keys() | resolver.sides.keys()
            conditions |= bool(start.conditions)
        found_before = remembered.by(resolver, entries)
        with stopped_by_interrupt(resolver) if interrupt else contextlib.nullcontext(), progress.doing(lambda: f"{len(resolver.blocks)} blocks"):
            resolver.go_on({}, jobs) if start else resolver.explore(entries)
            resolver.finish(exact, conditions, jobs)
        found_before.save()
    file = analysis.found_by(resolver)
    if start:
        points.carry(start, file)
        with resolver.in_time():
            resolver.clock.check()
            points.settle_presumed(resolver, file)
        found_before.save()  # along the ways that are presumed, nearly all blocks do something else
    file.made = made
    file.stops("resolve", resolver.why_stopped())
    return Resolved(file, resolver)


def main(argv=None):
    parser = cli.parser("resolve", __doc__)
    parser.add_argument("driver", **cli.PROGRAM)
    parser.add_argument("rva", nargs="*", type=cli.rva, help="where functions start, in hex, relative to the image base")
    parser.add_argument("--all", action="store_true", help="also every function in the exception directory (.pdata)")
    parser.add_argument("--jobs", **{**cli.JOBS, "help": "entries to look at at a time, each in a process of its own; with one entry, as many for --exact and --conditions, and threads for --presume (1)"})
    parser.add_argument("-o", "--output", "--json", **cli.out("where to write what was found, for the other commands"))
    parser.add_argument("--calls", action="store_true", help="also follow calls to the functions they go to")
    parser.add_argument("--exact", action="store_true", help="look again with exact products at what can go more than one way: slow, drops ways that do not exist")
    parser.add_argument("--conditions", action="store_true", help="find what decides between the two targets of a jump, for lift: slow")
    parser.add_argument("--quiet", action="store_true", help="only the totals, no line for each jump and call")
    parser.add_argument("--timeout", type=int, default=500, metavar="MS", help="of processor time for each question to the solver (500)")
    parser.add_argument("--limit", type=int, default=0, metavar="N", help="stop after N blocks")
    parser.add_argument("--stop-after", type=float, metavar="S", help="stop looking at an entry after S seconds of processor time, and keep what was found until then")
    parser.add_argument("--from", dest="start", metavar="FILE", help="go on from a file of -o that is not complete")
    parser.add_argument("--patience", type=float, metavar="S", help="follow no more targets that only some ways into a jump prove (partial) after S seconds of processor time from an entry")
    parser.add_argument("--callee-patience", type=float, metavar="S", help="look at what a callee does for S seconds of processor time at most; then take it to follow the calling convention, which lift checks")
    parser.add_argument("--presume", action="store_true", help="presume targets that resolve cannot prove (points.presume_jump)")
    parser.add_argument("--presume-multi", action="store_true", help="also where the target depends on several inputs")
    args = parser.parse_args(argv)
    try:
        image = Image(args.driver)
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(f"cannot read {args.driver}: {error}", file=sys.stderr)
        return cli.BAD_INPUT
    entries = sorted({*args.rva, *(image.functions() if args.all else ())})
    if bool(entries) == bool(args.start):
        parser.error("give RVAs or --all, or --from alone")
    try:
        start = JumpsFile.load(args.start, args.driver) if args.start else None
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return cli.BAD_INPUT
    file, resolver = resolve(
        image, entries, start, calls=args.calls, apart=args.all, exact=args.exact, conditions=args.conditions, presume=args.presume, presume_multi=args.presume_multi, timeout=args.timeout,
        limit=args.limit, stop_after=args.stop_after, patience=args.patience, callee_patience=args.callee_patience, jobs=args.jobs, interrupt=True,
        tell=lambda text: print(text, file=sys.stderr, flush=True), options=analysis.chosen(parser, args, "driver", "rva", "output", "start", "quiet", "jobs"))
    if args.output:
        file.save(args.output)
    jumps, calls = resolver.sites("jmp"), resolver.sites("call")
    if not args.quiet:
        for site, (targets, status) in [*jumps.items(), *calls.items()]:
            insn = image.insn(site)
            print(f"{site:#x} {insn.mnemonic} {insn.ops}: {' '.join(map(hex, targets)) or image.import_of(insn) or '?'} ({status})")
    kinds = collections.Counter(b.kind for b in resolver.blocks.values())
    count = lambda sites: dict(collections.Counter(len(t) if s == "proven" else s for t, s in sites.values()))
    if "limit" in resolver.stopped:
        print(f"stopped at --limit {args.limit}: there are more blocks")
    if resolver.out_of_time:
        print(f"stopped before the end: {not_looked_at(file)}" + (f"; --from {args.output} goes on" if args.output else ""))
    print(f"{len(resolver.blocks)} blocks, they end with: {dict(kinds)}")
    print(f"{len(jumps)} computed jumps by number of targets: {count(jumps)}")
    print(f"{len(calls)} computed calls by number of targets: {count(calls)}")
    print(f"{len(resolver.one_way())} conditional jumps that always go the same way")
    if args.exact:
        print(f"{len(resolver.exactly)} branches and jumps looked at again with exact products")
    if args.conditions:
        print(f"{len(file.conditions)} of {len(resolver.two_way())} blocks with a two-way computed jump have a proven condition")
    if resolver.presume is not None:
        presumed = resolver.presumptions()
        print(f"{len(presumed)} computed jumps whose target is presumed, checked by lift: "
              + ", ".join(f"{resolver.blocks[l].site:#x} to {p['target']:#x} ({'; '.join(p['inputs'])})" for l, p in presumed.items()))
        assumed = sorted(resolver.summaries.assumed) if resolver.summaries else []
        print(f"{len(assumed)} callees whose summary rests on an assumption, checked after calls: " + " ".join(map(hex, assumed)))
    if resolver.given_up:
        print(f"{len(resolver.given_up)} callees took too long to look at, and are taken to follow the calling convention: " + " ".join(map(hex, sorted(resolver.given_up))))
    bad = sorted(leader for leader, block in resolver.blocks.items() if block.kind == "bad code")
    if bad:
        print(f"{len(bad)} blocks run into bytes that are no code: " + " ".join(f"{leader:#x}" for leader in bad))
    if long := sorted(leader for leader, block in resolver.blocks.items() if block.kind == "too long"):
        print(f"{len(long)} blocks are too long, and not followed to their end: " + " ".join(f"{leader:#x}" for leader in long))
    if resolver.failed:
        print(f"{len(resolver.failed)} entries failed: " + ", ".join(f"{e:#x} ({m})" for e, m in sorted(resolver.failed.items())))
    print(f"{len(resolver.calls)} called functions, instructions treated as unknown: {dict(resolver.havocked)}")
    left = resolver.failed or bad or long or resolver.out_of_time or "limit" in resolver.stopped or any(s not in (*DONE, "returns") for _, s in [*jumps.values(), *calls.values()])
    return cli.INCOMPLETE if left else cli.DONE
