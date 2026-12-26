"""Goes on resolving a function from what LLVM finds out about its lift.

Usage: python -m deobf feedback [--read] [--ran RUN]... [--rounds N] [--stop-after S] [--jobs N] -o FILE
                                DRIVER JUMPS RVA

resolve looks at a few blocks at a time, so a jump whose target depends on values from further
back stays open. The lift has the whole function: after -O2, the address that such a jump
passes to @jump_unresolved can be one of a few constants. This lifts the function at RVA (with
everything checked, as lift does by default), reads those constants, adds them as targets of the
jump (status "partial"), and lets resolve go on from there; and again, until a round finds
nothing new.

With --read, the IR is what read makes of the function, with what it takes for granted: that finds
more, and is good for reading only. There the targets are also taken to be what the address comes to
for many values of what it is computed from, where that is a few places in the code ("tried" in FILE). It also shows which jumps are calls: the target is a function
outside, from a pointer in a global or the import table, or one that a call gave, as of a function that finds
others by name, and the address on top of the stack is one in the function, where that returns to. A ret at
the end of a piece of the protector, of which resolve does not know where to, is taken to return to after the call of the piece.

--ran adds what a run showed, before anything is lifted: the targets of open jumps in a file of `deobf trace`
or in what a KEVLAR run recorded (--record), as for check-jumps. A jump into the kernel after which that
came back to the function is taken as a call. Where a run contradicts what is proven, it says so. For a function that resolve does
not get through, this is mostly the fastest way to more of it; what no run went to stays unknown, and
lift checks for it.

--try N runs the code before each open jump, from the last call of a piece of the protector on, N times from made-up
registers and what is known there, and adds the places that the jump went to: a piece computes
where to go on from the few registers that it gets, out of the same places whatever these are. Some may be places that the function never
goes to, as nothing says that the registers can be so.

Without --read, no target rests on LLVM alone: lift compares the address of a "partial" jump with its targets, and
where it is none of them calls @jump_unresolved, as before. Where LLVM proves that this cannot
happen, the call is gone; where code found later adds a way into the jump with another target,
the call is back, and the next round finds it. Where the last round shows that the address is
always one of the targets, the jump is written as proven ("lifted": true, for a later run to
look at again).

JUMPS is a file from resolve or points -o. FILE is written as points -o writes it: with
the presumptions of JUMPS, which are of blocks and stay (lift checks them). Blocks that are new
were not looked at by points. A jump that is open in FILE, but that nothing in the optimized code
leads to, is told apart from the others: what leads there is taken not to happen. Exits with 3 if a jump of the function
is left open, or if it ended before all was looked at.
"""

import collections
import json
import random
import re
import sys
import time
from pathlib import Path

import pefile

from . import abi, analysis, check_jumps, cli, conditions, kept, lift, linear, locals, plugin, points, recorded, resolve, trace, workers
from . import read as reading
from .image import Image
from .remembered import Remembered
from .resolver import DONE, Clock
from .semantics import GENERAL, IMPORTS

MOST = 16  # targets of one jump
FEW = 4  # targets that a jump may show when what is before it is tried
STARTS = 4  # places to try one from
LONG = 20  # seconds of work for one jump
CALL = 5  # bytes of a direct call, as that of a piece is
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
        parts = re.findall(r"\[ (.+?), %", text)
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


def from_outside(image, definitions, value):
    """Whether a value is a pointer that was loaded, or that a call or the caller gave, also one that is
    decoded after that. Where an address in the image is a part of it, it is one of a table, and leads there."""
    seen, stack, given = set(), [value], False
    while stack:
        if (v := stack.pop()) in seen:
            continue
        seen.add(v)
        e = definitions.get(v)
        if e is None or abi.LOAD.match(e) or re.search(r"\bcall\b", e) and "@llvm." not in e:
            given |= v.startswith("%")
            continue
        if any(0 <= int(c) - image.base < len(image.data) for c in re.findall(r"(?<![\w%.@-])\d+\b", e)):
            return False
        stack += [a for a in re.findall(r"(?<!label )%[\w.$-]+", re.sub(r", %[\w.$-]+ \]", " ]", e))]
    return given


def look_reading(image, path, rva, names):
    """As look, but of the IR that read makes; and {site: (the RVA of the callee, None for one outside,
    where it returns to)} of the jumps that are calls."""
    jumps = json.loads(path.read_text(encoding="utf-8"))
    tried = set()
    reader, ir, _ = reading.read(image, path, jumps, rva, names, looking=True)
    definitions = dict(abi.DEFINITION.findall(ir))
    lines = locals.split_function(ir, f"sub_{rva:x}")[1]
    expressions, homes, jumps_from, at = linear.Expressions(lines, lambda v: True), {}, {}, "entry"
    expressions.bounds = linear.bounded(lines)
    for line in lines:
        at = m[1] if (m := re.match(r"([\w.$-]+):", line)) else at
        if m := re.match(r"\s+(%[\w.$-]+) = phi ", line):
            homes[m[1]] = at
        if m := re.search(r"@jump_unresolved\(i64 \S+, i64 (\d+),", line):
            jumps_from.setdefault(int(m[1]), set()).add(at)
    top, left, called, starts = collections.defaultdict(set), {}, {}, set(image.functions()) | image.helpers()
    for value, site in re.findall(r"@top_of_stack\(i64 (\S+), i64 (\d+)\)", ir):
        top[int(site)].add(value)
    for value, site in re.findall(r"@jump_unresolved\(i64 (\S+), i64 (\d+), i64 \S+\)", ir):
        site, back = int(site), {int(v) - image.base for v in top[int(site)] if v.isdecimal()}
        found = constants(definitions, value)
        callees = {None if v - IMPORTS in image.imports else v - image.base for v in found} if found is not None else {None} if from_outside(image, definitions, value) else {0}
        if len(callees) == len(back) == len(top[site]) == 1 and image.is_code(next(iter(back))) and (None in callees or image.is_first_code(next(iter(callees))) and callees <= starts):
            called[site] = callees.pop(), back.pop()
            left.setdefault(site, set())
            continue
        if found is None and value in expressions.definitions and expressions.parse(value):
            expressions.at = next(iter(jumps_from[site])) if len(jumps_from.get(site, ())) == 1 else None
            found = linear.outcomes(expressions, value, lambda v: image.is_code(v - image.base), homes)
            tried |= {site} if found else set()
        known = left.get(site, set())
        left[site] = None if found is None or known is None else known | found
    return left, len(reader.blocks()), reader.failed, called, tried


def not_followed(resolver, data):
    """{leader: targets} of the jumps that points settled by what it presumes, to code that resolve has not seen."""
    known = {int(site, 16): jump["targets"] for site, jump in data["jumps"].items()}
    return {leader: targets for leader, block in resolver.blocks.items() if block.kind == "jump" and (targets := known.get(block.site)) and set(targets) - resolver.blocks.keys()}


def goes_on(resolver, leader):
    """Whether a block ends with a ret that may go on within the function, as that of a piece does."""
    return resolver.blocks[leader].kind == "ret" and resolver.has_result(leader)


def open_returns(image, path, rva):
    """{site: where the pieces that it can be the end of were called, if any} of these where it is not known where to,
    as where the stack pointer is not. What follows there is missing."""
    data, resolver = json.loads(path.read_text(encoding="utf-8")), analysis.load(image, path)
    out = {}
    for leader in lift.Function(image, resolver, data, rva).blocks():
        jump = data["jumps"].get(hex(site := resolver.blocks[leader].site), {})
        if goes_on(resolver, leader) and not jump.get("targets") and jump.get("status") not in ("proven", "returns"):
            out[site] = sorted({*out.get(site, ()), *(resolver.returns_of(leader) or ())})
    return out


def go_on(image, path, found, output, jobs, called=None, seconds=None, callee_patience=None, runs=()):
    """Adds {site: targets} to a file's analysis, lets resolve go on, and writes the result. runs: what seen_in()
    gives; what they show of jumps that are open is added until that is all, and only then are the Facts found,
    which takes minutes for some thousand blocks. Returns how many blocks are new, and whether it came to its end."""
    old = json.loads(path.read_text(encoding="utf-8"))
    resolver = analysis.load(image, path)
    resolver.clock, resolver.callee_patience = Clock(seconds), callee_patience
    Remembered.by(resolver)
    found_before = kept.Found(resolver)
    before = set(resolver.blocks)
    for site, went in ((site, {t for t in went if isinstance(t, int)}) for targets, _ in runs for site, went in targets.items()):
        resolver.went.setdefault(site, set()).update(went)
    with resolver.in_time():
        if (doubted := to_add(old, runs)[2]) and resolver.doubt(doubted):
            opened = {site for site, (_, status) in resolver.sites("jmp").items() if site in doubted and status == "partial"}
            print(f"proven, but not by what is known now, and went elsewhere: {' '.join(map(hex, sorted(opened)))}", flush=True)
            for site in opened:
                old["jumps"][hex(site)]["status"] = "partial"
    more, called, changed = not_followed(resolver, old), called or {}, set()
    facts = not runs  # whether a round finds them
    while not resolver.out_of_time:
        leaders = {block.site: leader for leader, block in resolver.blocks.items() if block.kind == "jump" or goes_on(resolver, leader)}
        resolver.only_follow = not facts
        changed |= resolver.go_on(more | {leaders[site]: targets for site, targets in found.items() if site in leaders}, jobs,
                                  {leaders[site]: where for site, where in called.items() if site in leaders})
        more = {}
        # By presumptions, too. A proof is for the ways in that were known: with another one it is open again.
        again = {resolver.blocks[leader].site for leader in changed if leader in resolver.blocks}
        settled = {site: jump for site, jump in old["jumps"].items() if jump["status"] == "proven" and int(site, 16) not in again}
        now = {hex(site): {"targets": targets, "status": status} for kind in ("jmp", "ret") for site, (targets, status) in resolver.sites(kind).items()}
        blocks = [(leader, block.kind, block.site, ()) for leader, block in resolver.blocks.items()]
        found, called, _ = to_add({"jumps": now | settled, "analysis": {"blocks": blocks}}, runs)
        if runs:
            print(f"{len(resolver.blocks.keys() - before)} new blocks until now" + ("" if facts else ", before looking at what is known in them")
                  + (f"; the runs show targets of {len(found)} more jumps, and {len(called)} that are calls" if found or called else ""), flush=True)
        if not found and not called and not resolver.new_code and facts:
            with resolver.in_time():
                if runs and resolver.try_in_full(jobs):
                    print("jumps that ran have targets where no run went: following those", flush=True)
                    facts = False
                    continue
            break
        facts = not runs or not (found or called or resolver.new_code)
    resolver.only_follow = False
    if brief := resolver.tried_briefly():
        print(f"{len(brief)} jumps went to one place in all runs, and were not looked at for others, as the time ran out", flush=True)
    if old.get("conditions") and not resolver.out_of_time:
        with resolver.in_time():
            conditions.find(resolver, jobs, changed)
    analysis.save(resolver, output)
    found_before.save()
    data = points.carry(old, json.loads(output.read_text(encoding="utf-8")))
    with resolver.in_time():
        resolver.clock.check()  # what is not done here the next time does
        points.settle_presumed(resolver, data)
    found_before.save()  # along the ways that are presumed, nearly all blocks do something else
    output.write_text(json.dumps(data, indent=1), encoding="utf-8")
    if resolver.out_of_time:
        print(f"stopped before the end{f', after {seconds:g} s' if seconds else ''}: {resolve.not_looked_at(resolver)}", flush=True)
    return len(resolver.blocks.keys() - before), not resolver.out_of_time


def reopen(data):
    """Has the jumps looked at again that an earlier run wrote as proven, by what it knew and took for granted."""
    for jump in data["jumps"].values():
        if jump.pop("lifted", False):
            jump["status"] = "partial"


def close(path, left, base):
    """Writes the "partial" jumps as proven whose address is always one of their targets, by the
    lift of all that was found (left, from look). (The sites of those that are not, how many are now)"""
    data, closed = json.loads(path.read_text(encoding="utf-8")), 0
    for site, jump in data["jumps"].items():
        values = left.get(int(site, 16), set())
        if jump["status"] == "partial" and values is not None and {v - base for v in values} <= set(jump["targets"]):
            jump.update(status="proven", lifted=True)
            left.pop(int(site, 16), None)
            closed += 1
    path.write_text(json.dumps(data, indent=1), encoding="utf-8")
    return sorted(left), closed


def still_open(image, path, rva, partial=False):
    """The sites of the jumps of a function without a target, or, if partial, of those that may have more than are known.
    One whose block is behind a branch that is presumed to go the other way is not in what LLVM leaves, so look() does not see it."""
    data = json.loads(path.read_text(encoding="utf-8"))
    resolver = analysis.load(image, path)
    sites = {resolver.blocks[leader].site for leader in lift.Function(image, resolver, data, rva).blocks() if resolver.blocks[leader].kind == "jump"}
    return [site for site in sites if bool((jump := data["jumps"].get(hex(site), {})).get("targets")) == partial and jump.get("status") not in (*DONE, "returns")]


def seen_in(run, size=None):
    """(where jumps and calls went, {site: where the kernel came back to, as recorded.read() has it}) in a run. size: of the image, for a run that has several."""
    if run.is_file():
        return check_jumps.read_trace(run)[0], {}
    base, end = check_jumps.image_range(run, size)
    if not (files := sorted(run.glob("record-*.bin"))):
        raise ValueError(f"{run} has no record-*.bin, as KEVLAR writes with --record")
    targets, _, rets, returned = recorded.merged(files, base, end)
    return {**targets, **rets}, returned


def tried(work):
    """Where an open jump goes in runs from the blocks before it: {target: how often}, or {} if that is not a few places in the code."""
    program, path, site, starts, runs = work
    image, data = Image(program), json.loads(path.read_text(encoding="utf-8"))
    resolver = analysis.load(image, path)
    known, went, began = trace.Known(image, data), collections.Counter(), time.process_time()
    for number in range(runs * len(starts)):
        leader = starts[number % len(starts)]
        facts = resolver.facts.get(leader)
        while True:
            rng = random.Random(f"{site} {number}")
            state, seed = trace.start(rng)
            if number % 4:  # what a piece decides by is often whether something is 0, or a status
                state.update({r: rng.choice((0, 0, 1, 2, rng.randrange(256), rng.getrandbits(32), 2**31, 2**32 - 1, 2**64 - 1)) for r in GENERAL if rng.random() < 0.6})
            memory = trace.RunMemory(image, seed)
            if facts is not None:
                state.update({r: v for r, v in facts.registers if r in state})
                if facts.rsp is not None:
                    memory.fixed.update({state["rsp"] + offset - facts.rsp: byte for offset, byte in facts.stack})
            run = trace.Run(known, state, memory, number)
            if run.go(leader).end != "again":
                break
        went.update(run.targets.get(site, {}))
        if time.process_time() - began > LONG:
            break
    return dict(went) if len(went) <= FEW and all(isinstance(t, int) and image.is_code(t) for t in went) else {}


def before(resolver, leader):
    """The blocks with the last calls of pieces before a block, that it comes after or is in the piece of."""
    back = collections.defaultdict(set)
    for block in resolver.blocks:
        for to in resolver.successors(block):
            back[to].add(block)
    for at, block in resolver.blocks.items():
        if block.kind == "chunk":
            back[block.site + CALL].add(at)
    found, seen, todo = [], set(), collections.deque([leader])
    while todo and len(found) < STARTS:
        for at in sorted(back[todo.popleft()] - seen):
            seen.add(at)
            if resolver.blocks[at].kind == "chunk":
                found.append(at)
            else:
                todo.append(at)
    return found[:STARTS]


def try_open(program, path, runs, jobs):
    """{site: {target: how often}} of the open jumps of a file, where runs of what is before them come to a few places."""
    data, resolver = json.loads(path.read_text(encoding="utf-8")), analysis.load(Image(program), path)
    work = []
    for leader, block in sorted(resolver.blocks.items()):
        jump = data["jumps"].get(hex(block.site), {})
        if block.kind == "jump" and not jump.get("targets") and jump.get("status") not in ("proven", "returns", "import", "pointer") and (starts := before(resolver, leader)):
            work.append((program, path, block.site, starts, runs))
    if jobs == 1 or len(work) < 2:
        return {item[2]: found for item in work if (found := tried(item))}
    return {item[2]: found for item, found in zip(work, workers.each(tried, work, jobs, "open jumps")) if found and found is not workers.Killed}


def to_add(data, runs):
    """(targets of open jumps, jumps that are calls, what contradicts a proof) that runs show, for go_on()."""
    found, called, wrong = {}, {}, {}
    blocks = data.get("analysis", {}).get("blocks", ())
    chunks, rets = ({site for _, kind, site, _ in blocks if kind == wanted} for wanted in ("chunk", "ret"))  # chunks: calls of pieces of the function itself
    after = {site + CALL for site in chunks}
    for site, jump in data["jumps"].items():
        site, known, status = int(site, 16), set(jump["targets"]), jump["status"]
        seen = {t for targets, _ in runs for t in targets.get(site, ()) if isinstance(t, int)}
        if site in rets and status not in ("proven", "returns"):
            seen &= after  # the others are to the caller of the function
        outside = any(isinstance(t, str) and t != "back" for targets, _ in runs for t in targets.get(site, ()))
        places = {place for _, returned in runs for place in returned.get(site, ())}
        back = set() if any(call is not None and call not in chunks for _, call in places) else {place for place, _ in places}
        if status == "returns" or not seen - known and not (outside and back):
            continue  # a return to a caller is seen, too
        if status in ("proven", "import"):
            if status == "proven" and seen - known:
                wrong[site] = seen - known
        elif outside and len(back) == 1 and not seen:
            called[site] = None, back.pop()
        elif seen - known and status != "pointer":
            found[site] = sorted(seen | known)
    return found, called, wrong


def main(argv=None):
    parser = cli.parser("feedback", __doc__)
    parser.add_argument("driver", **cli.PROGRAM)
    parser.add_argument("jumps", **cli.JUMPS)
    parser.add_argument("rva", **cli.RVA)
    parser.add_argument("--read", action="store_true", help="find them in what read makes of the function: good for reading only")
    parser.add_argument("--names", type=Path, action="append", default=[], metavar="FILE", help="names of functions and globals, as for read; repeatable")
    parser.add_argument("--ran", type=Path, action="append", default=[], metavar="RUN", help="also take the targets that a run went to: a file of trace, or the output of a KEVLAR run with --record; repeatable")
    parser.add_argument("--try", dest="tries", type=int, metavar="N", help="also take the targets that open jumps go to in N runs of what is before them, from made-up registers: some may never be taken")
    parser.add_argument("--rounds", type=int, default=10, help="of lifting and going on, at most (10)")
    parser.add_argument("--stop-after", type=float, metavar="S", help="let resolve go on for S seconds of processor time at most each time")
    parser.add_argument("--callee-patience", type=float, metavar="S", help="as for resolve")
    parser.add_argument("--jobs", **cli.JOBS)
    parser.add_argument("-o", "--output", **cli.out("where to write JUMPS with what it found, after each round", required=True))
    args = parser.parse_args(argv)
    try:
        image = Image(args.driver)
        names = {**{at: name for at, name in image.imports.items() if name}, **reading.load_names(args.names)[0]}
        data = json.loads(args.jumps.read_text(encoding="utf-8"))
        runs = [seen_in(run, len(image.data)) for run in args.ran]
        analysis.load(image, args.jumps)  # whether it can
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return cli.BAD_INPUT
    if args.rounds:
        plugin.need("opt")
    try:
        ended = True  # whether resolve came to its end, the last time that it went on
        if args.read:  # look() does this each time; here the comparisons are in the way of what read makes of the rest
            reopen(data)
        args.output.write_text(json.dumps(data, indent=1), encoding="utf-8")
        if runs:
            data = json.loads(args.output.read_text(encoding="utf-8"))
            found, called, _ = to_add(data, runs)
            if found or called or not_followed(analysis.load(image, args.output), data):
                print(f"the runs show targets of {len(found)} jumps, and {len(called)} that are calls", flush=True)
                added, ended = go_on(image, args.output, found, args.output, args.jobs, called, args.stop_after, args.callee_patience, runs)
                print(f"{added} new blocks from the runs", flush=True)
            for site, targets in to_add(json.loads(args.output.read_text(encoding="utf-8")), runs)[2].items():
                print(f"{site:#x} went to {' '.join(map(hex, sorted(targets)))}, but is proven not to, by the ways to it that are known (there can be others, and other functions can use the same code)")
        new = None
        while args.tries and new != 0:
            if not (found := try_open(args.driver, args.output, args.tries, args.jobs)):
                break
            for site, went in sorted(found.items()):
                print(f"tried: {site:#x} goes to {', '.join(f'{t:#x} ({n}x)' for t, n in sorted(went.items()))}")
            new, ended = go_on(image, args.output, {site: sorted(went) for site, went in found.items()}, args.output, args.jobs, None, args.stop_after, args.callee_patience, runs)
            print(f"{new} new blocks from what was tried", flush=True)
        for number in range(1, args.rounds + 1):
            left, blocks, failed, called, tried = look_reading(image, args.output, args.rva, names) if args.read else (*look(image, args.output, args.rva), {}, set())
            data = json.loads(args.output.read_text(encoding="utf-8"))
            known = data["jumps"]
            if tried - set(data.get("tried", ())):
                data["tried"] = sorted(tried | set(data.get("tried", ())))
                args.output.write_text(json.dumps(data, indent=1), encoding="utf-8")
            found = {}
            for site, (callee, back) in sorted(called.items()):
                left.pop(site)
                print(f"round {number}: {site:#x} calls {'a function outside' if callee is None else hex(callee)}, which returns to {back:#x}")
            for site, values in sorted(left.items()):
                targets = {v - image.base for v in values or ()}
                new = targets - set(known.get(hex(site), {}).get("targets", ()))
                if new and all(image.is_code(t) for t in targets):
                    found[site] = sorted(targets)
                elif targets and not new:
                    continue  # the switch of lift that no value gets past
                print(f"round {number}: {site:#x} " + (f"goes to {' '.join(map(hex, sorted(targets)))}" if targets else "is open"))
            unknown = open_returns(image, args.output, args.rva)
            for site, targets in unknown.items() if args.read else ():
                if targets:
                    found[site] = targets
                    print(f"round {number}: {site:#x} returns to {' '.join(map(hex, targets))}, after the call of the piece that it ends")
            print(f"round {number}: {blocks} blocks, {len(failed)} not lifted, {len(left)} jumps open, {len(found)} with new targets", flush=True)
            if not found and not called and not not_followed(analysis.load(image, args.output), json.loads(args.output.read_text(encoding="utf-8"))):
                open_sites, closed = close(args.output, left, image.base)
                if args.read and closed and number < args.rounds:
                    print(f"round {number}: {closed} jumps closed", flush=True)
                    continue  # which can show code that was behind them
                print(f"left open: {' '.join(map(hex, open_sites)) or 'none'}")
                if unknown:
                    print(f"not known where these return to: {' '.join(map(hex, sorted(unknown)))} (taken to be to the caller of the function)")
                if hidden := sorted(set(still_open(image, args.output, args.rva)) - set(open_sites)):
                    print(f"also open, but {'what read makes' if args.read else 'the lift'} of the function has no way to them: {' '.join(map(hex, hidden))}")
                if failed:
                    print("not lifted: " + ", ".join(f"{leader:#x} ({why})" for leader, why in failed))
                if not ended:
                    print("there can be more, as resolve did not come to its end")
                return cli.INCOMPLETE if open_sites or hidden or failed or not ended else cli.DONE
            added, ended = go_on(image, args.output, found, args.output, args.jobs, called, args.stop_after, args.callee_patience, runs)
            print(f"round {number}: resolve went on: {added} new blocks", flush=True)
    except KeyboardInterrupt:
        print(f"stopped: {args.output} has what was found before this round", file=sys.stderr)
        return cli.INCOMPLETE
    if args.rounds:
        print(f"still finding targets after {args.rounds} rounds")
        return cli.INCOMPLETE
    if left := still_open(image, args.output, args.rva):
        print(f"left open: {' '.join(map(hex, left))}")
    if partial := still_open(image, args.output, args.rva, partial=True):
        print(f"these may have more targets, which rounds would show: {' '.join(map(hex, partial))}")
    return cli.INCOMPLETE if left or partial or not ended else cli.DONE
