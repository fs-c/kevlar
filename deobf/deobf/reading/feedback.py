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
for many values of what it is computed from, where that is a few places in the code. It also shows which jumps are calls: the target is a function
outside, from a pointer in a global or the import table, or one that a call gave, as of a function that finds
others by name, and the address on top of the stack is one in the function, where that returns to. A ret at
the end of a piece of the protector, of which resolve does not know where to, is taken to return to after the call of the piece.

--ran adds what a run showed, before anything is lifted: the targets of open jumps in a file of `deobf trace`
or in what a KEVLAR run recorded (--record), as for check-jumps. A jump into the kernel after which that
came back to the function is taken as a call. Where a run contradicts what is proven, it says so. For a function that resolve does
not get through, this is mostly the fastest way to more of it; what no run went to stays unknown, and
lift checks for it. With --rounds 0, that is all, and it also goes on where resolve was stopped: `resolve --limit 1` is enough before it.

--vary S runs the function by itself for S seconds, from made-up values that it changes where the function reads
them (vary.py), and takes where its jumps went as --ran does. It goes through all that hides behind open jumps at once, and needs no recording.
But nothing says that the program ever has such values: FILE says which targets only these runs went to.

--try N runs the code before each open jump, from the last call of a piece of the protector on, N times from made-up
registers and what is known there, and adds the places that the jump went to: a piece computes
where to go on from the few registers that it gets, out of the same places whatever these are. Some may be places that the function never
goes to, as nothing says that the registers can be so.

FILE says of each jump what its targets, or that it is a call, rest on: see "basis" in jumps.py.
Without --read, no target rests on LLVM alone: lift compares the address of a "partial" jump with its targets, and
where it is none of them calls @jump_unresolved, as before. Where LLVM proves that this cannot
happen, the call is gone; where code found later adds a way into the jump with another target,
the call is back, and the next round finds it. Where the last round shows that the address is
always one of the targets, the jump is written as settled, for a later run to look at again.

JUMPS is a file from resolve or points -o. FILE has
the presumptions of JUMPS, which are of blocks and stay (lift checks them). Blocks that are new
were not looked at by points. A jump that is open in FILE, but that nothing in the optimized code
leads to, is told apart from the others: what leads there is taken not to happen. Exits with 3 if a jump of the function
is left open, or if it ended before all was looked at.
"""

import collections
import random
import sys
import time
from pathlib import Path

import pefile

from ..base import cli, plugin, progress, stopping, workers
from ..base.ir import Blocks, calls, definitions as definitions_of, folded, is_number, split_function
from ..base.stopping import OutOfTime
from ..lifting import lift
from ..machine import abi
from ..machine.semantics import GENERAL, IMPORTS
from ..program import recorded
from ..program.image import Image, lookups_in
from ..program.jumps import CHECKED, Jump, JumpsFile
from ..resolving import analysis, conditions, points, remembered, resolve
from ..resolving.resolver import Clock, parallel_map
from ..running import trace, vary
from . import linear
from . import read as reading

MOST = 16  # targets of one jump
FEW = 4  # targets that a jump may show when what is before it is tried
STARTS = 4  # places to try one from
LONG = 20  # seconds of work for one jump
CALL = 5  # bytes of a direct call, as that of a piece is
OPERATIONS = {
    "add": lambda a, b: a + b, "sub": lambda a, b: a - b, "xor": lambda a, b: a ^ b,
    "or": lambda a, b: a | b, "and": lambda a, b: a & b,
}


def constants(definitions, value, above=(), computed=False):
    """All that an i64 of LLVM IR can be, where that is a choice of a few constants, else None.
    above has the values that this one is an operand of, computed whether arithmetic is between."""
    if is_number(value):
        return {int(value) % 2**64}
    if value in above:
        # Round a loop of phis and selects nothing new comes in; through arithmetic it does.
        return None if computed else set()
    e, above = definitions[value], (*above, value)
    if e.type == "i64" and e.op in OPERATIONS:
        a, b = (constants(definitions, part, above, True) for part in e.args)
        if a is None or b is None or len(a) * len(b) > MOST:
            return None
        return {OPERATIONS[e.op](x, y) % 2**64 for x in a for y in b}
    if e.type != "i64" or e.op not in ("select", "phi"):
        return None
    out = set()
    for part in e.args[e.op == "select" :]:
        found = constants(definitions, part, above, computed)
        if found is None:
            return None
        out |= found
    return out if len(out) <= MOST else None


def open_jumps(ir):
    """{site: all values that a jump left open can go to, or None where they are not known} for
    the calls of @jump_unresolved in an optimized lift."""
    definitions, out = definitions_of(split_function(ir, r"sub_\w+")[1]), {}
    for e in calls(ir, "jump_unresolved"):
        found, site = constants(definitions, e.args[1]), int(e.args[2])
        known = out.get(site, set())
        out[site] = None if found is None or known is None else known | found
    return out


def look(image, file, rva):
    """The jumps that the lift of a function leaves open, as open_jumps gives them; its blocks; those that were not lifted."""
    jumps = file.copy()
    jumps.shown.pop(rva, None)  # to look again at what an earlier run closed
    function = lift.Function(image, analysis.resolver_of(image, jumps), jumps, rva)
    ir = function.lift()
    return open_jumps(plugin.optimize(ir, outline=False)), function.blocks(), function.failed


def from_outside(image, definitions, value):
    """Whether a value is a pointer that was loaded, or that a call or the caller gave, also one that is
    decoded after that. Where an address in the image is a part of it, it is one of a table, and leads there."""
    seen, stack, given = set(), [value], False
    while stack:
        if (v := stack.pop()) in seen:
            continue
        seen.add(v)
        e = definitions[v]
        if not e or abi.loaded_from(image, e) is not None or e.op == "call" and not e.how.startswith("llvm."):
            given |= v.startswith("%")
            continue
        if any(0 <= int(a if a.isdigit() else at[1]) - image.base < len(image.data) for a in e.args if a.isdigit() or (at := folded(a))):
            return False
        stack += e.uses
    return given


def look_reading(image, file, rva, names, jobs=1, patience=None, callee_patience=None):
    """As look, but of the IR that read makes; and {site: (the RVA of the callee, None for one outside,
    where it returns to)} of the jumps that are calls; and what there was no time for, as sentences. The others: as for read()."""
    tried = set()
    reader, ir, _ = reading.read(image, file, rva, names, looking=True, jobs=jobs, patience=patience, callee_patience=callee_patience)
    lines = split_function(ir, f"sub_{rva:x}")[1]
    expressions, blocks, jumps_from = linear.Expressions(lines, lambda v: True), Blocks(lines), {}
    expressions.bounds, definitions = linear.bounded(lines), expressions.definitions
    for block, code in blocks.code.items():
        for e in code:
            if e.how == "jump_unresolved":
                jumps_from.setdefault(int(e.args[1]), set()).add(block)
    top, left, called, starts = collections.defaultdict(set), {}, {}, set(image.functions()) | image.helpers()
    for e in calls(ir, "top_of_stack"):
        top[int(e.args[1])].add(e.args[0])
    for value, site, _ in (e.args for e in calls(ir, "jump_unresolved")):
        site, back = int(site), {int(v) - image.base for v in top[int(site)] if v.isdecimal()}
        found = constants(definitions, value)
        callees = {None if v - IMPORTS in image.imports or v - IMPORTS in reader.caches else v - image.base for v in found} if found is not None else {None} if from_outside(image, definitions, value) else {0}
        if len(callees) == len(back) == len(top[site]) == 1 and image.is_code(next(iter(back))) and (None in callees or callees <= file.gives.keys() or image.is_first_code(next(iter(callees))) and callees <= starts):
            called[site] = callees.pop(), back.pop()
            left.setdefault(site, set())
            continue
        if found is None and value in expressions.definitions and expressions.parse(value):
            expressions.at = next(iter(jumps_from[site])) if len(jumps_from.get(site, ())) == 1 else None
            found = linear.outcomes(expressions, value, lambda v: image.is_code(v - image.base), blocks.phis)
            tried |= {site} if found else set()
        known = left.get(site, set())
        if found and {v - image.base for v in found} <= file.gives.keys():
            found = None  # it is not known where that returns to, and there is nothing to follow
        left[site] = None if found is None or known is None else known | found
    return left, reader.blocks(), reader.failed, called, tried, reader.not_tried()


def not_followed(file):
    """{leader: targets} of the jumps that points settled by what it presumes, to code that resolve has not seen."""
    ends = file.of(None)
    return {leader: jump.targets for leader, block in file.blocks.items() if block.kind == "jump" and (jump := ends.end(leader)) and set(jump.targets) - file.blocks.keys()}


def goes_on(resolver, leader):
    """Whether a block ends with a ret that may go on within the function, as that of a piece does."""
    return resolver.blocks[leader].kind == "ret" and resolver.has_result(leader)


def open_returns(image, file, rva):
    """{site: where the pieces that it can be the end of were called, if any} of these where it is not known where to,
    as where the stack pointer is not. What follows there is missing."""
    resolver, out = analysis.resolver_of(image, file), {}
    function = lift.Function(image, resolver, file, rva)
    for leader in function.blocks():
        site = resolver.blocks[leader].site
        if goes_on(resolver, leader) and function.ends.is_open(leader):
            out[site] = sorted({*out.get(site, ()), *(resolver.returns_of(leader) or ())})
    return out


def known(file):
    """{site: Jump} as file.jumps(), but those that are only settled by less than lift goes by can have more targets."""
    ends = file.of(None)
    weak = {file.blocks[leader].site for leader in ends.shown if ends.rests_on(leader) in CHECKED}
    return {site: jump._replace(status="partial") if site in weak and jump.status == "settled" else jump for site, jump in file.jumps().items()}


def add(image, old, found, called=None, basis=None, runs=(), varied=(), jobs=1, clock=None, callee_patience=None, tell=None):
    """Adds {site: targets} to what a JumpsFile has, and lets resolve go on: (the new JumpsFile, how many blocks are new, whether it
    came to its end). called: {site: (the callee, None for one outside, where it returns to)} of jumps that are calls. basis: {site: that of
    what is found or called}. runs: what seen_in() gives; what they show of jumps that are open is added until that is all, and only
    then are the Facts found, which takes minutes for some thousand blocks. varied: the same of runs from made-up values, as vary.py has it, which say nothing against a proof."""
    tell, resolver = tell or (lambda text: None), analysis.resolver_of(image, old)
    resolver.clock, resolver.callee_patience, resolver.jobs = clock or Clock(), callee_patience, jobs
    found_before = remembered.by(resolver)
    before = set(resolver.blocks)
    really, all_ = went_to(runs), went_to([*runs, *varied])
    resolver.went, resolver.varied = all_, {site: made_up for site, went in all_.items() if (made_up := went - really.get(site, set()))}
    jumps, opened, given = known(old), set(), {site: set(targets) for site, targets in found.items() if (basis or {}).get(site) != "varied"}
    with resolver.in_time():
        if (doubted := to_add(jumps, old.blocks.values(), runs)[2]) and (opened := resolver.doubt(doubted)):
            tell(f"proven, but not by what is known now, and went elsewhere: {' '.join(map(hex, sorted(opened)))}")
    more, called, basis, changed = not_followed(old), called or {}, basis or {}, set()
    facts = not runs and not varied  # whether a round finds them
    while not resolver.out_of_time:
        # Several blocks can end with the same jump: it is of all of which it is not known where they go.
        leaders = {leader: block.site for leader, block in resolver.blocks.items() if (block.kind == "jump" or goes_on(resolver, leader))
                   and resolver.results.get((leader, len(resolver.block(leader).insns) - 1), ((), None))[1] not in ("proven", "call", "import")}
        resolver.only_follow = not facts
        with progress.doing(lambda: f"{len(resolver.blocks)} blocks"):
            changed |= resolver.go_on(more | {leader: found[site] for leader, site in leaders.items() if site in found}, jobs,
                                      {leader: called[site] for leader, site in leaders.items() if site in called}, {leader: basis[site] for leader, site in leaders.items() if site in basis})
        more = {}
        # By presumptions, too. A proof is for the ways in that were known: with another one it is open again.
        again = {resolver.blocks[leader].site for leader in changed if leader in resolver.blocks}
        settled = {site: jump for site, jump in jumps.items() if jump.status in ("proven", "settled") and site not in again | opened}
        now = {site: Jump(*jump) for kind in ("jmp", "ret") for site, jump in resolver.sites(kind).items()}
        found, called, basis = shown_by(now | settled, resolver.blocks.values(), runs, varied)
        if runs or varied:
            tell(f"{len(resolver.blocks.keys() - before)} new blocks until now" + ("" if facts else ", before looking at what is known in them")
                 + (f"; the runs show targets of {len(found)} more jumps, and {len(called)} that are calls" if found or called else ""))
        if not found and not called and not resolver.new_code and facts:
            with resolver.in_time():
                if (runs or varied) and resolver.try_in_full(jobs):
                    tell("jumps that ran have targets where no run went: following those")
                    facts = False
                    continue
            break
        facts = not runs and not varied or not (found or called or resolver.new_code)
    resolver.only_follow = False
    if brief := resolver.tried_briefly():
        tell(f"{len(brief)} jumps went to one place in all runs, and were not looked at for others, as the time ran out")
    if old.conditions and not resolver.out_of_time:
        with resolver.in_time():
            conditions.find(resolver, jobs, changed)
    new = analysis.found_by(resolver)
    new.made, new.stale = old.made, None if old.stale is None else new.stale  # which only resolve --from looks at again
    new.stops("resolve", resolver.why_stopped())
    found_before.save()
    points.carry(old, new)
    for site, jump in new.jumps().items():  # those that nothing else shows
        other = really.get(site, set()) | given.get(site, set()) | set(jumps[site].targets if site in jumps else ()) - set(old.varied.get(site, ()))
        if made_up := set(jump.targets) & (resolver.varied.get(site, set()) | set(old.varied.get(site, ()))) - other if jump.status == "partial" else ():
            new.varied[site] = sorted(made_up)
        else:
            new.varied.pop(site, None)
    new.shown = {of: shown._replace(jumps={leader: by for leader, by in shown.jumps.items() if leader in old.blocks and old.blocks[leader].site not in doubted}) for of, shown in new.shown.items()}
    with resolver.in_time():
        resolver.clock.check()  # what is not done here the next time does
        points.settle_presumed(resolver, new)
    found_before.save()  # along the ways that are presumed, nearly all blocks do something else
    if resolver.out_of_time:
        tell(f"{stopping.why()}: {resolve.not_looked_at(new)}")
    return new, len(resolver.blocks.keys() - before), not resolver.out_of_time


def close(file, rva, blocks, left, failed, base, basis):
    """Notes of the "partial" jumps in the blocks of the function at rva whose address is always one of their targets, by what lift
    or read makes of all that was found (left and failed, from look), that they have no others. basis(site): what that rests on.
    (The sites of those that are not, how many are now)"""
    ends, closed, missing = file.of(rva), {}, file.ways(*(leader for leader, _ in failed))  # missing: what comes after a block that is not lifted is not in what it makes either
    for leader in blocks:
        jump, values = ends.end(leader), left.get(site := file.blocks[leader].site, set()) if leader in file.blocks and leader not in missing else None
        if jump and jump.status == "partial" and values is not None and {v - base for v in values} <= set(jump.targets):
            closed[leader] = basis(site)
    file.show(rva, closed)
    sites = {file.blocks[leader].site for leader in closed}
    return sorted(left.keys() - sites), len(sites)


def still_open(image, file, rva, partial=False):
    """The sites of the jumps of a function without a target, or, if partial, of those that may have more than are known.
    One whose block is behind a branch that is presumed to go the other way is not in what LLVM leaves, so look() does not see it."""
    resolver = analysis.resolver_of(image, file)
    function = lift.Function(image, resolver, file, rva)
    ends, leaders = function.ends, [leader for leader in function.blocks() if resolver.blocks[leader].kind == "jump"]
    return sorted({resolver.blocks[leader].site for leader in leaders if ((jump := ends.end(leader)) is not None and jump.status == "partial" if partial else ends.is_open(leader))})


def seen_in(run, program=None):
    """(where jumps and calls went, {site: where the kernel came back to, as recorded.read() has it}) in a run. program: the file, as a run can have several."""
    if run.is_file():
        return recorded.read_trace(run)[0], {}
    if not (recordings := recorded.find(run, program)):
        raise ValueError(f"{run} has no record-*.bin of the driver, as KEVLAR writes with --record")
    targets, _, rets, returned = recorded.merged(recordings)
    return {**targets, **rets}, returned


def tried(shared, item):
    """Where an open jump goes in runs from the blocks before it: {target: how often}, or {} if that is not a few places in the code."""
    (resolver, known, runs), (site, starts), image = shared, item, shared[0].image
    went, began = collections.Counter(), time.process_time()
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


def try_open(image, file, runs, jobs):
    """{site: {target: how often}} of the open jumps of a file, where runs of what is before them come to a few places."""
    resolver, ends = analysis.resolver_of(image, file), file.of(None)
    work = [(block.site, starts) for leader, block in sorted(resolver.blocks.items()) if block.kind == "jump" and ends.is_open(leader) and (starts := before(resolver, leader))]
    found = parallel_map(tried, (resolver, trace.Known(image, file), runs), work, min(jobs, len(work)))
    return {site: went for (site, _), went in zip(work, found) if went and went is not workers.Killed and not went.keys() & file.gives.keys()}  # those are not to be looked at


def leaving(runs, gives):
    """What seen_in() gives of runs, where a jump to one of gives (JumpsFile) leaves the function: that one is not to be looked at."""
    return [({site: {f"gives an import: {t:#x}" if t in gives else t: n for t, n in went.items()} for site, went in targets.items()}, back) for targets, back in runs]


def to_add(jumps, blocks, runs):
    """(targets of open jumps, jumps that are calls, what contradicts a proof) that runs show, for add().
    jumps: {address: Jump}, and the blocks of the code that they are in."""
    found, called, wrong = {}, {}, {}
    chunks, rets = ({block.site for block in blocks if block.kind == wanted} for wanted in ("chunk", "ret"))  # chunks: calls of pieces of the function itself
    after = {site + CALL for site in chunks}
    for site, (targets, status) in jumps.items():
        known = set(targets)
        seen = {t for targets, _ in runs for t in targets.get(site, ()) if isinstance(t, int)}
        if site in rets and status not in ("proven", "settled", "returns"):
            seen &= after  # the others are to the caller of the function
        outside = any(isinstance(t, str) and t != "back" for targets, _ in runs for t in targets.get(site, ()))
        places = {place for _, returned in runs for place in returned.get(site, ())}
        back = set() if any(call is not None and call not in chunks for _, call in places) else {place for place, _ in places}
        if status == "returns" or not seen - known and not (outside and back):
            continue  # a return to a caller is seen, too
        if status in ("proven", "settled", "call", "import"):
            if status != "import" and seen - known:
                wrong[site] = seen - known
        elif outside and len(back) == 1 and not seen:
            called[site] = None, back.pop()
        elif seen - known and status != "pointer":
            found[site] = sorted(seen | known)
    return found, called, wrong


def went_to(runs):
    """{site: where it went in the program} in all of the runs that seen_in() gives."""
    out = {}
    for targets, _ in runs:
        for site, went in targets.items():
            out.setdefault(site, set()).update(t for t in went if isinstance(t, int))
    return out


def shown_by(jumps, blocks, runs, varied):
    """(targets of open jumps, jumps that are calls, {site: the basis of either}) that runs show, and those from made-up values, for add()."""
    found, called, _ = to_add(jumps, blocks, runs)
    basis = dict.fromkeys([*found, *called], "ran")
    if varied:
        more, calls, _ = to_add(jumps, blocks, [*runs, *varied])
        more = {site: targets for site, targets in more.items() if site not in called and targets != found.get(site)}
        calls = {site: call for site, call in calls.items() if site not in called and site not in found}
        found, called, basis = found | more, called | calls, basis | dict.fromkeys([*more, *calls], "varied")
    return found, called, basis


class Went(cli.Result, collections.namedtuple("Went", "file open hidden partial unknown failed stopped")):
    """What go_on() found. file: the JumpsFile; open: the sites of jumps that are open; hidden: of those that nothing in what it looked at leads
    to; partial: of those that may have more targets, which only rounds show; unknown: {site: where it may return to} of the rets of which that is not known;
    failed: [(leader, why)] of what was not lifted; stopped: why it ended before all was looked at, or None."""

    @property
    def why(self):
        return "; ".join([*[self.stopped] * bool(self.stopped), *(f"{len(some)} {what}" for some, what in (
            (self.open, "jumps are left open"), (self.partial, "jumps may have more targets, which rounds would show"),
            (self.hidden, "open jumps are where nothing leads to, by what is known"), (self.failed, "blocks were not lifted")) if some)]) or None


def go_on(image, file, rva, *, read=False, names=None, runs=(), varied=(), tries=0, rounds=10, stop_after=None, stop_each_after=None, through=False, patience=None, callee_patience=None, jobs=1, tell=None, save=None, options=None):
    """Goes on from a JumpsFile until nothing new is found of the function at rva.

    The options are those of the command, tell, options and None as for resolve(). names: {rva: name} of more than the imports.
    runs: of what seen_in() gives. varied: the same of runs from made-up values. save: called with the JumpsFile after each step, as the next one can take long.
    through: whether one round is gone through in any case, as what reading a large function took is lost else: after stop_after only no other one begins,
    and resolve has stop_each_after for what it shows. patience: seconds of processor time for the searches of each round then, or None for no limit."""
    new, tell, save = file.copy(), tell or (lambda text: None), save or (lambda file: None)
    new.takes_runs([targets for targets, _ in runs])
    runs, varied = leaving(runs, file.gives), [seen for seen in leaving(varied, file.gives) if seen[0]]
    new.made = analysis.made(image, "feedback", options, file)
    names = {**{at: name for at, name in image.imports.items() if name}, **(names or {})}
    if rounds:
        plugin.need("opt")
    whole = Clock(stop_after)
    ended = True  # ended: whether resolve came to its end, the last time that it went on

    def step(found, called, basis):
        """How many blocks are new."""
        nonlocal new, ended
        new, count, ended = add(image, new, found, called, basis, runs, varied, jobs, Clock(stop_each_after, None if through else whole), callee_patience, tell)
        save(new)
        return count

    def went(why, open_sites=(), hidden=(), partial=(), unknown=None, failed=()):
        new.stops("feedback", why)
        save(new)
        return Went(new, list(open_sites), list(hidden), list(partial), unknown or {}, list(failed), why or (None if ended else "resolve did not come to its end"))

    if read:  # look() does this each time; here the comparisons are in the way of what read makes of the rest
        new.shown.pop(rva, None)  # to look again at what an earlier run closed, by what it knew and took for granted
    save(new)
    if runs or varied:
        doubted, (found, called, basis) = to_add(known(new), new.blocks.values(), runs)[2], shown_by(known(new), new.blocks.values(), runs, varied)
        if found or called or doubted or not_followed(new) or not rounds and "resolve" in new.stopped:  # rounds are not for what is not looked at, but take time
            tell(f"the runs show targets of {len(found)} jumps, and {len(called)} that are calls")
            tell(f"{step(found, called, basis)} new blocks from the runs")
        for site, targets in to_add(known(new), new.blocks.values(), runs)[2].items():
            tell(f"{site:#x} went to {' '.join(map(hex, sorted(targets)))}, but is proven not to, by the ways to it that are known (there can be others, and other functions can use the same code)")
    count = None
    while tries and count != 0 and not whole.ran_out():
        try:
            found = try_open(image, new, tries, jobs)
        except OutOfTime:
            break
        if not found:
            break
        for site, targets in sorted(found.items()):
            tell(f"tried: {site:#x} goes to {', '.join(f'{t:#x} ({n}x)' for t, n in sorted(targets.items()))}")
        count = step({site: sorted(targets) for site, targets in found.items()}, {}, dict.fromkeys(found, "tried"))
        tell(f"{count} new blocks from what was tried")
    for number in range(1, rounds + 1):
        try:
            if not through or number > 1:
                whole.check()
            if not through:  # half of the time for the searches, or none would be left for what they show
                patience = None if whole.left() is None else whole.left() / 2
            left, blocks, failed, called, only_tried, untried = look_reading(image, new, rva, names, jobs, patience, callee_patience) if read else (*look(image, new, rva), {}, set(), [])
        except OutOfTime:
            return went(stopping.why(), still_open(image, new, rva))
        found, jumps, basis = {}, new.jumps(), lambda site: "tried" if site in only_tried else "read" if read else "lifted"
        for site, (callee, back) in sorted(called.items()):
            left.pop(site)
            tell(f"round {number}: {site:#x} calls {'a function outside' if callee is None else hex(callee)}, which returns to {back:#x}")
        for site, values in sorted(left.items()):
            targets = {v - image.base for v in values or ()}
            more = targets - set(jumps[site].targets if site in jumps else ())
            if more and all(image.is_code(t) for t in targets):
                found[site] = sorted(targets)
            elif targets and not more:
                continue  # the switch of lift that no value gets past
            tell(f"round {number}: {site:#x} " + (f"goes to {' '.join(map(hex, sorted(targets)))}" if targets else "is open"))
        unknown = open_returns(image, new, rva)
        for site, targets in unknown.items() if read else ():
            if targets:
                found[site] = targets
                tell(f"round {number}: {site:#x} returns to {' '.join(map(hex, targets))}, after the call of the piece that it ends")
        tell(f"round {number}: {len(blocks)} blocks, {len(failed)} not lifted, {len(left)} jumps open, {len(found)} with new targets")
        if not found and not called and not not_followed(new):
            if not read:
                new.shown.pop(rva, None)  # look() went by none of it
            open_sites, closed = close(new, rva, blocks, left, failed, image.base, basis)
            save(new)
            if read and closed and number < rounds:
                tell(f"round {number}: {closed} jumps closed")
                continue  # which can show code that was behind them
            return went("; ".join(untried) or None, open_sites, sorted(set(still_open(image, new, rva)) - set(open_sites)), (), unknown, failed)
        tell(f"round {number}: resolve went on: {step(found, called, {site: basis(site) for site in [*found, *called]})} new blocks")
        for leader in new.ways(rva).keys() & new.tailcalls.keys():
            if new.blocks[leader].site in called:
                new.called_in[leader] = {*new.called_in.get(leader, ()), rva}
    left = still_open(image, new, rva)
    why = stopping.why() if whole.ran_out() else f"it was still finding targets after {rounds} rounds" if rounds else None
    return went(why, left, partial=() if rounds else still_open(image, new, rva, partial=True))


def main(argv=None):
    parser = cli.parser("feedback", __doc__)
    parser.add_argument("driver", **cli.PROGRAM)
    parser.add_argument("jumps", **cli.JUMPS)
    parser.add_argument("rva", **cli.RVA)
    parser.add_argument("--read", action="store_true", help="find them in what read makes of the function: good for reading only")
    parser.add_argument("--names", type=Path, action="append", default=[], metavar="FILE", help="names of functions and globals, as for read; repeatable")
    parser.add_argument("--ran", type=Path, action="append", default=[], metavar="RUN", help="also take the targets that a run went to: a file of trace, or the output of a KEVLAR run with --record; repeatable")
    parser.add_argument("--vary", type=cli.count, default=0, metavar="S", help="also run the function by itself for S seconds of processor time, from made-up values that are varied, and take the targets that its jumps go to: some may never be taken")
    parser.add_argument("--try", dest="tries", type=int, default=0, metavar="N", help="also take the targets that open jumps go to in N runs of what is before them, from made-up registers: some may never be taken")
    parser.add_argument("--rounds", type=int, default=10, help="of lifting and going on, at most (10)")
    parser.add_argument("--stop-after", **cli.STOP_AFTER)
    parser.add_argument("--stop-each-after", **cli.limit("let resolve go on for S seconds of processor time at most each time"))
    parser.add_argument("--callee-patience", **cli.CALLEE_PATIENCE)
    parser.add_argument("--jobs", **cli.JOBS)
    parser.add_argument("-o", "--output", **cli.out("where to write JUMPS with what it found, after each round", required=True))
    args = parser.parse_args(argv)
    try:
        image = Image(args.driver)
        names = reading.load_names(args.names)[0]
        file = JumpsFile.load(args.jumps, image)
        file.gives.update(lookups_in(args.names))
        file.need(args.rva)
        runs = [seen_in(run, args.driver) for run in args.ran]
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return cli.BAD_INPUT
    options = analysis.chosen(parser, args, "driver", "jumps", "rva", "output", "jobs")
    varied = []
    if args.vary:
        found = vary.vary(image, file, args.rva, args.vary, args.jobs)
        varied.append(found.seen)
        print(f"{found.runs} runs from made-up values, " + ("until nothing new came" if found.ended else "and more could show more"), flush=True)
    went = go_on(image, file, args.rva, read=args.read, names=names, runs=runs, varied=varied, tries=args.tries, rounds=args.rounds, stop_after=args.stop_after, stop_each_after=args.stop_each_after,
                 callee_patience=args.callee_patience, jobs=args.jobs, tell=lambda text: print(text, flush=True), save=lambda new: new.save(args.output), options=options)
    print(f"left open: {' '.join(map(hex, went.open)) or 'none'}")
    if says := went.file.says_unsolved():
        print(says)
    if went.partial:
        print(f"these may have more targets, which rounds would show: {' '.join(map(hex, went.partial))}")
    if went.unknown:
        print(f"not known where these return to: {' '.join(map(hex, sorted(went.unknown)))} (taken to be to the caller of the function)")
    if went.hidden:
        print(f"also open, but {'what read makes' if args.read else 'the lift'} of the function has no way to them: {' '.join(map(hex, went.hidden))}")
    if went.failed:
        print("not lifted: " + ", ".join(f"{leader:#x} ({why})" for leader, why in went.failed))
    return cli.ended(went)
