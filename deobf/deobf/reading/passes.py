"""The steps that make the lift of a function readable, in their order, for read.py.

simplify() takes the Start of a Reader, and made() goes on until it is known what the computed calls go to. How the result is
printed is not a part of this, so that it is kept when that changes."""

import copy
import re

from ..base import plugin, progress
from ..base.ir import Blocks, calls as calls_of, definitions as definitions_of, endless
from ..lifting import lift
from ..machine import abi
from ..machine.semantics import IMPORTS
from . import adders, cached, calls, constants, junk, lifetimes, linear, locals, loops, merged, mixed, parts, proved, searched, sets, tables
from .reader import AGAIN, ARITY, ATTEMPTS

ROUNDS = 8  # of moving the stack to locals
PASSES = 4  # over a function, each with the calls and jumps that the one before found the targets of


class Pointers:
    """{address of a pointer, or what it holds of an import: (name, how many arguments that takes or None)}, for calls.apart()."""

    def __init__(self, names):
        self.names = names

    def get(self, address):
        image = self.names.image
        for rva in (address - image.base, address - IMPORTS):
            if 0 <= rva < len(image.data) and not image.is_code(rva) and (name := self.names.get(rva)):
                return name.split("!")[-1], ARITY.get(name.split("!")[-1])
        return None


RSP = f"@at_entry.i64(i64 {lift.REGISTERS.index('rsp')})"


def simplify(start, entry, callees=None, image=None, sampled=None):
    """(the IR for reading that a Start leads to, {block: what the tests in it that are taken to fail are of}, the Doubts left)

    Registers for arguments that hashes are of may be no arguments, but what the caller left. They
    are taken to be that if then nothing uses them in the end. sampled: takes what the output says for the values
    tried only, see linear.note().
    """
    sampled = {} if sampled is None else sampled
    name = f"sub_{entry:x}"
    saved, lines = locals.saved_at(start.said, name, RSP), locals.split_function(start.said, name)[1]
    used = locals.asked(lines, locals.Addresses(lines, RSP), start.own)
    base, presumed, doubts = consistent(start.ir, name, callees, image, sampled, saved, used, start.own)
    spare = junk.undecided(base, name)
    while spare:
        also, more = {b: set(v) for b, v in presumed.items()}, copy.deepcopy(sampled)
        out = finish(settle(base, name, also, spare, callees=callees, image=image, sampled=more), name, also, spare, more, saved)
        body = "\n".join(line for line in locals.split_function(out, name)[1] if not line.startswith("define"))
        used = {r for r in spare if re.search(rf"%{r}\b", body)}
        if not used:
            sampled |= more
            return out, also, doubts
        spare = spare - used
    return finish(base, name, presumed, (), sampled, saved), presumed, doubts


def consistent(start, name, callees=None, image=None, sampled=None, saved=(), used=frozenset(), own=()):
    """(the IR after settle(), the tests presumed, the Doubts left): once with every address that is
    not understood taken to be elsewhere, then again for as long as some turn out to be of the frame.
    saved, used: as locals.split() has them, own as locals.asked()."""
    facts, buffers, corrected, pointed, beside = {}, [], set(), set(), {}
    # Names that stay the same: LLVM counts those without one anew.
    start = re.sub(r"^(\d+):", r"n.\1:", re.sub(r"%(\d+)\b", r"%n.\1", start), flags=re.M)
    watch = locals.watched(start, name, RSP)
    for number in range(ATTEMPTS):
        presumed, doubts = {}, locals.Doubts(facts)
        if sampled is not None:
            sampled.clear()
        ir = locals.known(start, name, facts, buffers, watch, pointed)
        # Of an index that has two values LLVM makes two addresses, and it unrolls a loop: only here one sees how far that goes.
        early, first = locals.of_arrays(ir, name, saved, RSP)
        ir = settle(ir, name, presumed, (), doubts, callees, image, sampled)
        # With the buffers that calls get apart from what else is on the stack, more of that is known after a call.
        lines = locals.split_function(ir, name)[1]
        ir, apart = locals.split(ir, name, RSP, last=False, saved=saved, used=used | locals.asked(lines, locals.Addresses(lines, RSP), own))
        before, pointed = pointed, pointed | locals.pointed_to(locals.split_function(ir, name)[1], RSP) | locals.escaped(ir)
        arrays, more = locals.of_arrays(ir, name, saved)  # before LLVM drops what is stored there
        beside.update(more)
        if apart:
            ir = settle(plugin.optimize(ir, outline=False), name, presumed, (), doubts, callees, image, sampled)
        others, more = locals.of_arrays(ir, name, saved)
        beside.update(more)
        every = [*buffers, *locals.buffers_of(ir, name), *early, *arrays, *others]
        found, buffers = buffers, [(first, next((at for at in saved if first < at < last), last)) for first, last in locals.joined(every)]
        ir, wrong = locals.verdicts(ir, name, facts, watch, doubts)
        # One that comes to another place, now that more is known, is there; one that does so again is taken to vary.
        fixed = {key: wrong[key] if key in wrong and key not in corrected else None if key in wrong else offset for key, offset in facts.items()}
        fixed = {key: offset for key, offset in fixed.items() if key not in wrong or key in corrected or offset is not None}
        corrected |= set(wrong)
        if not doubts.late and fixed == facts and found == buffers and before == pointed:
            break
        facts = {**fixed, **doubts.late}
    else:
        doubts.settled = False
    doubts.beside = locals.apart_still({**beside, **{v: seen for v, seen in first.items() if seen[1]}}, buffers)
    return ir, presumed, doubts


def settle(ir, name, presumed, spare, doubts=None, callees=None, image=None, sampled=None):
    """The IR after the steps that make room for each other, until none changes it."""
    steps = (lambda ir: locals.to_frame(ir, name, RSP, doubts), lambda ir: locals.reloads(ir, name, RSP), lambda ir: parts.lanes(ir, name), lambda ir: parts.cut(ir, name), lambda ir: parts.joined(ir, name), lambda ir: parts.doubled(ir, name), lambda ir: parts.narrow(ir, name),
             lambda ir: sets.conditions(ir, name, sampled), lambda ir: junk.tests(ir, name, presumed, spare, sampled), lambda ir: tables.choices(ir, name),
             lambda ir: calls.apart(ir, name, callees or {}), lambda ir: merged.phis(ir, name), lambda ir: merged.asked_again(ir, name), lambda ir: adders.rounds(ir, name, sampled), lambda ir: adders.sums(ir, name),
             lambda ir: adders.copies(ir, name, sampled), lambda ir: adders.shuffled(ir, name), lambda ir: linear.simplify(ir, name, sampled), lambda ir: linear.masks(ir, name, sampled), lambda ir: linear.larger(ir, name, sampled), lambda ir: linear.under(ir, name, sampled), lambda ir: mixed.chosen(ir, name, sampled), lambda ir: mixed.sums(ir, name, sampled),
             lambda ir: loops.formulas(ir, name, sampled), lambda ir: adders.ran(ir, name), lambda ir: adders.unused(ir, name, sampled), lambda ir: adders.counted(ir, name), *((lambda ir: constants.loads(ir, name, image),) if image else ()))
    seen, idle, settled = set(), set(), set()
    for _ in range(ROUNDS):
        before, ir = ir, run(ir, steps * ROUNDS, len(steps), seen, idle)
        if (now := shape(ir)) in settled:  # the steps take back what is proved, and would do so again
            return before
        settled.add(now)
        after = run(ir, (lambda ir: proved.simplify(ir, name),), 2)  # takes long, so only of what the others leave
        if shape(after) == shape(ir):
            break
        ir = after
    return ir


def finish(ir, name, presumed, spare, sampled=None, saved=()):
    """The IR with local variables in place of the frame, and without what they leave of no use."""
    steps = (lambda ir: locals.split(ir, name, RSP, saved=saved), lambda ir: constants.unrolled(ir, name), lambda ir: locals.unread(ir, name), lambda ir: lifetimes.apart(ir, name), lambda ir: merged.phis(ir, name), lambda ir: merged.asked_again(ir, name), lambda ir: linear.simplify(ir, name, sampled), lambda ir: linear.masks(ir, name, sampled), lambda ir: linear.under(ir, name, sampled), lambda ir: junk.tests(ir, name, presumed, spare, sampled),
             lambda ir: junk.arguments(ir, name), lambda ir: junk.unset(ir, name, sampled), lambda ir: junk.result(ir, name, presumed), lambda ir: junk.low_byte(ir, name, presumed), lambda ir: junk.choices(ir, name), lambda ir: sets.conditions(ir, name, sampled), lambda ir: tables.choices(ir, name), lambda ir: linear.comparisons(ir, name, sampled),
             lambda ir: proved.simplify(ir, name))
    ir = run(ir, steps * 3, len(steps))
    # Where no step had anything to do, as in a function that only stores to an address that it gets, the
    # frame that they made room for is still there.
    return short(plugin.optimize(ir, outline=False)) if re.search(r"= alloca ", ir) else ir


def short(ir):
    """The IR without very long names. Each step names what it writes after what it replaces, and
    LLVM cuts names at 1,024 characters, after which two values have the same."""
    names = {}
    return re.sub(r"(?<=%)[\w.$-]{100,}|^[\w.$-]{100,}(?=:)", lambda m: names.setdefault(m[0], f"n{next(locals.SERIAL)}.{m[0][-20:].lstrip('.')}"), ir, flags=re.M)


def run(ir, steps, most, seen=None, idle=None):
    """The IR after steps, up to where the last ones of them, most, give nothing that was not there before:
    LLVM takes some of what they do back, and does not always write the same sum in the same order."""
    quiet, now = 0, shape(ir)
    seen, idle = set() if seen is None else seen, set() if idle is None else idle  # shapes, and (a step, the shape that it had nothing to do in)
    seen.add(now)
    for step in steps:
        after, changed = step(ir) if (step, now) not in idle else (ir, 0)
        if changed:
            after = short(plugin.optimize(after, outline=False))
            after = re.sub(r"(?:tail )?call i1 @llvm\.bitreverse\.i1\(i1 (\S+)\)", r"xor i1 \1, false", after)  # LLVM leaves this
            now = shape(after)
            changed = now not in seen
            seen.add(now)
        else:
            idle.add((step, now))
        ir = after
        quiet = 0 if changed else quiet + 1
        if quiet == most:
            break
    return ir


def shape(ir):
    """The IR but for the names of its values, and for which operand comes first where that makes no difference."""
    names = {}
    ir = re.sub(r"%[\w.$-]+", lambda m: names.setdefault(m[0], f"%{len(names)}"), ir)
    return re.sub(r"( = (?:add|mul|and|or|xor) .*?i\d+) (%\d+), (%\d+)$", lambda m: " ".join((m[1], *sorted(m.groups()[1:]))), ir, flags=re.M)


def made(reader, names):
    """What the steps make of a function, as read.read() keeps it: the IR, the tests presumed, and what the Reader then says of it.
    names: those that it was given, without what was found of them since."""
    read = lambda: simplify(cached.filled(reader.for_reading(), f"sub_{reader.entry:x}", reader.image, reader.caches), reader.entry, Pointers(names), reader.image, reader.sampled)
    ir, presumed, doubts = read()
    of = {}  # the caches that this was made with
    for number in range(PASSES):  # again, now that it is known what the computed calls call, and so take
        reader.caches = {**reader.caches, **cached.found(ir, f"sub_{reader.entry:x}", reader.image, reader.jumps.gives)}
        known = {**reader.pointers, **pointers(reader.image, ir, reader.jumps.lookups, reader.caches)}, {**reader.tails, **left_to(reader.image, ir, reader.caches)}, {**reader.constant, **constant_calls(reader.image, ir, reader.jumps.gives)}, reader.endless | loops_without_end(ir, reader.entry), {**reader.caches}
        if known == (reader.pointers, reader.tails, reader.constant, reader.endless, of):
            if reader.goes_by_runs or not any(reader.ran_to(int(site)) for _, site, *_ in (e.args for e in calls_of(ir, "call_pointer")) if site.isdecimal()):
                break
            reader.goes_by_runs = True  # not before: what a call with a name goes through is not in the IR any more
        reader.pointers, reader.tails, reader.constant, reader.endless, of = known
        reader.name_caches()
        with progress.doing(f"with what is known of its calls, for the {number + 2}. time"):
            ir, presumed, doubts = read()
    ir = re.sub(rf"^.*@{AGAIN}\(.*\n", "", ir, flags=re.M)
    return {"ir": ir, "presumed": presumed, "untried": len(searched.UNTRIED), "names": dict(names.asked), "thunks": reader.names.thunks, "given up": sorted(reader.summaries.given_up),
            "unsettled": not doubts.settled, "strays": len(doubts.open), "beside": doubts.beside,
            **{what: getattr(reader, what) for what in ("pointers", "tails", "constant", "returns", "sampled", "failed", "caches", "by_run")}}


def pointers(image, ir, gives=(), caches=()):
    """{site: the RVA of the global, or import table slot, that the target of a computed call is loaded from, or of the function that gives it, if
    it is one of gives. caches: as cached.found() has them"""
    definitions, out = definitions_of(ir.splitlines()), {}

    def sites(v, seen=()):  # LLVM joins calls that differ in nothing else
        if v.isdecimal():
            return {int(v)}
        e = definitions[v]
        ways = e.args[e.op == "select" :] if v not in seen and e.op in ("phi", "select") else ()
        return set().union(*(sites(w, (*seen, v)) for w in ways))

    for value, at, *_ in (e.args for e in calls_of(ir, "call_pointer", "jump_unresolved")):
        found = abi.loaded_from(image, definitions[value])
        if value.isdecimal() and (int(value) - IMPORTS in image.imports or int(value) - IMPORTS in caches):  # what an import table slot holds, in the lift
            found = int(value) - IMPORTS
        if found is None and (by := re.fullmatch(r"sub_([0-9a-f]+)", definitions[value].how or "")) and int(by[1], 16) in gives:
            found = int(by[1], 16)
        for site in sites(at):
            out.setdefault(site, set()).add(found)
    return {site: where.pop() for site, where in out.items() if len(where) == 1 and None not in where}


def constant_calls(image, ir, gives=()):
    """{site: the RVA of the function of the driver's own code} for computed calls that always go to one, or for one of gives."""
    out, starts = {}, None
    for value, site, *_ in (e.args for e in calls_of(ir, "call_pointer")):
        if value.isdecimal() and site.isdecimal() and int(value) - image.base in gives:
            out.setdefault(int(site), set()).add(int(value) - image.base)
            continue
        if value.isdecimal() and site.isdecimal() and image.is_first_code(int(value) - image.base):
            starts = set(image.functions()) | image.helpers() if starts is None else starts
            out.setdefault(int(site), set()).add(int(value) - image.base)
        elif site.isdecimal():
            out.setdefault(int(site), set()).add(None)
    return {site: next(iter(to)) for site, to in out.items() if len(to) == 1 and to <= {*(starts or ()), *gives}}


def loops_without_end(ir, entry):
    """Blocks of the loops that nothing leads out of any more, now that LLVM knows more, but for those that call AGAIN."""
    blocks = Blocks(locals.split_function(ir, f"sub_{entry:x}")[1])
    found = endless(blocks.after, [block for block, code in blocks.code.items() if any(e.how == AGAIN for e in code)])
    return {int(m[1], 16) for block in found if (m := re.match(r"b_([0-9a-f]+)", block))}


def left_to(image, ir, caches=()):
    """{site: the RVA of the function, None for one whose address is in a global or the import table, or comes from a call} of
    the jumps that resolve left open and that leave for another function, with rsp as it was at the entry."""
    definitions, out, starts = definitions_of(ir.splitlines()), {}, None
    for value, site, moved in (e.args for e in calls_of(ir, "jump_unresolved")):
        to = None
        if value.isdecimal():
            starts = set(image.functions()) | image.helpers() if starts is None else starts
            to = int(value) - image.base
            known = to in starts and image.is_first_code(to) or int(value) - IMPORTS in image.imports or int(value) - IMPORTS in caches
            to = to if to in starts else None
        else:
            known = abi.loaded_from(image, definitions[value]) is not None or definitions[value].op == "call"
        out.setdefault(int(site), set()).add((to, bool(known) and moved == "0"))
    return {site: next(iter(found))[0] for site, found in out.items() if len(found) == 1 and next(iter(found))[1]}
