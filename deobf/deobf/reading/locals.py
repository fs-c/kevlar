"""Turns the stack of a function lifted for reading (read.py) into local variables.

The lift has all memory in @ram. Once LLVM has folded the addresses, most accesses of the stack are
at rsp at the entry plus a constant: to_frame() moves those to an alloca, %frame, which lets LLVM
fold more, so that read.py repeats it until nothing changes. split() then gives each buffer whose
address a call gets an alloca of its own, so that LLVM drops what else is stored in the frame. One
alloca is not seen to change by a store to another: so an array is not to be in two, and reached()
says how far an address with an index goes (indexes.py), or that this is not known.

An address that is not understood is taken to be elsewhere, for as long as nothing says that it is of
the frame: Doubts keeps account of them. One that turns out to be of it only later may have read
what was dropped, or changed what was used: read.py starts again with the place that it has known
from the start (known()), and checks at the end that it still comes to that (verdicts()), until no
address turns out late. One for which this does not find a constant place, or that is of the frame on
some ways only, gets a call of @touches_locals, which keeps LLVM from dropping stores that it may read, and from using values that
it may change. What is below every address of the stack that the function computes as a value is where the
protector saves registers, %scratch, which nothing but accesses of its slots is taken to touch.
The arguments on the stack are in @arguments, which starts with the place for the first. So are the
places for the first four in a function that goes through them all (relative()), as one with a
variable number of arguments does; in others they are in %frame, room for what the function likes.
Other addresses (from memory, from calls) are taken to be elsewhere, and a callee to touch no
more of the frame than the buffers that it is given, or that a callee before it was given, which may
have kept the address (prototypes.keeps()).
"""

import collections
import functools
import itertools
import math
import re

from ..base.ir import FOLDED, LABEL, SERIAL, Blocks, definitions as definitions_of, folded, is_number, merge, parse, placed, renamed, size as size_of, split_call, split_function
from ..machine.semantics import CALLEE_SAVED, GENERAL, XMM
from ..program import prototypes
from .indexes import Indexes

FRAME = 0x10000  # bytes below rsp at the entry: what is further down is not taken to be of the stack
MOST_BEHIND = 0x1000  # bytes that a number after the address of a local is taken to be the size of
ABOVE = 0x28  # and above it: the return address, and where a function may save its arguments
COPIES = "memset", "memcpy", "memmove"
STACK = ("%frame", "%scratch")  # both with offsets from rsp at the entry - FRAME
MARK = "  call void @touches_locals(ptr %frame)"
ARGUMENTS = 8  # where those start, above rsp at the entry
MOST_ARGUMENTS = 32
RSP = (*GENERAL, "rsp").index("rsp")  # for @at_entry, as lift numbers the registers
RETURN = 0xFF  # for @at_entry: the return address, which no register has


def first_name(key):
    """The name that a value, or call#argument, had before LLVM copied it out of a loop: the next attempt
    has it in place of the copy. A callee that writes to a buffer was taken not to know it otherwise."""
    return re.sub(r"(?:\.(?:peel|le|us)\d*)+(?=#|$)", "", key)


class Doubts:
    """What is not certain of the addresses of a function, over the steps of read.settle()."""

    def __init__(self, facts=None):
        self.facts = facts or {}  # {pointer, or call#argument: offset in the frame, None for one that varies}
        self.unknown = set()  # those that a step did not take to be of the frame
        self.late = {}  # those of them that a later one did: as facts
        self.open = set()  # computed from rsp, but not understood, and taken to be elsewhere all the same: at the last step
        self.settled = True  # whether the last attempt was
        self.beside = {}  # what apart_still() gives

    def of_frame(self, key, offset):
        if first_name(key) in self.unknown and first_name(key) not in self.facts:
            self.late[first_name(key)] = offset

    def elsewhere(self, key):
        self.unknown.add(first_name(key))


def signed(n):
    n %= 2**64
    return n - 2**64 if n >= 2**63 else n


# How far an address with an index goes, as offsets: first: the lowest that the code says, or where it starts; least: the lowest that its type leaves; most: the
# highest; close: whether the code says so; start, top: where it starts, at least and at most; step: how far apart its places are; away: whether it never comes to where it starts.
Ends = collections.namedtuple("Ends", "first least most close start top step away")


class Addresses:
    """The addresses of an optimized function as a base and a constant."""

    def __init__(self, lines, rsp):
        self.lines = lines
        self.definitions = definitions_of(lines)
        self.rsp = dict.fromkeys(v for v, e in self.definitions.items() if rsp in e.text)
        self.memo, self.places, self.merges = {}, {}, {}
        self.varies = any(p == "@arguments" or (at := folded(p)) and at[0] == "@arguments" and at[1] < ABOVE - ARGUMENTS for line in lines if "@arguments" in line for p in parse(line).args)
        self.buffers = []  # (alloca, its first offset in %frame, the one after its last) of split()
        for v, e in self.definitions.items():
            if e.op == "alloca" and (m := re.fullmatch(r"%local_([0-9a-f]+)", v)):
                start = FRAME - int(m[1], 16)
                self.buffers.append((v, start, start + size_of(e.of)))
                self.places[v] = "%frame", (), start

    def integer(self, v):
        """(terms, constant) of a 64-bit integer."""
        if is_number(v):
            return (), int(v)
        if v not in self.memo:
            self.memo[v] = ((v,), 0)
            e = self.definitions[v]
            if e.bits == 64 and (e.op in ("add", "sub") or e.op == "or" and e.flags):
                (more, by), (less, n) = map(self.integer, e.args)
                if e.op != "sub":
                    self.memo[v] = self.cancelled(more + less, by + n)
                elif not less:
                    self.memo[v] = more, by - n
        return self.memo[v]

    def cancelled(self, terms, constant):
        """The same sum without what is in it once and taken off once: `(rsp - p) + p`."""
        left, by, todo = collections.Counter(), constant, [(t, 1) for t in terms]
        while todo:
            t, sign = todo.pop()
            if (e := self.definitions[t]).op == "sub" and e.args[1].startswith("%"):
                for v, s in zip(e.args, (sign, -sign)):
                    more, n = self.integer(v)
                    todo += [(u, s) for u in more]
                    by += s * n
            else:
                left[t] += sign
        return (terms, constant) if any(n < 0 for n in left.values()) or +left == collections.Counter(terms) else (tuple((+left).elements()), by)

    def pointer(self, p):
        """(base, terms, constant) of a pointer."""
        if p not in self.places:
            self.places[p] = p, (), 0
            if at := folded(p):  # LLVM adds constants to the base where it can
                self.places[p] = at[0], (), at[1]
            e = self.definitions[p]
            if e.op == "getelementptr" and e.args:
                (base, terms, constant), (more, by) = self.pointer(e.args[0]), self.integer(e.args[1])
                if not more or size_of(e.of) == 1:
                    self.places[p] = base, *self.cancelled(terms + more, constant + by * size_of(e.of))
        return self.places[p]

    def steps(self, p):
        """A pointer, and those that it is computed from."""
        yield p
        while (e := self.definitions[p]).op == "getelementptr" and e.args and e.args[0].startswith("%"):
            yield (p := e.args[0])

    def allocated(self, p):
        """The alloca that a pointer is one of, if that is what it is computed from."""
        return [*self.steps(p)][-1]

    def sum_of(self, v):
        """(base, terms, constant) of a pointer, or of a 64-bit integer, with None for the base."""
        pointer = v.startswith("getelementptr") or (e := self.definitions[v]).type == "ptr" and e.op in ("getelementptr", "phi", "select")
        return self.pointer(v) if pointer else (None, *self.integer(v))

    def home(self, offset, low, terms=(), blocks=()):
        """(alloca, offset in it) of an offset from rsp at the entry; low: where %scratch ends; terms: what else is added to it; blocks: where that is used."""
        places = self.comes_to(terms, offset, blocks, -FRAME)
        for v, start, end in self.buffers:
            if all(start <= at + FRAME < end for at in places):
                return v, offset + FRAME - start
        if min(places) >= (ARGUMENTS if self.varies else ABOVE):
            return "@arguments", offset - ARGUMENTS
        return "%scratch" if max(places) < low else "%frame", offset + FRAME

    def of_rsp(self, terms, constant):
        """(terms but rsp at the entry, offset), or None if it is not one of the frame's addresses."""
        own = [t for t in terms if t in self.rsp]
        offset = signed(constant)
        if len(own) != 1 or not -FRAME <= offset < ARGUMENTS + 8 * MOST_ARGUMENTS:
            return None
        return tuple(t for t in terms if t not in self.rsp), offset

    def may_be(self, terms, offset):
        """The offsets that an address may have, as far as constants on the ways of a phi say: LLVM adds a phi of these where a
        program has one of the addresses of two locals."""
        out = {offset}
        for term in terms:
            ways = {int(way) for way, _ in self.ways(term) if is_number(way)} or {0}
            out = {signed(at + way) for at in out for way in ways}
        return out

    def index(self, terms):
        """Those of the terms of an address that are more than a choice of constants."""
        return [term for term in terms if not (ways := self.ways(term)) or not all(is_number(way) for way, _ in ways)]

    @functools.cached_property
    def indexes(self):
        from . import sets  # which needs this module

        return Indexes(sets.shorter(self.lines)[0])  # a loop may end by the flags of a comparison

    def ends(self, terms, offset, block, bottom):
        """The Ends of an address with an index in a block. bottom: no address is below that."""
        index = self.index(terms)
        ranges, places = [self.indexes.of(v, block) for v in index], self.may_be([t for t in terms if t not in index], offset)
        least, most = min(places) + sum(r.least for r in ranges), max(places) + sum(r.most for r in ranges)
        floor, close = least >= bottom and all(r.floor for r in ranges), all(r.close for r in ranges)
        if away := floor and close and (most < min(places) or least > max(places)):
            places = {least, most}
        start, first = min(places), min(least, *places) if floor else min(places)
        return Ends(first, max(min(first, least), bottom), most, close, start, max(places), math.gcd(*map(self.indexes.step, index)) or 1, away)

    def comes_to(self, terms, offset, blocks, bottom):
        """may_be(), but for an index that never comes to where it starts, as one from the end of an array: the place next to that which it does come to.
        That one is sure: how far it goes at most can be more than it does."""
        found = [self.ends(terms, offset, block, bottom) for block in blocks] if self.index(terms) else []
        if not found or not all(ends.away for ends in found):
            return self.may_be(terms, offset)
        return {min((ends.first, ends.most), key=lambda at: abs(at - offset)) for ends in found}

    @functools.cached_property
    def used_in(self):
        """{an address: the blocks where something is loaded from it, stored to it or given it}, which know more than the one that computes it."""
        out = collections.defaultdict(set)
        for block, line in placed(self.lines):
            if (e := parse(line)).op in ("load", "store", "call"):
                for v in e.uses:
                    out[v].add(block)
            elif e.op != "getelementptr":
                for v in e.uses:
                    out[v].add(self.indexes.blocks.homes.get(v, block))
        return out

    def from_entry(self, p):
        """The offset from rsp at the entry of a place in the frame or among the arguments, if it is constant."""
        base, terms, constant = self.pointer(p)
        return None if terms or base not in (*STACK, "@arguments") else constant - (FRAME if base in STACK else -ARGUMENTS)

    def by_way_of_frame(self, p):
        """Whether an address is computed from a pointer to a place in the frame."""
        every = map(self.pointer, itertools.islice(self.steps(p), 1, None))
        return any(base == "@ram" and self.of_rsp(terms, constant) for base, terms, constant in every)

    def slot(self, p):
        """The offset in the frame that a pointer has, if it is one of the frame's and constant."""
        base, terms, constant = self.pointer(p)
        if base in STACK:
            return None if terms else constant - FRAME
        found = self.of_rsp(terms, constant) if base == "@ram" else None
        return found[1] if found and not found[0] else None

    def ways(self, v):
        """[(value, block)] of a phi or select of addresses, with "" for the blocks of a select."""
        e = self.definitions[v]
        if e.type not in ("i64", "ptr"):
            return []
        return e.ways or [(way, "") for way in e.args[1:] if e.op == "select"]

    def leads(self, v):
        """An address on the way into a phi: its offset in the frame, the phi or select that it is, or None."""
        base, terms, constant = self.sum_of(v)
        if base in STACK:
            return None if terms else constant - FRAME
        found = self.of_rsp(terms, constant) if base in (None, "@ram") else None
        if found:
            return None if found[0] else found[1]
        if base == v or base is None and terms == (v,) and not constant:
            return v if self.ways(v) else None
        return None

    def merged(self, v):
        """(the offsets in the frame that a phi or select chooses from, the phis and selects that it
        does so by), or None if some way into it is not known to be such an address."""
        if v not in self.merges:
            nodes, stack, offsets = set(), [v], set()
            while stack and offsets is not None:
                node = stack.pop()
                if node in nodes:
                    continue
                nodes.add(node)
                every = [self.leads(way) for way, _ in self.ways(node)]
                if not every or None in every:
                    offsets = None
                    break
                offsets.update(to for to in every if isinstance(to, int))
                stack += [to for to in every if not isinstance(to, int)]
            self.merges[v] = (offsets, nodes) if offsets else None
        return self.merges[v]

    def chosen(self, p, low):
        """(offset of an address in the frame but for what a phi or select adds, its other terms, that
        phi or select, the part of the stack), or None: for one that is relative to @ram."""
        base, terms, constant = self.pointer(p)
        by = [t for t in terms if self.merged(t)] if base == "@ram" else []
        if len(by) != 1 or any(t in self.rsp for t in terms):
            return None
        constant, offsets = signed(constant), self.merged(by[0])[0]
        homes = {(home, to + constant + FRAME - at) for to in offsets for home, at in [self.home(to + constant, low)]}
        if len(homes) != 1 or not all(-FRAME <= to + constant < ARGUMENTS + 8 * MOST_ARGUMENTS for to in offsets):
            return None
        home, start = homes.pop()
        return constant - start, tuple(t for t in terms if t != by[0]), by[0], home

    def either(self, v):
        """Whether an address is one of the frame on some ways, and has nothing to do with it on others."""
        for term in self.pointer(v)[1] if self.definitions[v].op == "getelementptr" else self.integer(v)[0]:
            ways = [way for way, _ in self.ways(term)]
            if any(isinstance(self.leads(way), int) for way in ways) and any(way.startswith("%") and not self.from_rsp(way) for way in ways):
                return True
        return False

    @functools.cached_property
    def writes(self):
        """[(offset in the frame, bytes, the value stored, or the offset that they are copied from)]"""
        out = []
        for e in map(parse, self.lines):
            if e.op == "store" and (at := self.slot(e.args[0])) is not None:
                out.append((at, size_of(e.type), e.args[1]))
            elif e.how.startswith("llvm.memcpy.") and e.args[2].isdigit():
                to, source = map(self.slot, e.args[:2])
                if to is not None and source is not None:
                    out.append((to, int(e.args[2]), source))
        return out

    def from_rsp(self, v):
        """Whether a value may be computed from rsp at the entry, also by way of the slots of the frame,
        which are taken to hold only what is stored at them (not at an index that varies)."""
        stack, seen = [v], set()
        while stack:
            v = stack.pop()
            if v in self.rsp:
                return True
            if v in seen:
                continue
            seen.add(v)
            if isinstance(v, int):
                for at, size, value in self.writes:
                    if at < v + 8 and v < at + size:
                        stack.append(value + v - at if isinstance(value, int) else value)
                continue
            e = self.definitions[v]
            if e.op == "load":
                if (at := self.slot(e.args[0])) is not None:
                    stack.append(at)
            elif not e.variadic:
                stack += e.uses
        return False


def unread(ir, name):
    """(the IR without what is written to variables that nothing reads, how many). LLVM leaves those
    whose address depends on a condition."""
    before, lines, after = split_function(ir, name)
    definitions = definitions_of(lines)
    known = {v for v, e in definitions.items() if e.op == "alloca"}
    into = {v: {v} for v in known}  # {pointer: the variables that it may be to}
    # What hands addresses on, {pointer: those that it is one of, or computed from}
    others = {v: e.args[e.op == "select" : 1 if e.op == "getelementptr" else None] for v, e in definitions.items() if e.type == "ptr" and e.op in ("getelementptr", "select", "phi")}
    read, changed = set(), True
    while changed:
        changed = False
        for v, every in others.items():
            if (to := set().union(*(into.get(p, set()) for p in every))) - into.get(v, set()):
                into[v], changed = into.get(v, set()) | to, True
    stores = []
    for n, e in enumerate(map(parse, lines)):
        if e.op == "store" and not e.flags and e.args[0] in into:
            stores.append((n, e.args[0]))
            read |= into.get(e.args[1], set())
        elif e.name not in others:
            read |= set().union(*(into.get(p, set()) for p in e.uses))
    # What a pointer leads to may be something else as well: only where all of it is known.
    while more := {v for v in into if v not in known and all(p in known for p in others[v] if p.startswith("%")) and "@" not in definitions[v].text}:
        known |= more
    gone = {n for n, p in stores if p in known and not into[p] & read}
    return (before + "\n".join(l for n, l in enumerate(lines) if n not in gone) + "\n" + after, len(gone)) if gone else (ir, 0)


def with_arguments(ir, name):
    """The IR with the arguments on the stack where the caller has them, to run it."""
    before, lines, after = split_function(ir, name)
    offsets, at = set(), first_block(lines)
    here = lambda m: offsets.add(m[2]) or f"%arguments.{m[2]}" if m[1] == "@arguments" else m[0]
    lines = [re.sub(r"@arguments\b", "%arguments", FOLDED.sub(here, line)) for line in lines]
    if any("%arguments" in line for line in lines):
        lines[at:at] = [f"  %arguments.rsp = call i64 @at_entry.i64(i64 {RSP})", f"  %arguments.at = add i64 %arguments.rsp, {ARGUMENTS}", "  %arguments = getelementptr i8, ptr @ram, i64 %arguments.at",
                        *(f"  %arguments.{n} = getelementptr i8, ptr %arguments, i64 {n}" for n in sorted(offsets, key=int))]
        before += "" if "\n@ram = " in f"\n{ir}" else "@ram = external global [0 x i8]\n"
    return "\n".join(line for line in before.splitlines() if not line.startswith("@arguments")) + "\n" + "\n".join(lines) + "\n" + after


def lowest(lines, addresses):
    """The lowest offset from rsp at the entry among the addresses that are more than a step to
    another address or to an access: stored, compared, given to calls, ...; and of accesses
    with an index, which can be to all that is above. Not within an access: what is stored in a part of it is not there otherwise."""
    low, whole = 0, []

    def lowest_of(terms, offset):
        if not addresses.index(terms):
            return min(addresses.may_be(terms, offset))
        ends = addresses.ends(terms, offset, block, -FRAME)
        return ends.least if ends.step > 1 else ends.first  # one of bytes is more often only not understood

    for block, line in placed(lines):
        e = parse(line)
        if e.op in ("add", "sub", "getelementptr") or e.op == "or" and e.flags:
            continue
        for v in e.uses:
            if addresses.definitions[v].op in ("add", "sub", "or") and (found := addresses.of_rsp(*addresses.integer(v))):
                low = min(low, lowest_of(*found))
        for p in (p for p, t in zip(e.args, e.types) if t == "ptr") if e.variadic else ():
            base, terms, constant = addresses.pointer(p)
            low = min(low, lowest_of(terms, constant - FRAME)) if base in STACK else low
        for p in e.args if e.op in ("load", "store") else ():
            base, terms, constant = addresses.pointer(p)
            found = (terms, constant - FRAME) if base in STACK else addresses.of_rsp(terms, constant) if base == "@ram" else None
            if found and addresses.index(found[0]):
                low = min(low, lowest_of(*found))
            elif found:
                whole += [(at, at + (size_of(e.type) or 1)) for at in addresses.may_be(*found)]
    for start, end in sorted(whole, reverse=True):
        low = start if start < low < end else low
    return low


LOWER = -1  # all that is below where an index starts, and no buffer
# Of an address with an index, as offsets in %frame: where it starts, the last byte that it is known to come to, and the nearest locals below and above that it may come to, too,
# or LOWER.
Reach = collections.namedtuple("Reach", "address first last others")


def reached(lines, addresses, buffers=(), saved=()):
    """[Reach]. An index goes as far as the code says, by a mask, a comparison or a loop. Where it does not, it still goes
    one step, as from a struct of an array to the next. buffers: [(start, end)] of locals; saved: what is not a part of an array, nor what is behind it."""
    out, buffers, saved = [], sorted(buffers), sorted(saved)
    for block, line in placed(lines):
        e = parse(line)
        for p in dict.fromkeys(p for p in e.args if p.startswith("%")) if e.op in ("load", "store", "call") else ():
            base, terms, offset = addresses.pointer(p)
            if base == "@ram" and (found := addresses.of_rsp(terms, offset)):
                base, terms, offset = "%frame", found[0], found[1] + FRAME
            if base not in STACK or not addresses.index(terms):
                continue
            first, least, most, close, start, top, step, _ = addresses.ends(terms, offset, block, 0)
            end = next((at for at in saved if at > start), FRAME)
            last = most if close and most < end else min(top + step, most, end - 1)
            last = max(start, last) + (1 if e.op == "call" else size_of(e.type) or 16) - 1
            below, above = [s for s, to in buffers if least < to <= first], [s for s, _ in buffers if last < s <= most and s < end]
            apart = step == 1 or any(s <= first < to for s, to in buffers)  # lowest() does not count what is below the index, or that is no part of a buffer
            out.append(Reach(p, first, last, below[-1:] + above[:1] + [LOWER] * (least < first and apart)))
    return out


def of_arrays(ir, name, saved=(), rsp="\0"):
    """([(first offset in %frame, the one after its last)] of buffers that an index goes on to, with where it starts,
    {address with an index: (where it starts, the buffers that it may come to, too)})"""
    lines = split_function(ir, name)[1]
    addresses = Addresses(lines, rsp)
    ends = {start: end for _, start, end in addresses.buffers}
    found = reached(lines, addresses, ends.items(), saved)
    first_of = lambda at: next((s for s, e in ends.items() if s <= at < e), at)
    end_of = lambda at: next((e for s, e in ends.items() if s <= at < e), None)
    unsure = {first_name(v): (0, ()) for v, e in addresses.definitions.items() if e.op == "getelementptr"}
    unsure.update({first_name(r.address): (first_of(r.first), r.others) for r in found})
    spans = [(first_of(r.first), end_of(at)) for r in found for at in (r.last, *ends) if r.first < at <= r.last and end_of(at)]
    return spans + [(first_of(r.first), r.last + 1) for r in found if end_of(r.first) and r.last >= end_of(r.first)], unsure


def apart_still(unsure, buffers):
    """{a buffer: [what an index starts in that may come to it]}, as the text has their names, of what of_arrays() is not sure of, but for what is one buffer now."""
    home = lambda at: next((s for s, e in buffers if s <= at < e), None)
    name = lambda at: "what is below on the stack" if at == LOWER else f"frame[{at:#x}]" if home(at) is None else f"local_{FRAME - home(at):x}"
    out = {}
    for first, start in sorted({(first, start) for first, others in unsure.values() for start in others}):
        if name(first) != name(start) and name(first) not in out.setdefault(name(start), []):
            out[name(start)].append(name(first))
    return {to: found for to, found in out.items() if found}


# nomerge: of the checks in two blocks LLVM made one, of an address and a number that depend on the way to it.
CHECK = "declare void @same_address(ptr captures(none), i64) nomerge nounwind willreturn memory(inaccessiblemem: write)"


def first_block(lines):
    """Where the first block's instructions start. LLVM may have made one of it and the next, and kept
    the other's name."""
    return next(i for i, l in enumerate(lines) if LABEL.match(l)) + 1


def with_stack(out):
    """The lines of a function, with the allocas of the frame if it has none. No memset or copy is a tail call there: that promises not to use them."""
    out = [line.replace(" tail call void @llvm.mem", " call void @llvm.mem", 1) for line in out]
    at = first_block(out)
    for stack in STACK:
        if not any(f" {stack} = alloca" in line for line in out):
            out[at:at] = [f"  {stack} = alloca [{FRAME + ABOVE} x i8], align 16", f"  call void @llvm.memcpy.p0.p0.i64(ptr align 16 {stack}, ptr align 1 @uninitialized, i64 {FRAME + ABOVE}, i1 false)"]
            if stack == "%frame":
                p = f"%caller{next(SERIAL)}"
                out[at + 2 : at + 2] = [f"  {p}.p = getelementptr i8, ptr {stack}, i64 {FRAME}", f"  {p} = call i64 @at_entry.i64(i64 {RETURN})", f"  store i64 {p}, ptr {p}.p"]
    return out


def with_buffers(out, buffers, pointed=()):
    """The lines of a function, with an alloca for each (first offset in %frame, the one after its last).
    pointed: offsets whose address is in memory, though LLVM knows it as a number only: any call may
    read and write there."""
    names = {f"%local_{FRAME - start:x}" for start, _ in buffers}
    out = [line for line in out if not any(line.startswith(f"  {v} = alloca") or "@uninitialized" in line and f" {v}," in line for v in names)]
    at = first_block(out)
    for start, end in buffers:
        local = f"%local_{FRAME - start:x}"
        out[at:at] = [f"  {local} = alloca [{end - start} x i8], align 16", f"  call void @llvm.memcpy.p0.p0.i64(ptr align 16 {local}, ptr align 1 @uninitialized, i64 {end - start}, i1 false)"]
        if any(start <= at < end for at in pointed) and not any(f"@escapes(ptr {local})" in line for line in out):
            out[at + 2 : at + 2] = [f"  call void @escapes(ptr {local})"]
    return out


def joined(buffers):
    """Buffers with those that overlap as one."""
    out = []
    for start, end in sorted(buffers):
        if out and start < out[-1][1]:
            out[-1] = out[-1][0], max(end, out[-1][1])
        else:
            out.append((start, end))
    return out


def buffers_of(ir, name):
    """[(first offset in %frame, the one after its last)] of those that split() made."""
    return sorted((start, end) for _, start, end in Addresses(split_function(ir, name)[1], "\0").buffers)


def watched(ir, name, rsp):
    """The addresses that something is loaded from or stored to and that are not understood."""
    lines = split_function(ir, name)[1]
    addresses, out = Addresses(lines, rsp), {}
    for e in map(parse, lines):
        if e.op in ("load", "store") and e.bits:
            base, terms, _ = addresses.pointer(p := e.args[0])
            if base == "@ram" and terms and addresses.definitions[p].op == "getelementptr" and addresses.of_rsp(terms, 0) is None:
                out[p] = None
    return list(out)


def escaped(ir):
    """The offsets in %frame of the buffers of which callees may have kept the address."""
    return {FRAME - int(at, 16) for at in re.findall(r"@escapes\(ptr %local_([0-9a-f]+)\)", ir)}


def passed(p, home, callee, number):
    """The argument that gives a callee a pointer into home. Where the callee may keep it, any later one may read and change what
    is there, but that is only said of a buffer: all that split() did not make one yet is in one alloca."""
    return f"ptr {p}" if home not in STACK and prototypes.keeps(callee, number) else f"ptr captures(none) {p}"


def known(ir, name, facts, buffers=(), watch=(), pointed=()):
    """The IR with the addresses of facts in the frame, each with a check for verdicts(), and with buffers.
    Those to watch get one too: LLVM may put another in place of one, and its name is gone."""
    if not facts and not buffers and not watch:
        return ir
    before, lines, after = split_function(ir, name)
    lines = with_buffers(lines, buffers, pointed)
    place = lambda offset: "ptr {}, i64 {}".format(*homes.home(offset, -FRAME))
    homes = Addresses(lines, "\0")
    out, tag, numbers = [], next(SERIAL), {key: number for number, key in enumerate(facts)}
    watch = {key: -1 - number for number, key in enumerate(watch) if key not in facts}
    for line in lines:
        e = parse(line)
        v, was = e.name, f"%was{tag}.{e.name[1:]}"
        if facts.get(v) is not None and e.op == "getelementptr":
            out += [f"  {was} = {e.text}", f"  call void @same_address(ptr {was}, i64 {numbers[v]})", f"  {v} = getelementptr i8, {place(facts[v])}"]
            continue
        if v in watch:
            out += [line, f"  call void @same_address(ptr {v}, i64 {watch[v]})"]
            continue
        if e.variadic:
            head, given, tail = split_call(line)
            for number, part in enumerate(given):
                key = f"{v}#{number}"
                if facts.get(key) is not None and part.startswith("i64 "):
                    p = f"{was}.{number}"
                    out += [f"  {p} = getelementptr i8, ptr @ram, {part}", f"  call void @same_address(ptr {p}, i64 {numbers[key]})", f"  {p}.f = getelementptr i8, {place(facts[key])}"]
                    given[number] = passed(f"{p}.f", homes.home(facts[key], -FRAME)[0], e.how, number)
            line = head.replace(" tail call ", " call ") + ", ".join(given) + tail
        out.append(line)
    return before + CHECK + "\n" + "\n".join(with_stack(out)) + "\n" + after


def verdicts(ir, name, facts, watch=(), doubts=None):
    """(the IR without the checks of known(), {address that is not where facts has it: where it is, None if
    that is no constant place}). Those to watch that are of the frame become late in doubts."""
    before, lines, after = split_function(ir, name)
    addresses, out, wrong, keys = Addresses(lines, "\0"), [], {}, list(facts)
    for line in lines:
        e = parse(line)
        if e.how != "same_address":
            out.append(line)
        elif not e.args[0].startswith("getelementptr"):  # the others are of an address that is a constant
            at, number = addresses.from_entry(e.args[0]), int(e.args[1])
            if number < 0:
                if at is not None or addresses.pointer(e.args[0])[0] in (*STACK, "@arguments"):  # None for one that varies
                    doubts.late.setdefault(watch[-1 - number], at)
            elif at is None or at != facts[keys[number]]:
                key = keys[number]
                wrong[key] = at if wrong.get(key, at) == at else None
    return before + "\n".join(out) + "\n" + after, wrong


def at_the_edge(lines, rsp):
    """The lines with a copy that starts in the frame and ends above it as two, one on each side."""
    addresses, out = Addresses(lines, rsp), []
    edge = ARGUMENTS if addresses.varies else ABOVE
    for line in lines:
        e, rest = parse(line), []
        copied = e.args[:2] if e.how == "llvm.memcpy.p0.p0.i64" and e.args[2].isdigit() else ()
        size = int(e.args[2]) if copied else 0
        for p in copied:
            if addresses.pointer(p)[0] == "@ram" and (at := addresses.slot(p)) is not None and at < edge < at + size:
                rest.append(edge - at)
        for start, end in itertools.pairwise(sorted({0, *rest, size})) if rest else ():
            tag = f"%edge{next(SERIAL)}"
            out += [f"  {tag}.{n} = getelementptr i8, ptr {p}, i64 {start}" for n, p in zip(("to", "from"), copied)]
            out.append(f"{split_call(line)[0]}ptr align 1 {tag}.to, ptr align 1 {tag}.from, i64 {end - start}, i1 false)")
        if not rest:
            out.append(line)
    return out


MOST_PLACES = 4


def by_place(lines, rsp):
    """(the lines with an access at one of a few constant places in the frame as one at each of them, how
    many). LLVM makes one of the last stores of two ways, at `rsp + phi [-0x118, -0x120]`: nothing then
    says that a load at one of these gets what was stored, or that both are in the same alloca."""
    addresses, out, changed = Addresses(lines, rsp), [], 0
    for line in lines:
        e, places = parse(line), ()
        if e.op in ("load", "store") and not e.flags and addresses.definitions[e.args[0]].op == "getelementptr":
            base, terms, constant = addresses.pointer(e.args[0])
            own = [t for t in terms if t in addresses.rsp] if base == "@ram" else []
            by = [t for t in terms if t not in own]
            if len(by) == 1 and (len(own) == 1 or base in STACK):
                places = sorted({way for way, _ in addresses.ways(by[0])})
        if not 1 < len(places) <= MOST_PLACES or not all(map(is_number, places)):
            out.append(line)
            continue
        tag, t, value = f"%place{next(SERIAL)}", e.type, None
        if own:
            out.append(f"  {tag}.rsp = getelementptr i8, ptr @ram, i64 {own[0]}")
        for n, way in enumerate(places):
            out += [f"  {tag}.{n} = getelementptr i8, ptr {f'{tag}.rsp' if own else base}, i64 {signed(constant + int(way))}",
                    f"  {tag}.{n}.is = icmp eq i64 {by[0]}, {way}", f"  {tag}.{n}.was = load {t}, ptr {tag}.{n}, align 1"]
            if e.op == "load":
                name = e.name if n == len(places) - 1 else f"{tag}.{n}.of"
                if value:
                    out.append(f"  {name} = select i1 {tag}.{n}.is, {t} {tag}.{n}.was, {t} {value}")
                value = name if value else f"{tag}.{n}.was"
            else:
                out += [f"  {tag}.{n}.now = select i1 {tag}.{n}.is, {t} {e.args[1]}, {t} {tag}.{n}.was", f"  store {t} {tag}.{n}.now, ptr {tag}.{n}, align 1"]
        changed += 1
    return out, changed


def relative(lines, rsp):
    """(the lines with addresses of the stack that go on by a constant in a loop as where they start
    and how often they went on, how many, whether some start among the arguments). The same for other
    addresses that something is relative to: `rsp + p - buffer`, for a p that goes through buffer."""
    addresses = Addresses(lines, rsp)
    ways = {v: addresses.ways(v) for v, e in addresses.definitions.items() if e.op == "phi"}

    def step(v):
        """(None, offset in the frame), or (phi, what is added to it), or None."""
        base, terms, constant = addresses.sum_of(v)
        if base in STACK:
            return None if terms else (None, constant - FRAME)
        if base in (None, "@ram") and (found := addresses.of_rsp(terms, constant)):
            return None if found[0] else (None, found[1])
        if base in (None, "@ram") and len(terms) == 1 and terms[0] in ways:
            return terms[0], signed(constant)
        return (base, signed(constant)) if base in ways and not terms else None

    def origin(v):
        """(what a value is computed from by adding a constant, that constant)"""
        base, terms, constant = addresses.sum_of(v)
        return terms[0] if terms else base, signed(constant)

    taken_off = {e.args[1] for e in addresses.definitions.values() if e.op == "sub" and e.bits == 64}

    def other(v):
        """(what a phi of one way into a loop starts from, that way's constant, [step]), or None."""
        entry, found = [], []
        for way, _ in ways[v]:
            base, terms, constant = addresses.sum_of(way)
            if base == "@ram" or base is None:
                base = terms[0] if len(terms) == 1 else None
            elif terms:
                base = None
            if base is None:
                return None
            (found if base == v else entry).append((base, signed(constant)))
        return (*entry[0], [n for _, n in found]) if len(entry) == 1 and found and entry[0][0] in taken_off and all(n for _, n in found) else None

    steps = {v: [step(way) for way, _ in every] for v, every in ways.items()}
    fine = {v for v, every in steps.items() if None not in every}
    while bad := {v for v in fine if any(to and to not in fine for to, _ in steps[v])}:
        fine -= bad
    groups = []
    for v in fine:
        near = {v, *(to for to, _ in steps[v] if to)}
        apart = [g for g in groups if not g & near]
        groups = [*apart, near.union(*(g for g in groups if g & near))]
    starts = {}  # {phi: (the first offset, the size of a step)}
    for group in groups:
        offsets = [n for v in group for to, n in steps[v] if not to]
        by = [n for v in group for to, n in steps[v] if to and n]
        if offsets and by:  # without a step, merged() knows all the places
            starts.update(dict.fromkeys(group, (min(offsets), math.gcd(*by, *(n - min(offsets) for n in offsets)))))
    stack, bases = dict(starts), {}
    for v in ways:
        if v not in starts and rsp and any(rsp in line for line in lines) and (found := other(v)):
            bases[v], first, by = found
            starts[v] = first, math.gcd(*by)
            steps[v] = [(None, first) if to[0] == bases[v] else (v, to[1]) for to in (origin(way) for way, _ in ways[v])]
            groups.append({v})
    out, after, tag = [], [], next(SERIAL)
    for line in lines:
        e = parse(line)
        if after and e and e.op != "phi":
            out += after
            after = []
        if e.name not in starts:
            out.append(line)
            continue
        (first, unit), v, late, values = starts[e.name], e.name[1:], [], []
        for (to, n), (_, block) in zip(steps[e.name], ways[e.name]):
            values.append((str((n - first) // unit) if not to else f"%step{tag}.{to[1:]}.{n // unit}" if n else f"%times{tag}.{to[1:]}", block))
        for n in {n for group in groups if e.name in group for u in group for to, n in steps[u] if to == e.name and n}:
            late.append(f"  %step{tag}.{v}.{n // unit} = add i64 %times{tag}.{v}, {n // unit}")
        base = f"call i64 {rsp}" if e.name in stack else f"add i64 {bases[e.name]}, 0"
        late += [f"  %start{tag}.{v}.rsp = {base}", f"  %start{tag}.{v} = add i64 %start{tag}.{v}.rsp, {first}", f"  %by{tag}.{v} = mul i64 %times{tag}.{v}, {unit}"]
        if e.type == "ptr":
            late += [f"  %start{tag}.{v}.p = getelementptr i8, ptr @ram, i64 %start{tag}.{v}", f"  {e.name} = getelementptr i8, ptr %start{tag}.{v}.p, i64 %by{tag}.{v}"]
        else:
            late.append(f"  {e.name} = add i64 %start{tag}.{v}, %by{tag}.{v}")
        out.append(merge(f"%times{tag}.{v}", "i64", values))
        after += late
    return out, len(starts), any(first >= ARGUMENTS for first, _ in stack.values())


def added(p, terms, name, out):
    """The pointer with integers added to it, each in a line of its own that out gets."""
    for number, term in enumerate(terms):
        out.append(f"  {name}.{number} = getelementptr i8, ptr {p}, i64 {term}")
        p = f"{name}.{number}"
    return p


def to_frame(ir, name, rsp, doubts=None):
    """(the IR with what is at rsp + constant in %frame, how much changed)"""
    before, lines, after = split_function(ir, name)
    lines, apart = by_place(lines, rsp)
    lines, changed, varies = relative(lines, rsp)
    changed += apart
    doubts = doubts or Doubts()
    doubts.open = set()
    lines = at_the_edge([line for line in lines if "@touches_locals(" not in line], rsp)
    addresses, out, tag = Addresses(lines, rsp), [], next(SERIAL)
    addresses.varies |= varies
    low = lowest(lines, addresses)
    used = {p for e in map(parse, lines) if e.op != "getelementptr" for p in e.uses}
    chosen, moved = {}, {}  # accesses at an address that a phi chose; phis of pointers
    for v, e in addresses.definitions.items():
        if e.type != "ptr":
            continue
        if e.op == "getelementptr" and (found := addresses.chosen(v, low)):
            chosen[v] = found
        elif e.op in ("phi", "select") and (found := addresses.merged(v)) and any(addresses.pointer(way)[0] == "@ram" for node in found[1] for way, _ in addresses.ways(node)):
            if len(homes := {(home, to + FRAME - at) for to in found[0] for home, at in [addresses.home(to, low)]}) == 1:
                moved[v] = homes.pop()
    offsets = {node for v in [*(c[2] for c in chosen.values()), *moved] for node in addresses.merged(v)[1]}
    way = lambda v: to + FRAME if isinstance(to := addresses.leads(v), int) else f"%off{tag}.{to[1:]}"
    after_phis = []
    for block, line in placed(lines):
        e = parse(line)
        if after_phis and e and e.op != "phi":
            out += after_phis
            after_phis = []
        v = e.name
        if v in offsets:
            ways, off = addresses.ways(v), f"%off{tag}.{v[1:]}"
            if v not in moved:
                out.append(line)
            if e.op == "select":
                out.append(f"  {off} = select i1 {e.args[0]}, i64 {way(ways[0][0])}, i64 {way(ways[1][0])}")
            else:
                out.append(merge(off, "i64", [(way(w), b) for w, b in ways]))
            if v in moved:
                (out if e.op == "select" else after_phis).append(f"  {v}.from = getelementptr i8, ptr {moved[v][0]}, i64 {-moved[v][1]}\n  {v} = getelementptr i8, ptr {v}.from, i64 {off}")
                changed += 1
            continue
        if v in chosen:
            constant, terms, by, p = chosen[v]
            doubts.of_frame(v, None)
            p = added(p, (*terms, f"%off{tag}.{by[1:]}"), f"%x{tag}.{v[1:]}", out)
            out.append(f"  {v} = getelementptr i8, ptr {p}, i64 {constant}")
            changed += 1
            continue
        if e.op in ("load", "store"):
            base, terms, constant = addresses.pointer(p := e.args[0])
            if base not in STACK and p not in chosen and base not in moved and not addresses.of_rsp(terms, constant) and addresses.from_rsp(p):
                if first_name(p) in doubts.facts or addresses.either(p):
                    out.append(MARK)
                else:
                    doubts.open.add(p)
        if e.op == "getelementptr":
            base, terms, constant = addresses.pointer(v)
            found = addresses.of_rsp(terms, constant) if base == "@ram" else None
            if base in STACK:  # each from its whole address: a step on the way to it may be below low
                found = terms, constant - FRAME
            if not found and base == "@ram" and not v.startswith("%was") and not v[1:].isdigit():
                doubts.elsewhere(v)
            if found:
                doubts.of_frame(v, None if found[0] else found[1])
                home, at = addresses.home(found[1], low, found[0], addresses.used_in[v])
                line = f"  {v} = getelementptr i8, ptr {added(home, found[0], f'%x{tag}.{v[1:]}', out)}, i64 {at}"
                changed += base == "@ram" or v in used and addresses.allocated(v) != home
            elif base == "@ram" and addresses.by_way_of_frame(v):
                # of the caller's frame, as arguments on the stack are, and not past the end of %frame
                line = f"  {v} = getelementptr i8, ptr {added('@ram', terms, f'%x{tag}.{v[1:]}', out)}, i64 {signed(constant)}"
        elif e.variadic:
            head, given, tail = split_call(line)
            for number, (t, a) in enumerate(zip(e.types, e.args)):
                key = f"{v}#{number}" if v else ""
                found = addresses.of_rsp(*addresses.integer(a)) if t == "i64" else None
                if found:
                    doubts.of_frame(key, None if found[0] else found[1])
                    pointer, (home, at) = f"%arg{tag}.{len(out)}.{number}", addresses.home(found[1], -FRAME, found[0], [block])
                    out.append(f"  {pointer} = getelementptr i8, ptr {added(home, found[0], pointer, out)}, i64 {at}")
                    given[number] = passed(pointer, home, e.how, number)
                    changed += 1
                elif t == "i64" and not is_number(a):
                    doubts.elsewhere(key)
                    if addresses.from_rsp(a):
                        if first_name(key) in doubts.facts or addresses.either(a):
                            out.append(MARK)
                        else:
                            doubts.open.add(key)
            # A tail call promises not to use the locals of the caller, which the stack was none of.
            line = head.replace(" tail call ", " call ") + ", ".join(given) + tail
        out.append(line)
    out, more = by_local(with_stack(out)) if addresses.buffers else (with_stack(out), 0)
    return (before + "\n".join(out) + "\n" + after, changed + more) if changed + more else (ir, 0)


def reloads(ir, name, rsp):
    """(the IR with addresses of the stack, saved in slots that never hold anything else, in place
    of their loads, how many). An access at an index that varies is taken to stay in its buffer."""
    before, lines, after = split_function(ir, name)
    addresses, stored, out, changed = Addresses(lines, rsp), {}, [], 0
    for e in map(parse, lines):
        if e.op == "store":
            base, terms, offset = addresses.pointer(e.args[0])
            if base in STACK and not terms:
                found = addresses.of_rsp(*addresses.integer(e.args[1])) if e.type == "i64" else None
                stored.setdefault(offset, set()).add((size_of(e.type), found[1] if found and not found[0] else None))
    entry = next(iter(addresses.rsp), None)
    for line in lines:
        e = parse(line)
        if e.op == "load" and e.type == "i64":
            base, terms, offset = addresses.pointer(e.args[0])
            if base in STACK and not terms:
                values = {(at - offset, *v) for at, vs in stored.items() for v in vs if at < offset + 8 and offset < at + v[0]}
                if len(values) == 1 and (value := values.pop())[:2] == (0, 8) and value[2] is not None:
                    line = f"  {e.name} = add i64 {entry}, {value[2]}"
                    changed += 1
        out.append(line)
    return before + "\n".join(out) + "\n" + after, changed


KEPT = {register: number for number, register in enumerate((*GENERAL, "rsp", "gs", *XMM)) if register in CALLEE_SAVED}  # as @at_entry has them
COOKIE = "cookie"
FRAME_AT = "frame_at"  # and before a call, with where its frame starts, above what the callee gets on the stack; for asked()
GIVES_BACK = "gives_back"  # what read.py has a function call where it returns, with KEPT as they are then; for saved_at() alone


def saved_at(ir, name, rsp):
    """The offsets in %frame where the function has registers of the caller until it gives them back, and the cookie: no
    buffer goes past one. Nothing else may be stored there: what glue pushed and popped before the function started is in
    the place of variables. A buffer that ends too late is only longer than it was; of one that ends too early, what a
    callee writes behind the end is lost, and the code that this leads to with it."""
    lines = split_function(ir, name)[1]
    addresses, stored, back = Addresses(lines, rsp), [], set()  # back: [(offset from rsp at the entry, which register or COOKIE)]

    def loaded_from(v, seen=frozenset()):
        """The slots that a value comes from, by any way."""
        if (e := addresses.definitions[v]).op == "load" and e.type in ("i64", "i128"):
            return {addresses.slot(e.args[0])}
        return set().union(*(loaded_from(way, seen | {v}) for way, _ in addresses.ways(v))) if v not in seen else set()

    def with_rsp(e):
        """Whether something is xored with an address of the stack, which no source does."""
        return e.op == "xor" and e.type == "i64" and e.args[1].startswith("%") and len({addresses.of_rsp(*addresses.integer(v)) is None for v in e.args}) == 2

    for e in map(parse, lines):
        if e.op == "store":
            of = addresses.definitions[e.args[1]]
            register = int(of.args[0]) if of.how.startswith("at_entry.") else None
            stored.append((addresses.slot(e.args[0]), size_of(e.type) or 16, COOKIE if with_rsp(of) else register))
        elif e.how.removeprefix("llvm.").startswith(COPIES) and len(e.args) > 2 and e.args[2].isdigit() and "@uninitialized" not in e.text:
            stored.append((addresses.slot(e.args[0]), int(e.args[2]), None))
        elif e.how == GIVES_BACK:
            back |= {(at, int(register)) for register, v in zip(e.args[::2], e.args[1::2]) for at in loaded_from(v)}
    cookies = {at for at, _, what in stored if what == COOKIE}
    for v, e in addresses.definitions.items():
        if e.op == "load" and e.type == "i64" and (at := addresses.slot(e.args[0])) in cookies and not all(with_rsp(user) for user in map(parse, lines) if v in user.uses):
            cookies.discard(at)
    out = []
    for at, what in back | {(at, COOKIE) for at in cookies}:
        if at is not None and -FRAME <= at < 0:
            size = next((size for to, size, that in stored if (to, that) == (at, what)), 0)
            if size and all((to, that) == (at, what) for to, more, that in stored if to is not None and to < at + size and at < to + more):
                out.append(FRAME + at)
    return sorted(out)


SAVED = "saved"  # for a register that the function has to keep
Stored = collections.namedtuple("Stored", "line start end known value")  # known: whether it is just there, and not somewhere from start on; value: the bytes, b"" if they were never set, SAVED, or None
Loaded = collections.namedtuple("Loaded", "line start end known")
Called = collections.namedtuple("Called", "line frame given")  # frame: where the callee's own begins, or None if that is not known; given: offsets that it gets the addresses of
Saved = collections.namedtuple("Saved", "line given")  # an address of the frame, in memory that is not


def uses_of_frame(lines, addresses):
    """({block: its Stored, Loaded and Called, in order}, {block: those that go to it}), with offsets from rsp at the entry."""
    blocks, uses, frame = Blocks(lines), {}, None
    kept = {str(KEPT[register]) for register in KEPT if register != "rsp"}

    def add(what, n, p, size, *value):
        """Notes an access of the frame. size: None if it is not constant."""
        base, terms, constant = addresses.pointer(p)
        terms, at = (terms, constant - FRAME) if base in STACK else (addresses.of_rsp(terms, constant) if base == "@ram" else None) or (None, None)
        if at is not None:
            known = not terms and size is not None
            uses[block].append(what(n, at, at + size if known else 0, known, *value if known or not value else (None,)))
        return at is not None

    for block, code in blocks.code.items():
        uses[block] = []
        for n, e in enumerate(code):
            # With a constant address, as of a global, one is taken as any other call that gets the pointers.
            if e.how.removeprefix("llvm.").startswith(COPIES) and len(e.args) > 2 and not any(p.startswith("getelementptr") for p in e.args[:2]):
                (to, source, size), fills = e.args[:3], "memset" in e.how
                size = int(size) if size.isdigit() else None
                if not fills:
                    add(Loaded, n, source, size)
                add(Stored, n, to, size, b"" if source == "@uninitialized" else bytes([int(source) & 0xFF]) * (size or 0) if fills and is_number(source) else None)
            elif e.how == FRAME_AT:
                found = addresses.of_rsp(*addresses.integer(e.args[0]))
                frame = found[1] if found and not found[0] else None
            elif e.variadic:
                found = [addresses.of_rsp(*addresses.integer(v)) for arg, t in zip(e.args, e.types) if t == "i64" for v in (arg, *(way for way, _ in addresses.ways(arg)))]
                found += [(terms, at - FRAME) for base, terms, at in (addresses.pointer(p) for p, t in zip(e.args, e.types) if t == "ptr") if base in STACK]
                uses[block].append(Called(n, frame, {at for place in filter(None, found) for at in addresses.comes_to(*place, [block], -FRAME) if at < 0}))
                frame = None
            # Not one to a constant address, as of a global. An address of the frame that is stored there tells the same as others, but
            # with a local that starts before it, a function that also has pointers into it by way of phis was read wrong.
            elif e.op == "store" and not e.args[0].startswith("getelementptr"):
                p, v = e.args
                size, of = size_of(e.type) or 16, addresses.definitions[v]
                v = "0" if v in ("zeroinitializer", "null") else v
                value = (int(v) % 256**size).to_bytes(size, "little") if is_number(v) else None
                if not add(Stored, n, p, size, SAVED if of.how.startswith("at_entry.") and of.args[0] in kept else value):
                    found = addresses.of_rsp(*addresses.integer(v)) if e.type == "i64" else None
                    uses[block] += [Saved(n, {found[1]})] if found and not found[0] and found[1] < 0 else []
            elif e.op == "load":
                add(Loaded, n, e.args[0], size_of(e.type) or 16)
            elif e.op == "call" and not e.how.startswith("at_entry."):
                for p in (p for p, t in zip(e.args, e.types) if t == "ptr"):
                    add(Loaded, n, p, None)
    return uses, blocks.before


def asked(lines, addresses, own=()):
    """What shows that callees use the frame, as compilers leave out what is of no use: what is loaded after calls, but would be
    a constant, or was never set, if none of them wrote there; and what is stored before calls, and never loaded. A
    callee has the address: it gets that of the same variable, or one before did and kept it. As {(what the calls
    get, its first byte, the one after its last, whether the callees are known not to have their own frame there)}. Glue leaves
    more of no use behind, so this is nothing where no callee can have an address, nor where arguments on the stack are.
    own: addresses of the function's code, which glue pushes to go there."""
    uses, before = uses_of_frame(lines, addresses)
    after = collections.defaultdict(list)
    for to, blocks in before.items():
        for block in blocks:
            after[block].append(to)
    known, more = set(), {block for block, found in uses.items() if any(isinstance(use, (Called, Saved)) and use.given for use in found)}
    while more:  # the blocks that come after a call that gets an address, or are those that have one
        known |= more
        more = {to for block in more for to in after[block]} - known
    every = [use for found in uses.values() for use in found]
    stored, loaded = {use.start for use in every if isinstance(use, Stored)}, {use.start for use in every if isinstance(use, Loaded)}
    loaded |= {at for use in every if isinstance(use, Called) for at in use.given}
    out = set()

    @functools.cache
    def outside(frame):
        """Where what a callee may use on the stack ends: behind the slots that the function only stores to."""
        while frame in stored and frame not in loaded:
            frame += 8
        return frame

    def inside(call, start):
        return call.frame is None or start >= call.frame

    def constant(block, load):
        """The calls between a load and what stored a constant there, if that is so on all ways."""
        calls, values, todo, seen = [], set(), [(block, load.line)], set()
        while todo:
            block, until = todo.pop()
            for use in reversed(uses[block]):
                if until is not None and use.line >= until or isinstance(use, (Loaded, Saved)):
                    continue
                if isinstance(use, Called):
                    calls.append(use)
                    if not inside(use, load.start):  # as the address where it returns to
                        return []
                elif use.start < load.end and load.start < use.end:
                    if use.value in (None, SAVED) or use.value and not (use.start <= load.start and load.end <= use.end):
                        return []
                    values.add(use.value[load.start - use.start : load.end - use.start])
                    break
            else:
                todo += [(b, None) for b in before[block] if b not in seen]
                seen.update(before[block])
        return calls if len(values - {b""}) <= 1 and not values & own else []

    def unread(block, store):
        """The calls after a store, if nothing loads what it stored."""
        calls, todo, seen = [], [(block, store.line)], set()
        while todo:
            block, since = todo.pop()
            for use in uses[block]:
                if since is not None and use.line <= since or isinstance(use, Saved):
                    continue
                if isinstance(use, Called):
                    calls.append(use)
                    if not inside(use, store.start):
                        return []
                elif isinstance(use, Stored):
                    if use.known and use.start <= store.start and store.end <= use.end:
                        break
                elif use.start < store.end and store.start < use.end:
                    return []
            else:
                todo += [(b, None) for b in after[block] if b not in seen]
                seen.update(after[block])
        return calls

    for block, found in uses.items():
        for use in found:
            if isinstance(use, (Called, Saved)) or not use.known or not -FRAME <= use.start < use.end <= 0:
                continue
            if isinstance(use, Loaded):
                calls = constant(block, use)
            else:
                calls = unread(block, use) if use.value not in (b"", SAVED, *own) else ()
                calls = [] if any(call.frame is not None and use.start < outside(call.frame) for call in calls) else calls
            if calls and (block in known or any(call.given for call in calls)):
                out.add((frozenset().union(*(call.given for call in calls)), use.start, use.end, all(call.frame is not None for call in calls)))
    return out


def split(ir, name, rsp, last=True, saved=(), used=()):
    """(the IR with buffers that calls get in allocas of their own, how many of them are new); not
    last, addresses of them that are saved stay what to_frame() and reloads() know them as. saved: what
    saved_at() gave; used: what asked() gave."""
    before, lines, after = split_function(ir, name)
    addresses = Addresses(lines, "\0")
    lines = [part for number, line in enumerate(lines) for part in smaller(line, addresses, number)]
    addresses = Addresses(lines, "\0")
    given, least, filled, whole, unsure, varying = {}, {}, set(), set(), set(), []  # unsure: those that a callee gets of which it is not known how much it takes
    for block, line in placed(lines):
        e = parse(line)
        if not e.variadic:
            continue
        places = [addresses.pointer(p) if t == "ptr" else (None, (), 0) for p, t in zip(e.args, e.types)]
        alone = sum(base == "%frame" for base, _, _ in places) == 1
        for number, (base, terms, offset) in enumerate(places):
            if base == "%frame" and not terms and 0 <= offset < FRAME + ABOVE:
                size = prototypes.BEHIND.get((e.how, number), 0)  # 0: not known
                if e.how in COPIES and e.args[2].isdigit():
                    size = int(e.args[2])
                given[offset] = max(given.get(offset, size), size) if size and given.get(offset, size) else 0  # one that is not known may take more than the others
                least[offset] = max(least.get(offset, 0), size)
                unsure |= set() if size else {offset}
                if alone and re.match(r"sub_[0-9a-f]+$", e.how) and e.types[number + 1 : number + 2] in (("i32",), ("i64",)):  # most likely its size; of several, it may be what to put into another
                    behind = addresses.integer(e.args[number + 1])[1]
                    least[offset] = max(least.get(offset, 0), behind if behind <= MOST_BEHIND else 0)
                (filled if e.how in COPIES else whole).add(offset)
            elif base == "%frame" and terms:
                varying.append(({at for at in addresses.comes_to(terms, offset, [block], 0) if 0 <= at < FRAME + ABOVE}, prototypes.keeps(e.how, number)))
    for places, stays in varying:  # one local has all that a callee may get; with an index, only where it matters later, or has to be told from others
        if len(places) > 1 or places and stays or places & {at + FRAME for calls, *_ in used for at in calls}:
            given.update(dict.fromkeys(places - given.keys(), 0))
            unsure |= places
            least[min(places)] = max(least.get(min(places), 0), max(places) - min(places) + 1)
    varied, whole_addresses = set().union(*(places for places, _ in varying)), Addresses(lines, rsp)
    addressed = pointed_to(lines, rsp, [(start, start + size) for start, size in given.items()])
    pointed = {at for at in addressed if not any(start <= at < start + max(size, 1) for start, size in given.items())
               and not any(start < at < end for _, start, end in addresses.buffers)}
    given.update(dict.fromkeys(pointed, 0))
    whole |= pointed
    unsure |= pointed
    kept = escaped(ir)
    for calls, first, end, sure in used:
        calls, first, end = {at + FRAME for at in calls} & given.keys(), first + FRAME, end + FRAME
        if any(at <= first and end <= at + given[at] for at in calls):
            continue
        least.update({at: max(least.get(at, 0), end - at) for at in calls & varied if at <= first})
        # A part of the nearest of those that may be longer, which more likely starts before it.
        near = lambda of: [at for at in of if not any(min(at, first) < s <= max(at, first) for s in saved) and (at <= first or sure)]
        if found := near(calls & unsure) or near(unsure) or near(calls):
            if (start := max((at for at in found if at <= first), default=None)) is None:
                start = min(found)
                given[first], end = 0, start + 1
            least[min(start, first)] = max(least.get(min(start, first), 0), end - min(start, first))
            kept |= {start} - calls
    found, was = reached(lines, addresses, saved=saved), None
    while was != (given, least):  # one that begins earlier now can be where another index comes to
        was = dict(given), dict(least)
        for _, at, end, _ in found:
            # What the address is in, or starts there, goes on into the others that the index comes to, and behind what a callee takes.
            starts = {*given, *(start for _, start, _ in addresses.buffers)}
            first = max([s for s, size in given.items() if s <= at and (not size or at < s + size)] + [s for _, s, e in addresses.buffers if s <= at < e], default=at)
            if behind := [start for start in starts if first < start and at < start <= end]:
                given[first], least[first] = 0, max(least.get(first, 0), max(behind) - first + 1)
            elif given.get(first) and end >= first + given[first]:
                given[first] = 0
    parts = {start for start in filled - whole}
    found = [addresses.pointer(v) for v, e in addresses.definitions.items() if e.op == "getelementptr"]
    indexed = {offset for base, terms, offset in found if base == "%frame" and terms}
    buffers, starts = [], sorted({*(set(given) - parts), *(start for _, start, _ in addresses.buffers), *saved, FRAME})
    for number, (start, size) in enumerate(sorted(given.items())):
        # One of a size that is not known goes on to the next, to a saved register or to where rsp was
        # at the entry. What only memset and memcpy get may be a part of one, as where an index goes past it.
        end = next((s for s in starts if s > start), start + 8)
        size = end - start if not size or start in parts and any(start + size <= at < end for at in indexed) else size
        if not given[start]:
            size = next((last - start for _, first, last in addresses.buffers if first <= start < last), size)
        size = max(size, min(least.get(start, 0), next(s for s in sorted({*saved, FRAME, FRAME + ABOVE}) if s > start) - start))
        if buffers and start < buffers[-1][1]:
            buffers[-1][1] = max(buffers[-1][1], start + size)
        else:
            buffers.append([start, start + size])
    # One of a round before that is a part of one now, or that has one in it, is one with it. One with an address in it that is
    # known here is made again, for this to be of it.
    there = [(start, end) for _, start, end in addresses.buffers]
    buffers = [b for b in joined([*map(tuple, buffers), *there]) if b not in there or any(b[0] <= at < b[1] for at in (*addressed, *(start for start, _ in buffers)))]
    inside = {v: (b[0], start - b[0]) for v, start, _ in addresses.buffers for b in buffers if b[0] < start < b[1]}
    tag, out_of_frame, ways, first = next(SERIAL), copied_out(lines, addresses), given_by_ways(lines, whole_addresses) if last else {}, []
    free = [b for b in buffers if any(b[0] <= at < b[1] for at in kept)]
    out = []
    for line in lines:
        if "@escapes(" in line and last:
            continue
        if " call i64 (...) " in line:
            e, (head, args, tail) = parse(line), split_call(line)
            for number, p in enumerate(e.args):  # LLVM knows by itself what a callee may keep of those in kept
                offset = addresses.pointer(p)[2] if e.types[number] == "ptr" else 0
                if any(start <= offset < end for start, end in free if last) or any(start <= offset < end for start, end in buffers) and prototypes.keeps(e.how, number):
                    args[number] = args[number].replace("captures(none) ", "")
            line = head + ", ".join(args) + tail
        if any(line.startswith(f"  {v} = alloca") or "@uninitialized" in line and f" {v}," in line for v in inside):
            continue
        if "@touches_locals(" in line:
            if out and "@touches_locals(" in out[-1]:
                continue  # one is enough
            out += [f"  call void @touches_locals(ptr %local_{FRAME - b[0]:x})" for b in buffers]
        e = parse(line)
        if e.op == "store" and e.type == "i64" and e.args[1].startswith("%") and (found := whole_addresses.of_rsp(*whole_addresses.integer(e.args[1]))) and not found[0]:
            at = FRAME + found[1]
            home = next((b for b in buffers if last and b[0] <= at < b[1]), None)
            base, terms, offset = addresses.pointer(e.args[0])
            if home and (base == "@ram" and not whole_addresses.of_rsp(terms, offset) or base == "%frame" and any(start <= offset < end for start, end in [*buffers, *out_of_frame])):
                p = f"%q{tag}.{len(out)}"
                out += [f"  {p}.p = getelementptr i8, ptr %local_{FRAME - home[0]:x}, i64 {at - home[0]}", f"  {p} = ptrtoint ptr {p}.p to i64"]
                line = renamed(line, {e.args[1]: p})
        for v, at in ways.get(e.name, {}).items():
            if home := next((b for b in buffers if b[0] <= FRAME + at < b[1]), None):
                p = f"%w{tag}.{len(first)}"
                first += [f"  {p}.p = getelementptr i8, ptr %local_{FRAME - home[0]:x}, i64 {FRAME + at - home[0]}", f"  {p} = ptrtoint ptr {p}.p to i64"]
                line = renamed(line, {v: p})
        if e.op == "getelementptr":
            base, terms, offset = addresses.pointer(e.name)
            places = addresses.comes_to(terms, offset, addresses.used_in[e.name], 0) if base == "%frame" else ()
            home = next((b for b in buffers if places and all(b[0] <= at < b[1] for at in places)), None)
            if home:
                p = added(f"%local_{FRAME - home[0]:x}", terms, f"%y{tag}.{e.name[1:]}", out)
                line = f"  {e.name} = getelementptr i8, ptr {p}, i64 {offset - home[0]}"
        elif e.op in ("load", "store"):
            line = re.sub(r", align \d+", ", align 1", line)  # that was of a place in %frame, and a local can begin at any
        out.append(line)
    at = first_block(out)
    first = [f"  {v} = getelementptr i8, ptr %local_{FRAME - home:x}, i64 {offset}" for v, (home, offset) in inside.items()] + first
    out[at:at] = first  # what the ways of phis are is computed before all blocks that these come from
    old = {(start, end) for _, start, end in addresses.buffers}
    out = by_local(with_buffers(out, buffers, () if last else pointed | kept))[0]
    return before + "\n".join(out) + "\n" + after, sum((start, end) not in old for start, end in buffers)


def handed_back(ir, name):
    """What the function uses for an address, and may have from a callee that knows one of its locals: what a call gives back, or
    what is in a local that a callee got. All of these are taken to be elsewhere."""
    lines = split_function(ir, name)[1]
    addresses, blocks, out, reached = Addresses(lines, "\0"), Blocks(lines), set(), {}
    e_of, given = addresses.definitions, []  # given: (block, line, the call, the locals that may come back)
    root = lambda p: v if (v := addresses.allocated(p)) in STACK or e_of[v].op == "alloca" else None
    for n, (block, line) in enumerate(placed(lines)):
        e = parse(line)
        if e.variadic and (own := {root(p) for number, (p, t) in enumerate(zip(e.args, e.types)) if t == "ptr" and (prototypes.keeps(e.how, number) or e.how in prototypes.GIVES_BACK)} - {None}):
            given.append((block, n, e, own))

    def after(block):
        """The blocks that it leads to."""
        if block not in reached:
            reached[block], todo = set(), [block]
            while todo:
                more = set(blocks.after.get(todo.pop(), ())) - reached[block]
                reached[block] |= more
                todo += more
        return reached[block]

    def comes_from(v):
        """The calls and loads that a value is from, by way of phis."""
        todo, seen = [v], set()
        while todo:
            if (v := todo.pop()) not in seen and v.startswith("%"):
                seen.add(v)
                yield e_of[v]
                todo += [w for w, _ in addresses.ways(v)]

    for e in map(parse, lines) if given else ():
        base, terms, _ = addresses.pointer(e.args[0]) if e.op in ("load", "store") else (None, (), 0)
        for source in {s.name: s for v in terms for s in comes_from(v)}.values() if base == "@ram" else ():
            block, n = blocks.homes.get(source.name), blocks.at.get(source.name)
            before = [(call, own) for b, m, call, own in given if (b == block and m <= n or block in after(b)) and (call.how not in prototypes.GIVES_BACK or call.name == source.name)]
            if source.variadic and before and (source.how not in prototypes.KNOWN or source.how in prototypes.GIVES_BACK):
                out.add(f"what {source.how} gives back")
            elif source.op == "load" and source.type == "i64" and (home := root(source.args[0])) and any(home in own for _, own in before):
                out.add(f"what is in {home[1:]}")
    return sorted(out)


def copied_out(lines, addresses):
    """[(start, end)] in %frame of what is copied to memory elsewhere."""
    loaded, out = {}, []
    for e in map(parse, lines):
        if e.op == "load" and size_of(e.type) > 8:
            base, terms, offset = addresses.pointer(e.args[0])
            if base == "%frame" and not terms:
                loaded[e.name] = offset, offset + size_of(e.type)
        elif e.op == "store" and e.args[1] in loaded and addresses.pointer(e.args[0])[0] == "@ram":
            out.append(loaded[e.args[1]])
    return out


def pointed_to(lines, rsp, buffers=()):
    """The offsets in %frame of what a buffer or a global points to, as the characters of a UNICODE_STRING."""
    addresses, frames, out = Addresses(lines, "\0"), Addresses(lines, rsp), set()
    inside = [(start, end) for start, end in buffers] + [(start, end) for _, start, end in addresses.buffers] + copied_out(lines, addresses)
    for e in map(parse, lines):
        found = frames.of_rsp(*frames.integer(e.args[1])) if e.op == "store" and e.type == "i64" else None
        if found and not found[0] and 0 <= FRAME + found[1] < FRAME:
            base, terms, offset = addresses.pointer(e.args[0])
            if base == "@ram" and not frames.of_rsp(terms, offset) or base == "%frame" and not terms and any(start <= offset < end for start, end in inside):
                out.add(FRAME + found[1])
    return out | {FRAME + at for ways in given_by_ways(lines, frames).values() for at in ways.values()}


def given_by_ways(lines, frames):
    """{a phi or select that a call gets: {a way of it: the offset from rsp at the entry that this is}}, as for a string
    that is either one of the locals or what the function got."""
    given = {v for e in map(parse, lines) if e.variadic for v, t in zip(e.args, e.types) if t == "i64"}
    out = {}
    for e in map(parse, lines):
        for v, _ in frames.ways(e.name) if e.name in given else ():
            found = frames.of_rsp(*frames.integer(v))
            if found and not found[0] and -FRAME <= found[1] < 0:
                out.setdefault(e.name, {})[v] = found[1]
    return out


def by_local(lines):
    """(the lines with an access that is partly in one local and partly in another, or in none, as one of each part, how many). A compiler sets
    two locals to 0 with one store, and one that callees get is an alloca of its own: LLVM drops what is stored behind the end of the first."""
    addresses, out, changed = Addresses(lines, "\0"), [], 0
    edges = sorted({at for _, start, end in addresses.buffers for at in (start, end)})

    def cuts(p, size):
        """Where an edge is among so many bytes at a pointer, from its place on."""
        base, terms, at = addresses.pointer(p)
        return {edge - at for edge in edges if at < edge < at + size} if base in STACK and not terms else set()

    def part(p, by, name):
        """Adds a pointer to a part of what another one is of."""
        base, terms, at = addresses.pointer(p)
        if base in STACK and not terms and (local := next((b for b in addresses.buffers if b[1] <= at + by < b[2]), None)):
            p, by = local[0], at + by - local[1]
        elif base in STACK and not terms and addresses.allocated(p) not in STACK:
            p, by = "%frame", at + by
        out.append(f"  {name} = getelementptr i8, ptr {p}, i64 {by}")
        return name

    for line in lines if edges else ():
        e, tag = parse(line), f"%part{next(SERIAL)}"
        if e.op in ("load", "store") and not e.flags and (size := size_of(e.type)) and (found := cuts(e.args[0], size)):
            place = addresses.pointer(e.args[0])[2]
            every = [(k - place, n) for start, end in itertools.pairwise(sorted({place, *(place + cut for cut in found), place + size})) for k, n in pieces(start, end - start)]
            of_parts(e, tag, size, [(by, n, part(e.args[0], by, f"{tag}.{by}.p")) for by, n in every], out)
        elif m := COPY.match(line):
            size, given = int(m["size"]), [p for p in e.args[:2] if p.startswith("%") and p in addresses.definitions and addresses.definitions[p].type == "ptr"]
            found = set() if "@uninitialized" in line else set().union(*(cuts(p, size) for p in given))
            places = [addresses.pointer(p) for p in given]
            if not found or len(places) == 2 and places[0][0] == places[1][0] and abs(places[0][2] - places[1][2]) < size:  # one part would change another
                out.append(line)
                continue
            for start, end in itertools.pairwise(sorted({0, *found, size})):
                to, *source = [part(p, start, f"{tag}.{start}.{number}") for number, p in enumerate(given)]
                out.append(f"  call void @{e.how}(ptr align 1 {to}, {f'ptr align 1 {source[0]}' if source else f'i8 {e.args[1]}'}, i64 {end - start}, i1 false)")
        else:
            out.append(line)
            continue
        changed += 1
    return (out, changed) if edges else (lines, 0)


COPY = re.compile(r"  (tail )?call void @llvm\.(memset|memcpy|memmove)\..*, i64 (noundef )?(?P<size>\d+), i1 false\)")


def of_parts(e, tag, size, parts, out):
    """Adds what a load or a store of so many bytes does as one of each part: [(where it begins in the value, bytes, a pointer to it)]."""
    whole, value = f"i{8 * size}", None
    how = None if e.type == whole else ("ptrtoint", "inttoptr") if e.type == "ptr" else ("bitcast", "bitcast")
    if e.op == "store":
        value = e.args[1]
        if how:
            value = f"{tag}.of"
            out.append(f"  {value} = {how[0]} {e.type} {e.args[1]} to {whole}")
    for by, n, p in parts:
        name = f"{tag}.{by}"
        if e.op == "store":
            out += [f"  {name}.by = lshr {whole} {value}, {8 * by}", f"  {name} = trunc {whole} {name}.by to i{8 * n}", f"  store i{8 * n} {name}, ptr {p}, align 1"]
            continue
        out += [f"  {name} = load i{8 * n}, ptr {p}, align 1", f"  {name}.wide = zext i{8 * n} {name} to {whole}", f"  {name}.by = shl {whole} {name}.wide, {8 * by}"]
        if value:
            out.append(f"  {name}.sum = or disjoint {whole} {value}, {name}.by")
        value = f"{name}.sum" if value else f"{name}.by"
    if e.op == "load":
        out.append(f"  {e.name} = {how[1]} {whole} {value} to {e.type}" if how else f"  {e.name} = add {whole} {value}, 0")


def pieces(start, size):
    """[(where, bytes)] of accesses of 8, 4, 2 or 1 bytes that are all of a place, each where a multiple of its size is."""
    out = []
    while size:
        n = next(n for n in (8, 4, 2, 1) if n <= size and not start % n)
        out.append((start, n))
        start, size = start + n, size - n
    return out


def smaller(line, addresses, number):
    """A copy within the frame as loads and stores of 8 bytes, so that it does not join buffers."""
    e = parse(line)
    if e.how not in ("llvm.memcpy.p0.p0.i64", "llvm.memmove.p0.p0.i64") or not e.args[2].isdigit() or (size := int(e.args[2])) % 8 or size > 0x800:
        return [line]
    (home, _, to), (base, _, source) = map(addresses.pointer, e.args[:2])
    if not home == base == "%frame":
        return [line]
    tag, loads, stores = f"s{next(SERIAL)}.{number}", [], []
    for k in range(0, size, 8):
        loads += [f"  %{tag}.{k}.p = getelementptr i8, ptr %frame, i64 {source + k}", f"  %{tag}.{k} = load i64, ptr %{tag}.{k}.p, align 1"]
        stores += [f"  %{tag}.{k}.q = getelementptr i8, ptr %frame, i64 {to + k}", f"  store i64 %{tag}.{k}, ptr %{tag}.{k}.q, align 1"]
    return loads + stores
