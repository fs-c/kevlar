"""Turns the stack of a function lifted for reading (read.py) into local variables.

The lift has all memory in @ram. Once LLVM has folded the addresses, most accesses of the stack are
at rsp at the entry plus a constant: to_frame() moves those to an alloca, %frame, which lets LLVM
fold more, so that read.py repeats it until nothing changes. split() then gives each buffer whose
address a call gets an alloca of its own, so that LLVM drops what else is stored in the frame.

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
more of the frame than the buffers it is given.
"""

import collections
import functools
import itertools
import math
import re

from . import prototypes
from .semantics import CALLEE_SAVED, GENERAL, XMM

SERIAL = itertools.count()  # for names that no step before gave
DEFINITION = re.compile(r"^\s+(%[\w.$-]+) = (.*)$")
FRAME = 0x10000  # bytes below rsp at the entry: what is further down is not taken to be of the stack
MOST_BEHIND = 0x1000  # bytes that a number after the address of a local is taken to be the size of
ABOVE = 0x28  # and above it: the return address, and where a function may save its arguments
STACK = ("%frame", "%scratch")  # both with offsets from rsp at the entry - FRAME
MARK = "  call void @touches_locals(ptr %frame)"
NEEDED = ("declare void @touches_locals(ptr captures(none)) nounwind", "declare void @escapes(ptr) nounwind willreturn memory(inaccessiblemem: write)", "@uninitialized = external constant [0 x i8]", "declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)",
          "declare i64 @at_entry.i64(i64) nounwind willreturn memory(none)", "@arguments = external global [0 x i8]")
ARGUMENTS = 8  # where those start, above rsp at the entry
MOST_ARGUMENTS = 32
RSP = (*GENERAL, "rsp").index("rsp")  # for @at_entry, as lift numbers the registers
RETURN = 0xFF  # for @at_entry: the return address, which no register has
WIDTH = {"i1": 1, "i8": 1, "i16": 2, "i32": 4, "i64": 8, "i128": 16, "ptr": 8}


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
        self.open = set()  # computed from rsp, and not understood: at the last step

    def of_frame(self, key, offset):
        if first_name(key) in self.unknown and first_name(key) not in self.facts:
            self.late[first_name(key)] = offset

    def elsewhere(self, key):
        self.unknown.add(first_name(key))


def signed(n):
    n %= 2**64
    return n - 2**64 if n >= 2**63 else n


FOLDED = r"getelementptr (?:inbounds |nuw |nusw )*\(i8, ptr @(?:ram|arguments), i64 (-?\d+)\)"


ARGUMENT = r"getelementptr (?:inbounds |nuw |nusw )*\(?i8, ptr @arguments, i64 (\d+)\b"


class Addresses:
    """The addresses of an optimized function as a base and a constant."""

    def __init__(self, lines, rsp):
        self.lines = lines
        self.definitions = dict(m.groups() for line in lines if (m := DEFINITION.match(line)))
        self.rsp = {v for v, e in self.definitions.items() if rsp in e}
        self.memo, self.places, self.merges = {}, {}, {}
        self.varies = any("@arguments" in line and (int(m[1]) < ABOVE - ARGUMENTS if (m := re.search(ARGUMENT, line)) else True) for line in lines)
        self.buffers = []  # (alloca, its first offset in %frame, the one after its last) of split()
        for v, e in self.definitions.items():
            if (m := re.match(r"%local_([0-9a-f]+)$", v)) and (size := re.match(r"alloca \[(\d+) x i8\]", e)):
                self.buffers.append((v, FRAME - int(m[1], 16), FRAME - int(m[1], 16) + int(size[1])))
                self.places[v] = "%frame", (), FRAME - int(m[1], 16)

    def integer(self, v):
        """(terms, constant) of a 64-bit integer."""
        if re.fullmatch(r"-?\d+", v):
            return (), int(v)
        if v not in self.memo:
            self.memo[v] = ((v,), 0)
            m = re.match(r"(add|sub|or disjoint) (?:nuw |nsw )*i64 (\S+), (\S+)$", self.definitions.get(v, ""))
            if m:
                a, b = self.integer(m[2]), self.integer(m[3])
                if m[1] != "sub":
                    self.memo[v] = self.cancelled(a[0] + b[0], a[1] + b[1])
                elif not b[0]:
                    self.memo[v] = a[0], a[1] - b[1]
        return self.memo[v]

    def cancelled(self, terms, constant):
        """The same sum without what is in it once and taken off once: `(rsp - p) + p`."""
        left, by, todo = collections.Counter(), constant, [(t, 1) for t in terms]
        while todo:
            t, sign = todo.pop()
            if m := re.match(r"sub (?:nuw |nsw )*i64 (\S+), (%\S+)$", self.definitions.get(t, "")):
                for v, s in ((m[1], sign), (m[2], -sign)):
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
            if m := re.fullmatch(FOLDED, p):  # LLVM adds constants to the base where it can
                self.places[p] = "@arguments" if "@arguments" in p else "@ram", (), int(m[1])
            m = re.match(rf"getelementptr (?:inbounds |nuw |nusw )*(\[\d+ x i8\]|i\d+), ptr ({FOLDED.replace('(-', '(?:-')}|\S+), (?:i64 0, )?i64 (\S+)$", self.definitions.get(p, ""))
            if m:
                base, terms, constant = self.pointer(m[2])
                more, by = self.integer(m[3])
                if m[1].startswith("i") and m[1] != "i8":
                    if more:
                        return self.places[p]
                    by *= WIDTH[m[1]]
                self.places[p] = base, *self.cancelled(terms + more, constant + by)
        return self.places[p]

    def allocated(self, p):
        """The alloca that a pointer is one of, if that is what it is computed from."""
        while m := re.match(r"getelementptr [^%]*?(%[\w.$-]+)", self.definitions.get(p, "")):
            p = m[1]
        return p

    def home(self, offset, low, terms=()):
        """(alloca, offset in it) of an offset from rsp at the entry; low: where %scratch ends; terms: what else is added to it."""
        places = self.may_be(terms, offset)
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
            ways = {int(way) for way, _ in self.ways(term) if re.fullmatch(r"-?\d+", way)} or {0}
            out = {signed(at + way) for at in out for way in ways}
        return out

    def from_entry(self, p):
        """The offset from rsp at the entry of a place in the frame or among the arguments, if it is constant."""
        base, terms, constant = self.pointer(p)
        return None if terms or base not in (*STACK, "@arguments") else constant - (FRAME if base in STACK else -ARGUMENTS)

    def by_way_of_frame(self, p):
        """Whether an address is computed from a pointer to a place in the frame."""
        while m := re.match(r"getelementptr [^%]*?(%[\w.$-]+)", self.definitions.get(p, "")):
            p = m[1]
            base, terms, constant = self.pointer(p)
            if base == "@ram" and self.of_rsp(terms, constant):
                return True
        return False

    def slot(self, p):
        """The offset in the frame that a pointer has, if it is one of the frame's and constant."""
        base, terms, constant = self.pointer(p)
        if base in STACK:
            return None if terms else constant - FRAME
        found = self.of_rsp(terms, constant) if base == "@ram" else None
        return found[1] if found and not found[0] else None

    def ways(self, v):
        """[(value, block)] of a phi or select of addresses, with "" for the blocks of a select."""
        e = self.definitions.get(v, "")
        if re.match(r"phi (i64|ptr) ", e):
            return re.findall(r"\[ (.+?), %([\w.$-]+) \]", e)
        m = re.match(r"select i1 \S+, (i64|ptr) (\S+), (?:i64|ptr) (\S+)$", e)
        return [(m[2], ""), (m[3], "")] if m else []

    def leads(self, v):
        """An address on the way into a phi: its offset in the frame, the phi or select that it is, or None."""
        base, terms, constant = self.pointer(v) if re.search(r"^(phi|select i1 \S+,) ptr |^getelementptr ", self.definitions.get(v, "")) else (None, *self.integer(v))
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
        terms = self.pointer(v)[1] if "getelementptr" in self.definitions.get(v, "") else self.integer(v)[0]
        for term in terms:
            ways = [way for way, _ in self.ways(term)]
            if any(isinstance(self.leads(way), int) for way in ways) and any(way.startswith("%") and not self.from_rsp(way) for way in ways):
                return True
        return False

    @functools.cached_property
    def writes(self):
        """[(offset in the frame, bytes, the value stored, or the offset that they are copied from)]"""
        out = []
        for line in self.lines:
            if m := re.match(r"\s+store (\S+) (\S+), ptr (%[\w.$-]+)", line):
                if (at := self.slot(m[3])) is not None:
                    out.append((at, WIDTH.get(m[1], 16), m[2]))
            elif m := re.search(r"@llvm\.memcpy\.\S+\(ptr .*?(%[\w.$-]+), ptr .*?(%[\w.$-]+), i64 (\d+)", line):
                to, source = self.slot(m[1]), self.slot(m[2])
                if to is not None and source is not None:
                    out.append((to, int(m[3]), source))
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
            e = self.definitions.get(v, "")
            if m := re.match(r"load \S+, ptr (%[\w.$-]+)", e):
                if (at := self.slot(m[1])) is not None:
                    stack.append(at)
            elif not e.startswith(("load", "alloca")) and " call i64 (...)" not in " " + e:
                stack += re.findall(r"%[\w.$-]+", re.sub(r", %[\w.$-]+ \]", "]", e))
        return False


def unread(ir, name):
    """(the IR without what is written to variables that nothing reads, how many). LLVM leaves those
    whose address depends on a condition."""
    before, lines, after = split_function(ir, name)
    definitions = dict(m.groups() for line in lines if (m := DEFINITION.match(line)))
    into = {}  # {pointer: the variables that it may be to}
    for v, e in definitions.items():
        if e.startswith("alloca "):
            into[v] = {v}
    read, changed = set(), True
    while changed:  # through what hands an address on
        changed = False
        for v, e in definitions.items():
            if re.match(r"(getelementptr |select i1 \S+, ptr |phi ptr )", e) and (to := set().union(*(into.get(p, set()) for p in re.findall(r"%[\w.$-]+", e)))) - into.get(v, set()):
                into[v], changed = into.get(v, set()) | to, True
    stores = []
    for n, line in enumerate(lines):
        m = DEFINITION.match(line)
        if m and (m[2].startswith("alloca ") or re.match(r"(getelementptr |select i1 \S+, ptr |phi ptr )", m[2])):
            continue
        store = re.match(r"\s+store \S+ (\S+), ptr (%[\w.$-]+)(?:, align \d+)?$", line)
        if store and store[2] in into:
            stores.append((n, into[store[2]]))
            read |= into.get(store[1], set())
            continue
        read |= set().union(*(into.get(p, set()) for p in re.findall(r"%[\w.$-]+", line)))
    # What a pointer leads to may be something else as well: only where all of it is known.
    known = {v for v, e in definitions.items() if e.startswith("alloca ")}
    while more := {v for v in into if v not in known and all(p in known for p in re.findall(r"(?:ptr |\[ )(%[\w.$-]+)", re.sub(r"select i1 \S+, ", "", definitions[v]))) and "@" not in definitions[v]}:
        known |= more
    gone = {n for n, to in stores if not to & read and re.search(r"ptr (%[\w.$-]+)", lines[n])[1] in known}
    return (before + "\n".join(l for n, l in enumerate(lines) if n not in gone) + "\n" + after, len(gone)) if gone else (ir, 0)


def with_arguments(ir, name):
    """The IR with the arguments on the stack where the caller has them, to run it."""
    before, lines, after = split_function(ir, name)
    offsets, at = set(), first_block(lines)
    folded = re.compile(FOLDED.replace("(?:ram|arguments)", "arguments"))
    lines = [re.sub(r"@arguments\b", "%arguments", folded.sub(lambda m: offsets.add(m[1]) or f"%arguments.{m[1]}", line)) for line in lines]
    if any("%arguments" in line for line in lines):
        lines[at:at] = [f"  %arguments.rsp = call i64 @at_entry.i64(i64 {RSP})", f"  %arguments.at = add i64 %arguments.rsp, {ARGUMENTS}", "  %arguments = getelementptr i8, ptr @ram, i64 %arguments.at",
                        *(f"  %arguments.{n} = getelementptr i8, ptr %arguments, i64 {n}" for n in sorted(offsets, key=int))]
        before += "" if re.search(r"^@ram = ", ir, re.M) else "@ram = external global [0 x i8]\n"
    return "\n".join(line for line in before.splitlines() if not line.startswith("@arguments")) + "\n" + "\n".join(lines) + "\n" + after


def split_function(ir, name):
    """The lines before, of, and after a function. Its first block is `entry`: LLVM may have made one of
    it and the next, and kept the other's name."""
    m = re.search(rf"^define [^\n]*@{name}\(.*?^}}\n", ir, re.S | re.M)
    before = ir[: m.start()]
    for text in NEEDED:  # LLVM drops what nothing uses
        if not re.search(r"^(declare [^\n]*)?" + re.escape(re.search(r"@[\w.]+", text)[0]) + r"( =|\()", ir, re.M):
            before += text + "\n"
    lines = m.group(0).splitlines()
    first = next((l[1] for line in lines if (l := re.match(r"([\w.$-]+):", line) or re.match(r"  ()\S", line))), "")
    if first not in ("", "entry") and "entry:" not in (line[:6] for line in lines):
        lines = re.sub(rf"(?<=%){re.escape(first)}(?![\w.$-])|^{re.escape(first)}(?=:)", "entry", "\n".join(lines), flags=re.M).split("\n")
    return before, lines, ir[m.end() :]


def lowest(lines, addresses):
    """The lowest offset from rsp at the entry among the addresses that are more than a step to
    another address or to an access: stored, compared, given to calls, ..."""
    low = 0
    for line in lines:
        if not re.match(r"\s+%[\w.$-]+ = (add|sub|or disjoint|getelementptr) ", line):
            for v in re.findall(r"(?:i64|\[|,) (%[\w.$-]+)", line.split(" = ", 1)[-1]):
                if re.match(r"(add|sub|or disjoint) ", addresses.definitions.get(v, "")):
                    found = addresses.of_rsp(*addresses.integer(v))
                    low = min(low, *addresses.may_be(*found)) if found else low
            for p in re.findall(r"ptr (?:nonnull |captures\(none\) )*(%[\w.$-]+)", line) if " call i64 (...) " in line else ():
                base, terms, constant = addresses.pointer(p)
                low = min(low, *addresses.may_be(terms, constant - FRAME)) if base in STACK else low
    return low


CHECK = "declare void @same_address(ptr captures(none), i64) nounwind willreturn memory(inaccessiblemem: write)"


def first_block(lines):
    """Where the first block's instructions start. LLVM may have made one of it and the next, and kept
    the other's name."""
    return next(i for i, l in enumerate(lines) if re.match(r"[\w.$-]+:", l)) + 1


def with_stack(out):
    """The lines of a function, with the allocas of the frame if it has none."""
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
    for line in lines:
        if m := re.search(r"(?:= load i\d+|^\s+store i\d+ [^,]+), ptr (%[\w.$-]+)", line):
            base, terms, _ = addresses.pointer(m[1])
            if base == "@ram" and terms and addresses.definitions.get(m[1], "").startswith("getelementptr") and addresses.of_rsp(terms, 0) is None:
                out[m[1]] = None
    return list(out)


def escaped(ir):
    """The offsets in %frame of the buffers of which callees may have kept the address."""
    return {FRAME - int(at, 16) for at in re.findall(r"@escapes\(ptr %local_([0-9a-f]+)\)", ir)}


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
        m = DEFINITION.match(line)
        if m and facts.get(m[1]) is not None and m[2].startswith("getelementptr"):
            out += [f"  %was{tag}.{m[1][1:]} = {m[2]}", f"  call void @same_address(ptr %was{tag}.{m[1][1:]}, i64 {numbers[m[1]]})",
                    f"  {m[1]} = getelementptr i8, {place(facts[m[1]])}"]
            continue
        if m and m[1] in watch:
            out += [line, f"  call void @same_address(ptr {m[1]}, i64 {watch[m[1]]})"]
            continue
        if m and " call i64 (...) " in line:
            head, arguments, tail = re.match(r"(.*? @\"?[\w.!?$]+\"?\()(.*)(\).*)$", line).groups()
            parts = arguments.split(", ") if arguments else []
            for number, part in enumerate(parts):
                key = f"{m[1]}#{number}"
                if facts.get(key) is not None and part.startswith("i64 "):
                    p = f"%was{tag}.{m[1][1:]}.{number}"
                    out += [f"  {p} = getelementptr i8, ptr @ram, {part}", f"  call void @same_address(ptr {p}, i64 {numbers[key]})", f"  {p}.f = getelementptr i8, {place(facts[key])}"]
                    parts[number] = f"ptr captures(none) {p}.f"
            line = head.replace(" tail call ", " call ") + ", ".join(parts) + tail
        out.append(line)
    return before + CHECK + "\n" + "\n".join(with_stack(out)) + "\n" + after


def verdicts(ir, name, facts, watch=(), doubts=None):
    """(the IR without the checks of known(), {address that is not where facts has it: where it is, None if
    that is no constant place}). Those to watch that are of the frame become late in doubts."""
    before, lines, after = split_function(ir, name)
    addresses, out, wrong, keys = Addresses(lines, "\0"), [], {}, list(facts)
    for line in lines:
        m = re.search(r"call void @same_address\(ptr (?:\w+ |captures\(none\) )*(\S+), i64 (-?\d+)\)", line)
        if m:
            at = addresses.from_entry(m[1])
            if int(m[2]) < 0:
                if at is not None:
                    doubts.late.setdefault(watch[-1 - int(m[2])], at)
            elif at is None or at != facts[keys[int(m[2])]]:
                key = keys[int(m[2])]
                wrong[key] = at if wrong.get(key, at) == at else None
        elif "call void @same_address(" not in line:  # the others are of an address that is a constant
            out.append(line)
    return before + "\n".join(out) + "\n" + after, wrong


COPY = re.compile(r"(\s+(?:tail )?call void @llvm\.memcpy\.p0\.p0\.i64\()ptr .*?(%[\w.$-]+), ptr .*?(%[\w.$-]+), i64 (\d+), i1 false\)")


def at_the_edge(lines, rsp):
    """The lines with a copy that starts in the frame and ends above it as two, one on each side."""
    addresses, out = Addresses(lines, rsp), []
    edge = ARGUMENTS if addresses.varies else ABOVE
    for line in lines:
        m, rest = COPY.match(line), []
        size = int(m[4]) if m else 0
        for p in (m[2], m[3]) if m else ():
            if addresses.pointer(p)[0] == "@ram" and (at := addresses.slot(p)) is not None and at < edge < at + size:
                rest.append(edge - at)
        for start, end in itertools.pairwise(sorted({0, *rest, size})) if rest else ():
            tag = f"%edge{next(SERIAL)}"
            out += [f"  {tag}.{n} = getelementptr i8, ptr {p}, i64 {start}" for n, p in (("to", m[2]), ("from", m[3]))]
            out.append(f"{m[1]}ptr align 1 {tag}.to, ptr align 1 {tag}.from, i64 {end - start}, i1 false)")
        if not rest:
            out.append(line)
    return out


ACCESS = re.compile(r"\s+(?:(%[\w.$-]+) = load (<[^>]*>|\S+)|store (<[^>]*>|\S+) (\S+)), ptr (%[\w.$-]+)(?:, |$)")
MOST_PLACES = 4


def by_place(lines, rsp):
    """(the lines with an access at one of a few constant places in the frame as one at each of them, how
    many). LLVM makes one of the last stores of two ways, at `rsp + phi [-0x118, -0x120]`: nothing then
    says that a load at one of these gets what was stored, or that both are in the same alloca."""
    addresses, out, changed = Addresses(lines, rsp), [], 0
    for line in lines:
        m, places = ACCESS.match(line), ()
        if m and "getelementptr" in addresses.definitions.get(m[5], ""):
            base, terms, constant = addresses.pointer(m[5])
            own = [t for t in terms if t in addresses.rsp] if base == "@ram" else []
            by = [t for t in terms if t not in own]
            if len(by) == 1 and (len(own) == 1 or base in STACK):
                places = sorted({way for way, _ in addresses.ways(by[0])})
        if not 1 < len(places) <= MOST_PLACES or not all(re.fullmatch(r"-?\d+", way) for way in places):
            out.append(line)
            continue
        tag, t, value = f"%place{next(SERIAL)}", m[2] or m[3], None
        if own:
            out.append(f"  {tag}.rsp = getelementptr i8, ptr @ram, i64 {own[0]}")
        for n, way in enumerate(places):
            out += [f"  {tag}.{n} = getelementptr i8, ptr {f'{tag}.rsp' if own else base}, i64 {signed(constant + int(way))}",
                    f"  {tag}.{n}.is = icmp eq i64 {by[0]}, {way}", f"  {tag}.{n}.was = load {t}, ptr {tag}.{n}, align 1"]
            if m[1]:
                name = m[1] if n == len(places) - 1 else f"{tag}.{n}.of"
                if value:
                    out.append(f"  {name} = select i1 {tag}.{n}.is, {t} {tag}.{n}.was, {t} {value}")
                value = name if value else f"{tag}.{n}.was"
            else:
                out += [f"  {tag}.{n}.now = select i1 {tag}.{n}.is, {t} {m[4]}, {t} {tag}.{n}.was", f"  store {t} {tag}.{n}.now, ptr {tag}.{n}, align 1"]
        changed += 1
    return out, changed


def relative(lines, rsp):
    """(the lines with addresses of the stack that go on by a constant in a loop as where they start
    and how often they went on, how many, whether some start among the arguments). The same for other
    addresses that something is relative to: `rsp + p - buffer`, for a p that goes through buffer."""
    addresses = Addresses(lines, rsp)
    ways = {v: addresses.ways(v) for v, e in addresses.definitions.items() if e.startswith("phi ")}

    def step(v):
        """(None, offset in the frame), or (phi, what is added to it), or None."""
        pointer = re.search(r"^phi ptr |^getelementptr ", addresses.definitions.get(v, "")) or v.startswith("getelementptr")
        base, terms, constant = addresses.pointer(v) if pointer else (None, *addresses.integer(v))
        if base in STACK:
            return None if terms else (None, constant - FRAME)
        if base in (None, "@ram") and (found := addresses.of_rsp(terms, constant)):
            return None if found[0] else (None, found[1])
        if base in (None, "@ram") and len(terms) == 1 and terms[0] in ways:
            return terms[0], signed(constant)
        return (base, signed(constant)) if base in ways and not terms else None

    taken_off = {m[1] for e in addresses.definitions.values() if (m := re.match(r"sub (?:nuw |nsw )*i64 \S+, (%[\w.$-]+)$", e))}

    def other(v):
        """(what a phi of one way into a loop starts from, that way's constant, [step]), or None."""
        entry, found = [], []
        for way, _ in ways[v]:
            base, terms, constant = addresses.pointer(way) if ways_pointer(v) else (None, *addresses.integer(way))
            if base == "@ram" or base is None:
                base = terms[0] if len(terms) == 1 else None
            elif terms:
                base = None
            if base is None:
                return None
            (found if base == v else entry).append((base, signed(constant)))
        return (*entry[0], [n for _, n in found]) if len(entry) == 1 and found and entry[0][0] in taken_off and all(n for _, n in found) else None

    def ways_pointer(v):
        return addresses.definitions[v].startswith("phi ptr")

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
            steps[v] = [(None, first) if to[0] == bases[v] else (v, to[1]) for to in (step_of(addresses, way, ways_pointer(v)) for way, _ in ways[v])]
            groups.append({v})
    out, after, tag = [], [], next(SERIAL)
    for line in lines:
        if after and " = phi " not in line and line.startswith("  "):
            out += after
            after = []
        m = DEFINITION.match(line)
        if not m or m[1] not in starts:
            out.append(line)
            continue
        (first, unit), v, late, values = starts[m[1]], m[1][1:], [], []
        for number, ((to, n), (_, block)) in enumerate(zip(steps[m[1]], ways[m[1]])):
            values.append(f"[ {(n - first) // unit if not to else f'%step{tag}.{to[1:]}.{n // unit}' if n else f'%times{tag}.{to[1:]}'}, %{block} ]")
        for n in {n for group in groups if m[1] in group for u in group for to, n in steps[u] if to == m[1] and n}:
            late.append(f"  %step{tag}.{v}.{n // unit} = add i64 %times{tag}.{v}, {n // unit}")
        base = f"call i64 {rsp}" if m[1] in stack else f"add i64 {bases[m[1]]}, 0" if not pointers(addresses, bases[m[1]]) else f"ptrtoint ptr {bases[m[1]]} to i64"
        late += [f"  %start{tag}.{v}.rsp = {base}", f"  %start{tag}.{v} = add i64 %start{tag}.{v}.rsp, {first}", f"  %by{tag}.{v} = mul i64 %times{tag}.{v}, {unit}"]
        if m[2].startswith("phi ptr"):
            late += [f"  %start{tag}.{v}.p = getelementptr i8, ptr @ram, i64 %start{tag}.{v}", f"  {m[1]} = getelementptr i8, ptr %start{tag}.{v}.p, i64 %by{tag}.{v}"]
        else:
            late.append(f"  {m[1]} = add i64 %start{tag}.{v}, %by{tag}.{v}")
        out.append(f"  %times{tag}.{v} = phi i64 " + ", ".join(values))
        after += late
    return out, len(starts), any(first >= ARGUMENTS for first, _ in stack.values())


def step_of(addresses, way, pointer):
    """(what a value is computed from by adding a constant, that constant)"""
    base, terms, constant = addresses.pointer(way) if pointer else (None, *addresses.integer(way))
    return (terms[0] if terms else base), signed(constant)


def pointers(addresses, v):
    """Whether a value is a pointer."""
    return bool(re.match(r"getelementptr |phi ptr|load ptr|inttoptr|select i1 \S+, ptr", addresses.definitions.get(v, "")))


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
    used = {p for line in lines if " getelementptr " not in line for p in re.findall(r"ptr [^,()]*(%[\w.$-]+)", line)}
    chosen, moved = {}, {}  # accesses at an address that a phi chose; phis of pointers
    for v, e in addresses.definitions.items():
        if e.startswith("getelementptr") and (found := addresses.chosen(v, low)):
            chosen[v] = found
        elif re.match(r"(phi|select i1 \S+,) ptr ", e) and (found := addresses.merged(v)) and any(addresses.pointer(way)[0] == "@ram" for node in found[1] for way, _ in addresses.ways(node)):
            if len(homes := {(home, to + FRAME - at) for to in found[0] for home, at in [addresses.home(to, low)]}) == 1:
                moved[v] = homes.pop()
    offsets = {node for v in [*(c[2] for c in chosen.values()), *moved] for node in addresses.merged(v)[1]}
    way = lambda v: to + FRAME if isinstance(to := addresses.leads(v), int) else f"%off{tag}.{to[1:]}"
    after_phis = []
    for line in lines:
        if after_phis and " = phi " not in line and line.startswith("  "):
            out += after_phis
            after_phis = []
        m = DEFINITION.match(line)
        if m and m[1] in offsets:
            ways, condition = addresses.ways(m[1]), re.match(r"select (i1 \S+),", m[2])
            if m[1] not in moved:
                out.append(line)
            if condition:
                out.append(f"  %off{tag}.{m[1][1:]} = select {condition[1]}, i64 {way(ways[0][0])}, i64 {way(ways[1][0])}")
            else:
                out.append(f"  %off{tag}.{m[1][1:]} = phi i64 " + ", ".join(f"[ {way(w)}, %{b} ]" for w, b in ways))
            if m[1] in moved:
                (out if condition else after_phis).append(f"  {m[1]}.from = getelementptr i8, ptr {moved[m[1]][0]}, i64 {-moved[m[1]][1]}\n  {m[1]} = getelementptr i8, ptr {m[1]}.from, i64 %off{tag}.{m[1][1:]}")
                changed += 1
            continue
        if m and m[1] in chosen:
            constant, terms, by, p = chosen[m[1]]
            doubts.of_frame(m[1], None)
            for number, term in enumerate((*terms, f"%off{tag}.{by[1:]}")):
                out.append(f"  %x{tag}.{m[1][1:]}.{number} = getelementptr i8, ptr {p}, i64 {term}")
                p = f"%x{tag}.{m[1][1:]}.{number}"
            out.append(f"  {m[1]} = getelementptr i8, ptr {p}, i64 {constant}")
            changed += 1
            continue
        if (access := re.search(r"(?:= load \S+|store \S+ \S+), ptr (%[\w.$-]+)", line)):
            base, terms, constant = addresses.pointer(access[1])
            if base not in STACK and access[1] not in chosen and base not in moved and not addresses.of_rsp(terms, constant) and addresses.from_rsp(access[1]):
                doubts.open.add(access[1])
                if first_name(access[1]) in doubts.facts or addresses.either(access[1]):
                    out.append(MARK)
        if m and m[2].startswith("getelementptr"):
            base, terms, constant = addresses.pointer(m[1])
            found = addresses.of_rsp(terms, constant) if base == "@ram" else None
            if base in STACK:  # each from its whole address: a step on the way to it may be below low
                found = terms, constant - FRAME
            if not found and base == "@ram" and not re.match(r"%(was|\d+$)", m[1]):
                doubts.elsewhere(m[1])
            if found:
                doubts.of_frame(m[1], None if found[0] else found[1])
                home, at = addresses.home(found[1], low, found[0])
                p = home
                for number, term in enumerate(found[0]):
                    out.append(f"  %x{tag}.{m[1][1:]}.{number} = getelementptr i8, ptr {p}, i64 {term}")
                    p = f"%x{tag}.{m[1][1:]}.{number}"
                line = f"  {m[1]} = getelementptr i8, ptr {p}, i64 {at}"
                changed += base == "@ram" or m[1] in used and addresses.allocated(m[1]) != home
            elif base == "@ram" and addresses.by_way_of_frame(m[1]):
                p = "@ram"  # of the caller's frame, as arguments on the stack are, and not past the end of %frame
                for number, term in enumerate(terms):
                    out.append(f"  %x{tag}.{m[1][1:]}.{number} = getelementptr i8, ptr {p}, i64 {term}")
                    p = f"%x{tag}.{m[1][1:]}.{number}"
                line = f"  {m[1]} = getelementptr i8, ptr {p}, i64 {signed(constant)}"
        elif " call i64 (...) " in line:
            head, arguments, tail = re.match(r"(.*? @\"?[\w.!?$]+\"?\()(.*)(\).*)$", line).groups()
            parts = arguments.split(", ") if arguments else []
            for number, part in enumerate(parts):
                t, *_, v = part.split()
                key = f"{m[1]}#{number}" if m else ""
                found = addresses.of_rsp(*addresses.integer(v)) if t == "i64" else None
                if found:
                    doubts.of_frame(key, None if found[0] else found[1])
                    pointer, (base, at) = f"%arg{tag}.{len(out)}.{number}", addresses.home(found[1], -FRAME, found[0])
                    for k, term in enumerate(found[0]):
                        out.append(f"  {pointer}.{k} = getelementptr i8, ptr {base}, i64 {term}")
                        base = f"{pointer}.{k}"
                    out.append(f"  {pointer} = getelementptr i8, ptr {base}, i64 {at}")
                    parts[number] = f"ptr captures(none) {pointer}"
                    changed += 1
                elif t == "i64" and not re.fullmatch(r"-?\d+", v):
                    doubts.elsewhere(key)
                    if addresses.from_rsp(v):
                        doubts.open.add(key)
                        if first_name(key) in doubts.facts or addresses.either(v):
                            out.append(MARK)
            # A tail call promises not to use the locals of the caller, which the stack was none of.
            line = head.replace(" tail call ", " call ") + ", ".join(parts) + tail
        out.append(line)
    return (before + "\n".join(with_stack(out)) + "\n" + after, changed) if changed else (ir, 0)


def reloads(ir, name, rsp):
    """(the IR with addresses of the stack, saved in slots that never hold anything else, in place
    of their loads, how many). An access at an index that varies is taken to stay in its buffer."""
    before, lines, after = split_function(ir, name)
    addresses, stored, out, changed = Addresses(lines, rsp), {}, [], 0
    for line in lines:
        m = re.search(r"store (\S+) (\S+), ptr (%[\w.$-]+)", line)
        if m:
            base, terms, offset = addresses.pointer(m[3])
            if base in STACK and not terms:
                found = addresses.of_rsp(*addresses.integer(m[2])) if m[1] == "i64" else None
                stored.setdefault(offset, set()).add((WIDTH.get(m[1], 16), found[1] if found and not found[0] else None))
    entry = next(iter(addresses.rsp), None)
    for line in lines:
        m = re.match(r"\s+(%\S+) = load i64, ptr (%[\w.$-]+)", line)
        if m:
            base, terms, offset = addresses.pointer(m[2])
            if base in STACK and not terms:
                values = {(at - offset, *v) for at, vs in stored.items() for v in vs if at < offset + 8 and offset < at + v[0]}
                if len(values) == 1 and (value := values.pop())[:2] == (0, 8) and value[2] is not None:
                    line = f"  {m[1]} = add i64 {entry}, {value[2]}"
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
        if m := re.match(r"load (?:i64|i128), ptr (%[\w.$-]+)", addresses.definitions.get(v, "")):
            return {addresses.slot(m[1])}
        return set().union(*(loaded_from(way, seen | {v}) for way, _ in addresses.ways(v))) if v not in seen else set()

    def with_rsp(e):
        """Whether something is xored with an address of the stack, which no source does."""
        m = re.match(r"xor i64 (%[\w.$-]+), (%[\w.$-]+)$", e)
        return m is not None and (addresses.of_rsp(*addresses.integer(m[1])) is None) != (addresses.of_rsp(*addresses.integer(m[2])) is None)

    for line in lines:
        if m := re.match(r"\s+store (\S+) (\S+), ptr (%[\w.$-]+)", line):
            e = addresses.definitions.get(m[2], "")
            register = re.search(r"@at_entry\.\w+\(i64 (\d+)\)", e)
            stored.append((addresses.slot(m[3]), WIDTH.get(m[1], 16), COOKIE if with_rsp(e) else int(register[1]) if register else None))
        elif (m := re.search(r"@(?:llvm\.)?mem[^(]*\((?:ptr|i64) [^%]*(%[\w.$-]+), .*?i64 (\d+)", line)) and "@uninitialized" not in line:
            stored.append((addresses.slot(m[1]), int(m[2]), None))
        elif f" @{GIVES_BACK}(" in line:
            back |= {(at, int(register)) for register, v in re.findall(r"i64 (\d+), \w+ (%[\w.$-]+)", line) for at in loaded_from(v)}
    cookies = {at for at, _, what in stored if what == COOKIE}
    for v, e in addresses.definitions.items():
        if (m := re.match(r"load i64, ptr (%[\w.$-]+)", e)) and addresses.slot(m[1]) in cookies and not all(
                with_rsp(line.split(" = ", 1)[-1]) for line in lines if re.search(rf"{re.escape(v)}(?![\w.$-])", line.split(" = ", 1)[-1])):
            cookies.discard(addresses.slot(m[1]))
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
    uses, before, block, frame = {}, collections.defaultdict(list), None, None
    kept = {f"i64 {number}" for register, number in KEPT.items() if register != "rsp"}

    def add(what, n, p, size, *value):
        """Notes an access of the frame. size: None if it is not constant."""
        base, terms, constant = addresses.pointer(p)
        terms, at = (terms, constant - FRAME) if base in STACK else (addresses.of_rsp(terms, constant) if base == "@ram" else None) or (None, None)
        if at is not None:
            known = not terms and size is not None
            uses[block].append(what(n, at, at + size if known else 0, known, *value if known or not value else (None,)))
        return at is not None

    for n, line in enumerate(lines):
        if m := re.match(r"([\w.$-]+):", line):
            block, uses[m[1]] = m[1], []
        elif block is None:
            continue
        elif m := re.search(r"@(?:llvm\.)?mem(set|cpy|move)[^(]*\((?:ptr|i64) ([^,]*), (?:ptr|i64|i8|i32) ([^,]*), i64 ([^,)]+)", line):
            to, source, size = m[2].split()[-1], m[3].split()[-1], int(m[4]) if m[4].isdigit() else None
            if m[1] != "set":
                add(Loaded, n, source, size)
            add(Stored, n, to, size, b"" if "@uninitialized" in line else bytes([int(source) & 0xFF]) * (size or 0) if m[1] == "set" and re.fullmatch(r"-?\d+", source) else None)
        elif f" @{FRAME_AT}(" in line:
            found = addresses.of_rsp(*addresses.integer(re.search(r"\(i64 (\S+)\)", line)[1]))
            frame = found[1] if found and not found[0] else None
        elif " call i64 (...) " in line:
            given = [v for v in re.findall(r"i64 (%[\w.$-]+)", line.split("(...)", 1)[1])]
            found = [addresses.of_rsp(*addresses.integer(v)) for arg in given for v in (arg, *(way for way, _ in addresses.ways(arg)))]
            found += [(terms, at - FRAME) for base, terms, at in map(addresses.pointer, re.findall(r"ptr [^%,]*(%[\w.$-]+)", line)) if base in STACK]
            uses[block].append(Called(n, frame, {at for place in filter(None, found) for at in addresses.may_be(*place) if at < 0}))
            frame = None
        # Not one to a constant address, as of a global. An address of the frame that is stored there tells the same as others, but
        # with a local that starts before it, a function that also has pointers into it by way of phis was read wrong.
        elif m := re.match(r"\s+store (\S+|<[^>]*>) (\S+), ptr (\S+?)(?:,|$)", line):
            size, zero = WIDTH.get(m[1], 16), m[2] in ("zeroinitializer", "null")
            value = (0 if zero else int(m[2]) % 256**size).to_bytes(size, "little") if zero or re.fullmatch(r"-?\d+", m[2]) else None
            register = re.search(r"@at_entry\.\w+\((i64 \d+)\)", addresses.definitions.get(m[2], ""))
            if not add(Stored, n, m[3], size, SAVED if register and register[1] in kept else value):
                found = addresses.of_rsp(*addresses.integer(m[2])) if m[1] == "i64" else None
                uses[block] += [Saved(n, {found[1]})] if found and not found[0] and found[1] < 0 else []
        elif m := re.match(r"\s+%\S+ = load (\S+|<[^>]*>), ptr (\S+?)(?:,|$)", line):
            add(Loaded, n, m[2], WIDTH.get(m[1], 16))
        elif " call " in line and "@at_entry" not in line:
            for p in re.findall(r"ptr [^%,]*(%[\w.$-]+)", line):
                add(Loaded, n, p, None)
        if re.match(r"\s+(br|switch|\]|i\d+ -?\d+, label)", line):
            for to in re.findall(r"label %([\w.$-]+)", line):
                before[to].append(block)
    return uses, before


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
    for line in lines:
        m = re.search(r" call i64 \(\.\.\.\) @\"?([\w.!?$]+)\"?\((.*)\)", line)
        if not m:
            continue
        parts = m[2].split(", ") if m[2] else []
        alone = sum(part.startswith("ptr") and addresses.pointer(part.split()[-1])[0] == "%frame" for part in parts) == 1
        for number, part in enumerate(parts):
            base, terms, offset = addresses.pointer(part.split()[-1])
            if part.startswith("ptr") and base == "%frame" and not terms and 0 <= offset < FRAME + ABOVE:
                size = prototypes.BEHIND.get((m[1], number), 0)  # 0: not known
                if m[1] in ("memset", "memcpy", "memmove") and parts[2].split()[-1].isdigit():
                    size = int(parts[2].split()[-1])
                given[offset] = max(given.get(offset, 0), size)
                unsure |= set() if size else {offset}
                if alone and re.match(r"sub_[0-9a-f]+$", m[1]) and number + 1 < len(parts) and re.match(r"i(32|64) ", parts[number + 1]):  # most likely its size; of several, it may be what to put into another
                    behind = addresses.integer(parts[number + 1].split()[-1])[1]
                    least[offset] = max(least.get(offset, 0), behind if behind <= MOST_BEHIND else 0)
                (filled if m[1] in ("memset", "memcpy", "memmove") else whole).add(offset)
            elif part.startswith("ptr") and base == "%frame" and terms:
                varying.append({at for at in addresses.may_be(terms, offset) if 0 <= at < FRAME + ABOVE})
    for places in filter(None, varying):  # one local has all that a callee may get; with an index, only where it has to be told from others
        if len(places) > 1 or places & {at + FRAME for calls, *_ in used for at in calls}:
            given.update(dict.fromkeys(places - given.keys(), 0))
            unsure |= places
            least[min(places)] = max(least.get(min(places), 0), max(places) - min(places) + 1)
    whole_addresses = Addresses(lines, rsp)
    addressed = pointed_to(lines, rsp, [(start, start + size) for start, size in given.items()])
    pointed = {at for at in addressed if not any(start <= at < start + max(size, 1) for start, size in given.items())
               and not any(start < at < end for _, start, end in addresses.buffers)}
    given.update(dict.fromkeys(pointed, 0))
    whole |= pointed
    unsure |= pointed
    kept = escaped(ir)
    for calls, first, end, placed in used:
        calls, first, end = {at + FRAME for at in calls} & given.keys(), first + FRAME, end + FRAME
        if any(at <= first and end <= at + given[at] for at in calls):
            continue
        least.update({at: max(least.get(at, 0), end - at) for at in calls.intersection(set().union(*varying)) if at <= first})
        # A part of the nearest of those that may be longer, which more likely starts before it.
        near = lambda of: [at for at in of if not any(min(at, first) < s <= max(at, first) for s in saved) and (at <= first or placed)]
        if found := near(calls & unsure) or near(unsure) or near(calls):
            if (start := max((at for at in found if at <= first), default=None)) is None:
                start = min(found)
                given[first], end = 0, start + 1
            least[min(start, first)] = max(least.get(min(start, first), 0), end - min(start, first))
            kept |= {start} - calls
    parts = {start for start in filled - whole}
    found = [addresses.pointer(m[1]) for line in lines if (m := DEFINITION.match(line)) and m[2].startswith("getelementptr")]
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
        if last and " call i64 (...) " in line:  # LLVM knows by itself what a callee may keep then
            line = re.sub(r"captures\(none\) (%[\w.$-]+)", lambda m: m[1] if any(start <= addresses.pointer(m[1])[2] < end for start, end in free) else m[0], line)
        if any(line.startswith(f"  {v} = alloca") or "@uninitialized" in line and f" {v}," in line for v in inside):
            continue
        if "@touches_locals(" in line:
            if out and "@touches_locals(" in out[-1]:
                continue  # one is enough
            out += [f"  call void @touches_locals(ptr %local_{FRAME - b[0]:x})" for b in buffers]
        m = re.match(rf"(\s+store i64 )(%[\w.$-]+)(, ptr (%[\w.$-]+|{FOLDED.replace('(-', '(?:-')}).*)", line)
        if m and (found := whole_addresses.of_rsp(*whole_addresses.integer(m[2]))) and not found[0]:
            at = FRAME + found[1]
            home = next((b for b in buffers if last and b[0] <= at < b[1]), None)
            base, terms, offset = addresses.pointer(m[4])
            if home and (base == "@ram" and not whole_addresses.of_rsp(terms, offset) or base == "%frame" and any(start <= offset < end for start, end in [*buffers, *out_of_frame])):
                p = f"%q{tag}.{len(out)}"
                out += [f"  {p}.p = getelementptr i8, ptr %local_{FRAME - home[0]:x}, i64 {at - home[0]}", f"  {p} = ptrtoint ptr {p}.p to i64"]
                line = f"{m[1]}{p}{m[3]}"
        m = DEFINITION.match(line)
        for v, at in ways.get(m[1], {}).items() if m else ():
            if home := next((b for b in buffers if b[0] <= FRAME + at < b[1]), None):
                p = f"%w{tag}.{len(first)}"
                first += [f"  {p}.p = getelementptr i8, ptr %local_{FRAME - home[0]:x}, i64 {FRAME + at - home[0]}", f"  {p} = ptrtoint ptr {p}.p to i64"]
                line = line.replace(f"[ {v}, ", f"[ {p}, ") if m[2].startswith("phi") else re.sub(rf", i64 {re.escape(v)}(?=,|$)", f", i64 {p}", line)
        if m and m[2].startswith("getelementptr"):
            base, terms, offset = addresses.pointer(m[1])
            places = addresses.may_be(terms, offset) if base == "%frame" else ()
            home = next((b for b in buffers if places and all(b[0] <= at < b[1] for at in places)), None)
            if home:
                p = f"%local_{FRAME - home[0]:x}"
                for number, term in enumerate(terms):
                    out.append(f"  %y{tag}.{m[1][1:]}.{number} = getelementptr i8, ptr {p}, i64 {term}")
                    p = f"%y{tag}.{m[1][1:]}.{number}"
                line = f"  {m[1]} = getelementptr i8, ptr {p}, i64 {offset - home[0]}"
        out.append(line)
    at = first_block(out)
    first = [f"  {v} = getelementptr i8, ptr %local_{FRAME - home:x}, i64 {offset}" for v, (home, offset) in inside.items()] + first
    out[at:at] = first  # what the ways of phis are is computed before all blocks that these come from
    old = {(start, end) for _, start, end in addresses.buffers}
    return before + "\n".join(with_buffers(out, buffers, () if last else pointed | kept)) + "\n" + after, sum((start, end) not in old for start, end in buffers)


def copied_out(lines, addresses):
    """[(start, end)] in %frame of what is copied to memory elsewhere."""
    loaded, out = {}, []
    for line in lines:
        if m := re.match(r"\s+(%[\w.$-]+) = load i(\d+), ptr (%[\w.$-]+)", line):
            base, terms, offset = addresses.pointer(m[3])
            if base == "%frame" and not terms and int(m[2]) > 64:
                loaded[m[1]] = offset, offset + int(m[2]) // 8
        elif (m := re.match(r"\s+store i\d+ (%[\w.$-]+), ptr (\S+?)(?:,|$)", line)) and m[1] in loaded and addresses.pointer(m[2])[0] == "@ram":
            out.append(loaded[m[1]])
    return out


def pointed_to(lines, rsp, buffers=()):
    """The offsets in %frame of what a buffer or a global points to, as the characters of a UNICODE_STRING."""
    addresses, frames, out = Addresses(lines, "\0"), Addresses(lines, rsp), set()
    inside = [(start, end) for start, end in buffers] + [(start, end) for _, start, end in addresses.buffers] + copied_out(lines, addresses)
    for line in lines:
        m = re.match(rf"\s+store i64 (%[\w.$-]+), ptr (%[\w.$-]+|{FOLDED.replace('(-', '(?:-')})", line)
        found = m and frames.of_rsp(*frames.integer(m[1]))
        if found and not found[0] and 0 <= FRAME + found[1] < FRAME:
            base, terms, offset = addresses.pointer(m[2])
            if base == "@ram" and not frames.of_rsp(terms, offset) or base == "%frame" and not terms and any(start <= offset < end for start, end in inside):
                out.add(FRAME + found[1])
    return out | {FRAME + at for ways in given_by_ways(lines, frames).values() for at in ways.values()}


def given_by_ways(lines, frames):
    """{a phi or select that a call gets: {a way of it: the offset from rsp at the entry that this is}}, as for a string
    that is either one of the locals or what the function got."""
    given = {v for line in lines if " call i64 (...) " in line for v in re.findall(r"i64 (%[\w.$-]+)", line.split("(...)", 1)[1])}
    out = {}
    for line in lines:
        m = re.match(r"\s+(%[\w.$-]+) = (?:phi|select) ", line)
        for v, _ in frames.ways(m[1]) if m and m[1] in given else ():
            found = frames.of_rsp(*frames.integer(v))
            if found and not found[0] and -FRAME <= found[1] < 0:
                out.setdefault(m[1], {})[v] = found[1]
    return out


def smaller(line, addresses, number):
    """A copy within the frame as loads and stores of 8 bytes, so that it does not join buffers."""
    m = re.search(r"call void @llvm\.mem(?:cpy|move)\.p0\.p0\.i64\(ptr[^,]* (%\S+), ptr[^,]* (%\S+), i64 (\d+), i1 false\)", line)
    if not m or int(m[3]) % 8 or int(m[3]) > 0x800 or any(addresses.pointer(p)[0] != "%frame" for p in m.groups()[:2]):
        return [line]
    tag, loads, stores = f"s{next(SERIAL)}.{number}", [], []
    (_, _, to), (_, _, source) = addresses.pointer(m[1]), addresses.pointer(m[2])
    for k in range(0, int(m[3]), 8):
        loads += [f"  %{tag}.{k}.p = getelementptr i8, ptr %frame, i64 {source + k}", f"  %{tag}.{k} = load i64, ptr %{tag}.{k}.p, align 1"]
        stores += [f"  %{tag}.{k}.q = getelementptr i8, ptr %frame, i64 {to + k}", f"  store i64 %{tag}.{k}, ptr %{tag}.{k}.q, align 1"]
    return loads + stores
