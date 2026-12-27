"""Inputs with which a function goes ways that random ones do not take, for check_read.py.

Hardly any random value is a number that a function compares with, or equal to what another one is, and
what is in the program's own globals is what the file has there, mostly 0. What read makes of the
function shows its comparisons, though, without the hashes that the protector put around them. This finds
what each compares: a wish is that a place (an argument, or what is in memory at an address that is
computed from arguments and memory) has some value, and grant() makes some of them come true.

It says nothing of comparisons that read lost, or presumes to fail. So some runs have one of the numbers there that the
function's own instructions have and the comparisons do not, or what has to be multiplied to be one:
`lea eax, [rcx + rcx*4]` and `cmp eax, 0x1234567`.
"""

import re

from ..base import ir as llvm
from ..base.ir import is_number, parse, split_function
from ..reading.locals import ARGUMENTS as ABOVE
from ..running.trace import number, pointer

ARGUMENTS = ("%rcx", "%rdx", "%r8", "%r9")
DEEP = 12  # steps from a place to what its address is computed from
M64 = 2**64 - 1
LOST = 0.3  # of the runs that wishes are granted for, how many have a number that no comparison has
FACTORS = 8  # by which the function multiplies: more are those of hashes
IMMEDIATE = re.compile(r"^(?!.*rsp).*, (-?(?:0x)?[0-9a-f]+)$")


class Wishes:
    def __init__(self, ir, name, insns=(), image=None):
        """insns: the function's own instructions, of an image."""
        lines = split_function(ir, name)[1]
        self.definitions = llvm.definitions(lines)
        self.wishes, self.results = [], set()  # [(place, another or a number)], and what results of calls are compared with
        for e in self.definitions.values():
            if e.op == "icmp" and e.wide > 1:
                self.compared(*e.args)
        for e in map(parse, lines):
            for n in e.args[1:] if e.op == "switch" else ():
                self.compared(e.args[0], n)
        shown = {int(v) & 2**32 - 1 for e in map(parse, lines) if e.op in ("icmp", "switch") for v in e.args if is_number(v)}
        self.lost = sorted(n for n in numbers(insns) if n & 2**32 - 1 not in shown and not (image and 0 <= n - image.base < len(image.data)))
        self.places = sorted({v for e in map(parse, lines) for v in e.uses if v in ARGUMENTS}) + sorted({("load", e.args[0], e.bits) for e in self.definitions.values() if e.op == "load" and e.bits})

    def compared(self, a, b):
        places = [self.place(v) for v in (a, b)]
        for place, other, v in ((places[0], places[1], b), (places[1], places[0], a)):
            if place is None:
                continue
            value = int(v) if is_number(v) else other
            if place == "result":
                self.results |= {value} - {None, "result"}
            elif value is not None and value != "result":
                self.wishes.append((place, value))

    def place(self, v):
        """An argument, ("load", its pointer, bits), "result" of a call, or None: where a value comes from."""
        for _ in range(DEEP):
            e = self.definitions[v]
            if v in ARGUMENTS:
                return v
            if e.op == "load" and e.bits:
                return "load", e.args[0], e.bits
            if "call i64 (...) @" in e.text:
                return "result"
            if e.op not in llvm.CASTS and (e.op != "and" or not is_number(e.args[1])):
                return None
            v = e.args[0]
        return None

    def value(self, v, state, memory, deep=0):
        """What a value is at the start, or None: loads read what is there then."""
        if is_number(v):
            return int(v) & M64
        if v in ARGUMENTS:
            return state[v[1:]]
        e = self.definitions[v]
        if deep > DEEP:
            return None
        if e.op == "load" and e.bits:
            at = self.address(e.args[0], state, memory, deep + 1)
            return None if at is None else read(memory, at, e.bits // 8 or 1)
        if e.op in llvm.CASTS:
            x = self.value(e.args[0], state, memory, deep + 1)
            return None if x is None else x & (1 << min(e.wide, e.bits)) - 1
        if e.op in ("add", "sub", "shl", "mul", "and", "or"):
            a, b = (self.value(x, state, memory, deep + 1) for x in e.args)
            if a is None or b is None:
                return None
            return {"add": lambda: a + b, "sub": lambda: a - b, "shl": lambda: a << b % 64, "mul": lambda: a * b, "and": lambda: a & b, "or": lambda: a | b}[e.op]() & M64
        if e.op == "phi" and e.bits == 64:  # at the start of a loop, what comes in from before it
            for x in e.args:
                if (found := self.value(x, state, memory, deep + 3)) is not None:
                    return found
        return None

    def address(self, p, state, memory, deep=0):
        """Where a pointer leads to."""
        if place := llvm.folded(p):
            return {"@ram": 0, "@arguments": state["rsp"] + ABOVE}.get(place[0], 0) + place[1] & M64
        e = self.definitions[p]
        if e.op == "inttoptr":
            return self.value(e.args[0], state, memory, deep + 1)
        if deep > DEEP or e.op != "getelementptr" or e.of != "i8":
            return None
        base, offset = self.address(e.args[0], state, memory, deep + 1), self.value(e.args[1], state, memory, deep + 1)
        return None if base is None or offset is None else base + offset & M64

    def grant(self, rng, state, memory):
        """Changes the registers and the memory at the start so that some of the wishes hold."""
        for place, value in self.wishes:
            if rng.random() < 0.4:
                continue
            if not isinstance(value, int):
                value = state[value[1:]] if value in ARGUMENTS else self.held(value, state, memory)
                value = pointer(rng) if value is not None and not value else value  # both 0 is what they are without this
            if value is None:
                continue
            wide = place in ARGUMENTS or place[2] == 64
            if rng.random() < (0.6 if not value and wide else 0.1):  # what is compared with 0 is mostly a pointer
                value = pointer(rng) if wide else number(rng)
            else:
                value += rng.choice((0, 0, 0, 0, 1, -1)) if value else 0
            self.put(place, value, state, memory)
        if self.lost and self.places and rng.random() < LOST:
            self.put(rng.choice(self.places), rng.choice(self.lost) + rng.choice((0, 0, 0, 1, -1)), state, memory)

    def put(self, place, value, state, memory):
        if place in ARGUMENTS:
            state[place[1:]] = value & M64
        elif (at := self.address(place[1], state, memory)) is not None and memory.may_change(at):
            memory.fixed.update({at + n & M64: value >> 8 * n & 0xFF for n in range(max(place[2] // 8, 1))})

    def likely(self, state, memory):
        """The numbers that results of calls are compared with, as they are after grant()."""
        found = {v if isinstance(v, int) else state[v[1:]] if v in ARGUMENTS else self.held(v, state, memory) for v in self.results}
        return {v & M64 for v in found if v is not None}

    def held(self, place, state, memory):
        at = self.address(place[1], state, memory)
        return None if at is None else read(memory, at, max(place[2] // 8, 1))


def numbers(insns):
    """The numbers that instructions compute with, and what gives them if it is multiplied as others do."""
    found, factors = set(), set()
    for insn in insns:
        if insn.mnemonic in ("cmp", "sub", "xor", "add", "mov", "movabs", "imul") and (m := IMMEDIATE.match(insn.ops)):
            (factors if insn.mnemonic == "imul" else found).add(int(m[1], 0) & M64)
        elif insn.mnemonic == "lea" and (m := re.search(r"\[(\w+) \+ \1\*([248])", insn.ops)):
            factors.add(int(m[2]) + 1)
    odd = [f for f in factors if f % 2] if len(factors) <= FACTORS else []
    return {n & M64 for n in found} - {0} | {n * pow(f, -1, 2**bits) % 2**bits for n in found for f in odd for bits in (32, 64)}


def read(memory, at, size):
    return sum(memory.at_start(at + n & M64) << 8 * n for n in range(size))


