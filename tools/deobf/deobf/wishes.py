"""Inputs with which a function goes ways that random ones do not take, for check_read.py.

Hardly any random value is a number that a function compares with, or equal to what another one is, and
what is in the program's own globals is what the file has there, mostly 0. What read makes of the
function shows its comparisons, though, without the hashes that the protector put around them. This finds
what each compares: a wish is that a place (an argument, or what is in memory at an address that is
computed from arguments and memory) has some value, and grant() makes some of them come true.

It says nothing of comparisons that read lost, or presumes to fail.
"""

import re

from .linear import CAST, ICMP, OPERATION
from .locals import ARGUMENTS as ABOVE, DEFINITION, split_function
from .trace import number, pointer

LOAD = re.compile(r"load (?:volatile )?i(\d+), ptr (%[\w.$-]+|getelementptr \(.*?\))")
RAM = re.compile(r"getelementptr (?:inbounds |nuw |nusw )*\(?i8, ptr (@ram|@arguments|%[\w.$-]+), i64 (%[\w.$-]+|-?\d+)\)?")
SWITCH = re.compile(r"switch i(\d+) (%[\w.$-]+), label %\S+ \[(.*?)\]", re.S)
ARGUMENTS = ("%rcx", "%rdx", "%r8", "%r9")
DEEP = 12  # steps from a place to what its address is computed from
M64 = 2**64 - 1


class Wishes:
    def __init__(self, ir, name):
        lines = split_function(ir, name)[1]
        self.definitions = {m[1]: re.sub(r"range\([^)]*\) |\bnoundef |, !.*", "", m[2]) for line in lines if (m := DEFINITION.match(line))}
        self.wishes, self.results = [], set()  # [(place, another or a number)], and what results of calls are compared with
        for e in self.definitions.values():
            if (m := ICMP.match(e)) and int(m[2]) > 1:
                self.compared(m[3], m[4])
        for bits, v, cases in SWITCH.findall("\n".join(lines)):
            for n in re.findall(r"i\d+ (-?\d+),", cases):
                self.compared(v, n)

    def compared(self, a, b):
        places = [self.place(v) for v in (a, b)]
        for place, other, v in ((places[0], places[1], b), (places[1], places[0], a)):
            if place is None:
                continue
            value = int(v) if re.fullmatch(r"-?\d+", v) else other
            if place == "result":
                self.results |= {value} - {None, "result"}
            elif value is not None and value != "result":
                self.wishes.append((place, value))

    def place(self, v):
        """An argument, ("load", its pointer, bits), "result" of a call, or None: where a value comes from."""
        for _ in range(DEEP):
            e = self.definitions.get(v, "")
            if v in ARGUMENTS:
                return v
            if m := LOAD.match(e):
                return "load", m[2], int(m[1])
            if "call i64 (...) @" in e:
                return "result"
            if m := CAST.match(e):
                v = m[3]
            elif (m := OPERATION.match(e)) and m[1] == "and" and re.fullmatch(r"-?\d+", m[4]):
                v = m[3]
            else:
                return None
        return None

    def value(self, v, state, memory, deep=0):
        """What a value is at the start, or None: loads read what is there then."""
        if re.fullmatch(r"-?\d+", v):
            return int(v) & M64
        if v in ARGUMENTS:
            return state[v[1:]]
        e = self.definitions.get(v, "")
        if deep > DEEP:
            return None
        if m := LOAD.match(e):
            at = self.address(m[2], state, memory, deep + 1)
            return None if at is None else read(memory, at, int(m[1]) // 8 or 1)
        if m := CAST.match(e):
            x = self.value(m[3], state, memory, deep + 1)
            return None if x is None else x & (1 << min(int(m[2]), int(m[4]))) - 1
        if (m := OPERATION.match(e)) and m[1] in ("add", "sub", "shl", "mul", "and", "or"):
            a, b = (self.value(x, state, memory, deep + 1) for x in (m[3], m[4]))
            if a is None or b is None:
                return None
            return {"add": lambda: a + b, "sub": lambda: a - b, "shl": lambda: a << b % 64, "mul": lambda: a * b, "and": lambda: a & b, "or": lambda: a | b}[m[1]]() & M64
        if e.startswith("phi i64 "):  # at the start of a loop, what comes in from before it
            for x in re.findall(r"\[ (\S+), %", e):
                if (found := self.value(x, state, memory, deep + 3)) is not None:
                    return found
        return None

    def address(self, p, state, memory, deep=0):
        """Where a pointer leads to."""
        e = p if p.startswith("getelementptr") else self.definitions.get(p, "")
        if m := re.match(r"inttoptr i64 (\S+) to ptr", e):
            return self.value(m[1], state, memory, deep + 1)
        if deep > DEEP or not (m := RAM.match(e)):
            return None
        base, offset = 0 if m[1] == "@ram" else state["rsp"] + ABOVE if m[1] == "@arguments" else self.address(m[1], state, memory, deep + 1), self.value(m[2], state, memory, deep + 1)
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


def read(memory, at, size):
    return sum(memory.at_start(at + n & M64) << 8 * n for n in range(size))


