"""How far an index goes, for the addresses in locals.py that are a constant and something that varies.

An array of structs can have one element at a constant address, and all of them at an address with an index: this tells
whether the one can be reached from the other. What is known of a value are the numbers that bound it: by a mask, by a comparison on
the way to where it is used, by how often a loop goes round, and by the bits that it has.
"""

import math
from typing import NamedTuple

from ..base.ir import Blocks, definitions as definitions_of, dominators, is_number, number

DEEPEST = 60  # values that one is followed through
OPPOSITE = {"ult": "uge", "ule": "ugt", "ugt": "ule", "uge": "ult", "slt": "sge", "sle": "sgt", "sgt": "sle", "sge": "slt", "eq": "ne", "ne": "eq"}
TURNED = {"ult": "ugt", "ule": "uge", "ugt": "ult", "uge": "ule", "slt": "sgt", "sle": "sge", "sgt": "slt", "sge": "sle", "eq": "eq", "ne": "ne"}


class Range(NamedTuple):
    """What a value can be, as a number with a sign. floor, close: whether the code says that it is not below `least`, or above `most`, and not only the bits that it has."""
    least: int
    most: int
    floor: bool
    close: bool


def every(bits):
    return Range(-(1 << bits - 1), (1 << bits - 1) - 1, False, False)


def signed(n, bits):
    return n - (1 << bits) if n >> bits - 1 else n


def like(step, n):
    """What Indexes.known() gives, in one form."""
    return step, n % step if step else n


def both(one, other):
    """The Range of what is in two."""
    least, floor = max((one.least, one.floor), (other.least, other.floor))
    most, open = min((one.most, not one.close), (other.most, not other.close))
    return Range(least, most, floor, not open)


def within(add, how, number, bits):
    """[(how a value compares, with what)], as numbers with a sign, where `value + add` compares so with a number: that is how LLVM and sets.py ask
    whether it is between two numbers, or not."""
    if how in ("uge", "ugt"):  # not one of the first few, but one of the others
        number, add, how = -(number + (how == "ugt")) % 2**bits, add - number - (how == "ugt"), "ult"
    size = number + (how == "ule")
    if how not in ("ult", "ule") or not 0 < size < 2**bits:
        return []
    first, last, whole = signed(-add % 2**bits, bits), signed((size - 1 - add) % 2**bits, bits), every(bits)
    if first > last:
        return []
    return [("sge", str(first))] * (first > whole.least) + [("sle", str(last))] * (last < whole.most)


class Indexes:
    """Both for programs in which what a loop counts does not overflow, nor what is computed from an index with one bound that is known."""

    def __init__(self, lines):
        self.blocks, self.definitions, self.ranges, self.steps = Blocks(lines), definitions_of(lines), {}, {}
        self.above, self.depth = None, 0

    def step(self, v):
        """What the numbers that a value can be are apart from each other, or a part of that: 0 for one that is always the same."""
        todo, new = [v], {}
        while todo:
            if not is_number(w := todo.pop()) and w not in self.steps and w not in new:
                new[w] = self.definitions[w]
                todo += [a for a in new[w].args if a.startswith("%") or is_number(a)]
        changed, order = True, [*new.items()][::-1]
        while changed:  # round loops, from what is known of the ways into them
            changed = False
            for w, e in order:
                if (found := self.multiples(e)) != self.steps.get(w):
                    self.steps[w], changed = found, True
        return self.known(v)[0]

    def known(self, v):
        """(a step, a number): the value is that number and any multiple of the step. None: nothing is known yet, of a loop."""
        return (0, int(v)) if is_number(v) else self.steps.get(v)

    def multiples(self, e):
        """known() of what an instruction gives, from those of its operands."""
        if e.op in ("phi", "select"):
            ways = [way for way in map(self.known, e.args[e.op == "select" :]) if way]
            return like(math.gcd(*(step for step, _ in ways), *(n - ways[0][1] for _, n in ways)), ways[0][1]) if ways else None
        if e.op in ("ashr", "lshr") and is_number(e.args[1]) and (of := self.known(e.args[0])):  # of `shl`, as a number of 32 bits gets its sign
            low, by = of[0] & -of[0], 1 << number(e.args[1])
            return (low // by, of[1] // by % (low // by)) if low and not low % by and not of[1] % by else (1, 0)
        if e.op not in ("add", "sub", "mul", "shl", "and", "or", "zext", "sext", "trunc"):
            return 1, 0
        ways = [self.known(v) for v in e.args]
        if None in ways:
            return None
        (step, n), (by, m) = ways if len(ways) == 2 else (*ways, (0, 0))
        if e.op == "or" and "disjoint" not in e.flags:  # what is 0 at the end of both
            ends = [low & -low for low in (math.gcd(step, n), math.gcd(by, m)) if low]
            return min(ends, default=0), 0
        if e.op == "and":
            return (m & -m, 0) if not by and m else (1, 0)
        if e.op == "shl":
            return like(step << m, n << m) if not by and 0 <= m < 64 else (math.gcd(step, n), 0)
        if e.op == "mul":
            return like(math.gcd(step * by, step * m, by * n), n * m)
        return like(math.gcd(step, by), n - m if e.op == "sub" else n + m)

    def of(self, v, block):
        """The Range of a value where a block uses it."""
        if is_number(v):
            return Range(int(v), int(v), True, True)
        if (v, block) not in self.ranges:
            e = self.definitions[v]
            if self.depth == DEEPEST:
                return every(e.bits or 64)
            self.depth += 1
            self.ranges[v, block] = found = every(e.bits or 64)  # of a phi, round a loop
            found = self.computed(e, self.blocks.homes[v]) if e.bits else found
            for how, w in self.compared(v, block):
                found = self.limited(found, how, self.of(w, block))
            self.ranges[v, block] = found = self.rounded(found, v)
            self.depth -= 1
        return self.ranges[v, block]

    def rounded(self, found, v):
        """A Range that begins and ends with numbers that the value can be, by its step."""
        self.step(v)
        step, n = self.known(v)
        least = found.least + (n - found.least) % step if step and found.floor else found.least
        most = found.most - (found.most - n) % step if step and found.close else found.most
        return found._replace(least=least, most=most) if least <= most else found

    def computed(self, e, block):
        n, whole = e.bits, every(e.bits)
        a, b = ([self.of(w, block) for w in e.args] if e.op in ("add", "sub", "mul", "shl", "and", "or", "lshr", "urem", "udiv") else (whole, whole))

        def fits(least, most, floor, close):
            if whole.least <= least <= most <= whole.most:
                return Range(least, most, floor, close)
            if floor and not close and whole.least <= least <= whole.most:
                return whole._replace(least=least, floor=True)
            return whole._replace(most=most, close=True) if close and not floor and whole.least <= most <= whole.most else whole

        if e.op in ("zext", "sext", "trunc"):
            of = self.of(e.args[0], block)
            if e.wide == 1:  # one bit is a condition, and both of its values are meant
                return Range(0, 1, True, True) if e.op == "zext" else Range(-1, 0, True, True)
            if e.op == "zext" and of.least < 0:
                return Range(0, (1 << e.wide) - 1, True, False)
            return of if whole.least <= of.least and of.most <= whole.most else whole
        if e.op == "add" or e.op == "or" and "disjoint" in e.flags:
            return fits(a.least + b.least, a.most + b.most, a.floor and b.floor, a.close and b.close)
        if e.op == "sub":
            return fits(a.least - b.most, a.most - b.least, a.floor and b.close, a.close and b.floor)
        if e.op == "mul" and b.least == b.most:
            return fits(a.least * b.least, a.most * b.least, a.floor, a.close) if b.least >= 0 else fits(a.most * b.least, a.least * b.least, a.close, a.floor)
        if e.op == "shl" and 0 <= b.least <= b.most < n and (a.least >= 0 or b.least == b.most):
            return fits(a.least << b.least, a.most << b.most, a.floor and b.floor, a.close and b.close)
        if e.op == "and" and max(a.least, b.least) >= 0:
            most, open = min((r.most, not r.close) for r in (a, b) if r.least >= 0)
            return Range(0, most, True, not open)
        if e.op == "or" and min(a.least, b.least) >= 0:
            return Range(max(a.least, b.least), (1 << max(a.most, b.most).bit_length()) - 1, True, a.close and b.close)
        if e.op == "or" and b.least == b.most < 0:  # of `and` and a number that is taken away
            return Range(b.least, -1, True, True)
        if e.op == "ashr" and is_number(e.args[1]) and (of := self.definitions[e.args[0]]).op == "shl" and of.args[1] == e.args[1]:  # the low bits, with their sign
            low, short = self.of(of.args[0], block), every(n - int(e.args[1]))
            return low if short.least <= low.least and low.most <= short.most else short
        if e.op == "lshr" and b.least == b.most and 0 < b.least < n:
            return Range(a.least >> b.least, a.most >> b.least, a.floor, a.close) if a.least >= 0 else Range(0, (1 << n - b.least) - 1, True, False)
        if e.op == "urem" and b.least > 0:
            return Range(0, b.most - 1, True, b.close)
        if e.op == "udiv" and a.least >= 0 and b.least > 0:
            return Range(a.least // b.most, a.most // b.least, a.floor, a.close)
        if e.op == "select":
            return self.either([self.of(w, block) for w in e.args[1:]])
        return self.counted(e) if e.op == "phi" else whole

    @staticmethod
    def either(ways):
        least, most = min(way.least for way in ways), max(way.most for way in ways)
        return Range(least, most, all(way.floor for way in ways if way.least == least), all(way.close for way in ways if way.most == most))

    def counted(self, e):
        """The Range of a phi, also of one that a loop adds a constant to."""
        starts, around, whole = [], [], every(e.bits)
        for w, block in e.ways:
            root, by, _ = self.counter(w)
            if root == e.name and by:
                around.append((w, by, block))
            elif w != e.name:
                starts.append(self.of(w, block))
        if not starts:
            return whole
        home, first = self.blocks.homes[e.name], self.either(starts)
        ways = [first]
        for w, by, block in around:  # what it is at most, or at least, after one more round
            last = whole
            for v, more in ((w, 0), (e.name, by), (None, 0)):
                for how, bound in self.compared(v, block, home) if v else self.counted_to(e.name, by, first, block, home):
                    limit = self.of(bound, block)
                    past = limit.least + more >= first.most + by if by > 0 else limit.most + more <= first.least + by
                    if how == "ne" and past and len({n for _, n, _ in around}) == 1 and self.comes_by(e.name, by, bound):
                        how, limit = ("sle", limit._replace(most=limit.most - by)) if by > 0 else ("sge", limit._replace(least=limit.least - by))
                    limit = self.limited(whole, how, limit)
                    last = both(last, limit._replace(least=limit.least + more, most=limit.most + more))
            ways.append(last._replace(least=first.least, floor=first.floor) if by > 0 else last._replace(most=first.most, close=first.close))
        found = self.either(ways)
        return found if whole.least <= found.least and found.most <= whole.most else whole

    def comes_by(self, v, by, bound):
        """Whether a value that a loop adds a number to is equal to another at some time, if it starts before that: no if it steps over it."""
        ways = [self.known(v), self.known(bound)]
        return None not in ways and all(not step % by for step, _ in ways) and not (ways[0][1] - ways[1][1]) % by

    @staticmethod
    def limited(found, how, by):
        """A Range, where the value compares so with another."""
        if how in ("ult", "ule") and by.least >= 0:
            found = both(found, found._replace(least=0, floor=True))
        if how in ("sgt", "sge"):
            return both(found, found._replace(least=by.least + (how == "sgt"), floor=by.floor))
        if how in ("slt", "sle") or how in ("ult", "ule") and by.least >= 0:
            return both(found, found._replace(most=by.most - (how in ("ult", "slt")), close=by.close))
        return both(found, by) if how == "eq" else found

    def compared(self, v, block, to=None):
        """[(how a value compares, with what)] wherever a block runs, or where it goes `to` another."""
        out, (root, by) = [], self.moved(v)
        for name, holds in self.conditions(block) + (self.says(block, to) if to else []):
            e = self.definitions[name]
            if e.op == "icmp" and v in e.args:
                how, other = (e.how, e.args[1]) if e.args[0] == v else (TURNED[e.how], e.args[0])
                out.append((how if holds else OPPOSITE[how], other if not is_number(other) else str(signed(number(other, e.wide), e.wide))))
            elif e.op == "icmp" and is_number(e.args[1]) and (moved := self.moved(e.args[0]))[0] == root:  # of `i + 1`, also where it is written as one of i
                out += within((moved[1] - by) % 2**e.wide, e.how if holds else OPPOSITE[e.how], number(e.args[1], e.wide), e.wide)
        return out

    def counter(self, v):
        """(another value, a number, bits): what a value is the sum of, as a loop counts, which may be in fewer bits."""
        e, by, bits = self.definitions.get(v), 0, None
        if e and e.op in ("zext", "sext"):
            v, bits = e.args[0], e.wide
            e = self.definitions.get(v)
        if e and e.op == "add" and is_number(e.args[1]):
            v, by, bits = e.args[0], signed(number(e.args[1], e.bits), e.bits), e.bits
            e = self.definitions.get(v)
        if e and e.op == "trunc":
            v, bits = e.args[0], e.bits
        return v, by, bits

    def counted_to(self, v, by, first, block, to):
        """compared() of `v + by`, which v is after one more round, by what is asked of the low bits of v or of a sum with these."""
        out = []
        for name, holds in self.conditions(block) + self.says(block, to):
            e = self.definitions[name]
            root, more, bits = self.counter(e.args[0]) if e.op == "icmp" and is_number(e.args[1]) else (None, 0, None)
            if root != v or bits != e.wide or first.least < 0 or first.most >> bits - 1:
                continue
            how, n = e.how if holds else OPPOSITE[e.how], number(e.args[1], bits)
            out += within((more - by) % 2**bits, how, n, bits) if how[0] == "u" else [(how, str(signed(n, bits) + by - more))]
        return out

    def moved(self, v):
        """(another value, a number): what a value is the sum of, or (itself, 0)."""
        e = self.definitions.get(v)
        return (e.args[0], int(e.args[1])) if e and e.op == "add" and is_number(e.args[1]) else (v, 0)

    def says(self, block, to):
        """[(a condition, whether it holds)] where a block goes to another."""
        e = self.blocks.branch(block)
        todo, out = [(e.args[0], e.blocks[0] == to)] if e else [], []
        while todo:
            v, holds = todo.pop()
            e = self.definitions[v]
            if (e.op, holds) in (("and", True), ("or", False)) or e.op == "select" and e.args[2 if holds else 1] == ("false" if holds else "true"):
                todo += [(w, holds) for w in ((e.args[0], e.args[1 if holds else 2]) if e.op == "select" else e.args)]
            elif e.op == "xor" and e.args[1] in ("true", "false"):  # with false as sets.conditions() has it
                todo.append((e.args[0], holds != (e.args[1] == "true")))
            else:
                out.append((v, holds))
        return out

    def conditions(self, block):
        """[(a condition, whether it holds)] of all that is on every way to a block."""
        if self.above is None:
            self.above = dominators(self.blocks.after, next(iter(self.blocks.lines)))[1]
        out = []
        while (up := self.above.get(block)) is not None and up != block:
            out += self.says(up, block) if self.blocks.before[block] == [up] else []
            block = up
        return out
