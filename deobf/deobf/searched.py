"""Finds what a test of a hash asks for by trying values, in a function lifted for reading (read.py).

`points` does this before the lift, for what is seen from one block. What a test is really of often shows
only once LLVM has put the blocks together: the hash of a value that some block before computed, or
one that several blocks hand on, each its own. Search takes a comparison of a hash that hashed.py
cannot solve, splits it into conjuncts as predicates.py does, and runs each on the values that
points.py would: with one input every number of 32 bits, zero- and sign-extended. Then

- a conjunct that no value satisfies: the test fails. Its point is no number that code compares with,
- a few values: the test is a comparison with those,
- else nothing is known, and the test stays.

This is a guess, as `points` is one. What was searched is kept in .build/searched, by its C.
"""

import hashlib
import itertools
import json
import os
import random
import re
import tempfile
from pathlib import Path

from . import hashed, plugin, points, predicates, sets
from .linear import CAST, ICMP, INTRINSIC, OPERATION, SELECT

# As points --bits and --multi-bits. With several inputs, 2^26 gave the same for all 212 conjuncts compared, of 23
# functions. Most have no solution, and are searched to the end: 1,100 of one function took five hours of processor time.
BITS, SEVERAL = 32, 22
AT_ONCE = 100  # conjuncts, after which what was found is kept
MOST = points.MAX_HITS - 1  # values that are written out: the search stops at one more, so that there may be others
TRIES = 16  # values for what a conjunct changes with
LEAST_WIDTH = 48  # of what is compared: shorter ones are satisfied by chance
CACHE = plugin.ROOT / ".build" / "searched"


class Expression:
    """The Expr of a value of the function. `levels` has, for each of some blocks on the way back from
    it, what comes into the phis of the block from one that goes there. A name is a value of its
    level: that it had when the way was as many of those blocks back, as in a loop it may have others."""

    def __init__(self, definitions, levels=()):
        self.definitions, self.levels = definitions, levels
        self.expr, self.made, self.names = predicates.Expr(), {}, {}

    def key(self, v, level=0):
        """(value, level)"""
        while level < len(self.levels) and v in self.levels[level]:
            v, level = self.levels[level][v], level + 1
        return v, level

    def node(self, v, width, level=0):
        """The node of a value of that many bits: an i1 is one of 1 bit."""
        key = self.key(v, level)
        if not key[0].startswith("%"):
            v = key[0]
            if v in ("true", "false") or re.fullmatch(r"-?\d+", v):
                return self.expr.const({"true": 1, "false": 0}.get(v) if v in ("true", "false") else int(v), width)
            return self.expr.const(0, width)  # undef, poison
        stack = [(key, width)]  # operands first, without recursion: chains are as long as a function
        while stack and key not in self.made:
            (w, at), n = stack[-1]
            if (w, at) in self.made:
                stack.pop()
                continue
            todo = [(k, bits) for o, bits in self.operands(w) if (k := self.key(o, at))[0].startswith("%") and k not in self.made]
            if todo:
                stack += todo
            else:
                self.made[w, at] = self.build(w, n, at)
                stack.pop()
        return self.made[key]

    def parts(self, v):
        return re.sub(r"range\([^)]*\) ", "", self.definitions.get(v, ""))

    def operands(self, v):
        """[(operand, bits)] of a value that build() goes into, or [] for an input."""
        e = self.parts(v)
        if m := OPERATION.match(e):
            return [(m[3], int(m[2])), (m[4], int(m[2]))]
        if m := CAST.match(e):
            return [(m[3], int(m[2]))]
        if m := ICMP.match(e):
            return [(m[3], int(m[2])), (m[4], int(m[2]))]
        if m := SELECT.match(e):
            return [(m[1], 1), (m[3], int(m[2])), (m[4], int(m[2]))]
        if (m := INTRINSIC.match(e)) and (not m[2].startswith("fsh") or self.rotates(m)):
            return [(p.split()[-1], int(m[1])) for p in m[3].split(", ")]
        return []

    def rotates(self, m):
        a, b, by = (p.split()[-1] for p in m[3].split(", "))
        return a == b or by.isdigit()

    def build(self, v, width, level):
        expr, e = self.expr, self.parts(v)
        nodes = [self.node(o, n, level) for o, n in self.operands(v)]
        bit = lambda condition: expr.make("ite", 1, condition, expr.const(1, 1), expr.const(0, 1))
        if not nodes:
            out = expr.make("var", width, (v, level))
            self.names[out] = v, level
            return out
        if m := OPERATION.match(e):
            return expr.make(m[1], int(m[2]), *nodes)
        if m := CAST.match(e):
            n, to = int(m[2]), int(m[4])
            return expr.make("extract", to, to - 1, 0, nodes[0]) if m[1] == "trunc" else expr.make("zx" if m[1] == "zext" else "sx", to, to - n, nodes[0])
        if m := ICMP.match(e):
            return bit(expr.make(m[1], 0, *nodes))
        if m := SELECT.match(e):
            return expr.make("ite", int(m[2]), expr.make("eq", 0, nodes[0], expr.const(1, 1)), *nodes[1:])
        m = INTRINSIC.match(e)
        n, (a, b, *by) = int(m[1]), nodes
        less = {"umin": "ult", "umax": "ugt", "smin": "slt", "smax": "sgt"}.get(m[2])
        if less:
            return expr.make("ite", n, expr.make(less, 0, a, b), a, b)
        if m[2] == "usub.sat":
            return expr.make("ite", n, expr.make("ult", 0, a, b), expr.const(0, n), expr.make("sub", n, a, b))
        if m[2] == "uadd.sat":
            total = expr.make("add", n, a, b)
            return expr.make("ite", n, expr.make("ult", 0, total, a), expr.const(-1, n), total)
        if a == b:
            return expr.make("rol" if m[2] == "fshl" else "ror", n, a, by[0])
        left = expr.value(by[0]) % n if m[2] == "fshl" else n - expr.value(by[0]) % n
        if left in (0, n):
            return a if m[2] == "fshl" else b
        return expr.make("or", n, expr.make("shl", n, a, expr.const(left, n)), expr.make("lshr", n, b, expr.const(n - left, n)))


class Question:
    """Whether a == b, for all conjuncts: answer is as hashed.Tests.solve() gives it, or None."""

    def __init__(self, tests, a, b, width, levels=()):
        self.expression = Expression(tests.definitions, levels)
        expr = self.expression.expr
        self.answer, self.open, self.found, self.never = None, [], [], None
        equal = expr.make("eq", 0, self.expression.node(a, width), self.expression.node(b, width))
        parts = predicates.conjuncts(expr, equal)
        if expr.is_const(equal):
            self.never = None if expr.value(equal) else "a constant"
        elif not hashed.splits(expr, equal):  # what it is of is known, but not in parts, or not in all
            self.found.append(None)
        self.leaves = set()  # (value, level)
        for node, value in parts:
            if expr.is_const(node):
                if expr.value(node) != value:
                    self.never = "a constant"
                continue
            inputs = sorted(expr.inputs(node), key=lambda i: (expr.width(i), self.expression.names[i]))
            self.leaves |= {self.expression.names[i] for i in inputs}
            self.open.append((node, value, inputs))
        # Of few inputs first: fewer values are left out, and it may decide the test.
        self.open.sort(key=lambda c: (len(c[2]), len(expr.symbolic_nodes(c[0]))))

    def hashes(self, node):
        """How many multiplications by large constants a conjunct has."""
        expr = self.expression.expr
        return sum(expr.nodes[n][0] == "mul" and any(expr.is_const(a) and 2**32 <= expr.value(a) for a in expr.nodes[n][2]) for n in expr.symbolic_nodes(node))

    def hash_of(self, leaves):
        """Whether a conjunct with a hash changes with some leaves, for values tried."""
        expr = self.expression.expr
        for node, _, inputs in self.open:
            some = [i for i in inputs if self.expression.names[i] in leaves]
            if some and self.hashes(node):
                rng = random.Random(1)
                for _ in range(TRIES):
                    given = {i: rng.getrandbits(expr.width(i)) for i in inputs}
                    if expr.evaluate(node, given) != expr.evaluate(node, given | {i: rng.getrandbits(expr.width(i)) for i in some}):
                        return True
        return False

    def of_upper_bits(self, node):
        """A conjunct by the parts that it reads of its inputs, if one is not the lowest: numbers in those
        are far from 0 as ones of the whole input. Else None."""
        expr = self.expression.expr
        part = predicates.by_parts(expr, node)
        return part if any(expr.nodes[i][2][0][1] for i in expr.inputs(part) - expr.inputs(node)) else None

    def ask(self):
        """The next conjunct as points.search() takes it, or None if there is none that it can."""
        expr = self.expression.expr
        while self.never is None and self.open:
            node, value, inputs = self.open[0]
            if (part := self.of_upper_bits(node)) is not None:
                node, inputs = part, sorted(expr.inputs(part), key=lambda i: (expr.width(i), i))
            widths = [expr.width(i) for i in inputs]
            domain = points.domains(widths, BITS if len(widths) == 1 else SEVERAL) if len(inputs) <= points.MAX_INPUTS else None
            if domain and expr.width(node) >= (LEAST_WIDTH if self.hashes(node) else 1):
                try:
                    c = predicates.to_c(expr, node, "F", inputs)
                except predicates.Unsolved:
                    c = None
                if c:
                    self.asked = node, value, inputs
                    rng = random.Random(1)
                    tries = [[rng.getrandbits(w) for w in widths] for _ in range(points.SAMPLES)] + [[v & predicates.mask(w) for w in widths] for v in (0, 1, -1)]
                    return {"c": c, "target": value, "widths": widths, "result_width": expr.width(node), "domain": domain,
                            "samples": [(xs, expr.evaluate(node, dict(zip(inputs, xs)))) for xs in tries]}
            self.found.append(None)
            self.open.pop(0)
        return None

    def fits(self, node, value, inputs):
        """Whether one of several inputs can always make up for the others, as in `state + (hash of x == c ? 5 : 0) == n`:
        that no value was found says nothing then. Not what a register is left with, which is no number that is asked for."""
        expr, rng = self.expression.expr, random.Random(1)
        tries = [{i: rng.getrandbits(expr.width(i)) for i in inputs} for _ in range(points.RELATED)]
        name = lambda i: self.expression.names[i][0] if i in self.expression.names else ""
        some = [i for i in inputs if not any(o in self.expression.definitions.get(name(i), "") for o in hashed.OPAQUE)]
        return len(inputs) > 1 and any(all(points.solution(expr, node, value, i, given) is not None for given in tries) for i in some)

    def told(self, hits):
        node, value, inputs = self.open.pop(0)
        if hits and self.of_upper_bits(node) is not None:
            self.found.append(None)  # the bits below are not compared: it is no one number
        elif not hits and (points.relates(self.expression.expr, *self.asked) or self.fits(*self.asked)):
            self.found.append(None)
        elif not hits:
            self.never = " and ".join(self.expression.names[i][0] for i in inputs)
        elif len(hits) <= MOST and len(inputs) == 1 and (self.hashes(node) or self.expression.expr.width(node) >= LEAST_WIDTH):
            i, some = inputs[0], [x[0] for x in hits]
            width = self.expression.expr.width(i)
            # One can stand for many that the search did not get to: a hash of (u32)x is that of 2**32 of them.
            others = sets.related(some, width, random.Random(2)) - set(some)
            alone = not any(self.expression.expr.evaluate(node, {i: x}) == value for x in others)
            self.found.append([(self.expression.names[i][0], width, x) for x in some] if alone else None)
        else:
            self.found.append(None)

    def result(self):
        """[[(value, width, number), ...], ...] as solve() gives it, or None."""
        if self.never is not None:
            return [[]]
        return None if None in self.found or self.open else self.found


def answer(questions):
    """Asks until every question has all that it can get."""
    asking = list(questions)
    while asking:
        asked = [(q, c) for q in asking if (c := q.ask())]
        found = search([c for _, c in asked])
        for (q, _), hits in zip(asked, found):
            q.told(hits)
        asking = [q for q, _ in asked if q.open and q.never is None]


def search(conjuncts):
    """points.search() for those that were not searched before."""
    key = lambda c: hashlib.sha256(json.dumps([points.SEARCH, points.MAX_HITS, c["c"], str(c["target"]), c["widths"], [[str(f), n] for f, n in c["domain"]]]).encode()).hexdigest()
    keys, out, todo = [key(c) for c in conjuncts], {}, {}
    for k, c in zip(keys, conjuncts):
        place = CACHE / k[:2] / k
        if place.exists():
            out[k] = [tuple(int(x) for x in xs) for xs in json.loads(place.read_text())]
        else:
            todo[k] = c
    for some in itertools.batched(todo.items(), AT_ONCE):
        with tempfile.TemporaryDirectory() as directory:
            for (k, _), hits in zip(some, points.search([c for _, c in some], max(1, len(os.sched_getaffinity(0)) - 2), Path(directory))):
                out[k], place = hits, CACHE / k[:2] / k
                place.parent.mkdir(parents=True, exist_ok=True)
                part = place.with_suffix(f".{os.getpid()}")
                part.write_text(json.dumps([[str(x) for x in xs] for xs in hits]))
                part.replace(place)
    return [out[k] for k in keys]
