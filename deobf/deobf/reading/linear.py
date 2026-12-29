"""Finds the sums that mixed boolean-arithmetic hides, in a function lifted for reading (read.py).

The protector writes a + b + 58 as a hundred operations of &, |, ^, ~ and * by constants. simplify()
evaluates such an expression with chosen values of what it is computed from, takes it to be
constant + factor * input + ..., and where that gives the same as the expression for TRIALS random
values of the inputs, puts it in its place. That is a test and no proof: `add al, 5` is a sum of all 64 bits
but where al overflows. So a solver is asked for values that differ (refuted.py). Where it does not find out, the
output says that the sum was only tried, and what was tried counts: random values hardly
ever make `x == 5` true, so a comparison in it that was the same for all of them has to be able to be
either, with the sum still right: with inputs that make it so, if any are found, else for both
values that it may have.

comparisons() finds in the same way what the sign of an expression tells: the flags after `cmp a, b`
are arithmetic in the lift, such as the highest bit of ((a - b ^ a) & (a ^ b)) ^ a - b for a < b.
"""

import collections
import contextlib
import functools
import itertools
import math
import random
import re

from ..base import ir as llvm
from ..base.ir import NOTHING, SERIAL, is_number, number, parse, placed, renamed, split_function, used
from ..machine.semantics import GENERAL
from . import refuted
from .locals import Addresses

TRIALS = 200
FLIPPED = 64  # values tried with each outcome of a comparison, at least: what a rare one changes may be one bit, in few of them
SPARE = 12  # equations more than there are factors, which show that there is no solution
OFTEN = 8  # times that a value is asked for, from which on it is worth to make a function of it
SOLVED = 8  # values for each comparison that is made to hold
LEAST = 4  # operations that an expression has to have for this to look at it
LEAST_NARROW = 6  # and one of less than 64 bits
MOST_OUTCOMES = 4  # of a value that decides where a jump goes
MOST_WAYS = 4096  # that its inputs can be, if all are tried
MOST_MERGED = 2  # blocks with phis of one that are looked at by way
LEAST_LIMITED = 3
LEAST_ALIKE = 4  # and one that may be another value of it again
LEAST_ADDRESS = 3  # and an address: one that is not understood keeps all that is on the stack
MOST_INPUTS = 10
MOST_EDGE_NUMBERS = 24  # numbers in an expression that sums are tried next to
STACK = f"@at_entry.i64(i64 {(*GENERAL, 'rsp').index('rsp')})"
WRITTEN = {"eq": "==", "ne": "!=", "ult": "u<", "ule": "u<=", "ugt": "u>", "uge": "u>=", "slt": "<", "sle": "<=", "sgt": ">", "sge": ">=", "set": "a bit that is set:", "clear": "a bit that is clear:"}
COMPARE = {
    "eq": lambda a, b, n: a == b, "ne": lambda a, b, n: a != b, "ult": lambda a, b, n: a < b, "ule": lambda a, b, n: a <= b, "ugt": lambda a, b, n: a > b,
    "uge": lambda a, b, n: a >= b, "slt": lambda a, b, n: to_signed(a, n) < to_signed(b, n), "sle": lambda a, b, n: to_signed(a, n) <= to_signed(b, n),
    "sgt": lambda a, b, n: to_signed(a, n) > to_signed(b, n), "sge": lambda a, b, n: to_signed(a, n) >= to_signed(b, n),
}


def to_signed(v, n):
    return v - 2**n if v >> (n - 1) else v


def note(sampled, what, block, case):
    """Keeps what a step decided for the values that it tried, without a proof. sampled: {what it is of: {block: {case}}}, or None."""
    if sampled is not None:
        sampled.setdefault(what, {}).setdefault(block, set()).add(case)


def bounded(lines):
    """{value: [(the most that it is, {blocks})]} of what a branch compares with a number, in the blocks
    that are only reached if it is not above that."""
    blocks, out = llvm.Blocks(lines), collections.defaultdict(list)
    compared = {e.name: e for line in lines if (e := parse(line)).op == "icmp" and e.how in ("ugt", "ult") and e.args[0].startswith("%") and e.args[1].isdigit()}

    def reached(without=None):
        seen, stack = set(), ["entry"]
        while stack:
            if (b := stack.pop()) not in seen and b != without:
                seen.add(b)
                stack += blocks.after.get(b, ())
        return seen

    for end in blocks.ends.values():
        if end.args and (e := compared.get(end.args[0])) and end.op == "br":
            below = e.how == "ult"
            to, most = end.blocks[not below], int(e.args[1]) - below
            if most >= 0 and end.blocks[0] != end.blocks[1] and len(blocks.before[to]) == 1:
                out[e.args[0]].append((most, reached() - reached(to)))
    return dict(out)


def solvable(rows, n):
    """Whether there are factors with which each row, but for its last number, adds up to that, in n bits."""
    ones, rows = 2**n - 1, [[v & 2**n - 1 for v in row] for row in rows]
    while rows:
        # What has the fewest factors of two divides all others.
        least, at, column = min(((v & -v or 2**n), k, c) for k, row in enumerate(rows) for c, v in enumerate(row[:-1]))
        pivot = rows.pop(at)
        if least > ones:  # nothing is left on the left
            return not pivot[-1] and not any(row[-1] for row in rows)
        if pivot[-1] % least:
            return False
        inverse = pow(pivot[column] // least, -1, 2**n)
        pivot = [v * inverse & ones for v in pivot]
        rows = [[a - row[column] // least * b & ones for a, b in zip(row, pivot)] if row[column] else row for row in rows]
    return True


@functools.lru_cache(20000)  # steps ask for the same of an expression again and again
def function(text):
    """The function that Python code defines."""
    names = {"rotated": llvm.rotated}
    exec(text, names)
    return names["function"]


class Definitions(llvm.Definitions):
    """Definitions which tell what remembers something of these when one changes."""

    def __init__(self, items, changed):
        super().__init__(items)
        self.changed = changed

    def __setitem__(self, v, e):
        super().__setitem__(v, e)
        self.changed(v)

    def __delitem__(self, v):
        super().__delitem__(v)
        self.changed(v)


class Expressions:
    """What the values of a function are computed from.

    Steps ask for the same of a value many times, so order(), width(), choices() and values() remember it. What
    they say depends on the definitions, and order() on what is assumed too: assume() and set_free() change that.
    """

    def __init__(self, lines, evaluated=None):
        """evaluated: whether to go into a comparison, given its name."""
        self.orders, self.widths, self.few, self.drawn, self.needs, self.uses, self.fixed, self.others = {}, {}, {}, {}, {}, {}, set(), {}
        self.definitions = Definitions(llvm.definitions(lines), self.forget)
        self.evaluated = evaluated or (lambda v: v not in self.free)
        self.free = set()  # comparisons that count as inputs, which are 0 or 1
        self.turning = {}  # {phi of a loop: (where it starts, what each turn adds)}, computed from that and how many turns
        self.bounds, self.at = {}, None  # as bounded() gives them, and the block that values are looked at in
        self.homes = {}  # {phi, or another value: its block}
        self.taken = {}  # {phi: the way that it is taken to come from}
        self.taken_width = None  # of those that are no phis
        self.tried = set()  # conditions and sums that were written shorter as that is the same for all values tried, without a proof
        self.parsed = {}
        self.last = None, None, None  # (the orders when it was asked for, the value, what every() gave)
        self.codes = {}  # {value: (what it is parsed as, its text() for that)}

    def forget(self, v):
        self.parsed.pop(v, None)
        for remembered in (self.orders, self.widths, self.few, self.drawn, self.needs, self.uses, self.fixed, self.others):
            remembered.clear()

    @contextlib.contextmanager
    def assume(self, taken=None, width=None, turning=None):
        """What `taken` (of so many bits, if they are no phis) and `turning` are meanwhile, in place of what they were."""
        was = self.taken, self.taken_width, self.turning, self.orders, self.uses, self.fixed, self.others, self.needs
        of = {*self.taken, *self.turning, *(taken or ()), *(turning or ())}  # what is parsed as something else
        kept = {v: self.parsed.pop(v) for v in of if v in self.parsed}
        self.taken, self.taken_width, self.turning, self.orders, self.uses, self.fixed, self.others = taken or {}, width, turning or {}, {}, {}, set(), {}
        self.needs = {v: need for v, need in self.needs.items() if v not in of}
        try:
            yield
        finally:
            for v in of:
                self.parsed.pop(v, None)
            self.parsed.update(kept)
            self.taken, self.taken_width, self.turning, self.orders, self.uses, self.fixed, self.others, self.needs = was

    def parse(self, v):
        """The Instruction that gives a value from others, or None for an input."""
        if v not in self.parsed:
            e = self.definitions[v]
            if v in self.turning:
                start, by = self.turning[v]
                e = llvm.formula(f"{{0}} + {by} * ({{1}} & 0xFFFF)", 64, (start, f"%turns.{v[1:]}"))
            elif v in self.taken:
                e = llvm.formula("{0}", self.taken_width or self.width(v), (self.taken[v],))
            self.parsed[v] = e if e.op == "formula" or e.known and (e.op != "icmp" or self.evaluated(v)) else None
        return self.parsed[v]

    def order(self, root, inputs=()):
        """What a value is computed from, operands first: (operations, inputs)."""
        key = root, frozenset(inputs)
        if key not in self.orders:
            self.orders[key] = self.ordered(*key)
        return self.orders[key]

    def ordered(self, root, inputs):
        operations, found, seen, stack = [], [], set(), [root] if root.startswith("%") else []
        while stack:
            v = stack.pop()
            if v is None:  # all that the one before it needs is there
                operations.append(stack.pop())
            elif v not in seen:
                seen.add(v)
                if v not in self.needs:
                    parsed = self.parse(v)
                    self.needs[v] = parsed and [o for o in parsed.args if o.startswith("%")]
                if self.needs[v] is None or v in inputs and v != root:
                    found.append(v)
                else:
                    stack += [v, None, *self.needs[v]]
        return tuple(operations), tuple(found)

    def shape(self, root):
        """(what a value is computed from, whatever the names are, the values in the order of that)"""
        operations, inputs = self.order(root)
        names = {v: f"%{number}" for number, v in enumerate((*inputs, *operations))}
        text = [f"{self.width(v)} {self.most(v)} {self.choices(v)} {STACK in self.definitions[v].text}" for v in inputs]
        text += [renamed(f"{self.parse(v).bits} {self.parse(v).text}", names) for v in operations]
        return "\n".join(text), list(names)

    def width(self, v):
        """The bits that an input may have set."""
        if v not in self.widths:
            self.widths[v] = self.width_by(v)
        return self.widths[v]

    def width_by(self, v):
        e = self.definitions[v]
        if e.op in llvm.CASTS and e.known:
            return min(e.bits, e.wide)
        if e.op == "phi" and e.bits:
            return max(self.width_of_way(w, e.bits) for w in e.args)
        return e.bits or 64

    def width_of_way(self, w, n):
        """The bits that what comes into a phi of n bits may have set."""
        e, most = self.definitions[w], w
        if e.op in ("and", "umin"):
            most = e.args[1]
        return max(int(most).bit_length(), 1) if most.isdigit() else e.wide if e.op == "zext" else n

    def choices(self, v):
        """The values of an input that is one of a few constants, also by way of other inputs."""
        if v not in self.few:
            self.few[v] = self.choices_by(v)
        return self.few[v]

    def choices_by(self, v, seen=()):
        e, out = self.definitions[v], []
        if e.op != "phi" and not (seen and e.op == "select" and e.bits):
            return None
        for part in e.args[e.op == "select":]:
            found = [int(part)] if is_number(part) else [] if part == v or part in seen else self.choices_by(part, (*seen, v))
            if found is None:
                return None
            out += found
        return out or None

    def width_of(self, v):
        """The bits of a value's type."""
        return (self.parse(v) or self.definitions[v]).bits or 64

    def as_wide(self, v, prefix, out, to=64):
        """An input as 64 bits, or as many."""
        if (n := self.width_of(v)) == to:
            return v
        out.append(f"  {prefix}.w = {'zext' if n < to else 'trunc'} i{n} {v} to i{to}")
        return f"{prefix}.w"

    def value(self, operations, root, given):
        of = self.often(operations, root)
        return of[1](*[given[v] for v in of[0]]) if of else self.values_by(operations, given)[root]

    def often(self, operations, wanted):
        """(inputs, compiled() for these) of what was asked for OFTEN times, else None."""
        key = tuple(operations), wanted
        use = self.uses.get(key, 0)
        if use == OFTEN:
            known = set(key[0])
            inputs = tuple(dict.fromkeys(o for v in key[0] for o in self.parse(v).args if o.startswith("%") and o not in known))
            use = inputs, self.compiled(key[0], key[0] if wanted is None else wanted, inputs)
        self.uses[key] = use + 1 if isinstance(use, int) else use
        return None if isinstance(use, int) else use

    def compiled(self, operations, root, inputs, each=False):
        """value() as a function of the values of inputs, in that order: worth it for many of them.
        With a tuple of roots, some of which may be numbers, it gives their values as one; with each, it takes a list of values for the first
        input, and gives one of results."""
        names, lines = {v: f"x{k}" for k, v in enumerate(inputs)}, []
        for k, v in enumerate(operations):
            text, of = self.text(v)
            names[v] = f"v{k}"
            lines.append(f"    v{k} = {text.format(*[names.get(o, o) for o in of])}")
        result = names[root] if isinstance(root, str) else f"({''.join(f'{names.get(v) or number(v)}, ' for v in root)})"
        given = [f"x{k}" for k in range(len(inputs))]
        if each:
            lines = ["    out = []", "    for x0 in every:", *(f"    {line}" for line in lines), f"        out.append({result})"]
            given[0], result = "every", "out"
        text = "\n".join([f"def function({', '.join(given)}):", *lines, f"    return {result}"])
        return function(text)

    def text(self, v):
        """(Python code of an operation, with a place for each operand; the operands: values, and numbers as they are written)"""
        e = self.parse(v)
        if v not in self.codes or self.codes[v][0] is not e:
            of = [o if o.startswith("%") else str(number(o, n)) for o, n in zip(e.args, e.sizes)]
            self.codes[v] = e, llvm.python(e, [f"{{{k}}}" for k in range(len(of))]), of
        return self.codes[v][1:]

    def values_of(self, operations, given):
        of = self.often(operations, None)
        return {**given, **dict(zip(operations, of[1](*[given[v] for v in of[0]])))} if of else self.values_by(operations, given)

    def values_by(self, operations, given):
        values = dict(given)
        for v in operations:
            e = self.parse(v)
            values[v] = llvm.function(e)(*[values[o] if o.startswith("%") else number(o, n) for o, n in zip(e.args, e.sizes)])
        return values

    def most(self, v):
        """The most that an input is in the block that values are looked at in, or None."""
        return min((most for most, blocks in self.bounds.get(v, ()) if self.at in blocks), default=None)

    def values(self, inputs, rng):
        """Random values that the inputs may have."""
        key = tuple(inputs), self.at
        if key not in self.drawn:
            self.drawn[key] = [(v, *self.drawn_from(v)) for v in key[0]]
        return {v: draw(rng, of) for v, draw, of in self.drawn[key]}

    def drawn_from(self, v):
        """(how to draw a value of an input, what from)"""
        if STACK in self.definitions[v].text:  # an address of a stack: aligned, and large
            return (lambda rng, _: 0xFFFFF80000000008 + (rng.getrandbits(40) << 4)), None
        n, few, most = self.width(v), self.choices(v), self.most(v)
        draw, of = lambda rng, few: rng.choice(few), few and [k % 2**n for k in few]
        if not few:
            draw, of = lambda rng, widths: rng.getrandbits(rng.choice(widths)), (n, n, min(n, 16), min(n, 8), min(n, 4))
        return (draw, of) if most is None else (lambda rng, of: draw(rng, of) % (most + 1), of)

    def always(self, root):
        """The value of a condition, if all values tried of what it is computed from give the same."""
        return next(iter(out)) if len(out := self.outcomes(root)) == 1 else None

    def outcomes(self, root, solved=(), itself=False):
        """What a condition is for some values of what it is computed from. solved: inputs that are also
        given the values for which comparisons on the way hold, as random ones never are the end of a table;
        itself: also those for which root holds, if it is one."""
        operations, found = self.order(root)
        rng, out, whole = random.Random(1), set(), self.compiled(operations, root, found)
        for _ in range(TRIALS):
            given = self.values(found, rng)
            out.add(whole(*(given[v] for v in found)))
            if len(out) > 1:
                return out
        equal = [v for v in operations if (itself or v != root) and self.definitions[v].how in ("eq", "ne")] if solved else []
        at = lambda o, values: values[o] if o.startswith("%") else number(o)
        tests = []  # (its operands, bits, inputs, those to change, a function of its inputs, what that gives where both are equal)
        for v in equal:
            own, inputs = self.order(v)
            if change := [x for x in inputs if x in solved]:
                e = self.definitions[v]
                tests.append((*e.args, e.wide, inputs, change, self.compiled(own, v, inputs), e.how == "eq"))
        for _ in range(SOLVED if tests else 0):
            given = self.values(found, rng)
            values = self.values_of(operations, given)
            for a, b, n, inputs, change, test, same in tests:
                by = (at(a, values) - at(b, values)) % 2**n
                for x in change:
                    for way in (by, -by):
                        tried = given | {x: (given[x] + way) % 2 ** self.width(x)}
                        if test(*(tried[i] for i in inputs)) == same:
                            out.add(whole(*(tried[v] for v in found)))
                            if len(out) > 1:
                                return out
        return out

    def every(self, root, derived):
        """What gives the values of a value, of comparisons on the way and of `derived` ones, by those of its
        inputs. sum() asks for the same with many choices of the latter, so it is made for all that small() has."""
        if self.last[0] is not self.orders or self.last[1] != root or not set(derived) <= self.last[2].names.keys():
            operations, inputs = self.order(root)
            wanted = dict.fromkeys((root, *(v for v in operations if self.definitions[v].op == "icmp"), *derived, *(self.small(root) if derived else ())))
            more = itertools.chain(operations, *(self.order(v)[0] for v in derived))
            value = self.compiled(list(dict.fromkeys(more)), tuple(wanted), inputs)
            known = functools.lru_cache(None)(lambda row: value(*row))
            known.names = {v: k for k, v in enumerate(wanted)}
            self.last = self.orders, root, known
        return self.last[2]

    def sum(self, root, derived=(), most=MOST_INPUTS):
        """(constant, {value: factor}) if a value is that sum, else None. If that is only so for all values tried, it is in
        self.tried then. The values are inputs, or `derived` ones, which stand for the inputs that they come from. most: with
        more inputs, it is not tried."""
        operations, found = self.order(root)
        orders = {v: self.order(v) for v in derived}
        if not found or len(found) > most or any(not set(o[1]) <= set(found) for o in orders.values()):
            return None
        rng, zero, all_ = random.Random(1), {v: 0 for v in found}, 2 ** self.width_of(root)
        tests = [v for v in operations if self.definitions[v].op == "icmp"]
        if not orders and len(found) > 1 and not any(self.choices(v) or v in self.bounds or STACK in self.definitions[v].text for v in found):
            one, other = ([rng.getrandbits(max(self.width(v) - 1, 0)) for v in found] for _ in range(2))
            value = lambda given: self.value(operations, root, dict(zip(found, given)))  # not worth compiled()
            if (value(one) + value(other) - value(map(int.__add__, one, other)) - value(zero.values())) % all_:  # most are none, and this shows it at once
                return None
        every = self.every(root, derived)
        names = every.names

        def at(given):
            row = every(tuple(given[v] for v in found))
            return row[0], {**given, **{v: row[names[v]] for v in orders}}

        start, values = at(zero)
        factors = {v: (at({**zero, v: 1})[0] - start) % all_ for v in found if not any(v in o[1] for o in orders.values())}
        for v, order in orders.items():
            for number in range(TRIALS):
                result, changed = at({**zero, **self.values(order[1], rng)})
                by = changed[v] - values[v]
                if by % 2 and all(changed[w] == values[w] for w in orders if w != v):
                    factors[v] = (result - start) * pow(by, -1, all_) % all_
                    break
            else:
                return None
        constant = (start - sum(factors[v] * values[v] for v in factors)) % all_
        compared = {v: {} for v in tests}  # {outcome: [how often, values that it is of]}
        for given in itertools.chain((self.values(found, rng) for _ in range(TRIALS)), self.at_edges(operations, found, rng)):
            row = every(tuple(given.values()))
            result, values = row[0], {**given, **{v: row[names[v]] for v in orders}}
            if result != (constant + sum(factors[v] * values[v] for v in factors)) % all_:
                return None
            for v, seen in compared.items():
                seen.setdefault(row[names[v]], [0, given])[0] += 1
        out = constant, {v: f for v, f in factors.items() if f}
        other = refuted.no_sum(self, root, *out, STACK)
        if other is None:
            return out
        if other != refuted.UNKNOWN:
            result, values = at({**zero, **other})
            if result != (constant + sum(factors[v] * values[v] for v in factors)) % all_:
                return None
        same = set()
        for v, seen in compared.items():
            if (rare := self.rare(v, seen)) or len(seen) == 1 and not self.settled(v):
                other = rare or self.flipped(v, *seen, rng)
                if other is None:
                    same.add(v)
                for number in range(FLIPPED if other else 0):
                    result, values = at({**self.values(found, rng), **other})
                    if result != (constant + sum(factors[v] * values[v] for v in factors)) % all_:
                        return None
        if same:
            self.set_free(same)
            again = self.sum(root, derived, most)
            self.set_free(set())
            return out if again == out else None
        self.tried.add(root)
        return out

    def at_edges(self, operations, inputs, rng):
        """Random values of inputs, but of one the end of what fits into a part of it, or of what a number leaves of that."""
        numbers = sorted(self.numbers(operations))[:MOST_EDGE_NUMBERS]
        for v in inputs:
            n, most = self.width(v), self.most(v)
            if self.choices(v) or STACK in self.definitions[v].text:
                continue
            for k in dict.fromkeys(k % 2**n for k in (0xFF, 0xFFFF, 0xFFFFFFFF, *(-k + by for k in numbers for by in (-1, 0)))):
                if most is None or k <= most:
                    yield self.values(inputs, rng) | {v: k}

    def chosen(self, root, small):
        """What sum() may find a value to be of, next to its inputs: one or two of these."""
        if small and self.may_be_sum(root, tuple(small)):
            yield from ((s,) for s in small)
            yield from itertools.combinations(small, 2)

    def may_be_sum(self, root, derived):
        """Whether a value can be a sum of its inputs and of some `derived` ones, for some of its values: if
        not, sum() finds none for any choice of these. The factors are the solution of linear equations, one for
        each of these values; there mostly is none for the lowest bits alone, which takes little to see."""
        inputs, n, rng = self.order(root)[1], self.width_of(root), random.Random(2)
        if not inputs or len(inputs) > MOST_INPUTS:
            return False
        every = self.every(root, derived)
        rows = []
        for _ in range(len(inputs) + len(derived) + 1 + SPARE):
            given = tuple(self.values(inputs, rng).values())
            row = every(given)
            rows.append([1, *given, *(row[every.names[v]] for v in derived), row[0]])
        return solvable(rows, 1) and (n == 1 or solvable(rows, n))

    def settled(self, v):
        """Whether a comparison that came out the same for all values tried is taken to do so always. One of
        nothing but the stack pointer is: no function does something else for a certain one."""
        return self.random(v) or all(STACK in self.definitions[w].text for w in self.order(v)[1]) or self.constant(v)

    def constant(self, v):
        """Whether a condition is the same for all values of the few bits that it depends on."""
        narrow = [w for w in self.order(v)[0] if w != v and self.definitions[w].op == "trunc" and self.definitions[w].bits <= 8]
        operations, inputs = self.order(v, narrow)
        widths = [self.width_of(w) for w in inputs]
        if sum(widths) > 12:
            return False
        seen, whole = set(), self.compiled(operations, v, inputs)
        for bits in range(2 ** sum(widths)):
            given = []
            for n in widths:
                given.append(bits % 2**n)
                bits >>= n
            seen.add(whole(*given))
        return len(seen) == 1

    def turned(self, operations, inputs, tried, cut=()):
        """More values of the inputs, next to those tried: some for each comparison on the way that all or nearly all
        of these leave the same, which make it differ, as `n == 5` hardly ever holds for random ones. None where a
        comparison may differ, but no such values are found: then what was tried says too little."""
        compared = [v for v in operations if self.definitions[v].op == "icmp"]
        if not compared:
            return []
        rng, seen, out = random.Random(1), {v: {} for v in compared}, []
        for given in tried:
            every = self.values_of(operations, given)
            for v in compared:
                seen[v].setdefault(every[v], [0, given])[0] += 1
        for v, values in seen.items():
            if (rare := self.rare(v, values, cut)) or len(values) == 1 and not self.settled(v):
                other = rare or self.flipped(v, *values, rng, cut)
                if other is None:
                    return None
                rows = [self.values(inputs, rng) for _ in range(FLIPPED)]
                out += [{**row, **other} for row in rows]
        return out

    def rare(self, v, seen, cut=()):
        """The values of the inputs of a comparison for its outcome that was seen too few times, or None if both
        were seen often, or one was not at all. seen: {outcome: [how often, values that it is of]}"""
        few, given = min(seen.values(), key=lambda s: s[0])
        return {w: given[w] for w in self.order(v, cut)[1]} if len(seen) == 2 and few < min(FLIPPED, sum(n for n, _ in seen.values()) // 4) else None

    def flipped(self, v, value, rng, cut=()):
        """Values of the inputs of a comparison that make it differ from a value, or None."""
        if (key := (v, value, frozenset(cut), frozenset(self.free))) in self.fixed:  # which many sums that it is part of ask for
            return None
        operations, inputs = self.order(v, cut)
        numbers = self.numbers(operations)
        special = sorted({m + by for k in (0, 2**63, *numbers) for m in (k, -k) for by in (-2, -1, 0, 1, 2)})
        for count in range(TRIALS * 2):
            about = rng.choice(special)
            given = self.values(inputs, rng)
            for w in inputs:
                if not self.choices(w) and rng.random() < 0.8:
                    given[w] = (about if rng.random() < 0.5 else rng.choice(special)) % 2 ** self.width(w)
            if count == 8:  # most differ before that
                whole = self.compiled(operations, v, inputs)
            if (self.value(operations, v, given) if count < 8 else whole(*(given[w] for w in inputs))) != value:
                return given
        self.fixed.add(key)
        return None

    def numbers(self, operations):
        """The numbers that some values are computed with."""
        return {int(o) for v in operations for o in self.definitions[v].args if is_number(o)}

    def depends(self, v, on):
        """Whether a value changes with some of its inputs, the others being the same."""
        operations, inputs = self.order(v)
        rng = random.Random(1)
        tried = [self.values(inputs, rng) for _ in range(TRIALS)]
        for given in [*tried, *(self.turned(operations, inputs, tried) or ())]:
            other = self.values(inputs, rng)
            if self.value(operations, v, given) != self.value(operations, v, {**given, **{w: other[w] for w in on}}):
                return True
        return False

    def turns(self, root):
        """What `turning` may be for the inputs of a value: those that go on by a constant from where
        something else that it is computed from also comes from."""
        inputs, out = self.order(root)[1], {}
        for v in inputs:
            e = self.definitions[v]
            for start, on in (e.args, e.args[::-1]) if e.op == "phi" and e.bits == 64 and len(e.args) == 2 else ():
                step = self.definitions[on]
                if step.op == "add" and step.args[0] == v and is_number(step.args[1]) and start.startswith("%"):
                    out[v] = start, int(step.args[1])
        return out if any(start in inputs for start, _ in out.values()) else {}

    def sum_by_turns(self, root):
        """sum(), of the variables of a loop and with what they start at."""
        if not (turning := self.turns(root)) or len(turning) > 3:
            return None
        with self.assume(turning=turning):
            return self.sum(root, tuple(turning))

    def written(self, root, constant, factors):
        """Whether a value is computed as this sum already, in as few operations as that takes."""
        operations, n = self.order(root)[0], self.width_of(root)
        least = sum((self.width_of(v) != n) + (factor != 1) for v, factor in factors.items()) + max(len(factors) - 1, 0) + (constant != 0)
        return len(operations) <= least and all(e.op in ("zext", "add", "sub") or "disjoint" in e.flags or e.op in ("mul", "shl") and is_number(e.args[1]) for e in map(self.definitions.get, operations))

    def size(self, root):
        """How many operations a value takes, with those of the ways of phis that it is of."""
        operations, inputs = self.order(root)
        ways = {w for v in inputs for w, _ in self.definitions[v].ways if w.startswith("%")}
        return len(set(operations).union(*(self.order(w)[0] for w in ways)))

    def merged_in(self, root):
        """{(block, where it is come from): {phi: its ways}} for the phis that a value is computed from, or None."""
        inputs, merged = self.order(root)[1], {}
        for v in inputs:
            e = self.definitions[v]
            ways = {source: w for w, source in e.ways} if e.bits else {}
            if len(ways) == 2 and not any(v in self.order(w)[1] for w in ways.values()):
                merged.setdefault((self.homes.get(v, v), frozenset(ways)), {})[v] = ways
        merged = {key: phis for key, phis in merged.items() if any(self.parse(w) for ways in phis.values() for w in ways.values())}
        return merged if 0 < len(merged) <= MOST_MERGED else None

    def bits_by_ways(self, root, equal):
        """(phi, mask, flipped) if a value is `phi & mask ^ flipped` whichever way that phi comes from.
        equal: {block: {value: the number that it is there}}"""
        n, merged = self.width_of(root), self.merged_in(root)
        phis = [v for those in (merged or {}).values() for v in those if self.width(v) == n]
        if not phis or not any(self.definitions[v].op in ("and", "or", "xor") for v in self.order(root)[0]):
            return None
        ways = []
        for sources in itertools.product(*(sorted(sources) for _, sources in merged)):
            taken = {v: number for source in sources for v, number in equal.get(source, {}).items()}
            ways.append(taken | {v: ways[source] for those, source in zip(merged.values(), sources) for v, ways in those.items()})
        if not self.may_be_bits(root, n, phis, ways[0]):
            return None
        key = [n]
        for taken in ways:
            with self.assume(taken):
                if any(map(self.circular, (root, *phis))):
                    return None
                for v in (root, *phis):
                    text, names = self.shape(v)
                    key.append((text, *((names.index(w) if w in names else -1) for w in phis), *(self.width_of(w) for w in self.order(v)[1])))
        if (key := tuple(key)) not in BITS:
            found = self.bits_of(root, n, phis, ways)
            BITS[key] = found and (phis.index(found[0]), *found[1:], root in self.tried)
        if not BITS[key]:
            return None
        self.tried |= {root} if BITS[key][-1] else set()
        return phis[BITS[key][0]], *BITS[key][1:-1]

    def may_be_bits(self, root, n, phis, taken):
        """Whether bits_of() can find something, by what it tries first for the first way: that is quick, and nearly
        always enough to tell that it cannot."""
        rng = random.Random(1)
        with self.assume(taken):
            if any(map(self.circular, (root, *phis))):
                return False
            operations, inputs = self.order(root)
            orders = {v: self.order(v, inputs) for v in phis}
            inputs = sorted({*inputs, *(w for _, more in orders.values() for w in more)})
            if len(inputs) > MOST_INPUTS:
                return False
            left, first, start, changes, differs = list(phis), None, None, 0, dict.fromkeys(phis, 0)
            for row in (self.values(inputs, rng) for _ in range(BY_WAYS)):
                result, values = self.value(operations, root, row), {v: self.value(orders[v][0], v, row) for v in left}
                if first is None:
                    first, start = result, values
                changes |= result ^ first
                for v in left:
                    differs[v] |= result ^ first ^ values[v] ^ start[v]
                left = [v for v in left if not changes & differs[v]]
                if not left:
                    return False
        return True

    def bits_of(self, root, n, phis, ways):
        """bits_by_ways(), for all the ways that there are: what is taken for each."""
        rng, tried = random.Random(1), []
        for taken in ways:
            with self.assume(taken):
                operations, inputs = self.order(root)
                orders = {v: self.order(v, inputs) for v in phis}
                inputs = sorted({*inputs, *(w for _, more in orders.values() for w in more)})
                rows = [self.values(inputs, rng) for _ in range(BY_WAYS)]
                if len(inputs) > MOST_INPUTS or (more := self.turned(operations, inputs, rows)) is None:
                    return None
                tried += [(self.value(operations, root, row), {v: self.value(o, v, row) for v, (o, _) in orders.items()}) for row in rows + more]
        for v in phis:
            (first, start), ones, changes, differs = tried[0], 2**n - 1, 0, 0
            for result, values in tried:
                changes |= result ^ first
                differs |= result ^ first ^ values[v] ^ start[v]
            if changes and not changes & differs:  # each bit is always the same, or goes with that of the phi
                flip = (first ^ start[v] & changes) & ones
                return (v, changes, flip) if all(self.gives(root, bits_line(root, v, n, changes, flip, "ways"), taken) for taken in ways) else None
        return None

    def gives(self, v, lines, taken=None, limits=None):
        """Whether lines, the last of which gives v anew, compute the same, as far as the solver finds out: what is only tried is kept in
        `tried`. taken: as for assume(); limits: as for refuted.replaced()."""
        with self.assume(taken) if taken else contextlib.nullcontext():
            other = refuted.replaced(self, v, lines, STACK, limits)
        self.tried |= {v} if other == refuted.UNKNOWN else set()
        return other in (None, refuted.UNKNOWN)

    def sum_by_ways(self, root):
        """sum(), of what is the same sum whichever way some phis of it come from."""
        (operations, inputs), merged = self.order(root), self.merged_in(root)
        if not merged:
            return None
        found, here = None, {*operations, *inputs}
        for sources in itertools.product(*(sorted(sources) for _, sources in merged)):
            with self.assume({v: ways[source] for those, source in zip(merged.values(), sources) for v, ways in those.items()}):
                if self.circular(root):
                    return None
                small = [s for s in self.small(root) if s in here]
                every = itertools.chain([()], self.chosen(root, small))
                result = self.sum(root, found[1]) if found else next(((r, d) for d in every if (r := self.sum(root, d))), None)
                if not result or found and result != found[0]:
                    return None
                found = found or result
        return found[0]  # of values that every way into a block has, and so the block

    def sum_with_a_phi(self, root):
        """sum(), of what is that of one of its phis and of what is the same whichever way that comes from: like
        `rsp + n`, where what is computed next to n goes with what n is for each way."""
        for (_, sources), phis in (self.merged_in(root) or {}).items():
            for phi in phis:
                if self.width_of(phi) == self.width_of(root) and (found := self.sum_with(root, phi, phis, sorted(sources))):
                    return found
        return None

    def sum_with(self, root, phi, phis, sources):
        """sum() of one of the phis of a block, and of what is the same for all sources of these."""
        n, found, numbers = 2 ** self.width_of(root), None, []
        for source in sorted(sources, key=lambda source: not phis[phi][source].startswith("%")):  # those that say the factor first
            with self.assume({v: ways[source] for v, ways in phis.items()}):
                if self.circular(root) or self.circular(phi):
                    return None
                if not phis[phi][source].startswith("%"):
                    result = self.sum(root) if self.order(root)[1] else (self.value(self.order(root)[0], root, {}) % n, {})
                    numbers.append((int(phis[phi][source]), result))
                elif not self.may_be_sum(root, (phi,)) or not (result := self.sum(root, (phi,))) or phi not in result[1] or found and result != found:
                    return None
                else:
                    found = result
        if not found or any(result is None or ((result[0] - found[1][phi] * number) % n, {**result[1], phi: found[1][phi]}) != found for number, result in numbers):
            return None
        return found

    def circular(self, root):
        """Whether a value is computed from itself, as with what a loop goes on with in place of a phi of it."""
        operations, inputs = self.order(root)
        there = set(inputs)
        for v in operations:
            if any(o.startswith("%") and o not in there for o in self.parse(v).args):
                return True
            there.add(v)
        return False

    def set_free(self, comparisons):
        for v in self.free | comparisons:
            self.parsed.pop(v, None)
            self.needs.pop(v, None)
        self.others[frozenset(self.free)] = self.orders, self.uses  # sum() soon goes back to these
        self.free = self.free | comparisons if comparisons else set()
        self.orders, self.uses = self.others.get(frozenset(self.free), ({}, {}))

    def random(self, v):
        """Whether a comparison is of the size of a hash: that hardly ever is small, or large."""
        e = self.definitions[v]
        large = lambda e: e.op == "mul" and e.bits == 64 and is_number(e.args[1]) and abs(int(e.args[1])) >= 10**10
        return e.how not in ("eq", "ne") and any(large(self.definitions[w]) for o in e.args for w in self.order(o)[0])

    def small(self, root):
        """Values that a sum may be of, computed from few others: like a length of 16 bits."""
        out = []
        for v in self.order(root)[0]:
            e = self.definitions[v]
            # LLVM writes a value of 32 bits with its sign as shl and ashr.
            extended = e.op in llvm.CASTS or e.op == "ashr" and is_number(e.args[1]) and (of := self.definitions[e.args[0]]).op == "shl" and of.args[1] == e.args[1]
            if v != root and extended and e.bits == 64 and len(self.order(v)[0]) <= 8:
                out.append(v)
        return out[:12]

    def alike(self, root):
        """A value on the way to a large one that this is again but for its sign and a constant, as for
        what is left from an address to another: [] or [the simplest]."""
        operations, inputs = self.order(root)
        width = self.width_of(root)
        if len(operations) < LEAST_ALIKE or width != 64:
            return []
        rng = random.Random(1)
        rows = [self.values_of(operations, self.values(inputs, rng)) for _ in range(12)]
        same = lambda v, sign: len({(row[root] - sign * row[v]) % 2**64 for row in rows}) == 1
        if len(inputs) > MOST_INPUTS and (found := [v for v in inputs if self.width(v) == 64 and (same(v, 1) or same(v, -1))]):
            return found[:1]  # all else cancels out
        found = [v for v in operations if v != root and self.width_of(v) == 64 and len(self.order(v)[0]) + 3 <= len(operations) and (same(v, 1) or same(v, -1))]
        return sorted(found, key=lambda v: len(self.order(v)[0]))[:1]

    def limited(self, root):
        """(umin or umax, value, number) if a value is the smaller or the larger of these, else None."""
        operations, inputs = self.order(root)
        n = self.width_of(root)
        if len(inputs) != 1 or len(operations) < LEAST_LIMITED or self.width_of(inputs[0]) != n or self.choices(inputs[0]):
            return None
        numbers = self.numbers(operations)
        numbers = sorted({(k + by) % 2**n for k in numbers for by in (-1, 0, 1)} | {0, 2**n - 1, 2 ** (n - 1)})
        rng = random.Random(1)
        tried = [*(self.values(inputs, rng)[inputs[0]] for _ in range(TRIALS)), *((k + by) % 2**n for k in numbers for by in (-1, 1)), *numbers]
        given = [(x, self.value(operations, root, {inputs[0]: x})) for x in tried]
        fits = lambda pick, k: all(result == pick(x, k) for x, result in given)
        return next((("umin" if pick is min else "umax", inputs[0], k) for k in numbers[1:-1] for pick in (min, max) if fits(pick, k)), None)


BITS = {}  # {shape of an expression, for each way that its phis come from: what bits_of() found, with the number of the phi, and whether that was only tried}
MASKS = {}  # {(shape of an expression, ...): (the lines that masks() has for it, with numbers for its values, whether that was only tried)}
SUMS = {}  # {shape of an expression: the sum that it is, of the numbers of its values, and whether that was only tried, or None}


def simplify(ir, name, sampled=None):
    """(the IR with sums in place of what hides them, how many)"""
    before, lines, after = split_function(ir, name)
    expressions, wanted = Expressions(lines), []
    expressions.bounds, where = bounded(lines), expressions.homes
    for block, line in placed(lines):
        e = parse(line)
        if e.name:
            where[e.name] = where["%chain." + e.name[1:]] = block
        if not e.name or e.op in ("getelementptr", "icmp", "phi", "select", "trunc") or e.op == "call" and "(...)" in e.text:
            wanted += integers(e)
    # An address: a base and a sum that is spread over a chain of getelementptr.
    addresses, chains = Addresses(lines, "\0"), {}
    for p in dict.fromkeys(p for e in map(parse, lines) if e.op != "getelementptr" for p in e.uses):
        base, terms, constant = addresses.pointer(p)
        if len(terms) > 1:
            chains[p] = base, constant
            expressions.definitions["%chain." + p[1:]] = llvm.formula(" + ".join(f"{{{k}}}" for k in range(len(terms))), 64, terms)
            wanted.append("%chain." + p[1:])
    # What is equal: the difference of the two is a sum that is 0, where neither of them is one.
    equal = {}
    for line in lines:
        e = parse(line)
        if e.op == "icmp" and e.how in ("eq", "ne") and e.wide == 64 and all(v.startswith("%") for v in e.args):
            v = equal[e.name] = "%equal." + e.name[1:]
            expressions.definitions[v] = llvm.instruction(f"sub i64 {', '.join(e.args)}")
            wanted.append(v)
    found, limits, tag = {}, {}, next(SERIAL)
    wanted = list(dict.fromkeys(wanted))
    for v in wanted:  # which grows
        # Where a mask or a shift is not a sum, what it is of may be one: `(size - 4 & ~4) == 0`.
        e = expressions.definitions[v]
        if e.op in ("and", "or", "xor", "shl", "lshr", "ashr") and e.bits in SIZES and is_number(e.args[1]) and e.args[0].startswith("%") and e.args[0] not in wanted:
            wanted.append(e.args[0])
        if expressions.parse(v) is None or expressions.size(v) < (LEAST_ADDRESS if v.startswith("%chain.") else LEAST if expressions.width_of(v) == 64 else LEAST_NARROW):
            continue
        expressions.at = where.get(v)
        shape, names = expressions.shape(v)
        if shape in SUMS:
            if SUMS[shape]:
                found[v] = SUMS[shape][0], {names[number]: factor for number, factor in SUMS[shape][1].items()}
                expressions.tried |= {v} if SUMS[shape][2] else set()
            continue
        SUMS[shape] = None
        small = expressions.small(v)
        inputs = expressions.order(v)[1]
        ways = itertools.chain((((), MOST_INPUTS),), ((some, MOST_INPUTS) for some in expressions.chosen(v, small)),
                               ((() if s in inputs else (s,), math.inf) for s in expressions.alike(v)))
        for derived, most in ways:
            expressions.tried.discard(v)
            result = expressions.sum(v, derived, most)
            if result and len(result[1]) + 1 < len(expressions.order(v, derived)[0]):
                found[v] = result
                SUMS[shape] = result[0], {names.index(w): factor for w, factor in result[1].items()}, v in expressions.tried
                break
        if v not in found:
            expressions.tried.discard(v)
        if v not in found and (result := expressions.sum_by_turns(v) or expressions.sum_by_ways(v) or expressions.sum_with_a_phi(v)) and len(result[1]) + 1 < expressions.size(v):
            found[v] = result
            del SUMS[shape]  # which does not say where the variables start
        if v not in found and not v.startswith(("%chain.", "%equal.")) and (how := expressions.limited(v)) and expressions.gives(v, [limit_line(v, how, expressions.width_of(v))]):
            limits[v] = how
            del SUMS[shape]
    found = {v: how for v, how in found.items() if v.startswith(("%chain.", "%equal.")) or not expressions.written(v, *how)}
    for v in found.keys() & expressions.tried:
        said = f"{len(found[v][1])} values" if found[v][1] else f"nothing but {found[v][0]}"
        note(sampled, "sums", where.get(v) or where[v.replace("%equal.", "%")], f"a sum of {said} in place of {expressions.size(v)} operations")
    for v in limits.keys() & expressions.tried:
        note(sampled, "sums", where[v], f"u{limits[v][0][1:]} in place of {expressions.size(v)} operations")
    out = []
    for line in lines:
        name = parse(line).name
        if (chain := f"%chain.{name[1:]}") in found:
            constant, factors = found[chain]
            last, by = chains[name]
            if last == "%frame" and last not in addresses.definitions:  # which is locals now
                last, by = next(((v, by - start) for v, start, end in addresses.buffers if start <= (constant + by) % 2**64 < end), (None, 0))
            if last is None:
                out.append(line)
                continue
            for k, (v, factor) in enumerate(factors.items()):
                p = f"%sum{tag}.{name[1:]}.{k}"
                v = expressions.as_wide(v, p, out)
                out += [f"  {p}.f = mul i64 {v}, {factor if factor < 2**63 else factor - 2**64}", f"  {p} = getelementptr i8, ptr {last}, i64 {p}.f"]
                last = p
            total = (constant + by) % 2**64
            line = f"  {name} = getelementptr i8, ptr {last}, i64 {total if total < 2**63 else total - 2**64}"
        elif name in found or equal.get(name) in found:
            constant, factors = found[name if name in found else equal[name]]
            n = expressions.width_of(name) if name in found else 64
            last = str(to_signed(constant, n))
            for k, (v, factor) in enumerate(factors.items()):
                p = f"%sum{tag}.{name[1:]}.{k}"
                v = expressions.as_wide(v, p, out, n)
                out += [f"  {p}.f = mul i{n} {v}, {to_signed(factor, n)}", f"  {p} = add i{n} {p}.f, {last}"]
                last = p
            line = f"  {name} = add i{n} {last}, 0" if name in found else f"  {name} = icmp {parse(line).how} i64 {last}, 0"
        elif name in limits:
            which, n = limits[name][0], expressions.width_of(name)
            line = limit_line(name, limits[name], n)
            if not re.search(rf"^declare i{n} @llvm\.{which}\.i{n}\(", before + after, re.M):
                after += f"\ndeclare i{n} @llvm.{which}.i{n}(i{n}, i{n})\n"
        out.append(line)
    return before + "\n".join(out) + "\n" + after, len(found) + len(limits)


def limit_line(name, how, n):
    """The line for what limited() found."""
    which, v, k = how
    return f"  {name} = call i{n} @llvm.{which}.i{n}(i{n} {v}, i{n} {to_signed(k, n)})"


def bits_line(name, of, n, bits, flip, tag):
    """The lines of `of & bits ^ flip`."""
    return [f"  %bits{tag}.0 = and i{n} {of}, {to_signed(bits, n)}", f"  {name} = xor i{n} %bits{tag}.0, {to_signed(flip, n)}"]


SIZES = (8, 16, 32, 64)  # bits of what code computes with


def integers(e):
    """The values of an instruction's operands that have as many bits as a register or a part of one."""
    given = e.types or {"getelementptr": ("ptr", "i64"), "load": ("ptr",), "store": ("ptr", e.type), "select": ("i1", e.type, e.type)}.get(e.op, (e.of or e.type,) * len(e.args))
    return [v for v, t in zip(e.args, given) if v.startswith("%") and llvm.bits(t) in SIZES]


def equal_in(lines):
    """{block: {value: number}} for what a block is only reached with, by the tests before it."""
    entered, tests = {}, llvm.definitions(lines)
    for block, end in llvm.Blocks(lines).ends.items():
        for way, to in enumerate(end.blocks):
            entered.setdefault(to, []).append((block, end.args[0] if end.op == "br" and end.args else "", way))

    @functools.cache
    def known(block):
        if len(entered.get(block, ())) != 1:
            return {}
        before, test, way = entered[block][0]
        e = tests[test]
        here = e.op == "icmp" and e.how == ("eq", "ne")[way] and e.args[0].startswith("%") and is_number(e.args[1])
        return {**(known(before) if before != block else {}), **({e.args[0]: e.args[1]} if here else {})}

    return {block: found for block in entered if (found := known(block))}


LEAST_BITWISE = 5  # operations
BY_WAYS = 100  # sets of values for each way
LEAST_FEW = 6
DEEP_BITS = 4  # operations that possible() looks through
NEAREST = 60  # operations that cuts() goes through
BITWISE = {  # {what it gives for the bits (0, 0), (0, 1), (1, 0), (1, 1) of its two inputs: operations}
    (0, 0, 0, 1): [("and", 0, 1)], (0, 1, 1, 1): [("or", 0, 1)], (0, 1, 1, 0): [("xor", 0, 1)],
    (1, 1, 1, 0): [("and", 0, 1), ("xor", "{}.0", "-1")], (1, 0, 0, 0): [("or", 0, 1), ("xor", "{}.0", "-1")], (1, 0, 0, 1): [("xor", 0, 1), ("xor", "{}.0", "-1")],
    (0, 0, 1, 0): [("xor", 1, "-1"), ("and", 0, "{}.0")], (0, 1, 0, 0): [("xor", 0, "-1"), ("and", "{}.0", 1)],
    (1, 0, 1, 1): [("xor", 1, "-1"), ("or", 0, "{}.0")], (1, 1, 0, 1): [("xor", 0, "-1"), ("or", "{}.0", 1)],
}


def possible(expressions, v, n, deep=DEEP_BITS):
    """The bits that can be set in a value of n bits, by the masks and shifts in it."""
    e, ones = expressions.definitions[v], 2**n - 1
    if not v.startswith("%"):
        return number(v, n) if is_number(v) else ones
    if not deep or not e.known:
        return ones
    of = lambda k: possible(expressions, e.args[k], e.wide, deep - 1)
    if e.op in ("and", "or", "xor"):
        return of(0) & of(1) if e.op == "and" else of(0) | of(1)
    if e.op == "zext":
        return of(0)
    if e.op in ("shl", "lshr") and e.args[1].isdigit():
        return of(0) >> int(e.args[1]) if e.op == "lshr" else of(0) << int(e.args[1]) & ones
    return ones


def bitwise(expressions, x, n, inputs=()):
    """The operations of BITWISE for a value of two others, if every bit of it is the same function of
    those bits of these, for all values tried that they can have, else None."""
    (operations, (a, b)), ones, rng = expressions.order(x, inputs), 2**n - 1, random.Random(1)
    can = possible(expressions, a, n), possible(expressions, b, n)
    at = functools.cache(lambda p, q: expressions.value(operations, x, {a: p, b: q}) % 2**n)
    corners = [(p, q) for p in (0, ones) for q in (0, ones)]
    tried = [*corners, *((1 << k, by) for k in range(n) for by in (0, 1 << k, ones)), *((0, 1 << k) for k in range(n)), *((rng.getrandbits(n), rng.getrandbits(n)) for _ in range(TRIALS))]
    for table, how in BITWISE.items():
        pick = lambda p, q: sum(bit * w for bit, w in zip(table, (~p & ~q & ones, ~p & q & ones, p & ~q & ones, p & q)))
        if all(at(p & can[0], q & can[1]) == pick(p & can[0], q & can[1]) for p, q in tried):
            turned = expressions.turned(operations, (a, b), [{a: p & can[0], b: q & can[1]} for p, q in tried], inputs)
            return how if turned is not None and all(at(row[a] & can[0], row[b] & can[1]) == pick(row[a] & can[0], row[b] & can[1]) for row in turned) else None
    return None


UNDER = {}  # {(the shape of an expression, which value in it, what number it is): (the number that it is then, or None, whether that was only tried)}


def under(ir, name, sampled=None):
    """(the IR with numbers for what is a number where it is chosen, how many): `x == 0 ? f(x) : y`"""
    before, lines, after = split_function(ir, name)
    expressions, out, changed, tag = Expressions(lines), [], 0, next(SERIAL)
    for block, line in placed(lines):
        e = parse(line)
        test = expressions.definitions[e.args[0]] if e.op == "select" and e.bits else NOTHING
        fine = test.op == "icmp" and test.how in ("eq", "ne") and test.args[0].startswith("%") and is_number(test.args[1])
        arm, v = (e.args[1 if test.how == "eq" else 2], test.args[0]) if fine else ("", None)

        def chosen(k):
            a, b = (to_signed(k, e.bits), e.args[2]) if test.how == "eq" else (e.args[1], to_signed(k, e.bits))
            return f"  {e.name} = select i1 {e.args[0]}, {e.type} {a}, {e.type} {b}"

        if arm.startswith("%") and arm != v and (order := expressions.order(arm))[0] and v in {*order[0], *order[1]} and expressions.sum(arm) is None:
            shape, names = expressions.shape(arm)
            if (key := (shape, names.index(v), test.args[1])) not in UNDER:
                with expressions.assume({v: test.args[1]}, test.wide):
                    order = expressions.order(arm)
                    found = {expressions.value(order[0], arm, given) for given in telling(expressions, arm)}
                UNDER[key] = found.pop() if len(found) == 1 else None, False
                if UNDER[key][0] is not None:
                    given = expressions.gives(e.name, [chosen(UNDER[key][0])])
                    UNDER[key] = UNDER[key][0] if given else None, e.name in expressions.tried
            if UNDER[key][0] is not None:
                if UNDER[key][1]:
                    note(sampled, "sums", block, f"{UNDER[key][0]:#x} in place of {len(order[0])} operations")
                line = chosen(UNDER[key][0])
                changed += 1
        out.append(line)
    return before + "\n".join(out) + "\n" + after, changed


def larger(ir, name, sampled=None):
    """(the IR without umax(a, a | b), which is a | b, also of a part of each, how many)"""
    before, lines, after = split_function(ir, name)
    expressions, out, changed, rng = Expressions(lines), [], 0, random.Random(1)
    for block, line in placed(lines):
        e = parse(line)
        for v in dict.fromkeys(v for w in e.args for v in expressions.order(w)[0]) if e.op == "umax" else ():
            both = expressions.definitions[v]
            orders = [expressions.order(w, both.args) for w in e.args] if both.op == "or" and not both.flags and all(w.startswith("%") for w in both.args) else []
            if not orders or any(not set(inputs) <= set(both.args) or not operations for operations, inputs in orders):
                continue
            given = [dict(zip(both.args, (rng.getrandbits(both.bits) & rng.getrandbits(both.bits) for _ in range(2)))) for _ in range(TRIALS)]
            pairs = [[expressions.value(operations, w, some) for w, (operations, _) in zip(e.args, orders)] for some in given]
            top = next((w for k, w in enumerate(e.args) if all(p | q == (p, q)[k] for p, q in pairs)), None)
            if top and expressions.gives(e.name, [f"  {e.name} = add {e.type} {top}, 0"]):
                line = f"  {e.name} = add {e.type} {top}, 0"
                if e.name in expressions.tried:
                    note(sampled, "sums", block, f"one of two in place of {len(expressions.order(e.name)[0])} operations")
                changed += 1
                break
        out.append(line)
    return before + "\n".join(out) + "\n" + after, changed


def cuts(expressions, x, n):
    """Pairs of values, or single ones, that x is computed from alone: what the `and`, `or` and `xor`
    are of that it is made with, the nearest first."""
    seen = set()
    plain = lambda w: e.args[0] if (e := expressions.definitions[w]).op == "xor" and e.args[1] == "-1" else w  # w of ~w
    for v in reversed(expressions.order(x)[0][-NEAREST:]):
        e = expressions.definitions[v]
        cut = tuple(dict.fromkeys(plain(w) for w in e.args if w.startswith("%"))) if e.op in ("and", "or", "xor") and e.bits == n and v != x else ()
        if cut and cut not in seen:
            seen.add(cut)
            if set(expressions.order(x, cut)[1]) == set(cut):
                yield cut


def masks(ir, name, sampled=None):
    """(the IR with `x & mask` or `(x & mask) ^ bits` in place of what does that part by part, how many):
    of one value, where each bit of the result is for all values tried what the same bit of it says, and the solver finds no others."""
    before, lines, after = split_function(ir, name)
    expressions, out, changed, tag = Expressions(lines), [], 0, next(SERIAL)
    equal, expressions.homes = equal_in(lines), llvm.Blocks(lines).homes
    ends = {v for line in lines if parse(line).op not in ("add", "sub") for v in used(line)}  # that are not only terms of a sum
    for block, line in placed(lines):
        e = parse(line)
        v, n, plain = e.name, e.bits, e.op in ("or", "and", "xor", "shl", "add", "sub")
        out.append(line)
        if not plain and e.op not in llvm.VALUES or n not in SIZES:
            continue
        new = f"{tag}.{changed}"
        shape, names = expressions.shape(v)
        key = shape, tuple(expressions.width_of(w) for w in expressions.order(v)[1]), v in ends
        if key not in MASKS:
            made = mask(expressions, v, n, v in ends, e.op in ("add", "sub"), "NEW")
            if not made and e.op in ("or", "add") and len(expressions.order(v)[0]) > LEAST_BITWISE:
                made = next(filter(None, (mask(expressions, v, n, False, False, "NEW", cut) for cut in cuts(expressions, v, n))), None)
            numbers = {w: f"%<{k}>" for k, w in enumerate(names)}
            made = made if made and expressions.gives(v, made) else None
            MASKS[key] = made and [renamed(text, numbers) for text in made], v in expressions.tried
        expressions.tried |= {v} if MASKS[key][1] else set()
        made = MASKS[key][0] and [re.sub(r"%<(\d+)>|(?<=%bits|%mask)NEW", lambda m: names[int(m[1])] if m[1] else new, text) for text in MASKS[key][0]]
        if not made and plain and v in ends and len(expressions.order(v)[0]) >= LEAST_BITWISE and (found := expressions.bits_by_ways(v, equal)):
            of, bits, flip = found
            made = bits_line(v, of, n, bits, flip, new)
        if made:
            if v in expressions.tried:
                note(sampled, "sums", block, f"a mask in place of {len(expressions.order(v)[0])} operations")
            out[-1:] = made
            changed += 1
    return before + "\n".join(out) + "\n" + after, changed


def mask(expressions, v, n, ends, term, new, cut=()):
    """The lines of masks() for a value, if there are any. ends: whether it is more than a term of a sum;
    term: whether it is a sum itself; cut: what to take as its inputs."""
    operations, inputs = expressions.order(v, cut)
    if len(inputs) == 2 and len(operations) >= LEAST_BITWISE and all(expressions.width_of(w) == n for w in inputs) and (how := bitwise(expressions, v, n, cut)):
        made, prefix = [], f"%bits{new}"
        for number, (name, a, b) in enumerate(how):
            names = [inputs[x] if isinstance(x, int) else x.format(prefix) if isinstance(x, str) else x for x in (a, b)]
            made.append(f"  {v if number == len(how) - 1 else f'{prefix}.{number}'} = {name} i{n} {names[0]}, {names[1]}")
        return made
    rng = random.Random(1)

    def also(x):
        """Whether it is so, too, where comparisons on the way are what they seldom are."""
        tried = [expressions.values(inputs, rng) for _ in range(TRIALS)]
        turned = expressions.turned(operations, inputs, tried, cut)
        return turned is not None and all(expressions.value(operations, v, row) % 2**n == (row[x] & bits) ^ flip for row in tried + turned)

    if 1 < len(inputs) <= 4 and len(operations) >= LEAST_FEW and ends:  # all but one may cancel out
        counts = [w for w in inputs if expressions.depends(v, [w])]
        if len(counts) == 1 and expressions.width_of(counts[0]) == n:
            x, others = counts[0], [w for w in inputs if w != counts[0]]
            at = lambda a: expressions.value(operations, v, {x: a, **expressions.values(others, rng)}) % 2**n
            flip = at(0)
            bits = at(2**n - 1) ^ flip
            if all(at(a) == (a & bits) ^ flip for a in [*(1 << k for k in range(n)), *(rng.getrandbits(n) for _ in range(TRIALS))]) and also(x):
                return [f"  %mask{new} = and i{n} {x}, {bits}", f"  {v} = xor i{n} %mask{new}, {flip}"]
        return None
    if len(inputs) != 1 or term or len(operations) < (2 if any(expressions.definitions[w].op in ("fshl", "fshr") for w in operations) else 5) or expressions.width_of(inputs[0]) < n:
        return None
    at = lambda x: expressions.value(operations, v, {inputs[0]: x}) % 2**n
    flip = at(0)
    bits = at(2**n - 1) ^ flip
    tried = [*(1 << k for k in range(n)), *(rng.getrandbits(n) for _ in range(TRIALS))]
    wide = expressions.width_of(inputs[0])
    if all(at(x) == (x & bits) ^ flip for x in tried) and (wide == n or all(at(x | rng.getrandbits(wide - n) << n) == (x & bits) ^ flip for x in tried)) and also(inputs[0]):
        of = expressions.as_wide(inputs[0], f"%mask{new}", cast := [], n)
        return [*cast, f"  %mask{new} = and i{n} {of}, {bits}", f"  {v} = xor i{n} %mask{new}, {flip}"]
    return None


NEAR = 160  # sets of values that a comparison is tried with
MOST_EDGES = 6  # places where a condition changes, for one input and the others fixed
MOST_VALUES = 24  # that it may be of
MOST_REFUTED = 12  # comparisons that it seemed to be, after which it is left as it is


def condition(expressions, x):
    """(operator, bits, a, b) if a condition holds where a comparison of two of the values that it is
    computed from does, else None: of flags, or with a hash that makes no difference."""
    operations, inputs = expressions.order(x)
    if not LEAST_CONDITION <= len(operations) <= MOST_CONDITION or not 0 < len(inputs) <= 4:
        return None
    shape, names = expressions.shape(x)
    if shape not in CONDITIONS:
        CONDITIONS[shape] = None, False
        if found := one_bit(expressions, x):
            CONDITIONS[shape] = (found[0], found[1], names.index(found[2]), found[3]), x in expressions.tried
        for n in sorted({expressions.width_of(v) for v in names} - {1}) if not found else ():
            if n <= 64 and (found := comparison(expressions, x, n)):
                CONDITIONS[shape] = (found[0], n, *(names.index(v) if v.startswith("%") else v for v in found[1:])), x in expressions.tried
                break
    found, only_tried = CONDITIONS[shape]
    expressions.tried |= {x} if only_tried else set()
    return found and (*found[:2], *(names[v] if isinstance(v, int) else v for v in found[2:]))


def in_parts(expressions, inputs, rows):
    """The rows of values with only a part of one of them, the rest 0: a test that is made in halves is of
    both, but where values are random or 0, both halves are 0 or neither."""
    return [{**given, v: given[v] >> k << k if above else given[v] % 2**k} for v in inputs if not expressions.choices(v)
            for k in (8, 16, 32) if k < expressions.width_of(v) for above in (True, False) for given in rows]


def telling(expressions, x):
    """Values for the inputs of a value: random ones, all numbers that it is computed with and their
    neighbors, parts of the random ones, and some for each comparison in it that was the same for all of those."""
    operations, inputs = expressions.order(x)
    rng = random.Random(1)
    rows, seen = [expressions.values(inputs, rng) for _ in range(TRIALS)], {v: set() for v in operations if v != x and expressions.width_of(v) == 1}
    numbers = expressions.numbers(operations) | {0}
    whole = rows[:]
    rows += [{**given, v: (k + by) % 2 ** expressions.width_of(v)} for v in inputs if not expressions.choices(v) for k in numbers for by in (-1, 0, 1) for given in rng.sample(whole, 2)]
    rows += in_parts(expressions, inputs, rng.sample(whole, 2))
    for given in rows[:]:
        found = expressions.values_of(operations, given)
        for v, values in seen.items():
            values.add(found[v])
    for v, values in seen.items():
        if len(values) == 1 and (given := expressions.flipped(v, *values, rng)):
            rows += [{**row, **given} for row in rows[:8]]
    return rows


def outcomes(expressions, x, fine, homes):
    """All that a value comes to for the values tried of what it is computed from, or None where that
    is not only what is `fine`. homes: {phi: its block}: they come from the same block, one after the other."""
    operations, inputs = expressions.order(x)
    most = {v: expressions.most(v) for v in inputs}
    if inputs and None not in most.values() and math.prod(k + 1 for k in most.values()) <= MOST_WAYS and not any(expressions.choices(v) for v in inputs):  # of all that it can be
        value = expressions.compiled(operations, x, inputs)
        found = {value(*given) for given in itertools.product(*(range(k + 1) for k in most.values()))}
        return found if len(found) <= MOST_OUTCOMES and all(map(fine, found)) else None
    found = set()
    for given in telling(expressions, x):
        found.add(expressions.value(expressions.order(x)[0], x, given))
        if len(found) > MOST_OUTCOMES or not all(map(fine, found)):
            break
    else:
        return found
    inputs = expressions.order(x)[1]
    blocks = collections.Counter(homes[v] for v in inputs if v in homes)
    for block, _ in blocks.most_common():
        ways = {v: {source: w for w, source in expressions.definitions[v].ways} for v in inputs if homes.get(v) == block}
        every = set()
        for source in next(iter(ways.values())):
            with expressions.assume({**expressions.taken, **{v: way[source] for v, way in ways.items()}}):
                some = outcomes(expressions, x, fine, {v: b for v, b in homes.items() if b != block}) if not any(v in itertools.chain(*expressions.order(way[source])) for v, way in ways.items()) else None
            every = None if some is None else every | some
            if every is None or len(every) > MOST_OUTCOMES:
                every = None
                break
        if every:
            return every
    return None


def one_bit(expressions, x):
    """("set" or "clear", bits, input, the number of its bit) if that is all that a condition depends on, else None."""
    operations, inputs = expressions.order(x)
    same, other = dict.fromkeys(inputs, -1), dict.fromkeys(inputs, -1)
    for given in telling(expressions, x):
        holds = -expressions.value(operations, x, given)  # as many ones as are looked at, or zeros
        for v in inputs:
            same[v] &= ~(given[v] ^ holds)
            other[v] &= given[v] ^ holds
    for v in inputs:
        n = expressions.width_of(v)
        for how, left in (("set", same[v]), ("clear", other[v])):
            if n > 1 and (left := left % 2**n) and not left & left - 1 and not expressions.choices(v):
                bit, value = left.bit_length() - 1, int(how == "set")
                other = refuted.counterexample(expressions, x, lambda asked: asked.has(v, bit, value), STACK)
                if other in (None, refuted.UNKNOWN) or expressions.value(operations, x, other) == int(other[v] >> bit & 1 == value):
                    expressions.tried |= {x} if other is not None else set()
                    return how, n, v, str(bit)
    return None


CONDITIONS = {}  # {shape of a condition: (what condition() found, by the numbers of the values, whether it was only tried)}
LEAST_CONDITION, MOST_CONDITION = 5, 400  # operations
VIA = "%via"


def by_way(expressions, x, homes):
    """(block, {the one before: (operator, a, b), or whether it is so}) for the sign of a value that is
    computed from phis of that block, and from arguments, or None."""
    n, (operations, inputs) = expressions.width_of(x), expressions.order(x)
    phis = [v for v in inputs if v in homes]
    if len(operations) > 6 or len({homes[v] for v in phis}) != 1 or any(v in expressions.definitions for v in inputs if v not in homes):
        return None
    out, tag = {}, next(SERIAL)
    ways = {v: {b: w for w, b in expressions.definitions[v].ways} for v in phis}
    for k, block in enumerate(ways[phis[0]]):
        named = {v: ways[v][block] for v in phis}
        for v in operations:
            named[v] = f"{VIA}{tag}.{k}.{v[1:]}"
            expressions.definitions[named[v]] = llvm.instruction(renamed(expressions.definitions[v].text, named), named[v])
        root = named[x]
        if is_number(root):
            out[block] = bool(int(root) >> (n - 1) & 1)
        elif found := comparison(expressions, root, n):
            out[block] = found
            expressions.tried |= {x} if root in expressions.tried else set()
        else:
            return None
    return homes[phis[0]], out


def written_out(expressions, v, done):
    """The lines that compute a value that by_way() made up."""
    if not v.startswith(VIA) or v in done:
        return []
    done.add(v)
    e = expressions.definitions[v]
    return [*(line for w in e.uses for line in written_out(expressions, w, done)), f"  {v} = {e.text}"]


def edges(expressions, x, inputs, rows, numbers, bit):
    """Rows with the values of each input next to which a bit of x changes, the others being as in some
    row: a limit that no number says, like that of v for `v * 2 + 1 < 512`."""
    operations = expressions.order(x)[0]
    value, out = expressions.compiled(operations, x, inputs), []
    for v in inputs:
        n = expressions.width_of(v)
        if expressions.choices(v) or n < 2:
            continue
        line = sorted({k % 2**n for k in numbers} | {2**k + by for k in range(n) for by in (-1, 0)} | {2**n - 2**k for k in range(n)})
        for row in rows:
            at = lambda k: value(*(k if w == v else row[w] for w in inputs)) >> bit & 1
            signs, found = [at(k) for k in line], 0
            for (low, one), (high, other) in itertools.pairwise(zip(line, signs)):
                if one != other and found < MOST_EDGES:
                    found += 1
                    while high - low > 1:
                        middle = (low + high) // 2
                        low, high = (middle, high) if at(middle) == one else (low, middle)
                    out += [{**row, v: k} for k in (low - 1, low, high, high + 1) if 0 <= k < 2**n]
    return out


def comparison(expressions, x, n):
    """(operator, a, b) of n bits if the highest bit of x is set where a is less than b, else None; for
    `not less`, the operator is that of b and a."""
    operations, inputs = expressions.order(x)
    if len(operations) < 2 or not 0 < len(inputs) <= 4:
        return None
    top = expressions.width_of(x) - 1
    sized = {v: expressions.width_of(v) for v in (*inputs, *operations)}
    values = [v for v in (*inputs, *operations) if v != x and sized[v] == n][:MOST_VALUES]
    numbers = expressions.numbers(operations)
    numbers = sorted({(m + by) % 2**n for k in numbers for m in (k, -k) for by in (-1, 0, 1)} | {0, 1, 2**n - 1}, key=lambda k: min(k, 2**n - k))[:MOST_VALUES]
    rng, columns, signs = random.Random(1), {v: [] for v in values}, []
    choices, rows = {v: set() for v in operations if sized[v] == 1 and v != x} if not top else {}, []
    for number in range(NEAR):
        given, pool = {}, [rng.getrandbits(64), rng.getrandbits(8), 2**63, 2 ** (n - 1), *numbers]
        about = rng.choice(pool)
        for v in inputs:
            few = expressions.choices(v)
            given[v] = (rng.choice(few) if few else rng.choice((about, about, rng.choice(pool), rng.getrandbits(64))) + rng.randrange(-2, 3)) % 2 ** sized[v]
        rows.append(given)
    rows += [{**rows[k % NEAR], v: at % 2 ** sized[v]} for v in inputs if not expressions.choices(v) for k, at in enumerate(numbers)]
    rows += in_parts(expressions, inputs, [{v: rng.getrandbits(sized[v]) for v in inputs} | {v: rng.choice(few) % 2 ** sized[v] for v in inputs if (few := expressions.choices(v))} for _ in range(4)])
    rows += edges(expressions, x, inputs, [rows[k] for k in range(0, NEAR, NEAR // 4)], numbers, top)
    tried = len(rows)
    for number in itertools.count():
        if number == tried:  # what was the same so far, but need not be
            for v, seen in choices.items():
                if len(seen) == 1 and (other := expressions.flipped(v, *seen, rng)):
                    rows += [{**given, **other} for given in rows[:8]]
            # A limit that is one of two may show only at one number, so all are tried with either.
            for v in [v for v in operations if sized[v] == 1 and v != x]:
                of = expressions.order(v)[1]
                free = [w for w in inputs if w not in of and not expressions.choices(w)]
                for value in (0, 1) if free else ():
                    have = next((given for given in rows if expressions.values_of(operations, given)[v] == value), None)
                    rows += [{**have, w: at % 2 ** sized[w]} for w in free for at in numbers] if have else []
        if number == len(rows):
            break
        found = expressions.values_of(operations, rows[number])
        signs.append(found[x] >> top & 1)
        for v, seen in choices.items():
            seen.add(found[v])
        for v in values:
            columns[v].append(found[v])
    if len(set(signs)) == 1:
        return None
    columns |= {str(to_signed(k, n)): [k] * len(signs) for k in numbers}
    simple = {v: k + 100 * len(expressions.order(v)[0]) for k, v in enumerate(columns)}
    wrong = 0
    for a, b in sorted(itertools.permutations(columns, 2), key=lambda pair: simple[pair[0]] + simple[pair[1]]):
        if a.startswith("%") or b.startswith("%"):
            for how in ("ult", "slt") if top else ("ult", "slt", "eq"):
                compare, first = COMPARE[how], None
                for p, q, sign in zip(columns[a], columns[b], signs):
                    same = int(compare(p, q, n)) == sign
                    if first is None:
                        first = same
                    elif same != first:
                        break
                else:
                    said = how if first else {"ult": "uge", "slt": "sge", "eq": "ne"}[how]
                    other = refuted.counterexample(expressions, x, lambda asked: asked.compares(said, a, b, n), STACK)
                    if other is None:
                        return said, a, b
                    if other is refuted.UNKNOWN:
                        expressions.tried.add(x)
                        return said, a, b
                    found = expressions.values_of(operations, other)
                    at = lambda v: found[v] if v.startswith("%") else int(v) % 2**n
                    if int(COMPARE[said](at(a), at(b), n)) == found[x] >> top & 1:
                        expressions.tried.add(x)
                        return said, a, b  # it is none
                    if (wrong := wrong + 1) == MOST_REFUTED:
                        return None
                    signs.append(found[x] >> top & 1)
                    for v, column in columns.items():
                        column.append(at(v))
    return None


def comparisons(ir, name, sampled=None):
    """(the IR with comparisons in place of the arithmetic of their flags, how many)"""
    before, lines, after = split_function(ir, name)
    expressions, found, out, tag, changed = Expressions(lines, lambda v: True), {}, [], next(SERIAL), 0
    homes, late, phis, conditions, made, block = llvm.Blocks(lines).phis, {}, {}, {}, set(), "entry"
    for e in map(parse, lines):
        v = e.args[0] if e.op == "select" or e.op == "br" and e.args else ""
        if v.startswith("%") and v not in conditions and (how := condition(expressions, v)):
            conditions[v] = how
    says = lambda x, how, b: note(sampled, "conditions", block, f"{WRITTEN.get(how, how)}{'' if b.startswith('%') else f' {b}'} in place of {len(expressions.order(x)[0])} operations") if x in expressions.tried else None
    for block, line in placed(lines):
        e = parse(line)
        v, n, shift = e.name, e.wide, e.op == "lshr"
        if v in conditions:
            how, n, a, b = conditions[v]
            says(v, how, b)
            if how in ("set", "clear"):
                out.append(f"  %bit{tag}.{v[1:]} = and i{n} {a}, {to_signed(1 << int(b), n)}")
                how, a, b = "ne" if how == "set" else "eq", f"%bit{tag}.{v[1:]}", "0"
            out.append(f"  {v} = icmp {how} i{n} {a}, {b}")
            changed += 1
            continue
        x, negative = e.args[0] if e.args else "", e.how != "sgt"
        sign = e.args[1] == str(n - 1) if shift else e.op == "icmp" and (e.how, e.args[1]) in (("slt", "0"), ("sgt", "-1"))
        if not sign or not n or not x.startswith("%"):
            out.append(line)
            continue
        if x not in found:
            found[x] = comparison(expressions, x, n)
            if found[x] is None and (ways := by_way(expressions, x, homes)):
                sign, values, (block, ways) = f"%sign{tag}.{len(found)}", [], ways
                for source, way in ways.items():
                    if isinstance(way, bool):
                        values.append(f"[ {str(way).lower()}, %{source} ]")
                    else:
                        late.setdefault(source, []).extend(line for v in way[1:] for line in written_out(expressions, v, made))
                        late[source].append(f"  {sign}.{len(values)} = icmp {way[0]} i{n} {way[1]}, {way[2]}")
                        values.append(f"[ {sign}.{len(values)}, %{source} ]")
                phis.setdefault(block, []).append(f"  {sign} = phi i1 {', '.join(values)}")
                found[x] = sign
        if found[x] is not None:
            says(x, *(("a comparison for each way to it", "%") if isinstance(found[x], str) else found[x][::2]))
        if isinstance(found[x], str):
            out.append(f"  {v} = zext i1 {found[x]} to i{n}" if shift else f"  {v} = xor i1 {found[x]}, {str(not negative).lower()}")
            changed += 1
            continue
        if found[x] is None:
            out.append(line)
            continue
        how, a, b = found[x]
        if not negative:
            how = {"ult": "uge", "slt": "sge", "uge": "ult", "sge": "slt"}[how]
        out.append(f"  {f'%is{tag}.{v[1:]}' if shift else v} = icmp {how} i{n} {a}, {b}")
        if shift:
            out.append(f"  {v} = zext i1 %is{tag}.{v[1:]} to i{n}")
        changed += 1
    if phis:
        out = llvm.inserted(out, phis, late)
    return before + "\n".join(out) + "\n" + after, changed
