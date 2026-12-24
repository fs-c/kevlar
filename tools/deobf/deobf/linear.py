"""Finds the sums that mixed boolean-arithmetic hides, in a function lifted for reading (read.py).

The protector writes a + b + 58 as a hundred operations of &, |, ^, ~ and * by constants. simplify()
evaluates such an expression with chosen values of what it is computed from, takes it to be
constant + factor * input + ..., and where that gives the same as the expression for TRIALS random
values of the inputs, puts it in its place. That is a test and no proof; an expression that such
code hides and that differs from a sum for few values only would be missed. Random values hardly
ever make `x == 5` true: a comparison in it that was the same for all of them has to be able to be
either, with the sum still right: with inputs that make it so, if any are found, else for both
values that it may have.

comparisons() finds in the same way what the sign of an expression tells: the flags after `cmp a, b`
are arithmetic in the lift, such as the highest bit of ((a - b ^ a) & (a ^ b)) ^ a - b for a < b.
"""

import itertools
import random
import re

from .locals import DEFINITION, SERIAL, Addresses, split_function
from .semantics import GENERAL

TRIALS = 200
SOLVED = 8  # values for each comparison that is made to hold
LEAST = 6  # operations that an expression has to have for this to look at it
LEAST_ADDRESS = 3  # and an address: one that is not understood keeps all that is on the stack
MOST_INPUTS = 10
STACK = f"@at_entry.i64(i64 {(*GENERAL, 'rsp').index('rsp')})"
WIDTHS = re.compile(r"i(\d+)")
BINARY = {
    "add": lambda a, b, n: a + b, "sub": lambda a, b, n: a - b, "mul": lambda a, b, n: a * b, "and": lambda a, b, n: a & b,
    "or": lambda a, b, n: a | b, "xor": lambda a, b, n: a ^ b, "shl": lambda a, b, n: a << b if b < n else 0, "lshr": lambda a, b, n: a >> b if b < n else 0,
    "ashr": lambda a, b, n: to_signed(a, n) >> min(b, n - 1),
}
COMPARE = {
    "eq": lambda a, b, n: a == b, "ne": lambda a, b, n: a != b, "ult": lambda a, b, n: a < b, "ule": lambda a, b, n: a <= b, "ugt": lambda a, b, n: a > b,
    "uge": lambda a, b, n: a >= b, "slt": lambda a, b, n: to_signed(a, n) < to_signed(b, n), "sle": lambda a, b, n: to_signed(a, n) <= to_signed(b, n),
    "sgt": lambda a, b, n: to_signed(a, n) > to_signed(b, n), "sge": lambda a, b, n: to_signed(a, n) >= to_signed(b, n),
}
FLAGS = r"(?:nuw |nsw |disjoint |exact |nneg |samesign )*"
OPERATION = re.compile(rf"({'|'.join(BINARY)}) {FLAGS}i(\d+) (\S+), (\S+)$")
CAST = re.compile(rf"(zext|sext|trunc) {FLAGS}i(\d+) (\S+) to i(\d+)$")
ICMP = re.compile(rf"icmp {FLAGS}(\w+) i(\d+) (\S+), (\S+)$")
SELECT = re.compile(r"select i1 (\S+), i(\d+) (\S+), i\d+ (\S+)$")
INTRINSIC = re.compile(r"(?:tail )?call i(\d+) @llvm\.(fshl|fshr|umin|umax|smin|smax|usub\.sat|uadd\.sat)\.i\d+\((.*)\)$")


def to_signed(v, n):
    return v - 2**n if v >> (n - 1) else v


class Expressions:
    def __init__(self, lines, evaluated=None):
        """evaluated: whether to go into a comparison, given its name."""
        self.definitions = dict(m.groups() for line in lines if (m := DEFINITION.match(line)))
        self.evaluated = evaluated or (lambda v: v not in self.free)
        self.free = set()  # comparisons that count as inputs, which are 0 or 1
        self.parsed = {}

    def parse(self, v):
        """(what gives the value from those of its operands, operands, width), or None for an input."""
        if v not in self.parsed:
            e, out = re.sub(r"range\([^)]*\) ", "", self.definitions.get(v, "")), None
            if m := OPERATION.match(e):
                f, n = BINARY[m[1]], int(m[2])
                out = (lambda a, b: f(a, b, n)), m.groups()[2:], n, n
            elif m := CAST.match(e):
                n, to = int(m[2]), int(m[4])
                out = (lambda a: to_signed(a, n) if m[1] == "sext" else a), (m[3],), to, n
            elif (m := ICMP.match(e)) and self.evaluated(v):
                c, n = COMPARE[m[1]], int(m[2])
                out = (lambda a, b: int(c(a, b, n))), m.groups()[2:], 1, n
            elif m := SELECT.match(e):
                out = (lambda c, a, b: a if c else b), (m[1], m[3], m[4]), int(m[2]), int(m[2])
            elif m := INTRINSIC.match(e):
                n, kind = int(m[1]), m[2]
                rotate = lambda a, b, by: ((a << n | b) >> (n - by % n if kind == "fshl" else by % n)) if by % n else a if kind == "fshl" else b
                by_sign = lambda pick: lambda a, b: pick(a, b, key=lambda v: to_signed(v, n))
                every = {"umin": min, "umax": max, "smin": by_sign(min), "smax": by_sign(max), "usub.sat": lambda a, b: max(a - b, 0), "uadd.sat": lambda a, b: min(a + b, 2**n - 1)}
                out = every.get(kind, rotate), tuple(p.split()[-1] for p in m[3].split(", ")), n, n
            self.parsed[v] = out
        return self.parsed[v]

    def order(self, root, inputs=()):
        """What a value is computed from, operands first: (operations, inputs)."""
        operations, found, seen, stack = [], [], set(), [(root, False)]
        while stack:
            v, done = stack.pop()
            if done:
                operations.append(v)
            elif v.startswith("%") and v not in seen:
                seen.add(v)
                parsed = None if v in inputs and v != root else self.parse(v)
                if parsed is None:
                    found.append(v)
                else:
                    stack.append((v, True))
                    stack += [(o, False) for o in parsed[1]]
        return operations, found

    def shape(self, root):
        """(what a value is computed from, whatever the names are, the values in the order of that)"""
        operations, inputs = self.order(root)
        names = {v: f"%{number}" for number, v in enumerate((*inputs, *operations))}
        text = [f"{self.width(v)} {self.choices(v)} {STACK in self.definitions.get(v, '')}" for v in inputs]
        for v in operations:
            e = f"chain {self.parsed[v][1]}" if v.startswith("%chain.") else self.definitions[v]
            text.append(re.sub(r"%[\w.$-]+", lambda m: names.get(m[0], m[0]), e))
        return "\n".join(text), list(names)

    def width(self, v):
        """The bits that an input may have set."""
        e = self.definitions.get(v, "")
        if e.startswith("icmp"):
            return 1
        if m := CAST.match(e):
            return int(m[2]) if m[1] != "trunc" else int(m[4])
        m = re.match(r"(?:phi|load) i(\d+)\b", e)
        return int(m[1]) if m else 64

    def choices(self, v, seen=()):
        """The values of an input that is one of a few constants, also by way of other inputs."""
        e, out = self.definitions.get(v, ""), []
        parts = re.findall(r"\[ (\S+), %", e) if e.startswith("phi") else re.findall(r", i\d+ ([^\s,]+)", e) if seen and e.startswith("select") else None
        if parts is None:
            return None
        for part in parts:
            found = [int(part)] if re.fullmatch(r"-?\d+", part) else [] if part == v or part in seen else self.choices(part, (*seen, v))
            if found is None:
                return None
            out += found
        return out or None

    def width_of(self, v):
        """The bits of a value's type."""
        parsed, e = self.parse(v), self.definitions.get(v, "")
        if parsed:
            return parsed[2]
        if m := re.match(r"extractvalue \{ (.*?) \} \S+, (\d+)$", e):
            return int(m[1].split(", ")[int(m[2])].lstrip("i"))
        e = re.sub(r"range\([^)]*\) |\b(?:noundef|atomic|volatile) ", "", e)
        m = re.match(r"(?:tail )?(?:phi|load|call|freeze|select i1 \S+,|extractelement <\d+ x|atomicrmw (?:volatile )?\w+ ptr [^,]+,|\w+) (?:nuw |nsw |disjoint |exact |nneg )*i(\d+)\b", e)
        return 1 if e.startswith("icmp") else int(e.rsplit(" to i", 1)[1]) if " to i" in e else int(m[1]) if m else 64

    def as_wide(self, v, prefix, out):
        """An input as 64 bits."""
        if (n := self.width_of(v)) == 64:
            return v
        out.append(f"  {prefix}.w = zext i{n} {v} to i64")
        return f"{prefix}.w"

    def value(self, operations, root, given):
        return self.values_of(operations, given)[root]

    def compiled(self, operations, root, inputs):
        """value() as a function of the values of inputs, in that order: worth it for many of them."""
        names, functions, lines = {v: f"x{k}" for k, v in enumerate(inputs)}, {}, []
        for number, v in enumerate(operations):
            f, operands, n, wide = self.parse(v)
            functions[f"f{number}"] = f
            of = [names[o] if o.startswith("%") else str({"true": 1, "false": 0}[o] if o in ("true", "false") else int(o) % 2**wide) for o in operands]
            names[v] = f"v{number}"
            lines.append(f"    v{number} = f{number}({', '.join(of)}) & {2**n - 1}")
        exec("\n".join([f"def function({', '.join(f'x{k}' for k in range(len(inputs)))}):", *lines, f"    return {names[root]}"]), functions)
        return functions["function"]

    def values_of(self, operations, given):
        values = dict(given)
        for v in operations:
            f, operands, n, wide = self.parse(v)
            mask = 2**wide - 1
            values[v] = f(*[values[o] if o.startswith("%") else {"true": 1, "false": 0}.get(o) if o in ("true", "false") else int(o) & mask for o in operands]) & (2**n - 1)
        return values

    def values(self, inputs, rng):
        """Random values that the inputs may have."""
        given = {}
        for v in inputs:
            n, few = self.width(v), self.choices(v)
            if STACK in self.definitions.get(v, ""):  # an address of a stack: aligned, and large
                given[v] = 0xFFFFF80000000008 + (rng.getrandbits(40) << 4)
                continue
            given[v] = rng.choice(few) % 2**n if few else rng.getrandbits(rng.choice((n, n, min(n, 16), min(n, 8))))
        return given

    def always(self, root):
        """The value of a condition, if all values tried of what it is computed from give the same."""
        return next(iter(out)) if len(out := self.outcomes(root)) == 1 else None

    def outcomes(self, root, solved=()):
        """What a condition is for some values of what it is computed from. solved: inputs that are also
        given the values for which comparisons on the way hold, as random ones never are the end of a table."""
        operations, found = self.order(root)
        rng, out = random.Random(1), set()
        for number in range(TRIALS):
            out.add(self.value(operations, root, self.values(found, rng)))
            if len(out) > 1:
                return out
        equal = [v for v in operations if v != root and re.match(r"icmp (samesign )?(eq|ne) ", self.definitions.get(v, ""))] if solved else []
        for _ in range(SOLVED if equal else 0):
            given = self.values(found, rng)
            values = self.values_of(operations, given)
            for v in equal:
                a, b = self.parse(v)[1]
                number = lambda o, values: values[o] if o.startswith("%") else int(o) if re.fullmatch(r"-?\d+", o) else 0
                n, inputs = self.parse(v)[3], self.order(v)[1]
                by = (number(a, values) - number(b, values)) % 2**n
                for x in inputs:
                    for way in (by, -by) if x in solved else ():
                        tried = self.values_of(operations, given | {x: (given[x] + way) % 2 ** self.width(x)})
                        if (number(a, tried) - number(b, tried)) % 2**n == 0:
                            out.add(tried[root])
                            if len(out) > 1:
                                return out
        return out

    def sum(self, root, derived=()):
        """(constant, {value: factor}) if a 64-bit value is that sum for all values tried, else None.
        The values are inputs, or `derived` ones, which stand for the inputs that they come from."""
        operations, found = self.order(root)
        orders = {v: self.order(v) for v in derived}
        if not found or len(found) > MOST_INPUTS or any(not set(o[1]) <= set(found) for o in orders.values()):
            return None
        rng, zero = random.Random(1), {v: 0 for v in found}

        def at(given):
            return self.value(operations, root, given), {**given, **{v: self.value(o[0], v, given) for v, o in orders.items()}}

        start, values = at(zero)
        factors = {v: (at({**zero, v: 1})[0] - start) % 2**64 for v in found if not any(v in o[1] for o in orders.values())}
        for v, order in orders.items():
            for number in range(TRIALS):
                result, changed = at({**zero, **self.values(order[1], rng)})
                by = changed[v] - values[v]
                if by % 2 and all(changed[w] == values[w] for w in orders if w != v):
                    factors[v] = (result - start) * pow(by, -1, 2**64) % 2**64
                    break
            else:
                return None
        constant = (start - sum(factors[v] * values[v] for v in factors)) % 2**64
        compared = {v: set() for v in operations if self.definitions.get(v, "").startswith("icmp")}
        for number in range(TRIALS):
            given = self.values(found, rng)
            every = self.values_of(operations, given)
            result, values = every[root], {**given, **{v: every[v] if v in every else self.value(o[0], v, given) for v, o in orders.items()}}
            if result != (constant + sum(factors[v] * values[v] for v in factors)) % 2**64:
                return None
            for v, seen in compared.items():
                seen.add(every[v])
        same = set()
        for v, seen in compared.items():
            if len(seen) == 1 and not self.random(v) and not self.constant(v):
                other = self.flipped(v, seen.pop(), rng)
                if other is None:
                    same.add(v)
                for number in range(8 if other else 0):
                    result, values = at({**self.values(found, rng), **other})
                    if result != (constant + sum(factors[v] * values[v] for v in factors)) % 2**64:
                        return None
        if same:
            self.set_free(same)
            again = self.sum(root, derived)
            self.set_free(set())
            return again and self.sum_of_kept(again, (constant, {v: f for v, f in factors.items() if f}))
        return constant, {v: f for v, f in factors.items() if f}

    def constant(self, v):
        """Whether a condition is the same for all values of the few bits that it depends on."""
        narrow = [w for w in self.order(v)[0] if w != v and re.match(r"trunc ", self.definitions[w]) and self.parse(w)[2] <= 8]
        operations, inputs = self.order(v, narrow)
        widths = [self.width_of(w) for w in inputs]
        if sum(widths) > 12:
            return False
        seen = set()
        for bits in range(2 ** sum(widths)):
            given = {}
            for w, n in zip(inputs, widths):
                given[w], bits = bits % 2**n, bits >> n
            seen.add(self.value(operations, v, given))
        return len(seen) == 1

    def flipped(self, v, value, rng):
        """Values of the inputs of a comparison that make it differ from a value, or None."""
        operations, inputs = self.order(v)
        numbers = {int(c) for w in operations for c in re.findall(r"(?<![\w%.])-?\d+(?![\w.])", self.definitions[w])}
        special = sorted({m + by for k in (0, 2**63, *numbers) for m in (k, -k) for by in (-2, -1, 0, 1, 2)})
        for number in range(TRIALS * 2):
            about = rng.choice(special)
            given = self.values(inputs, rng)
            for w in inputs:
                if not self.choices(w) and rng.random() < 0.8:
                    given[w] = (about if rng.random() < 0.5 else rng.choice(special)) % 2 ** self.width(w)
            if self.value(operations, v, given) != value:
                return given
        return None

    def depends(self, v, on):
        """Whether a value changes with some of its inputs, the others being the same."""
        operations, inputs = self.order(v)
        rng = random.Random(1)
        for number in range(TRIALS):
            given = self.values(inputs, rng)
            other = self.values(inputs, rng)
            if self.value(operations, v, given) != self.value(operations, v, {**given, **{w: other[w] for w in on}}):
                return True
        return False

    def set_free(self, comparisons):
        for v in self.free | comparisons:
            self.parsed.pop(v, None)
        self.free = self.free | comparisons if comparisons else set()

    def sum_of_kept(self, one, other):
        return one if one == other else None

    def random(self, v):
        """Whether a comparison is of the size of a hash: that hardly ever is small, or large."""
        m = ICMP.match(self.definitions[v])
        if m[1] in ("eq", "ne"):
            return False
        return any(re.match(r"mul (?:nuw |nsw )*i64 \S+, -?\d{11,}$", self.definitions.get(w, "")) for o in m.groups()[2:] for w in self.order(o)[0])

    def small(self, root):
        """Values that a sum may be of, computed from few others: like a length of 16 bits."""
        out = []
        for v in self.order(root)[0]:
            if v != root and CAST.match(self.definitions[v]) and self.parse(v)[2] == 64 and len(self.order(v)[0]) <= 8:
                out.append(v)
        return out[:12]


SUMS = {}  # {shape of an expression: the sum that it is, of the numbers of its values, or None}


def simplify(ir, name):
    """(the IR with sums in place of what hides them, how many)"""
    before, lines, after = split_function(ir, name)
    expressions, wanted = Expressions(lines), []
    for line in lines:
        m = DEFINITION.match(line)
        if m is None or m[2].startswith(("getelementptr", "icmp", "phi")) or " call i64 (...) " in line or m[2].startswith("trunc"):
            wanted += re.findall(r"i64 (%[\w.$-]+)", line) + re.findall(r"\[ (%[\w.$-]+), %", line if " phi i64 " in line else "")
    # An address: a base and a sum that is spread over a chain of getelementptr.
    addresses, chains = Addresses(lines, "\0"), {}
    for p in dict.fromkeys(p for line in lines if " getelementptr " not in line for p in re.findall(r"ptr (?:captures\(none\) )?(%[\w.$-]+)", line)):
        base, terms, constant = addresses.pointer(p)
        if len(terms) > 1:
            chains[p] = base, constant
            expressions.definitions["%chain." + p[1:]] = "chain"
            expressions.parsed["%chain." + p[1:]] = (lambda *a: sum(a)), terms, 64, 64
            wanted.append("%chain." + p[1:])
    # What is equal: the difference of the two is a sum that is 0, where neither of them is one.
    equal = {}
    for line in lines:
        if m := re.match(r"\s+(%[\w.$-]+) = icmp (?:samesign )?(?:eq|ne) i64 (%[\w.$-]+), (%[\w.$-]+)$", line):
            v = equal[m[1]] = "%equal." + m[1][1:]
            expressions.definitions[v], expressions.parsed[v] = "equal", ((lambda a, b: a - b), m.groups()[1:], 64, 64)
            wanted.append(v)
    found, tag = {}, next(SERIAL)
    wanted = list(dict.fromkeys(wanted))
    for v in wanted:  # which grows
        # Where a mask or a shift is not a sum, what it is of may be one: `(size - 4 & ~4) == 0`.
        under = re.match(r"(?:and|or|xor|shl|lshr|ashr) (?:nuw |nsw |disjoint |exact )*i64 (%[\w.$-]+), -?\d+$", expressions.definitions.get(v, ""))
        if under and under[1] not in wanted:
            wanted.append(under[1])
        if expressions.parse(v) is None or len(expressions.order(v)[0]) < (LEAST_ADDRESS if v.startswith("%chain.") else LEAST):
            continue
        shape, names = expressions.shape(v)
        if shape in SUMS:
            if SUMS[shape]:
                found[v] = SUMS[shape][0], {names[number]: factor for number, factor in SUMS[shape][1].items()}
            continue
        SUMS[shape] = None
        small = expressions.small(v)
        for derived in itertools.chain([()], ((s,) for s in small), itertools.combinations(small, 2)):
            result = expressions.sum(v, derived)
            if result and len(result[1]) + 1 < len(expressions.order(v, derived)[0]):
                found[v] = result
                SUMS[shape] = result[0], {names.index(w): factor for w, factor in result[1].items()}
                break
    out = []
    for line in lines:
        m = DEFINITION.match(line)
        chain = "%chain." + m[1][1:] if m else None
        if chain in found:
            constant, factors = found[chain]
            last, by = chains[m[1]]
            for number, (v, factor) in enumerate(factors.items()):
                p = f"%sum{tag}.{m[1][1:]}.{number}"
                v = expressions.as_wide(v, p, out)
                out += [f"  {p}.f = mul i64 {v}, {factor if factor < 2**63 else factor - 2**64}", f"  {p} = getelementptr i8, ptr {last}, i64 {p}.f"]
                last = p
            total = (constant + by) % 2**64
            line = f"  {m[1]} = getelementptr i8, ptr {last}, i64 {total if total < 2**63 else total - 2**64}"
        elif m and (m[1] in found or equal.get(m[1]) in found):
            constant, factors = found[m[1] if m[1] in found else equal[m[1]]]
            last = str(constant if constant < 2**63 else constant - 2**64)
            for number, (v, factor) in enumerate(factors.items()):
                p = f"%sum{tag}.{m[1][1:]}.{number}"
                v = expressions.as_wide(v, p, out)
                out += [f"  {p}.f = mul i64 {v}, {factor if factor < 2**63 else factor - 2**64}", f"  {p} = add i64 {p}.f, {last}"]
                last = p
            line = f"  {m[1]} = add i64 {last}, 0" if m[1] in found else re.sub(r"i64 .*", f"i64 {last}, 0", line)
        out.append(line)
    return before + "\n".join(out) + "\n" + after, len(found)


def masks(ir, name):
    """(the IR with `x & mask` or `(x & mask) ^ bits` in place of what does that part by part, how many):
    of one value, where each bit of the result is for all values tried what the same bit of it says."""
    before, lines, after = split_function(ir, name)
    expressions, out, changed, tag = Expressions(lines), [], 0, next(SERIAL)
    for line in lines:
        m = re.match(r"\s+(%[\w.$-]+) = (?:or|and|xor) (?:disjoint )?i(32|64) ", line)
        out.append(line)
        if not m or expressions.parse(m[1]) is None:
            continue
        (operations, inputs), n = expressions.order(m[1]), int(m[2])
        if len(inputs) != 1 or len(operations) < 5 or expressions.width_of(inputs[0]) != n:
            continue
        rng, at = random.Random(1), lambda x: expressions.value(operations, m[1], {inputs[0]: x}) % 2**n
        flip = at(0)
        mask = at(2**n - 1) ^ flip
        tried = [*(1 << k for k in range(n)), *(rng.getrandbits(n) for _ in range(TRIALS))]
        if all(at(x) == (x & mask) ^ flip for x in tried):
            out[-1:] = [f"  %mask{tag}.{changed} = and i{n} {inputs[0]}, {mask}", f"  {m[1]} = xor i{n} %mask{tag}.{changed}, {flip}"]
            changed += 1
    return before + "\n".join(out) + "\n" + after, changed


NEAR = 160  # sets of values that a comparison is tried with
MOST_VALUES = 24  # that it may be of


def comparison(expressions, x, n):
    """(operator, a, b) if the sign of x, of n bits, is set where a is less than b, else None; for
    `not less`, the operator is that of b and a."""
    operations, inputs = expressions.order(x)
    if len(operations) < 2 or not 0 < len(inputs) <= 4:
        return None
    sized = {v: expressions.width_of(v) for v in (*inputs, *operations)}
    values = [v for v in (*inputs, *operations) if v != x and sized[v] == n][:MOST_VALUES]
    numbers = {int(c) for v in operations for c in re.findall(r"(?<![\w%.])-?\d+(?![\w.])", expressions.definitions[v])}
    numbers = sorted({(m + by) % 2**n for k in numbers for m in (k, -k) for by in (-1, 0, 1)} | {0}, key=lambda k: min(k, 2**n - k))[:MOST_VALUES]
    rng, columns, signs = random.Random(1), {v: [] for v in values}, []
    for number in range(NEAR):
        given, pool = {}, [rng.getrandbits(64), rng.getrandbits(8), 2**63, 2 ** (n - 1), *numbers]
        about = rng.choice(pool)
        for v in inputs:
            few = expressions.choices(v)
            given[v] = (rng.choice(few) if few else rng.choice((about, about, rng.choice(pool), rng.getrandbits(64))) + rng.randrange(-2, 3)) % 2 ** sized[v]
        found = expressions.values_of(operations, given)
        signs.append(found[x] >> (n - 1) & 1)
        for v in values:
            columns[v].append(found[v])
    if len(set(signs)) == 1:
        return None
    columns |= {str(to_signed(k, n)): [k] * NEAR for k in numbers}
    for a, b in itertools.permutations(columns, 2):
        if a.startswith("%") or b.startswith("%"):
            for how in ("ult", "slt"):
                less = [int(COMPARE[how](p, q, n)) for p, q in zip(columns[a], columns[b])]
                if less == signs:
                    return how, a, b
                if all(p != q for p, q in zip(less, signs)):
                    return how[0] + "ge", a, b
    return None


def comparisons(ir, name):
    """(the IR with comparisons in place of the arithmetic of their flags, how many)"""
    before, lines, after = split_function(ir, name)
    expressions, found, out, tag = Expressions(lines), {}, [], next(SERIAL)
    for line in lines:
        m = re.match(r"\s+(%[\w.$-]+) = icmp (slt|sgt) i(\d+) (%[\w.$-]+), (0|-1)$", line)
        shift = re.match(r"\s+(%[\w.$-]+) = lshr (?:exact )?i(\d+) (%[\w.$-]+), (\d+)$", line)
        if m and (m[2] == "slt") == (m[5] == "0"):
            x, n, negative = m[4], int(m[3]), m[2] == "slt"
        elif shift and int(shift[4]) == int(shift[2]) - 1:
            x, n, negative = shift[3], int(shift[2]), True
        else:
            out.append(line)
            continue
        if x not in found:
            found[x] = comparison(expressions, x, n)
        if found[x] is None:
            out.append(line)
            continue
        how, a, b = found[x]
        if not negative:
            how = {"ult": "uge", "slt": "sge", "uge": "ult", "sge": "slt"}[how]
        v = m[1] if m else shift[1]
        out.append(f"  {v if m else f'%is{tag}.{v[1:]}'} = icmp {how} i{n} {a}, {b}")
        if shift:
            out.append(f"  {v} = zext i1 %is{tag}.{v[1:]} to i{n}")
    return before + "\n".join(out) + "\n" + after, sum(a != b for a, b in zip(lines, out)) and sum(f is not None for f in found.values())
