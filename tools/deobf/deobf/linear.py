"""Finds the sums that mixed boolean-arithmetic hides, in a function lifted for reading (read.py).

The protector writes a + b + 58 as a hundred operations of &, |, ^, ~ and * by constants. simplify()
evaluates such an expression with chosen values of what it is computed from, takes it to be
constant + factor * input + ..., and where that gives the same as the expression for TRIALS random
values of the inputs, puts it in its place. That is a test and no proof; an expression that such
code hides and that differs from a sum for few values only would be missed.
"""

import itertools
import random
import re

from .locals import DEFINITION, Addresses, split_function

TRIALS = 200
LEAST = 6  # operations that an expression has to have for this to look at it
MOST_INPUTS = 10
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
INTRINSIC = re.compile(r"(?:tail )?call i(\d+) @llvm\.(fshl|fshr|umin|umax)\.i\d+\((.*)\)$")


def to_signed(v, n):
    return v - 2**n if v >> (n - 1) else v


class Expressions:
    def __init__(self, lines):
        self.definitions = dict(m.groups() for line in lines if (m := DEFINITION.match(line)))
        self.parsed = {}

    def parse(self, v):
        """(what gives the value from those of its operands, operands, width), or None for an input."""
        if v not in self.parsed:
            e, out = self.definitions.get(v, ""), None
            if m := OPERATION.match(e):
                f, n = BINARY[m[1]], int(m[2])
                out = (lambda a, b: f(a, b, n)), m.groups()[2:], n, n
            elif m := CAST.match(e):
                n, to = int(m[2]), int(m[4])
                out = (lambda a: to_signed(a, n) if m[1] == "sext" else a), (m[3],), to, n
            elif m := ICMP.match(e):
                c, n = COMPARE[m[1]], int(m[2])
                out = (lambda a, b: int(c(a, b, n))), m.groups()[2:], 1, n
            elif m := SELECT.match(e):
                out = (lambda c, a, b: a if c else b), (m[1], m[3], m[4]), int(m[2]), int(m[2])
            elif m := INTRINSIC.match(e):
                n, kind = int(m[1]), m[2]
                rotate = lambda a, b, by: ((a << n | b) >> (n - by % n if kind == "fshl" else by % n)) if by % n else a if kind == "fshl" else b
                out = (rotate if kind.startswith("fsh") else min if kind == "umin" else max), tuple(p.split()[-1] for p in m[3].split(", ")), n, n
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
        if not e.startswith("phi"):
            return None
        for part in re.findall(r"\[ (\S+), %", e):
            found = [int(part)] if re.fullmatch(r"-?\d+", part) else [] if part == v or part in seen else self.choices(part, (*seen, v))
            if found is None:
                return None
            out += found
        return out or None

    def value(self, operations, root, given):
        values = dict(given)
        for v in operations:
            f, operands, n, wide = self.parse(v)
            mask = 2**wide - 1
            values[v] = f(*[values[o] if o.startswith("%") else {"true": 1, "false": 0}.get(o) if o in ("true", "false") else int(o) & mask for o in operands]) & (2**n - 1)
        return values[root]

    def values(self, inputs, rng):
        """Random values that the inputs may have."""
        given = {}
        for v in inputs:
            n, few = self.width(v), self.choices(v)
            given[v] = rng.choice(few) % 2**n if few else rng.getrandbits(rng.choice((n, n, min(n, 16), min(n, 8))))
        return given

    def always(self, root):
        """The value of a condition, if all values tried of what it is computed from give the same."""
        operations, found = self.order(root)
        rng, out = random.Random(1), set()
        for number in range(TRIALS):
            out.add(self.value(operations, root, self.values(found, rng)))
            if len(out) > 1:
                return None
        return out.pop()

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
        for number in range(TRIALS):
            result, values = at(self.values(found, rng))
            if result != (constant + sum(factors[v] * values[v] for v in factors)) % 2**64:
                return None
        return constant, {v: f for v, f in factors.items() if f}

    def small(self, root):
        """Values that a sum may be of, computed from few others: like a length of 16 bits."""
        out = []
        for v in self.order(root)[0]:
            if v != root and CAST.match(self.definitions[v]) and self.parse(v)[2] == 64 and len(self.order(v)[0]) <= 8:
                out.append(v)
        return out[:12]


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
    found = {}
    for v in dict.fromkeys(wanted):
        if expressions.parse(v) is None or len(expressions.order(v)[0]) < LEAST:
            continue
        small = expressions.small(v)
        for derived in itertools.chain([()], ((s,) for s in small), itertools.combinations(small, 2)):
            result = expressions.sum(v, derived)
            if result and len(result[1]) + 1 < len(expressions.order(v, derived)[0]):
                found[v] = result
                break
    out = []
    for line in lines:
        m = DEFINITION.match(line)
        chain = "%chain." + m[1][1:] if m else None
        if chain in found:
            constant, factors = found[chain]
            last, by = chains[m[1]]
            for number, (v, factor) in enumerate(factors.items()):
                p = f"%sum.{m[1][1:]}.{number}"
                out += [f"  {p}.f = mul i64 {v}, {factor if factor < 2**63 else factor - 2**64}", f"  {p} = getelementptr i8, ptr {last}, i64 {p}.f"]
                last = p
            total = (constant + by) % 2**64
            line = f"  {m[1]} = getelementptr i8, ptr {last}, i64 {total if total < 2**63 else total - 2**64}"
        elif m and m[1] in found:
            constant, factors = found[m[1]]
            last = str(constant if constant < 2**63 else constant - 2**64)
            for number, (v, factor) in enumerate(factors.items()):
                p = f"%sum.{m[1][1:]}.{number}"
                out += [f"  {p}.f = mul i64 {v}, {factor if factor < 2**63 else factor - 2**64}", f"  {p} = add i64 {p}.f, {last}"]
                last = p
            line = f"  {m[1]} = add i64 {last}, 0"
        out.append(line)
    return before + "\n".join(out) + "\n" + after, len(found)
