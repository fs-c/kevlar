"""Writes what a condition asks of a single value, in a function lifted for reading (read.py).

The protector writes `x != 0` as the sign of `(x > 63 ? 0 : x >> min(x, 63)) - x | x`, and `x == 4 || x == 8`
as `(x - 4 & -5) == 0`. conditions() looks for a value that all of a condition goes through, tries
the condition with values of it: numbers in the condition and around them, sums of two, powers of two,
random ones. If it is the other way for a few of them only, it is a comparison with those; if it
changes once from the lowest to the highest, with or without sign, it is a bound. What this finds holds for
all values that were tried: a test, and no proof. So it is only for conditions of that one value, without
products that mix its bits: of another value, or of a hash, a part that holds for few would go unseen.
"""

import itertools
import random
import re

from .hashed import patternless
from .linear import Expressions, to_signed
from .locals import DEFINITION, SERIAL, split_function

NEAR = 24  # operations from the condition to the value that it is of
FEW = 3  # values that are written out
TRIALS = 200
NUMBER = re.compile(r"(?<![\w%.])-?\d+(?![\w.])")


def cuts(expressions, root):
    """[(the only value that a condition is computed from, operations from it on)], the farthest first."""
    out, seen, level = [], {root}, [root]
    while level and len(seen) < NEAR:
        below = []
        for v in level:
            for o in (expressions.parse(v) or ((), ()))[1]:
                if o.startswith("%") and o not in seen:
                    seen.add(o)
                    below.append(o)
        level = below
        for v in below:
            if expressions.width_of(v) in (32, 64):
                operations, inputs = expressions.order(root, (v,))
                if 1 < len(operations) <= NEAR and inputs == [v] and not any(mixes(expressions.definitions[w]) for w in operations):
                    out.append((v, operations))
    return out[::-1]


def mixes(e):
    """Whether it is a product as in a hash: of two values, or with a number that has no pattern."""
    m = re.match(r"mul (?:nuw |nsw )*i(\d+) \S+, (\S+)$", e)
    return bool(m) and (m[2].startswith("%") or patternless(m[2], int(m[1])))


def tried(expressions, operations, n, rng):
    numbers = {int(c) % 2**n for w in operations for c in NUMBER.findall(expressions.definitions[w])}
    numbers |= {-c % 2**n for c in numbers} | {~c % 2**n for c in numbers}
    some = sorted(numbers, key=lambda k: min(k, 2**n - k))[:16]
    near = {(a + b) % 2**n for a, b in itertools.combinations_with_replacement(some, 2)} | numbers | {0}
    near |= {2**k for k in range(n)} | {2**n - 2**k for k in range(n)}
    near = {(v + by) % 2**n for v in near for by in (-1, 0, 1)}
    return near | {rng.getrandbits(rng.choice((n, n, n // 2, 16, 8))) for _ in range(TRIALS)}


def related(numbers, n, rng):
    """Numbers that share a part with some: with one bit changed, or with all above or below one."""
    out = set()
    for x in numbers:
        out |= {(x + by) % 2**n for by in range(-40, 41)} | {x ^ 1 << k for k in range(n)}
        for k in range(1, n):
            for _ in range(3):
                other = rng.getrandbits(n)
                low = (1 << k) - 1
                out |= {x & low | other & ~low, x & ~low | other & low}
    return out


def wanted(expressions, root):
    """(value, bits, how: "in" with numbers, or an operator of icmp with one; whether it is so where the
    condition holds), or None."""
    for v, operations in cuts(expressions, root):
        n = expressions.width_of(v)
        holds = lambda x: expressions.value(operations, root, {v: x})
        order = sorted(tried(expressions, operations, n, random.Random(1)))
        results = {x: holds(x) for x in order}
        true, false = [x for x in order if results[x]], [x for x in order if not results[x]]
        if not true or not false:
            continue
        # A number that was tried can stand for many that were not: `(u32)x == 5` is so for 5 and 2**32 more.
        fits = lambda says, numbers: all(holds(x) == says(x) for x in related(numbers, n, random.Random(2)))
        for some, positive in ((true, True), (false, False)):
            if len(some) <= FEW and fits(lambda x: (x in some) == positive, some):
                return v, n, "in", some, positive
        for sign in ("u", "s"):
            line = sorted(order, key=lambda x: to_signed(x, n)) if sign == "s" else order
            changes = [k for k in range(1, len(line)) if results[line[k]] != results[line[k - 1]]]
            if len(changes) == 1:
                low, high = line[changes[0] - 1], line[changes[0]]
                first = results[low]
                value = (lambda x: to_signed(x, n)) if sign == "s" else (lambda x: x)
                low, high = value(low), value(high)
                while high - low > 1:
                    middle = (low + high) // 2
                    low, high = (middle, high) if holds(middle % 2**n) == first else (low, middle)
                if fits(lambda x: (value(x) < high) == bool(first), [low % 2**n, high % 2**n]):
                    return v, n, sign + "lt", [high % 2**n], bool(first)
    return None


SHAPES = {}  # {shape of a condition: what wanted() found, with the number of the value}


def conditions(ir, name):
    """(the IR with what conditions ask for in place of how, how many)"""
    before, lines, after = split_function(ir, name)
    expressions, out, changed, tag = Expressions(lines, lambda v: True), [], 0, next(SERIAL)
    for line in lines:
        m = DEFINITION.match(line)
        if not m or not re.match(r"icmp |trunc .* to i1$|(and|or|xor) i1 ", m[2]):
            out.append(line)
            continue
        operations = expressions.order(m[1])[0]
        if len(operations) < 2:
            out.append(line)
            continue
        shape, names = expressions.shape(m[1])
        if shape not in SHAPES:
            found = wanted(expressions, m[1])
            SHAPES[shape] = found and (names.index(found[0]), *found[1:])
        found = SHAPES[shape]
        if not found:
            out.append(line)
            continue
        v, (n, how, numbers, positive) = names[found[0]], found[1:]
        if how == "in":
            last = "false"
            for k, x in enumerate(numbers):
                p = f"%of{tag}.{m[1][1:]}.{k}"
                out += [f"  {p}.is = icmp eq i{n} {v}, {to_signed(x, n)}", f"  {p} = or i1 {last}, {p}.is"]
                last = p
        else:
            last = f"%of{tag}.{m[1][1:]}"
            out.append(f"  {last} = icmp {how} i{n} {v}, {to_signed(numbers[0], n)}")
        out.append(f"  {m[1]} = xor i1 {last}, {'false' if positive else 'true'}")
        changed += 1
    return before + "\n".join(out) + "\n" + after, changed
