"""Writes what a condition asks of a single value, in a function lifted for reading (read.py).

The protector writes `x != 0` as the sign of `(x > 63 ? 0 : x >> min(x, 63)) - x | x`, and `x == 4 || x == 8`
as `(x - 4 & -5) == 0`. conditions() looks for a value that all of a condition goes through, tries
the condition with values of it: numbers in the condition and around them, sums of two, powers of two,
random ones, and all of up to 16 bits. If it is the other way for a few of them only, it is a comparison with those; if it
changes once from the lowest to the highest, with or without sign, it is a bound. That holds for the values that were tried, and
a part that holds for few others would go unseen: `x == 7 || x * 5 == 0x1234567`. So a solver is asked for a value for which
the two differ (refuted.py), which is then tried with the others. Where it does not find out, the heading says so. This is only for
conditions of that one value, without products that mix its bits, and of single bits, for each case.
"""

import bisect
import itertools
import random

from ..base.ir import NOTHING, SERIAL, parse, placed, split_function
from ..machine.predicates import patternless
from . import refuted
from .linear import SIZES, STACK, WRITTEN, Expressions, note, to_signed

NEAR = 24  # values that are looked at as the one that a condition is of, from the condition on
MOST = 400  # operations between the two: the lowest bit that is set (bsf) is 200
FEW = 3  # values that are written out
TRIALS = 200
ALL_OF = 16  # bits of a value of which all numbers are tried
BITS = 2  # single bits that a condition may be of too: all cases of them are looked at
LEAST = 2  # operations that it then has more of: two are one with a bit, as they should be
ROUNDS = 8  # how often what is found is something else for a value that the solver gives


def cuts(expressions, root):
    """[(the only value that a condition is computed from, but for single bits, operations from it on,
    those bits)], the farthest first."""
    out, seen, level = [], {root}, [root]
    every = [(w, [o for o in expressions.parse(w).args if o.startswith("%")]) for w in expressions.order(root)[0]]
    while level and len(seen) < NEAR:
        below = []
        for v in level:
            for o in (expressions.parse(v) or NOTHING).args:
                if o.startswith("%") and o not in seen:
                    seen.add(o)
                    below.append(o)
        level = below
        for v in below:
            if expressions.width_of(v) in SIZES:
                operations, bits, on = [], [], {v}  # on: v, and what is computed from it
                for w, of in every:
                    if not on.isdisjoint(of):
                        operations.append(w)
                        on.add(w)
                        bits += [o for o in of if o not in on and o not in bits]
                        if len(operations) > MOST or len(bits) > BITS:
                            break
                else:
                    enough = len(operations) > (LEAST if bits else 1)
                    if enough and operations[-1] == root and all(is_bit(expressions, o) for o in bits) and not any(mixes(expressions.definitions[w]) for w in operations):
                        out.append((v, operations, bits))
    return out[::-1]


def is_bit(expressions, v):
    """Whether a value is 0 or 1."""
    e = expressions.definitions[v]
    if expressions.width_of(v) == 1 or e.op == "and" and e.args[1] == "1" or e.op == "zext" and e.wide == 1:
        return True
    return e.op == "lshr" and e.args[1] == str(e.bits - 1) or e.op == "zext" and is_bit(expressions, e.args[0])


def mixes(e):
    """Whether it is a product as in a hash: of two values, or with a number that has no pattern."""
    return e.op == "mul" and (e.args[1].startswith("%") or patternless(e.args[1], e.bits))


def tried(expressions, operations, n, rng, more=()):
    numbers = {c % 2**n for c in expressions.numbers(operations)}
    numbers |= {-c % 2**n for c in numbers} | {~c % 2**n for c in numbers}
    some = sorted(numbers, key=lambda k: min(k, 2**n - k))[:16]
    near = {(a + b) % 2**n for a, b in itertools.combinations_with_replacement(some, 2)} | numbers | {0}
    near |= {2**k for k in range(n)} | {2**n - 2**k for k in range(n)}
    near = {(v + by) % 2**n for v in near for by in (-1, 0, 1)}
    return near | {rng.getrandbits(rng.choice((n, n, n // 2, 16, 8))) for _ in range(TRIALS)} | {x % 2**n for x in more}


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


def wanted(expressions, root, more):
    """(value, how many of its low bits, [what asks() says of these for each case of the single bits], the
    single bits, the operations from it on), or None. more: values to try, too."""
    for v, operations, bits in cuts(expressions, root):
        whole = expressions.width_of(v)
        for n in (whole, 32, 8) if whole == 64 else (whole,):
            cases = asked(expressions, root, v, n, operations, bits, more)
            # A range is two operations, and a part one more: what is found should not be found again.
            shortest = 1 + (n < whole) + any(case and case[0] == "range" for case in cases or ())
            if cases and any(numbers for _, numbers, _ in cases) and len(operations) > shortest:
                return v, n, cases, bits, operations
    return None


def settled(expressions, root):
    """(value, bits, cases, single bits as wanted() has them, whether this is proven), or None if the solver has values
    against all that is found."""
    more = []
    for _ in range(ROUNDS):
        if not (found := wanted(expressions, root, more)):
            return None
        v, n, cases, bits, operations = found
        if n == expressions.width_of(v) <= ALL_OF:
            return *found[:4], True  # all of them were tried
        other = refuted.counterexample(expressions, root, lambda question: formula(question, v, n, cases, bits), STACK, cut=(operations, [v, *bits]))
        if other in (None, refuted.UNKNOWN):
            return *found[:4], other is None
        more.append(other[v])
    return None


def formula(question, v, n, cases, bits):
    """What `cases` say of a value, as a condition for the solver."""
    ast, x = question.ast, question.operand(v, n)
    one, no = ast.bv(1, 1), ast.bv(0, 1)

    def of(case):
        how, numbers, positive = case
        some = [ast.bv(number, n) for number in numbers]
        if how == "range":
            holds = ast.bvult(ast.bvsub(x, some[0]), ast.bvsub(some[1], some[0]))
        elif how == "in":
            same = [ast.equal(x, number) for number in some]
            holds = ast.lor(same) if len(same) > 1 else same[0] if same else ast.equal(one, no)
        else:
            holds = getattr(ast, f"bv{how}")(x, some[0])
        return ast.ite(holds, *((one, no) if positive else (no, one)))

    values = [of(case) for case in cases]
    for bit in reversed(bits):  # the last bit changes fastest
        node = question.nodes[bit]
        size = node.getBitvectorSize()
        question.limits.append(ast.bvule(node, ast.bv(1, size)))
        values = [ast.ite(ast.equal(node, ast.bv(1, size)), values[k + 1], values[k]) for k in range(0, len(values), 2)]
    return ast.equal(values[0], one)


class Above(Exception):
    """A condition of a part of a value changes with what is above the part."""


def asked(expressions, root, v, n, operations, bits, more):
    """[what asks() says of the low n bits of a value, for each case of the single bits], or None."""
    whole, rng, cases = expressions.width_of(v), random.Random(3), []
    order = sorted(tried(expressions, operations, n, random.Random(1), more))
    value, values = (expressions.compiled(operations, root, [v, *bits], each) for each in (False, True))

    def holds(x):
        # What is above the part must not matter. With one number above each, it did not show for a mask that
        # is 0 or -1: 0 was tried below a number, and 1 below 0.
        if n == whole:
            return value(x, *known)
        some = {bool(value(x | above >> n << n, *known)) for above in (0, 2**whole - 1, rng.getrandbits(whole), 1 << rng.randrange(n, whole), *more)}
        if len(some) > 1:
            raise Above
        return some.pop()

    def hold(numbers):
        """holds() of many."""
        if n == whole:
            return values(numbers, *known)
        drawn = [(rng.getrandbits(whole), 1 << rng.randrange(n, whole)) for _ in numbers]
        first = values(numbers, *known)
        for above in ([2**whole - 1] * len(drawn), *zip(*drawn), *([x] * len(drawn) for x in more)):
            if values([x | a >> n << n for x, a in zip(numbers, above)], *known) != first:
                raise Above
        return first

    try:
        for known in itertools.product((0, 1), repeat=len(bits)):
            cases.append(asks(holds, hold, order, n))
            if cases[-1] is None:
                return None
    except Above:
        return None
    return cases


def asks(holds, hold, order, n):
    """("in", numbers, whether it is so for these), or an operator of icmp with one, or "range" with the
    first and the one after the last, or None where it is none of these: of a condition, by the numbers to
    try. holds: whether it is so for a number; hold: for each of a list."""
    order = list(range(2**n)) if n <= ALL_OF else order
    results = hold(order)
    true, false = [x for x, so in zip(order, results) if so], [x for x, so in zip(order, results) if not so]
    # A number that was tried can stand for many that were not: `(u32)x == 5` is so for 5 and 2**32 more.
    fits = lambda says, numbers: all(holds(x) == says(x) for x in related(numbers, n, random.Random(2)))
    for some, positive in ((true, True), (false, False)):
        if len(some) <= FEW and fits(lambda x: (x in some) == positive, some):
            return "in", some, positive
    negative = bisect.bisect_left(order, 2 ** (n - 1))  # where these start, which come first with a sign
    for sign in ("u", "s"):
        value = (lambda x: to_signed(x, n)) if sign == "s" else (lambda x: x)
        line, so = (order[negative:] + order[:negative], results[negative:] + results[:negative]) if sign == "s" else (order, results)
        changes = [k for k, (one, other) in enumerate(itertools.pairwise(so), 1) if one != other]
        if len(changes) == 1:
            first, low, high = so[changes[0] - 1], value(line[changes[0] - 1]), value(line[changes[0]])
            while high - low > 1:
                middle = (low + high) // 2
                low, high = (middle, high) if holds(middle % 2**n) == first else (low, middle)
            if fits(lambda x: (value(x) < high) == bool(first), [low % 2**n, high % 2**n]):
                return sign + "lt", [high % 2**n], bool(first)
    changes = [k for k, (one, other) in enumerate(itertools.pairwise(results), 1) if one != other]
    if len(changes) == 2:
        ends = []
        for k in changes:
            low, high = order[k - 1], order[k]
            while high - low > 1:
                middle = (low + high) // 2
                low, high = (middle, high) if holds(middle) == results[k - 1] else (low, middle)
            ends.append(high)
        inside = bool(results[changes[0]])
        if fits(lambda x: (ends[0] <= x < ends[1]) == inside, [*ends, ends[0] - 1, ends[1] - 1]):
            return "range", ends, inside
    return None


def write(prefix, v, n, asked, out):
    """The i1 for what asks() says of a value; adds what computes it to out."""
    how, numbers, positive = asked
    last = "false"
    if how == "range":
        out += [f"  {prefix}.from = add i{n} {v}, {to_signed(-numbers[0], n)}", f"  {prefix}.in = icmp ult i{n} {prefix}.from, {to_signed(numbers[1] - numbers[0], n)}"]
        last, numbers = f"{prefix}.in", ()
    for k, x in enumerate(numbers):
        out += [f"  {prefix}.{k}.is = icmp {'eq' if how == 'in' else how} i{n} {v}, {to_signed(x, n)}", f"  {prefix}.{k} = or i1 {last}, {prefix}.{k}.is"]
        last = f"{prefix}.{k}"
    out.append(f"  {prefix} = xor i1 {last}, {'false' if positive else 'true'}")
    return prefix


def said(asked, n):
    """What asks() says, for a reader."""
    how, numbers, positive = asked
    numbers = [str(to_signed(x, n)) for x in numbers]
    if how == "in":
        return f"{'==' if positive else '!='} {' or '.join(numbers)}" if numbers else f"always {str(not positive).lower()}"
    return f"{'' if positive else 'not '}{f'from {numbers[0]} to before {numbers[1]}' if how == 'range' else f'{WRITTEN[how]} {numbers[0]}'}"


SHAPES = {}  # {shape of a condition: what settled() found, with the numbers of the values}


def conditions(ir, name, sampled=None):
    """(the IR with what conditions ask for in place of how, how many)"""
    before, lines, after = split_function(ir, name)
    lines, changed = shorter(lines, sampled)
    return before + "\n".join(lines) + "\n" + after, changed


def shorter(lines, sampled=None):
    """The same of the lines of a function."""
    expressions, out, changed, tag = Expressions(lines, lambda v: True), [], 0, next(SERIAL)
    for block, line in placed(lines):
        e = parse(line)
        if e.bits == 1 and e.op in ("icmp", "trunc", "and", "or", "xor") and len(expressions.order(e.name)[0]) > 1:
            shape, names = expressions.shape(e.name)
            if shape not in SHAPES:
                found = settled(expressions, e.name)
                SHAPES[shape] = found and (names.index(found[0]), *found[1:3], [names.index(b) for b in found[3]], found[4])
            if found := SHAPES[shape]:
                v, n, cases, bits = names[found[0]], *found[1:3], [names[k] for k in found[3]]
                prefix = f"%of{tag}.{e.name[1:]}"
                if not found[4]:
                    for case in cases:
                        note(sampled, "conditions", block, f"{said(case, n)} in place of {len(expressions.order(e.name)[0])} operations")
                if n < expressions.width_of(v):
                    out.append(f"  {prefix}.low = trunc i{expressions.width_of(v)} {v} to i{n}")
                    v = f"{prefix}.low"
                values = [write(f"{prefix}.c{k}", v, n, says, out) for k, says in enumerate(cases)]
                for number, bit in reversed(list(enumerate(bits))):  # the last bit changes fastest
                    out.append(f"  {prefix}.b{number} = icmp ne i{expressions.width_of(bit)} {bit}, 0")
                    for k in range(0, len(values), 2):
                        out.append(f"  {prefix}.s{number}.{k} = select i1 {prefix}.b{number}, i1 {values[k + 1]}, i1 {values[k]}")
                    values = [f"{prefix}.s{number}.{k}" for k in range(0, len(values), 2)]
                line = f"  {e.name} = xor i1 {values[0]}, false"
                changed += 1
        out.append(line)
    return out, changed
