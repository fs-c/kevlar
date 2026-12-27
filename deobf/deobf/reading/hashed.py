"""What a comparison of a hash with a constant asks for, in a function lifted for reading (read.py).

The protector writes `n == 5` as hash(n) == hash(5), and adds tests of hashes of values that mean
nothing. decide() says of such a test which it is:

- predicates.py solves the hash down to a value of the function: the test is a comparison of that
  value with what was found, or never holds.
- What it cannot solve is taken to fail if the hash is of a value that means nothing: what a call or
  the caller left in a register, the address of the stack, and so also the cookie that is xored with
  it, or an argument that nothing but such tests use. A guess, which read.py lists.
- A value that would have to be one number of 64 bits without a pattern is taken not to be: a guess,
  too, as such numbers are what the protector makes up.
- Any other is kept: the output shows it.
"""

import functools

from ..base import ir as llvm
from ..base.ir import is_number, number
from ..machine import predicates
from ..machine.predicates import patternless

BIG = 2**32  # a factor of a hash is larger
FACTORS = 2  # as many make a hash
OPAQUE = ("left_by_call.", "at_entry.")  # functions that stand for what a register is left with
MOST = 4  # solutions that are written out


class Tests:
    def __init__(self, lines, spare=()):
        self.spare = {f"%{r}" for r in spare}  # registers that are taken to be no arguments
        self.definitions = llvm.definitions(lines)
        self.multiples = {}
        for e in self.definitions.values():
            if e.op == "mul" and is_number(e.args[1]):
                self.multiples.setdefault((e.args[0], e.bits), []).append(number(e.args[1], e.bits))

        # What these gave: they are asked for the same values over and over.
        for name in ("operands", "under", "factors", "from_elsewhere", "sources"):
            setattr(self, name, functools.cache(getattr(self, name)))

    def operands(self, v):
        e = self.definitions[v]
        return [] if e.op in ("phi", "load", "alloca", "getelementptr") or e.op == "call" and not e.how.startswith("llvm.") else e.uses

    def under(self, *roots, deep=False):
        """(the values that others are computed from in arithmetic, those that it starts from)

        A comparison in between is one of those that it starts from, unless deep: what it asks for
        is decided for itself, and a value that it selects is not a hash because it is of one."""
        seen, leaves, stack = set(), set(), list(roots)
        while stack:
            v = stack.pop()
            if v.startswith("%") and v not in seen:
                seen.add(v)
                more = self.operands(v) if deep or v in roots or self.definitions[v].op != "icmp" else []
                stack += more
                if not more:
                    leaves.add(v)
        return seen, leaves

    def factors(self, *roots, deep=False):
        """How many multiplications by large constants values come from."""
        products = [e for v in self.under(*roots, deep=deep)[0] if (e := self.definitions[v]).op == "mul" and e.bits == 64]
        return sum(is_number(e.args[1]) and BIG <= number(e.args[1]) <= 2**64 - BIG for e in products)

    def twisted(self, root):
        """Whether a product of two values is in what a value comes from, as x * rol(x, 32)."""
        products = [e for v in self.under(root)[0] if (e := self.definitions[v]).op == "mul" and e.bits == 64]
        return any(a.startswith("%") and b.startswith("%") for a, b in (e.args for e in products))

    def hashed(self, *roots, deep=False):
        return self.factors(*roots, deep=deep) >= FACTORS

    def opaque(self, v):
        """Whether a value is what a register was left with."""
        return v in self.spare or self.definitions[v].how.startswith(OPAQUE)

    def meaningless(self, *roots, deep=False):
        """The values without a meaning that a hash is of."""
        return {v for v in self.under(*roots, deep=deep)[1] if self.left_over(v)}

    def left_over(self, v):
        """Whether a value is what a register was left with: on every way, for one that comes from several."""
        every = self.sources(v)
        return bool(every) and all(map(self.opaque, every))

    def sources(self, v):
        """The values that a phi has on the ways to it, through others, or the value itself."""
        out, seen, stack = set(), set(), [v]
        while stack:
            w = stack.pop()
            if w not in seen:
                seen.add(w)
                if (e := self.definitions[w]).op == "phi":
                    stack += e.args
                else:
                    out.add(w)
        return out

    # Solving

    def node(self, expr, v, width, values):
        """The Expr node of a value; values, {node: value}, has those that a comparison can name."""
        if not v.startswith("%"):
            return expr.const(number(v, width), width) if v not in ("undef", "poison") else self.unknown(expr, v, width, values)
        if v in self.made:
            return self.made[v]
        e, out = self.definitions[v], None
        # What it asks for is decided for each comparison by itself, and predicates.py solves no shift by what is not known.
        solved = e.known and e.wide > 1 and (e.op in (*llvm.BINARY, *llvm.CASTS) or e.op == "fshl" and e.args[0] == e.args[1])
        if e.op == "mul" and solved:
            out = self.multiple(expr, *e.args, e.bits, values)
        if out is None and solved and not (e.op in ("shl", "lshr", "ashr", "fshl") and e.args[-1].startswith("%")):
            out = llvm.node(e, expr.make, expr.const, [self.node(expr, o, n, values) for o, n in zip(e.args, e.sizes)])
        if out is None:
            return self.unknown(expr, v, width, values)
        self.made[v] = out
        values.setdefault(out, (v, expr.width(out)))
        return out

    def unknown(self, expr, v, width, values):
        if v not in self.made:
            self.made[v] = expr.make("var", width, v)
            values[self.made[v]] = v, width
        return self.made[v]

    def multiple(self, expr, x, by, n, values):
        """x * by as a shift of another product of x, if it is one: LLVM merges the two steps of
        `y = x * a; y >> 32 | y << 32`, which hides that the second is a function of y."""
        if not is_number(by):
            return None
        by = number(by, n)
        for other in self.multiples.get((x, n), ()):
            if other % 2 and other != by:
                ratio = by * pow(other, -1, 2**n) % 2**n
                if ratio and ratio & (ratio - 1) == 0:
                    product = expr.make("mul", n, self.node(expr, x, n, values), expr.const(other, n))
                    return expr.make("shl", n, product, expr.const(ratio.bit_length() - 1, n))
        return None

    def solve(self, a, b, width):
        """[[(value, width, number), ...], ...]: a == b holds where, of each list, one value is that
        number. None if that is not known."""
        expr, values = predicates.Expr(), {}
        self.made = {}
        a, b = self.node(expr, a, width, values), self.node(expr, b, width, values)
        equal, out = expr.make("eq", 0, a, b), []
        if expr.is_const(equal):
            return [] if expr.value(equal) else [[]]
        if not splits(expr, equal):
            return None
        for node, target in predicates.conjuncts(expr, equal):
            found, last, numbers = None, node, [target]
            if expr.is_const(node):
                if expr.value(node) == target:
                    continue
                return [[]]
            while True:
                if last in values:
                    found = [(*values[last], number) for number in numbers]
                    if not numbers:
                        break
                below = None if expr.nodes[last][0] == "var" else expr.next_dominator(last)
                kind = expr.algebra(last, below) if below is not None else None
                if kind is None:
                    break
                by = predicates.solve_gf2 if kind == "gf2" else predicates.solve_ring
                try:
                    numbers = [n for number in numbers for n in by(expr, last, below, number)]
                except predicates.Unsolved:
                    break
                last = below
                if len(numbers) > predicates.MAX_KERNEL:
                    break
            if not numbers:
                return [[]]
            if found is None or len(found) > MOST or found[0][0] in self.definitions and self.hashed(found[0][0]):
                return None
            out.append(found)
        return out

    def ways(self, v):
        """[(value, block)] that a phi merges."""
        return self.definitions[v].ways

    def from_elsewhere(self, v):
        return self.carries_hash(v, set())

    def carries_hash(self, v, seen):
        """Whether a value may be a hash that comes from another block: shared code makes them. Also
        one that LLVM computed: a number without a pattern that a select or a phi has."""
        if not v.startswith("%"):
            return patternless(v, 64)
        if v in seen:
            return False
        seen.add(v)
        if ways := self.ways(v):
            return any(self.carries_hash(w, seen) for w, _ in ways)
        values, leaves = self.under(v)
        chosen = [n for w in values if (e := self.definitions[w]).op == "select" and e.bits == 64 for n in e.args[1:]]
        return self.factors(v) > 0 or any(patternless(n, 64) for n in chosen) or any(self.carries_hash(w, seen) for w in leaves if w != v)

    def decide(self, a, b, width):
        """What a == b is: ("is", conditions), ("junk", the values it is of) or None."""
        made_up = [n for n in (a, b) if patternless(n, width)]
        if not self.hashed(a, b):
            v = b if made_up == [a] else a
            if not made_up:
                return None
            if not self.operands(v):
                return None if self.carries_hash(v, set()) else ("junk", {f"{v} == {int(made_up[0]) % 2**64:#x}"})
        if junk := self.meaningless(a, b):
            return "junk", junk
        found = self.solve(a, b, width)
        if found and any(one and all(patternless(str(n), w) and not self.operands(v) and not self.carries_hash(v, set()) for v, w, n in one) for one in found):
            return "junk", {f"{v} == {n:#x}" for one in found for v, w, n in one if patternless(str(n), w)}
        if found and len(found) == len(found[0]) == 1 and found[0][0][0] in (a, b):
            return None  # not a step further
        return None if found is None else ("is", found)


def splits(expr, formula):
    """Whether predicates.conjuncts gives all that a formula asks for: it leaves out what is no equation, like x < 5."""
    op, _, args = expr.nodes[formula]
    if op == "land":
        return all(splits(expr, a) for a in args)
    if op != "eq":
        return False
    a, b = args
    if expr.is_const(b) or expr.is_const(a):
        return splits_equal(expr, *((a, expr.value(b)) if expr.is_const(b) else (b, expr.value(a))))
    return splits_equal(expr, expr.make("xor", expr.width(a), a, b), 0)


def splits_equal(expr, node, value):
    """splits() of node == value, the way that predicates.equal_parts takes it apart."""
    op, width, args = expr.nodes[node]
    if value == 0 and op == "or":
        return all(splits_equal(expr, a, 0) for a in args)
    if value == 0 and op in ("xor", "sub") and len(args) == 2 and any(map(expr.is_const, args)):
        a, b = args
        return splits_equal(expr, *((a, expr.value(b)) if expr.is_const(b) else (b, expr.value(a))))
    if op in ("xor", "add") and len(args) == 2 and expr.is_const(args[1]):
        by = expr.value(args[1])
        return splits_equal(expr, args[0], value ^ by if op == "xor" else (value - by) & predicates.mask(width))
    if op == "ite" and expr.is_const(args[1]) and expr.is_const(args[2]) and value == expr.value(args[1]) != expr.value(args[2]):
        return splits(expr, args[0])
    return True
