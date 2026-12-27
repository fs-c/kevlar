"""Puts in what the algebra of predicates.py proves of a function lifted for reading (read.py):
that a value is a constant, or a shorter sum, and that a condition always or never holds.

linear.py finds more sums, by trying values. It leaves an expression alone where a comparison in
it was the same for all values tried, as it may be another for few: that is what a proof is for.
"""

import itertools
import random

from ..base import ir as llvm
from ..base.ir import SERIAL, is_number, number, parse, split_function
from ..machine.predicates import Expr, linear, mask
from .linear import Expressions

LEAST = 4  # operations that an expression has to have
MOST = 600  # and what it may have, as the algebra takes long for more
MOST_BITS = 16  # of what a comparison is of, to try all values
BUDGET = 4000  # operations to translate for one value, in all cases together
PROVED = {}  # what prove_once() found
MOST_TOGETHER = 12  # bits that a side of a comparison is of, to compute all that it can be
EVERY = {}  # what all_of() found
MOST_CASES = 5  # conditions of which each is taken to hold and not to


class Translated:
    """An expression of LLVM IR as nodes of an Expr."""

    def __init__(self, expressions, root, cases=None):
        """cases: {IR value: (bits, number)}, for what it is taken to be, whatever it is computed
        from: of an input, that can be of its low bits only."""
        self.expressions, self.expr = expressions, Expr()
        self.operations, self.inputs = expressions.order(root)
        self.nodes, self.values = {}, {}  # {IR value: node} and the other way round, for the first of each
        for number, v in enumerate(self.inputs):
            width = max(1, expressions.width_of(v))
            node = self.expr.make("var", width, number)
            if v in (cases or ()):
                low, known = cases[v]
                node = self.expr.const(known, low) if low == width else self.expr.make("concat", width, self.expr.make("extract", width - low, width - 1, low, node), self.expr.const(known, low))
            self.keep(v, node)
        for v in self.operations:
            self.keep(v, self.translate(v) if v not in (cases or ()) else self.expr.const(cases[v][1], expressions.width_of(v)))
        self.root = self.nodes[root]

    def keep(self, v, node):
        self.nodes[v] = node
        self.values.setdefault(node, v)

    def node(self, v, width):
        """An operand, a value or a constant."""
        if v.startswith("%"):
            return self.nodes[v]
        return self.expr.const(number(v, width), width)

    def translate(self, v):
        e = self.expressions.definitions[v]
        if e.op in ("fshl", "fshr") and e.args[2].startswith("%"):
            return self.expr.make("var", e.bits, v)  # by an amount that is not known
        return llvm.node(e, self.expr.make, self.expr.const, [self.node(o, n) for o, n in zip(e.args, e.sizes)])

    def sum(self):
        """(constant, [(factor, IR value)]) of the root, or None where a term is none of the values."""
        found = linear(self.expr, self.root)
        terms = [(factor, self.values.get(term) if isinstance(term, int) else None) for term, factor in found.items() if term is not None]
        width = self.expr.width(self.root)
        if any(v is None or self.expr.width(self.nodes[v]) != width for _, v in terms):
            return None
        return found.get(None, 0), terms


def prove_once(expressions, v):
    """prove(), but for an expression that was looked at before what it gave then, whatever the names
    were: most stay as they are from one round of the steps in read.py to the next."""
    shape, names = expressions.shape(v)
    if shape not in PROVED:
        found = prove(expressions, v, budget=[BUDGET])
        if found and len(found) == 3:
            found = *found[:2], names.index(found[2])
        elif found:
            found = found[0], [(factor, names.index(w)) for factor, w in found[1]]
        PROVED[shape] = found
    found = PROVED[shape]
    if found and len(found) == 3:
        return *found[:2], names[found[2]]
    return found and (found[0], [(factor, names[w]) for factor, w in found[1]])


def prove(expressions, v, cases=None, left=MOST_CASES, budget=None):
    """(constant, [(factor, IR value)]) that a value is, or (constant, another, the comparison that
    says which, the first where it holds), or None: by itself, or the same in all cases
    of up to `left` of the comparisons in it. cases: {IR value: what it is in the case at hand}.
    budget: [how many operations the cases may translate, all together]"""
    whole = Translated(expressions, v, cases)
    budget = budget or [BUDGET]
    budget[0] -= len(whole.operations)
    found = whole.sum()
    if found and not found[1] or not left or budget[0] < 0:
        return found
    compared = [w for w in whole.operations if equal(expressions, w, 1) or equal(expressions, w, 0)]  # these say the most
    for w in (*compared, *whole.operations):
        if w == v or w in (cases or ()) or expressions.definitions[w].op != "icmp" or whole.expr.is_const(whole.nodes[w]):
            continue
        value = linear(whole.expr, whole.nodes[w])
        if set(value) <= {None}:
            cases = {**(cases or {}), w: (1, value.get(None, 0))}  # it is that in this case, and not one to tell apart
            continue
        case = lambda holds: prove(expressions, v, {**(cases or {}), **alike(expressions, w, holds, whole.operations), **equal(expressions, w, holds)}, left - 1, budget)
        one = case(1)
        if one is None:  # then it does not matter what the other one gives
            return found
        other = case(0)
        if one == other:
            return one
        if cases is None and all(c and len(c) == 2 and not c[1] for c in (one, other)):
            return one[0], other[0], w  # one constant or another
        return found
    return found


def equal(expressions, comparison, holds):
    """{x: (bits, K)} if a comparison says that x == K, also of the value that x is the low bits of."""
    e = expressions.definitions[comparison]
    if e.op != "icmp" or e.how != ("eq" if holds else "ne") or not e.args[0].startswith("%") or not is_number(e.args[1]):
        return {}
    known, whole = (e.wide, number(e.args[1], e.wide)), expressions.definitions[e.args[0]]
    if whole.op == "trunc" and expressions.parse(whole.args[0]) is None:
        return {e.args[0]: known, whole.args[0]: known}
    return {e.args[0]: known}


def alike(expressions, comparison, holds, operations):
    """{comparison: (1, 0 or 1)} for the ones of the same two values, whether they are equal."""
    one, found = expressions.definitions[comparison], {comparison: (1, holds)}
    for w in operations if one.how in ("eq", "ne") else ():
        other = expressions.definitions[w]
        if other.how in ("eq", "ne") and other.wide == one.wide and other.args == one.args:
            found[w] = 1, holds if other.how == one.how else 1 - holds
    return found


def decided(expressions, v):
    """["true"] or so for a comparison that is the same for all values of the few bits it is of."""
    if expressions.definitions[v].op != "icmp" or not expressions.parse(v):
        return None
    narrow = [w for w in expressions.order(v)[0] if (e := expressions.definitions[w]).op == "trunc" and e.bits <= MOST_BITS]
    operations, inputs = expressions.order(v, narrow)
    if len(inputs) != 1 or expressions.width_of(inputs[0]) > MOST_BITS or len(operations) > 12:
        return None
    x, chosen = inputs[0], random.Random(1)
    of = lambda number: expressions.value(operations, v, {x: number})
    many = 2 ** expressions.width_of(x)
    first = of(0)
    if any(of(chosen.randrange(many)) != first for _ in range(50)) or any(of(number) != first for number in range(many)):
        return None
    return [f"add i1 {'true' if first else 'false'}, false"]


def differ(expressions, e):
    """["true"] or so for a comparison of two values that have nothing in common of all that each can be."""
    if e.op != "icmp" or e.how not in ("eq", "ne"):
        return None
    one, other = (all_of(expressions, v, e.wide) for v in e.args)
    return [f"add i1 {'true' if e.how == 'ne' else 'false'}, false"] if one and other and not one & other else None


def all_of(expressions, v, width):
    """All that a value can be, or None if it is computed from more than a few bits. Of an `x & constant` it takes
    all that has only bits of the constant, whatever x is."""
    if is_number(v):
        return {number(v, width)}
    masked = [w for w in expressions.order(v)[0] if (e := expressions.definitions[w]).op == "and" and is_number(e.args[1])]
    operations, inputs = expressions.order(v, masked)
    bits = [number(expressions.definitions[w].args[1], expressions.width_of(w)) if w in masked else mask(expressions.width_of(w)) for w in inputs]
    if v in masked or not operations or len(operations) > 12 or sum(n.bit_count() for n in bits) > MOST_TOGETHER:
        return None
    if (shape := expressions.shape(v)[0]) not in EVERY:
        given = itertools.product(*map(within, bits))
        EVERY[shape] = {expressions.value(operations, v, dict(zip(inputs, values))) for values in given}
    return EVERY[shape]


def within(bits):
    """All numbers that have only some of these bits set."""
    n = bits
    while n:
        yield n
        n = n - 1 & bits
    yield 0


def has_all(expressions, e):
    """[x] for an `or` of x and something computed from its low byte, which sets no bit that is not
    set in x for any of the 256."""
    for x, bits in (e.args, e.args[::-1]) if e.op == "or" and all(v.startswith("%") for v in e.args) else ():
        for low in (w for w in expressions.order(bits)[0] if (of := expressions.definitions[w]).op == "trunc" and not of.flags and of.args[0] == x and of.bits == 8):
            operations, inputs = expressions.order(bits, (low,))
            if inputs == (low,) and not any(expressions.value(operations, bits, {low: v}) & ~v for v in range(256)):
                return [f"add {e.type} {x}, 0"]
    return None


def not_zero(expressions, e, name):
    """Lines for the sign of d | -d, spread over all bits, or as the lowest one: it says that d is not 0."""
    both = expressions.definitions[e.args[0]] if e.op in ("ashr", "lshr") and e.args[1] == str(e.bits - 1) else e
    if both.op != "or" or e.op == "or" or not all(v.startswith("%") for v in both.args) or len(expressions.order(e.args[0])[0]) > MOST:
        return None
    whole, (a, b) = Translated(expressions, e.args[0]), both.args
    if linear(whole.expr, whole.expr.make("add", e.bits, whole.nodes[a], whole.nodes[b])):
        return None
    return [f"  {name}.ne = icmp ne {e.type} {a}, 0", f"{'sext' if e.op == 'ashr' else 'zext'} i1 {name}.ne to {e.type}"]


def simplify(ir, name):
    """(the IR with what is proved, how many)"""
    before, lines, after = split_function(ir, name)
    expressions, tag = Expressions(lines, lambda v: True), next(SERIAL)
    changed, out = 0, []
    for k, e in enumerate(map(parse, lines)):
        if e.known and (other := decided(expressions, e.name) or differ(expressions, e) or has_all(expressions, e) or not_zero(expressions, e, f"%proved{tag}.{e.name[1:]}")):
            *more, last = other
            lines[k] = "\n".join([*more, f"  {e.name} = {last}"])
            changed += 1
    if changed:
        return before + "\n".join(lines) + "\n" + after, changed
    wanted = set()
    for e in map(parse, lines):
        if not e.name or e.op in ("getelementptr", "phi", "icmp", "select", "call", *llvm.VALUES):
            wanted.update(e.uses)
    for line in lines:
        v = parse(line).name
        if v in wanted and expressions.parse(v) and LEAST <= len(expressions.order(v)[0]) <= MOST:
            n = expressions.width_of(v)
            found = prove_once(expressions, v)
            signed = lambda k: "true" if n == 1 and k else "false" if n == 1 else str(k if k < 2 ** (n - 1) else k - 2**n)
            if found and len(found) == 3:
                out.append(f"  {v} = select i1 {found[2]}, i{n} {signed(found[0])}, i{n} {signed(found[1])}")
                changed += 1
                continue
            if found and len(found[1]) <= 2 and v not in [w for _, w in found[1]] and 2 * len(found[1]) + 1 < len(expressions.order(v, [w for _, w in found[1]])[0]):
                constant, terms = found
                last = signed(constant)
                for k, (factor, w) in enumerate(terms):
                    p = f"%proved{tag}.{v[1:]}.{k}"
                    out += [f"  {p}.f = mul i{n} {w}, {signed(factor & mask(n))}", f"  {p} = add i{n} {p}.f, {last}"]
                    last = p
                line = f"  {v} = " + (f"add i{n} {last}, 0" if n > 1 else f"xor i1 {last}, false")
                changed += 1
        out.append(line)
    return before + "\n".join(out) + "\n" + after, changed
