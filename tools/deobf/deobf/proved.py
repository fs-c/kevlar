"""Puts in what the algebra of predicates.py proves of a function lifted for reading (read.py):
that a value is a constant, or a shorter sum, and that a condition always or never holds.

linear.py finds more sums, by trying values. It leaves an expression alone where a comparison in
it was the same for all values tried, as it may be another for few: that is what a proof is for.
"""

import random
import re

from .linear import CAST, ICMP, INTRINSIC, OPERATION, SELECT, Expressions
from .locals import DEFINITION, SERIAL, split_function
from .predicates import Expr, linear, mask

NAME = r"%[\w.$-]+"
LEAST = 4  # operations that an expression has to have
MOST = 600  # and what it may have, as the algebra takes long for more
MOST_BITS = 16  # of what a comparison is of, to try all values
BUDGET = 4000  # operations to translate for one value, in all cases together
PROVED = {}  # what prove_once() found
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
        return self.expr.const({"true": 1, "false": 0}.get(v) if v in ("true", "false") else int(v) % 2**width, width)

    def bit(self, condition):
        """A condition, which is true or false, as one bit."""
        return self.expr.make("ite", 1, condition, self.expr.const(1, 1), self.expr.const(0, 1))

    def translate(self, v):
        make, e = self.expr.make, re.sub(r"range\([^)]*\) ", "", self.expressions.definitions[v])
        if m := OPERATION.match(e):
            n = int(m[2])
            return make(m[1], n, self.node(m[3], n), self.node(m[4], n))
        if m := CAST.match(e):
            n, to = int(m[2]), int(m[4])
            x = self.node(m[3], n)
            return make("extract", to, to - 1, 0, x) if m[1] == "trunc" else make("zx" if m[1] == "zext" else "sx", to, to - n, x)
        if m := ICMP.match(e):
            n = int(m[2])
            return self.bit(self.compare(m[1], self.node(m[3], n), self.node(m[4], n)))
        if m := SELECT.match(e):
            n = int(m[2])
            return make("ite", n, make("eq", 0, self.node(m[1], 1), self.expr.const(1, 1)), self.node(m[3], n), self.node(m[4], n))
        m = INTRINSIC.match(e)
        n, (a, b, *by) = int(m[1]), [p.split()[-1] for p in m[3].split(", ")]
        a, b = self.node(a, n), self.node(b, n)
        if m[2] in ("umin", "umax"):
            return make("ite", n, make("ult", 0, a, b), *((a, b) if m[2] == "umin" else (b, a)))
        if m[2] in ("smin", "smax"):
            return make("ite", n, make("slt", 0, a, b), *((a, b) if m[2] == "smin" else (b, a)))
        if m[2] == "usub.sat":
            return make("ite", n, make("ult", 0, a, b), self.expr.const(0, n), make("sub", n, a, b))
        if m[2] == "uadd.sat":
            total = make("add", n, a, b)
            return make("ite", n, make("ult", 0, total, a), self.expr.const(-1 % 2**n, n), total)
        if by[0].startswith("%"):
            return make("var", n, v)  # by an amount that is not known
        amount = int(by[0]) % n if m[2] == "fshl" else -int(by[0]) % n
        if not amount:
            return a if m[2] == "fshl" else b
        return make("or", n, make("shl", n, a, self.expr.const(amount, n)), make("lshr", n, b, self.expr.const(n - amount, n)))

    def compare(self, how, a, b):
        if how in ("ugt", "uge"):  # Expr has but ult and ule of these
            how, a, b = {"ugt": "ult", "uge": "ule"}[how], b, a
        return self.expr.make(how, 0, a, b)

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
        if w == v or w in (cases or ()) or not expressions.definitions[w].startswith("icmp") or whole.expr.is_const(whole.nodes[w]):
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
    m = ICMP.match(expressions.definitions[comparison])
    if not m or m[1] != ("eq" if holds else "ne") or not re.fullmatch(r"%\S+", m[3]) or not re.fullmatch(r"-?\d+", m[4]):
        return {}
    known = int(m[2]), int(m[4]) % 2 ** int(m[2])
    whole = CAST.match(expressions.definitions.get(m[3], ""))
    if whole and whole[1] == "trunc" and expressions.parse(whole[3]) is None:
        return {m[3]: known, whole[3]: known}
    return {m[3]: known}


def alike(expressions, comparison, holds, operations):
    """{comparison: (1, 0 or 1)} for the ones of the same two values, whether they are equal."""
    m = ICMP.match(expressions.definitions[comparison])
    found = {comparison: (1, holds)}
    for w in operations if m and m[1] in ("eq", "ne") else ():
        n = ICMP.match(expressions.definitions[w])
        if n and n[1] in ("eq", "ne") and n.groups()[1:] == m.groups()[1:]:
            found[w] = 1, holds if n[1] == m[1] else 1 - holds
    return found


def decided(expressions, v):
    """["true"] or so for a comparison that is the same for all values of the few bits it is of."""
    m = ICMP.match(expressions.definitions[v])
    if not m:
        return None
    narrow = [w for w in expressions.order(v)[0] if (c := CAST.match(expressions.definitions[w])) and c[1] == "trunc" and int(c[4]) <= MOST_BITS]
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


def has_all(expressions, e):
    """[x] for an `or` of x and something computed from its low byte, which sets no bit that is not
    set in x for any of the 256."""
    m = re.match(rf"or (?:disjoint )?i(\d+) ({NAME}), ({NAME})$", e)
    for x, bits in ((m[2], m[3]), (m[3], m[2])) if m else ():
        for low in (w for w in expressions.order(bits)[0] if expressions.definitions[w] == f"trunc i{m[1]} {x} to i8"):
            operations, inputs = expressions.order(bits, (low,))
            if inputs == (low,) and not any(expressions.value(operations, bits, {low: v}) & ~v for v in range(256)):
                return [f"add i{m[1]} {x}, 0"]
    return None


def not_zero(expressions, e, name):
    """Lines for the sign of d | -d, spread over all bits, or as the lowest one: it says that d is not 0."""
    m = re.match(rf"(ashr|lshr) (?:exact )?i(\d+) ({NAME}), (\d+)$", e)
    both = m and int(m[4]) == int(m[2]) - 1 and re.match(rf"or (?:disjoint )?i\d+ ({NAME}), ({NAME})$", expressions.definitions.get(m[3], ""))
    if not both or len(expressions.order(m[3])[0]) > MOST:
        return None
    whole = Translated(expressions, m[3])
    if linear(whole.expr, whole.expr.make("add", int(m[2]), whole.nodes[both[1]], whole.nodes[both[2]])):
        return None
    return [f"  {name}.ne = icmp ne i{m[2]} {both[1]}, 0", f"{'sext' if m[1] == 'ashr' else 'zext'} i1 {name}.ne to i{m[2]}"]


def simplify(ir, name):
    """(the IR with what is proved, how many)"""
    before, lines, after = split_function(ir, name)
    expressions, tag = Expressions(lines, lambda v: True), next(SERIAL)
    changed, out = 0, []
    for number, line in enumerate(lines):
        m = DEFINITION.match(line)
        if m and (other := decided(expressions, m[1]) or has_all(expressions, m[2]) or not_zero(expressions, m[2], f"%proved{tag}.{m[1][1:]}")):
            *more, last = other
            lines[number] = "\n".join([*more, f"  {m[1]} = {last}"])
            changed += 1
    if changed:
        return before + "\n".join(lines) + "\n" + after, changed
    wanted = set()
    for line in lines:
        m = DEFINITION.match(line)
        if m is None or m[2].startswith(("getelementptr", "phi", "icmp", "select")) or " call " in line:
            wanted.update(re.findall(r"%[\w.$-]+", re.sub(r"label %[\w.$-]+|, %[\w.$-]+ \]", "", line.split(" = ", 1)[-1])))
    for line in lines:
        m = DEFINITION.match(line)
        if m and m[1] in wanted and expressions.parse(m[1]) and LEAST <= len(expressions.order(m[1])[0]) <= MOST:
            v, n = m[1], expressions.width_of(m[1])
            found = prove_once(expressions, v)
            signed = lambda k: "true" if n == 1 and k else "false" if n == 1 else str(k if k < 2 ** (n - 1) else k - 2**n)
            if found and len(found) == 3:
                out.append(f"  {v} = select i1 {found[2]}, i{n} {signed(found[0])}, i{n} {signed(found[1])}")
                changed += 1
                continue
            if found and len(found[1]) <= 2 and v not in [w for _, w in found[1]] and 2 * len(found[1]) + 1 < len(expressions.order(v, [w for _, w in found[1]])[0]):
                constant, terms = found
                last = signed(constant)
                for number, (factor, w) in enumerate(terms):
                    p = f"%proved{tag}.{v[1:]}.{number}"
                    out += [f"  {p}.f = mul i{n} {w}, {signed(factor & mask(n))}", f"  {p} = add i{n} {p}.f, {last}"]
                    last = p
                line = f"  {v} = " + (f"add i{n} {last}, 0" if n > 1 else f"xor i1 {last}, false")
                changed += 1
        out.append(line)
    return before + "\n".join(out) + "\n" + after, changed
