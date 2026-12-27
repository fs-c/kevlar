"""An expression of a function lifted for reading as nodes that predicates.py computes with: proved.py asks these what a
value is, and refuted.py makes shorter questions for a solver of them, which does not finish on long products that cancel."""

from ..base import ir as llvm
from ..base.ir import number
from ..machine.predicates import Expr, linear


class Term:
    """A node that the Python code of ir.formula() computes with."""

    def __init__(self, expr, node, n):
        self.expr, self.node, self.n = expr, node, n

    def by(self, op, other):
        other = other.node if isinstance(other, Term) else self.expr.const(other % 2**self.n, self.n)
        return Term(self.expr, self.expr.make(op, self.n, self.node, other), self.n)

    __add__ = __radd__ = lambda self, other: self.by("add", other)
    __mul__ = __rmul__ = lambda self, other: self.by("mul", other)
    __and__ = __rand__ = lambda self, other: self.by("and", other)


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
        e = self.expressions.parse(v) or self.expressions.definitions[v]
        if e.op == "formula":
            return eval(e.how.format(*(f"of[{k}]" for k in range(len(e.args)))), {"of": [Term(self.expr, self.wide(o, e.bits), e.bits) for o in e.args]}).node
        if e.op in ("fshl", "fshr") and e.args[2].startswith("%"):
            return self.expr.make("var", e.bits, v)  # by an amount that is not known
        return llvm.node(e, self.expr.make, self.expr.const, [self.node(o, n) for o, n in zip(e.args, e.sizes)])

    def wide(self, v, n):
        """A value as one of n bits."""
        node = self.node(v, n)
        wide = self.expr.width(node)
        return node if wide == n else self.expr.make("extract", n, n - 1, 0, node) if wide > n else self.expr.make("zx", n, n - wide, node)

    def sum(self, v=None):
        """(constant, [(factor, IR value)]) of a value, or of the root, or None where a term is none of the values."""
        node = self.root if v is None else self.nodes[v]
        found = linear(self.expr, node)
        terms = [(factor, self.values.get(term) if isinstance(term, int) else None) for term, factor in found.items() if term is not None]
        width = self.expr.width(node)
        if any(v is None or self.expr.width(self.nodes[v]) != width for _, v in terms):
            return None
        return found.get(None, 0), terms

    def is_sum(self, constant, factors):
        """Whether the root is proven to be constant + factor * value + ..., of values that it is computed from."""
        if not factors.keys() <= self.nodes.keys():
            return False
        n, total = self.expr.width(self.root), self.expr.const(constant, self.expr.width(self.root))
        for v, factor in factors.items():
            total = self.expr.make("add", n, total, self.expr.make("mul", n, self.wide(v, n), self.expr.const(factor, n)))
        return not linear(self.expr, self.expr.make("sub", n, self.root, total))
