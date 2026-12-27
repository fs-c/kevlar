"""Looks for values that show a value to be something else than it seems by the values tried (linear.py).

What a condition of 32 bits asks for can be a few values in 2^32, like the products of the two halves of a
number, and a simpler condition that holds for one of them is right for all others that were tried. A number that is added
to the low 16 bits seems to be added to all 64, but where these overflow. A solver finds the rest. It is asked for values
of the inputs for which the two differ, and what it says is computed again by those who ask: a mistake here can only leave
a value as it is.
"""

import importlib.metadata

from ..base import ir as llvm, solver, stopping, store
from ..base.solver import SOLVER_STATE
from . import places
from .algebra import Translated

TIMEOUT = 2000  # ms of processor time for each question: a third of the sums that one second is not enough for take less than this
MOST = 200  # operations of what is asked about
SHORT = 3  # terms of a sum that is asked about in place of what computes it
ARITHMETIC = ("add", "sub", "mul")
UNKNOWN = "unknown"  # what counterexample() gives where the solver does not find out
TRITON = importlib.metadata.version("triton-library")
QUICK = 0.05  # seconds: what takes less is asked again, and not kept
KERNEL_STACK = 0xFFFFF80000000008  # as Expressions.drawn_from() has the addresses of a stack: up to 2^44 above, and as aligned


class Written:
    """Triton's AstContext, and how each node was made: that says all of a question, whatever the values are called that it is of, and does not grow
    with how often a node is used, as str() of one does."""

    def __init__(self, ast):
        self.ast, self.lines, self.nodes, self.numbers = ast, [], [], {}

    def __getattr__(self, name):
        make = getattr(self.ast, name)
        return lambda *args: self.add(make(*args), name, *args)

    def add(self, node, *how):
        """Notes how a node was made, which it returns."""
        self.lines.append(self.of(how))
        self.numbers[id(node)] = len(self.nodes)
        self.nodes.append(node)  # as long as it is there, no other has its id
        return node

    def of(self, what):
        """What a node was made of, for repr()."""
        if isinstance(what, (str, int)):
            return what
        if isinstance(what, (list, tuple)):
            return tuple(map(self.of, what))
        return ("node", self.numbers[id(what)]) if id(what) in self.numbers else ("variable", what.getId(), what.getBitSize())


class Question:
    def __init__(self, expressions):
        self.expressions, self.ctx = expressions, solver.context()
        self.ast, self.nodes, self.variables, self.limits = Written(self.ctx.getAstContext()), {}, {}, []

    def input(self, v, on_stack, any=False):
        """A variable for an input, and what it can be, unless it is to be any."""
        ast, n, of = self.ast, self.expressions.width_of(v), self.expressions
        variable = self.ctx.newSymbolicVariable(n)
        self.variables[variable.getId()] = v
        node = self.nodes[v] = ast.variable(variable)
        if any:
            return
        if on_stack and n == 64:
            above = ast.bvsub(node, ast.bv(KERNEL_STACK, 64))
            self.limits += [ast.bvult(above, ast.bv(1 << 44, 64)), ast.equal(ast.extract(3, 0, above), ast.bv(0, 4))]
        elif few := of.choices(v):
            same = [ast.equal(node, ast.bv(k % 2**n, n)) for k in dict.fromkeys(few)]
            self.limits.append(ast.lor(same) if len(same) > 1 else same[0])
        elif (bits := of.width(v)) < n:
            self.limits.append(ast.equal(ast.extract(n - 1, bits, node), ast.bv(0, n - bits)))
        if (most := of.most(v)) is not None:
            self.limits.append(ast.bvule(node, ast.bv(most % 2**n, n)))

    def operand(self, o, n):
        if not o.startswith("%"):
            return self.ast.bv(llvm.number(o, n), n)
        node = self.nodes[o]  # of an input it is not always known how wide it is
        return node if (wide := node.getBitvectorSize()) == n else self.ast.extract(n - 1, 0, node) if wide > n else self.ast.zx(n - wide, node)

    def compares(self, how, a, b, n):
        """The comparison of two values or numbers of n bits."""
        return self.make(how, 0, self.operand(a, n), self.operand(b, n))

    def has(self, v, bit, value):
        """Whether a bit of a value is that."""
        return self.ast.equal(self.ast.extract(bit, bit, self.nodes[v]), self.ast.bv(value, 1))

    def make(self, op, n, *of):
        """A node of an operation as predicates.Expr has them."""
        ast = self.ast
        if op in ("rol", "ror", "fshl", "fshr"):
            a, b, by = of if len(of) == 3 else (of[0], *of)
            both, by = ast.concat([a, b]), ast.zx(n, ast.bvurem(by, ast.bv(n, n)))
            return ast.extract(2 * n - 1, n, ast.bvshl(both, by)) if op.endswith("l") else ast.extract(n - 1, 0, ast.bvlshr(both, by))
        return getattr(ast, {"eq": "equal", "ne": "distinct"}.get(op, op if op in ("zx", "sx", "extract", "ite") else f"bv{op}"))(*of)

    def add(self, v, found=None):
        """Adds the node of an operation. found: what is proven of it, as Translated.sum() gives that."""
        e = self.expressions.parse(v) or self.expressions.definitions[v]
        if found and len(found[1]) <= SHORT and v not in [o for _, o in found[1]]:
            self.nodes[v] = self.sum(found[0], {o: factor for factor, o in found[1]}, e.bits)
            return
        if e.op == "formula":
            self.nodes[v] = self.formula(e.how, e.args, e.bits)
            return
        self.nodes[v] = llvm.node(e, self.make, lambda k, n: self.ast.bv(k, n), [self.operand(o, n) for o, n in zip(e.args, e.sizes)])

    def formula(self, text, args, n):
        """The node of Python code of some operands of n bits, {0} and so on, as ir.formula() has it."""
        of = [self.operand(o, n) for o in args]
        return self.ast.add(eval(text.format(*(f"of[{k}]" for k in range(len(args)))), {"of": of}), "formula", text, of)

    def sum(self, constant, factors, n):
        """The node of constant + factor * value + ..., in n bits."""
        out = self.ast.bv(constant % 2**n, n)
        for v, factor in factors.items():
            out = self.ast.bvadd(out, self.ast.bvmul(self.operand(v, n), self.ast.bv(factor % 2**n, n)))
        return out

    def answer(self, wanted):
        """{the number of a variable: its value} for which a condition and the limits hold, None if there are none, or UNKNOWN. What took long is kept: it
        depends on nothing but the question, so that it is still there after a change of the code."""
        query = self.ast.land([wanted, *self.limits]) if self.limits else wanted
        at = store.key("questions", TRITON, self.ast.lines, self.ast.of(query))
        if kept := store.load("questions", at, TIMEOUT):
            store.note("questions", kept=1, unsolved=kept[0] == UNKNOWN)
            return kept[0]
        before = store.worked()
        model, state = solver.ask(self.ctx, query, TIMEOUT)
        found = {k: value.getValue() for k, value in model.items()} if state == SOLVER_STATE.SAT else None if state == SOLVER_STATE.UNSAT else UNKNOWN
        if (took := store.worked() - before) >= QUICK and not stopping.asked():
            store.note("questions", made=1, seconds=took, unsolved=found == UNKNOWN)
            store.save("questions", at, (found,), took, TIMEOUT if found == UNKNOWN else None)
        return found


def counterexample(expressions, x, seems, stack, cut=None):
    """Values of the inputs of x for which its highest bit is not what it seems to be: seems makes a condition of a
    Question. None if there are none, UNKNOWN if the solver does not find out in time. cut: (operations, the values that
    these are of, whatever computes them), where that is not all that x is of."""
    top = expressions.width_of(x) - 1

    def differ(question):
        ast = question.ast
        return ast.lxor([ast.equal(ast.extract(top, top, question.nodes[x]) if top else question.nodes[x], ast.bv(1, 1)), seems(question)])

    return differing(expressions, (x,), differ, stack, cut=cut)


def no_sum(expressions, x, constant, factors, stack):
    """The same, of where x is not constant + factor * value + ..., of any values."""
    n = expressions.width_of(x)
    if (short := algebra(expressions, x)) and short.is_sum(constant, factors) or places.is_sum(expressions, x, constant, factors):
        return None
    return differing(expressions, (x, *factors), lambda question: question.ast.distinct(question.nodes[x], question.sum(constant, factors, n)), stack, short)


def replaced(expressions, x, lines, stack, limits=None):
    """The same, of where x is not what lines compute, of which the last one gives x anew. limits: makes a condition of a Question
    that the values have to meet."""
    definitions, before = expressions.definitions, f"{x}.before"
    made = {e.name: e for e in map(llvm.parse, lines)}
    given = {v for e in made.values() for v in e.uses if v not in made}
    was = definitions[x]
    for v, e in {before: was, **made}.items():
        definitions[v] = e
    try:
        orders = [expressions.order(v, given) for v in (x, before)]
        distinct = lambda question: question.ast.distinct(question.nodes[x], question.nodes[before])
        differ = (lambda question: question.ast.land([distinct(question), limits(question)])) if limits else distinct
        cut = tuple(tuple(dict.fromkeys(v for order in orders for v in order[k])) for k in range(2))
        if set(cut[1]) <= given and differing(expressions, (x, before), differ, stack, cut=cut) is None:
            return None  # whatever computes what the lines are of
        return differing(expressions, (x, before), differ, stack)
    finally:
        for v in (before, *made):
            del definitions[v]
        definitions[x] = was


def algebra(expressions, x):
    """The Translated of a value, or None for one that is too large, or of what is not known."""
    operations = expressions.order(x)[0]
    return Translated(expressions, x) if len(operations) <= MOST and all((e := expressions.parse(v)).known or e.op == "formula" for v in operations) else None


def differing(expressions, roots, differ, stack, short=None, cut=None):
    """The same, of all inputs of some values, for a condition that a function makes of a Question. short: the Translated of the first one."""
    orders = [cut] if cut else [expressions.order(x) for x in roots]
    operations, inputs = (list(dict.fromkeys(v for order in orders for v in order[k])) for k in range(2))
    if len(operations) > MOST or not all((e := expressions.parse(v)).known or e.op == "formula" for v in operations):
        return UNKNOWN
    question, sums = Question(expressions), set()
    if not cut:
        short = short or algebra(expressions, roots[0])
        # Sums that something else is computed from, or the end of all, as short as they are proven to be.
        asked = {o for v in operations if (e := expressions.parse(v)).op not in ARITHMETIC for o in e.args} | set(roots)
        sums = {v for v in short.operations if v in asked and expressions.parse(v).op in ARITHMETIC}
    for v in inputs:
        question.input(v, stack in expressions.definitions[v].text, any=bool(cut))
    for v in operations:
        question.add(v, short.sum(v) if v in sums else None)
    if (found := question.answer(differ(question))) in (None, UNKNOWN):
        return found
    return {**dict.fromkeys(inputs, 0), **{question.variables[k]: value for k, value in found.items()}}
