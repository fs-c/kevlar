"""Looks for values that show a condition to be another one than it seems by the values tried (linear.py).

What a condition of 32 bits asks for can be a few values in 2^32, like the products of the two halves of a
number, and a simpler condition that holds for one of them is right for all others that were tried. A solver finds
the rest. It is asked for values of the inputs for which the two differ, and what it says is computed again by
those who ask: a mistake here can only leave a condition as it is.
"""

from ..base import ir as llvm, solver
from ..base.solver import SOLVER_STATE

TIMEOUT = 1000  # ms of processor time for each question
MOST = 200  # operations of what is asked about
UNKNOWN = "unknown"  # what counterexample() gives where the solver does not find out
KERNEL_STACK = 0xFFFFF80000000008  # as Expressions.drawn_from() has the addresses of a stack: up to 2^44 above, and as aligned


class Question:
    def __init__(self, expressions):
        self.expressions, self.ctx = expressions, solver.context()
        self.ast, self.nodes, self.variables, self.limits = self.ctx.getAstContext(), {}, {}, []

    def input(self, v, on_stack):
        """A variable for an input, and what it can be."""
        ast, n, of = self.ast, self.expressions.width_of(v), self.expressions
        variable = self.ctx.newSymbolicVariable(n)
        self.variables[variable.getId()] = v
        node = self.nodes[v] = ast.variable(variable)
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

    def add(self, v):
        """Adds the node of an operation."""
        e = self.expressions.definitions[v]
        self.nodes[v] = llvm.node(e, self.make, lambda k, n: self.ast.bv(k, n), [self.operand(o, n) for o, n in zip(e.args, e.sizes)])


def counterexample(expressions, x, seems, stack):
    """Values of the inputs of x for which its highest bit is not what it seems to be: seems makes a condition of a
    Question. None if there are none, UNKNOWN if the solver does not find out in time."""
    operations, inputs = expressions.order(x)
    if len(operations) > MOST or not all(expressions.parse(v).known for v in operations):
        return UNKNOWN
    question = Question(expressions)
    for v in inputs:
        question.input(v, stack in expressions.definitions[v].text)
    for v in operations:
        question.add(v)
    ast, top = question.ast, expressions.width_of(x) - 1
    is_set = ast.equal(ast.extract(top, top, question.nodes[x]) if top else question.nodes[x], ast.bv(1, 1))
    differ = ast.lxor([is_set, seems(question)])
    model, state = solver.ask(question.ctx, ast.land([differ, *question.limits]) if question.limits else differ, TIMEOUT)
    if state != SOLVER_STATE.SAT:
        return None if state == SOLVER_STATE.UNSAT else UNKNOWN
    return {**dict.fromkeys(inputs, 0), **{question.variables[k]: value.getValue() for k, value in model.items()}}
