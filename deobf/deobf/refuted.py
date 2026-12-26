"""Looks for values that show a condition to be another one than it seems by the values tried (linear.py).

What a condition of 32 bits asks for can be a few values in 2^32, like the products of the two halves of a
number, and a simpler condition that holds for one of them is right for all others that were tried. A solver finds
the rest. It is asked for values of the inputs for which the two differ, and what it says is computed again by
those who ask: a mistake here can only leave a condition as it is.
"""

from . import solver
from .solver import SOLVER_STATE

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
            return self.ast.bv({"true": 1, "false": 0}[o] if o in ("true", "false") else int(o) % 2**n, n)
        node = self.nodes[o]  # of an input it is not always known how wide it is
        return node if (wide := node.getBitvectorSize()) == n else self.ast.extract(n - 1, 0, node) if wide > n else self.ast.zx(n - wide, node)

    def compares(self, how, a, b, n):
        """The comparison of two values or numbers of n bits."""
        return self.holds(how, self.operand(a, n), self.operand(b, n))

    def has(self, v, bit, value):
        """Whether a bit of a value is that."""
        return self.ast.equal(self.ast.extract(bit, bit, self.nodes[v]), self.ast.bv(value, 1))

    def holds(self, how, a, b):
        ast = self.ast
        return {"eq": ast.equal, "ne": ast.distinct, **{name: getattr(ast, f"bv{name}") for name in ("ult", "ule", "ugt", "uge", "slt", "sle", "sgt", "sge")}}[how](a, b)

    def add(self, v, e, matches):
        """The node of an operation, given what it is defined as. None for one that is not known here."""
        ast, (operation, cast, icmp, select, intrinsic) = self.ast, matches
        bit = lambda condition: ast.ite(condition, ast.bv(1, 1), ast.bv(0, 1))
        if m := operation.match(e):
            n = int(m[2])
            make = {"add": ast.bvadd, "sub": ast.bvsub, "mul": ast.bvmul, "and": ast.bvand, "or": ast.bvor, "xor": ast.bvxor, "shl": ast.bvshl, "lshr": ast.bvlshr, "ashr": ast.bvashr}[m[1]]
            out = make(self.operand(m[3], n), self.operand(m[4], n))
        elif m := cast.match(e):
            n, to = int(m[2]), int(m[4])
            of = self.operand(m[3], n)
            out = ast.extract(to - 1, 0, of) if m[1] == "trunc" else (ast.sx if m[1] == "sext" else ast.zx)(to - n, of)
        elif m := icmp.match(e):
            n = int(m[2])
            out = bit(self.holds(m[1], self.operand(m[3], n), self.operand(m[4], n)))
        elif m := select.match(e):
            n = int(m[2])
            out = ast.ite(ast.equal(self.operand(m[1], 1), ast.bv(1, 1)), self.operand(m[3], n), self.operand(m[4], n))
        elif m := intrinsic.match(e):
            n, kind = int(m[1]), m[2]
            of = [self.operand(p.split()[-1], n) for p in m[3].split(", ")]
            if kind in ("fshl", "fshr"):
                both, by = ast.concat(of[:2]), ast.zx(n, ast.bvurem(of[2], ast.bv(n, n)))
                out = ast.extract(2 * n - 1, n, ast.bvshl(both, by)) if kind == "fshl" else ast.extract(n - 1, 0, ast.bvlshr(both, by))
            elif kind in ("umin", "umax", "smin", "smax"):
                out = ast.ite(self.holds(f"{kind[0]}{'lt' if kind.endswith('min') else 'gt'}", *of), *of)
            else:
                total = (ast.bvsub if kind == "usub.sat" else ast.bvadd)(*of)
                out = ast.ite(ast.bvult(*of), ast.bv(0, n), total) if kind == "usub.sat" else ast.ite(ast.bvult(total, of[0]), ast.bv(2**n - 1, n), total)
        else:
            return False
        self.nodes[v] = out
        return True


def counterexample(expressions, x, seems, matches, stack):
    """Values of the inputs of x for which its highest bit is not what it seems to be: seems makes a condition of a
    Question. None if there are none, UNKNOWN if the solver does not find out in time."""
    operations, inputs = expressions.order(x)
    if len(operations) > MOST or any(v in expressions.taken or v in expressions.turning for v in operations):
        return UNKNOWN
    question = Question(expressions)
    for v in inputs:
        question.input(v, stack in expressions.definitions.get(v, ""))
    if not all(question.add(v, expressions.definitions.get(v, ""), matches) for v in operations):
        return UNKNOWN
    ast, top = question.ast, expressions.width_of(x) - 1
    is_set = ast.equal(ast.extract(top, top, question.nodes[x]) if top else question.nodes[x], ast.bv(1, 1))
    differ = ast.lxor([is_set, seems(question)])
    model, state = solver.ask(question.ctx, ast.land([differ, *question.limits]) if question.limits else differ, TIMEOUT)
    if state != SOLVER_STATE.SAT:
        return None if state == SOLVER_STATE.UNSAT else UNKNOWN
    return {**dict.fromkeys(inputs, 0), **{question.variables[k]: value.getValue() for k, value in model.items()}}
