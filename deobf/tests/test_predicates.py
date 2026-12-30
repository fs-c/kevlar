"""The algebra that proves targets of jumps through junk the solver does not finish on."""

import random

import pytest

from deobf.machine.predicates import Expr, equal_parts, linear, mask, solve, to_c

WIDTH = 64


def written(expr, tree, rng):
    """A node for a tree of (op, operands), each operation in one of the ways it can be written."""
    op, *args = tree
    if op == "var":
        return expr.make("var", WIDTH, args[0])
    if op == "const":
        return expr.const(args[0], WIDTH)
    make = lambda op, *a: expr.make(op, WIDTH, *a)
    x, *rest = [written(expr, a, rng) for a in args]
    y = rest[0] if rest else None
    way = rng.randrange(3)
    if op == "not":
        return (make("not", x), make("sub", make("neg", x), expr.const(1, WIDTH)), make("xor", x, expr.const(-1, WIDTH)))[way]
    if op == "and" and tree[2][0] == "const" and way == 1:  # a byte at a time
        parts = [expr.make("and", 8, *(expr.make("extract", 8, low + 7, low, n) for n in (x, y))) for low in range(56, -1, -8)]
        return make("concat", *parts)
    if op == "and" and tree[2][0] == "const" and way == 2:  # a bit at a time
        out = expr.const(0, WIDTH)
        for bit in range(WIDTH):
            if tree[2][1] >> bit & 1:
                out = make("or", out, make("and", expr.const(1 << bit, WIDTH), x))
        return out
    both = lambda: make("and", x, y)
    return {
        "and": lambda: (both(), make("and", y, x), make("sub", make("add", x, y), make("or", x, y)))[way],
        "or": lambda: (make("or", x, y), make("sub", make("add", x, y), both()), make("add", x, make("and", make("not", x), y)))[way],
        "xor": lambda: (make("xor", x, y), make("sub", make("or", x, y), both()), make("sub", make("sub", make("add", x, y), both()), both()))[way],
        "add": lambda: (make("add", x, y), make("sub", x, make("neg", y)), make("add", make("xor", x, y), make("shl", both(), expr.const(1, WIDTH))))[way],
    }[op]()


def some_tree(rng, depth):
    if depth == 0:
        return ("var", rng.randrange(2))
    op = rng.choice(("and", "and", "or", "xor", "add", "not", "mask"))
    if op == "mask":
        return ("and", some_tree(rng, depth - 1), ("const", rng.getrandbits(WIDTH) & rng.getrandbits(WIDTH) & rng.getrandbits(WIDTH)))
    return (op, *(some_tree(rng, depth - 1) for _ in range(1 if op == "not" else 2)))


def changed(tree, rng):
    """The tree with one bit of a constant, or one input, another."""
    op, *args = tree
    if op == "var":
        return ("var", 1 - args[0])
    if op == "const":
        return ("const", args[0] ^ 1 << rng.randrange(WIDTH))
    place = rng.randrange(len(args))
    return (op, *(changed(a, rng) if i == place else a for i, a in enumerate(args)))


@pytest.mark.parametrize("seed", range(4))
def test_one_expression_written_in_two_ways(seed):
    """a * K - b * K + C is C where a and b are one expression, and is only taken for a constant
    where random inputs give it, too."""
    rng, proven = random.Random(seed), 0
    for _ in range(150):
        tree = some_tree(rng, rng.randrange(1, 4))
        for other in (tree, changed(tree, rng)):
            expr = Expr()
            a, b = written(expr, tree, rng), written(expr, other, rng)
            factor = expr.const(0x7B39A26B, WIDTH)
            root = expr.make("add", WIDTH, expr.make("sub", WIDTH, expr.make("mul", WIDTH, a, factor), expr.make("mul", WIDTH, b, factor)), expr.const(0x1234, WIDTH))
            found = linear(expr, root)
            proven += other is tree and found == {None: 0x1234}
            if set(found) <= {None}:
                inputs = expr.inputs(root)
                for _ in range(20):
                    values = {n: rng.choice((rng.getrandbits(WIDTH), 1 << rng.randrange(WIDTH), mask(WIDTH))) for n in inputs}
                    assert expr.evaluate(root, values) == found.get(None, 0)
    assert proven >= 110


def test_condition_that_hangs_on_one_bit():
    """(x & 8) <= 8, as the flags of a comparison of bytes: always. (x & 8) == 8: not."""
    expr = Expr()
    x = expr.make("extract", 8, 7, 0, expr.make("var", WIDTH, 0))
    eight = expr.const(8, 8)
    bit = expr.make("and", 8, x, eight)
    difference = expr.make("sub", 8, bit, eight)
    sign = expr.make("extract", 1, 7, 7, difference)
    zero = expr.make("ite", 1, expr.make("eq", 0, difference, expr.const(0, 8)), expr.const(1, 1), expr.const(0, 1))
    assert expr.settled(expr.make("eq", 0, expr.make("or", 1, sign, zero), expr.const(1, 1))) == 1
    assert expr.settled(expr.make("eq", 0, bit, eight)) is None


def test_parts_of_a_mask_and_of_a_rotate():
    e = Expr()
    x, y = e.make("var", 64, 1), e.make("var", 64, 2)
    shared = e.make("and", 64, x, y)
    rest = e.make("sub", 64, y, shared)
    assert linear(e, e.make("sub", 64, e.make("xor", 64, shared, rest), y)) == {}
    assert linear(e, e.make("sub", 64, e.make("xor", 64, y, rest), shared)) == {}
    moved = e.make("concat", 64, e.make("extract", 48, 47, 0, x), e.const(5, 16))
    assert linear(e, e.make("sub", 64, moved, e.make("mul", 64, x, e.const(1 << 16, 64)))) == {None: 5}
    twice = e.make("shl", 64, e.make("zx", 64, 8, e.make("shl", 56, e.make("extract", 56, 55, 0, x), e.const(8, 56))), e.const(8, 64))
    assert linear(e, e.make("sub", 64, twice, e.make("mul", 64, x, e.const(1 << 16, 64)))) == {}
    turned = e.make("rol", 64, x, e.const(40, 64))
    low = e.make("xor", 16, e.make("and", 16, e.make("extract", 16, 39, 24, x), e.const(0xFFFE, 16)), e.const(1, 16))
    split = e.make("concat", 64, e.make("extract", 48, 63, 16, turned), low)
    assert split == e.make("or", 64, turned, e.const(1, 64))


class Plain(Expr):
    """Nodes as they are given, so that evaluate() shows what they mean without any rule."""

    def make(self, op, width, *args):
        key = (op, width, args)
        if key not in self.index:
            self.index[key] = len(self.nodes)
            self.nodes.append(key)
            self.known.append((0, 0))
        return self.index[key]


class Both:
    """Builds random nodes twice, in an Expr and in a Plain."""

    def __init__(self, rng):
        self.rng, self.width = rng, rng.choice((8, 16, 64))
        self.exprs = Expr(), Plain()
        self.inputs = [self.make("var", self.width, (), number) for number in range(2)]
        self.pool, self.conditions = list(self.inputs), []

    def make(self, op, width, operands, *numbers):
        return width, *(e.make(op, width, *numbers, *(o[i + 1] for o in operands)) for i, e in enumerate(self.exprs))

    def const(self, width, value=None):
        r = self.rng
        if value is None:
            value = r.choice((0, 1, mask(width), 1 << r.randrange(width), r.getrandbits(width), r.getrandbits(width) & r.getrandbits(width) & r.getrandbits(width)))
        return width, *(e.const(value, width) for e in self.exprs)

    def pick(self, width):
        fitting = [n for n in self.pool if n[0] == width]
        return self.const(width) if not fitting or self.rng.random() < 0.25 else self.rng.choice(fitting[-8:])

    def condition(self, x, y):
        self.conditions.append(self.make(self.rng.choice(("eq", "ne", "ult", "sle", "slt", "sge", "sgt")), 0, (x, y)))
        return self.conditions[-1]

    def grow(self):
        r, width = self.rng, self.rng.choice(self.pool)[0]
        x = self.pick(width)
        op = r.choice(("and", "and", "or", "xor", "add", "sub", "mul", "neg", "not", "shift", "divide", "extract", "extend", "concat", "lanes", "ite", "limit"))
        if op in ("and", "or", "xor", "add", "sub"):
            node = self.make(op, width, (x, self.pick(width)))
        elif op in ("neg", "not"):
            node = self.make(op, width, (x,))
        elif op == "mul":
            node = self.make(op, width, (x, self.const(width)))
        elif op == "shift":
            node = self.make(r.choice(("shl", "lshr", "ashr", "rol", "ror")), width, (x, self.const(width, r.randrange(width))))
        elif op == "divide":
            node = self.make(r.choice(("urem", "smod")), width, (x, self.const(width, 1 << r.randrange(width))))
        elif op == "extract":
            high = r.randrange(width)
            low = r.choice((0, r.randrange(high + 1)))
            node = self.make(op, high - low + 1, (x,), high, low)
        elif op == "extend":
            by = r.randrange(1, 9)
            node = self.make(r.choice(("zx", "sx")), width + by, (x,), by)
        elif op == "concat":
            y = self.pick(r.choice(self.pool)[0])
            node = self.make(op, width + y[0], (x, y))
        elif op == "lanes":  # x & C, a part at a time
            cuts, bits = sorted({0, width, r.randrange(width + 1)}), self.const(width)
            part = lambda n, low, high: self.make("extract", high - low, (n,), high - 1, low)
            node = self.make("concat", width, [self.make("and", h - l, (part(x, l, h), part(bits, l, h))) for l, h in zip(cuts, cuts[1:])][::-1])
        elif op == "limit":  # max(x, C) or min(x, C)
            pair = r.sample((x, self.const(width)), 2)
            node = self.make("ite", width, (self.condition(*pair), *r.sample(pair, 2)))
        else:
            node = self.make(op, width, (self.condition(x, self.pick(width)), self.pick(width), self.pick(width)))
        if node[0] <= 128:
            self.pool.append(node)


@pytest.mark.parametrize("seed", [0, 1, *(pytest.param(seed, marks=pytest.mark.thorough) for seed in (2, 3))])
def test_rules_keep_the_value(seed):
    """What the rules make of random expressions, what linear() takes for a constant, and what
    settled() does, against the expression as it was written. function() gives what evaluate() does."""
    rng, constant, settled = random.Random(seed), 0, 0
    for _ in range(2500):
        both = Both(rng)
        for _ in range(rng.randrange(5, 40)):
            both.grow()
        _, root, plain = both.pool[-1]
        expr, reference = both.exprs
        found = linear(expr, root)
        functions = [e.function(node, tuple(n[i] for n in both.inputs)) for i, (e, node) in enumerate(((expr, root), (reference, plain)), 1)]
        known = [(plain_node, value) for _, node, plain_node in both.conditions if (value := expr.settled(node)) is not None]
        constant, settled = constant + (set(found) <= {None}), settled + len(known)
        for _ in range(12):
            values = [rng.choice((rng.getrandbits(both.width), 0, 1, mask(both.width), 1 << rng.randrange(both.width))) for _ in both.inputs]
            given, meant = ({n[i]: v for n, v in zip(both.inputs, values)} for i in (1, 2))
            want = reference.evaluate(plain, meant)
            assert expr.evaluate(root, given) == want
            assert [function(*values) for function in functions] == [want, want]
            assert not set(found) <= {None} or found.get(None, 0) == want
            assert all(reference.evaluate(node, meant) == value for node, value in known)
    assert constant > 500 and settled > 500


def test_twice_a_half_is_a_mask():
    expr = Expr()
    x = expr.make("var", 8, 0)
    half = expr.make("ashr", 8, x, expr.const(1, 8))
    assert expr.make("add", 8, half, half) == expr.make("and", 8, x, expr.const(-2, 8))


def test_solves_an_exclusive_or_with_a_masked_input():
    """Which is affine in the bits of both."""
    expr = Expr()
    x, y = (expr.make("var", 8, number) for number in range(2))
    root = expr.make("xor", 8, expr.make("and", 8, x, expr.const(0x35, 8)), y)
    found = solve(expr, root, 0x5A)
    assert {(s[x], s[y]) for s in found} == {(a, a & 0x35 ^ 0x5A) for a in range(256)} and len(found) == 256


def test_a_product_is_what_an_exclusive_or_leaves():
    expr = Expr()
    product = expr.make("mul", 8, expr.make("var", 8, 0), expr.make("var", 8, 1))
    assert equal_parts(expr, expr.make("xor", 8, product, expr.const(5, 8)), 3) == [(product, 6)]


def test_c_for_a_wide_number():
    """C has no literals of more than 64 bits."""
    expr = Expr()
    x, wide = expr.make("var", 128, 0), 0x1122334455667788_99AABBCCDDEEFF00
    assert "((u128)0x1122334455667788ULL << 64) | 0x99aabbccddeeff00ULL" in to_c(expr, expr.make("add", 128, x, expr.const(wide, 128)), "F", [x])
