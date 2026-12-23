"""The algebra that proves targets of jumps through junk the solver does not finish on."""

import random

import pytest

from deobf.predicates import Expr, linear, mask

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
