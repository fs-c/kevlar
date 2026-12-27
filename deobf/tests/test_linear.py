"""What Expressions remembers has to be as it would be found anew: after a definition changes, and while
something else is assumed of a value."""

import itertools
import random

import pytest

from deobf.base import ir
from deobf.reading import linear, places, proved, refuted, tables

LINES = """\
  %a = load i64, ptr %p, align 8
  %b = load i64, ptr %q, align 8
  %n = trunc i64 %b to i8
  %w = sext i8 %n to i64
  %s = ashr i64 %a, 3
  %x = xor i64 %s, %w
  %c = icmp slt i64 %x, -5
  %m = select i1 %c, i64 %x, i64 %a
  %f = call i64 @llvm.fshl.i64(i64 %m, i64 %b, i64 7)
  %u = call i64 @llvm.smin.i64(i64 %f, i64 %w)
  %r = sub i64 %u, %a
  %phi = phi i64 [ %a, %one ], [ 9, %two ]
  %of = add i64 %phi, %b
  %few = phi i64 [ 4, %one ], [ -1, %two ]""".splitlines()


def test_a_value_is_the_same_once_it_is_compiled():
    expressions = linear.Expressions(LINES, lambda v: True)
    operations, inputs = expressions.order("%r")
    rng = random.Random(7)
    for _ in range(3 * linear.OFTEN):
        given = {v: rng.choice((0, 1, 2**63, 2**64 - 1, rng.getrandbits(64), rng.getrandbits(8))) for v in inputs}
        every = expressions.values_by(operations, given)
        assert expressions.value(operations, "%r", given) == every["%r"]
        assert expressions.values_of(operations, given) == every
    assert expressions.often(operations, "%r") and expressions.often(operations, None)


def test_what_is_assumed_ends():
    expressions = linear.Expressions(LINES)
    before = expressions.order("%of")
    assert before == (("%of",), ("%b", "%phi"))
    for _ in range(2):
        with expressions.assume({"%phi": "%a"}):
            assert expressions.order("%of") == (("%phi", "%of"), ("%b", "%a"))
            assert expressions.value(*[expressions.order("%of")[0]], "%of", {"%a": 5, "%b": 3}) == 8
            with expressions.assume({"%phi": "9"}):
                assert expressions.value(expressions.order("%of")[0], "%of", {"%b": 3}) == 12
            assert expressions.value(expressions.order("%of")[0], "%of", {"%a": 5, "%b": 3}) == 8
        assert expressions.order("%of") == before
    with pytest.raises(ValueError), expressions.assume({"%phi": "9"}):
        raise ValueError
    assert expressions.order("%of") == before and not expressions.taken


def test_comparisons_that_are_set_free_are_inputs_meanwhile():
    expressions = linear.Expressions(LINES)
    before = expressions.order("%m")
    assert "%c" in before[0]
    expressions.set_free({"%c"})
    assert "%c" in expressions.order("%m")[1]
    expressions.set_free(set())
    assert expressions.order("%m") == before


def test_a_definition_that_changes_is_looked_at_again():
    expressions = linear.Expressions(LINES)
    assert (expressions.width("%few"), expressions.choices("%few")) == (64, [4, -1])
    assert expressions.order("%new") == ((), ("%new",)) and expressions.width("%new") == 64
    expressions.definitions["%few"] = ir.instruction("zext i8 %n to i64")
    assert (expressions.width("%few"), expressions.choices("%few")) == (8, None)
    expressions.definitions["%new"] = ir.instruction("add i64 %a, 1")
    assert expressions.order("%new") == (("%new",), ("%a",))


def test_an_input_has_the_bits_of_its_type():
    """Of a flag that a call left, and what is read from a clock, numbers of 64 bits were tried."""
    lines = ["  %flag = tail call i1 @left_by_call.i1(i64 1, i64 2)", "  %byte = freeze i8 %x", "  %tick = load volatile i32, ptr %p, align 4", "  %few = call i64 @llvm.umin.i64(i64 %a, i64 9)",
             "  %m = phi i64 [ %few, %one ], [ 3, %two ]", "  %wide = zext i8 %byte to i64", "  %always = icmp ult i64 %wide, 256", "  %either = select i1 %flag, i64 5, i64 7"]
    expressions = linear.Expressions(lines, lambda v: True)
    assert [expressions.width(v) for v in ("%flag", "%byte", "%tick", "%m")] == [1, 8, 32, 4]
    assert expressions.outcomes("%always") == {1}
    assert tables.Conditions(lines).atoms["%either"] == {"%flag"}


def test_the_smallest_tree_gives_the_table():
    def at(node, values):
        return node if not isinstance(node, tuple) else at(node[1] if values[node[0]] else node[2], values)

    rng = random.Random(3)
    for count in (0, 1, 3, 5):
        for few in (1, 2, 4):
            table = {values: rng.randrange(few) for values in itertools.product((0, 1), repeat=count)}
            node = tables.tree(table, count)
            assert all(at(node, values) == result for values, result in table.items())
    chosen = {values: 7 if values[2] else 1 for values in itertools.product((0, 1), repeat=4)}
    assert tables.tree(chosen, 4) == (2, 7, 1)


def test_equations_that_have_a_solution():
    rng = random.Random(4)
    for bits, count in itertools.product((1, 8, 64), (1, 2, 6)):
        for even in (1, 8):  # numbers with no inverse
            factors = [rng.getrandbits(bits) for _ in range(count)]
            rows = [[rng.getrandbits(bits) * even for _ in factors] for _ in range(count + linear.SPARE)]
            rows = [[*row, sum(map(int.__mul__, row, factors)) % 2**bits] for row in rows]
            assert linear.solvable(rows, bits)
    assert linear.solvable([[2, 6], [4, 12]], 8) and not linear.solvable([[2, 5], [4, 10]], 8)  # 2 * x is not 5
    assert not linear.solvable([[1, 0, 1], [0, 1, 1], [1, 1, 3]], 8)


def test_values_that_can_be_no_sum_are_not_tried_with_others():
    lines = [*LINES, "  %sum = add i64 %w, %a", "  %twice = mul i64 %sum, 6", "  %square = mul i64 %a, %w"]
    expressions = linear.Expressions(lines)
    assert expressions.small("%twice") == expressions.small("%square") == ["%w"]
    assert list(expressions.chosen("%twice", ["%w"])) == [("%w",)] and expressions.sum("%twice", ("%w",)) == (0, {"%a": 6, "%w": 6})
    assert not list(expressions.chosen("%square", ["%w"])) and expressions.sum("%square", ("%w",)) is None


def test_a_sum_of_values_that_come_from_one_input():
    """What is not computed from an input alone: one of them is 5 where it is 0, and changing it mostly changes both."""
    lines = ["  %a = load i64, ptr %p, align 8", "  %more = add i64 %a, 5", "  %l = trunc i64 %more to i4", "  %low = zext i4 %l to i64",
             "  %up = lshr i64 %a, 4", "  %h = trunc i64 %up to i16", "  %high = zext i16 %h to i64",
             "  %x = mul i64 %low, 3", "  %y = mul i64 %high, 5", "  %z = add i64 %x, %y", "  %sum = add i64 %z, 7"]
    for values in itertools.permutations(["%low", "%high"]):
        assert linear.Expressions(lines).sum("%sum", values) == (7, {"%low": 3, "%high": 5})
    assert linear.Expressions(lines).sum("%sum", ("%low",)) is None


LOW = """define i64 @f(i64 %a, i64 %b, i64 %d) {{
entry:
  %low = trunc i64 %a to i{0}
  %n = trunc i64 {1} to i{0}
  %sum = add i{0} %low, %n
  %z = zext i{0} %sum to i64
  %high = and i64 %a, {2}
  %r = or disjoint i64 %high, %z
  ret i64 %r
}}
"""


@pytest.mark.parametrize("wide, by", [*itertools.product((8, 16, 32), ("1", "-3", "%b"))])
@pytest.mark.parametrize("off", ["", "the solver", "the edges"])
def test_a_sum_of_the_low_bits_is_none_of_all(monkeypatch, wide, by, off):
    """`add al, 1` was shown as a sum of all of rax. Random values hardly ever carry there."""
    if off == "the solver":
        monkeypatch.setattr(refuted, "MOST", 0)
    elif off:
        monkeypatch.setattr(linear.Expressions, "at_edges", lambda *a: ())
    monkeypatch.setattr(linear, "SUMS", {})
    assert not linear.simplify(LOW.format(wide, by, -(2**wide)), "f", said := {})[1] and not said


HARD = """define i64 @f(i64 %a, i64 %b) {
entry:
  %c = icmp eq i64 %b, 77
  %x = select i1 %c, i64 %a, i64 %b
  %y = and i64 %x, %a
  %z = or i64 %x, %a
  %s = add i64 %y, %z
  %r = sub i64 %s, %x
  ret i64 %r
}
"""


def test_a_sum_without_a_proof_is_noted(monkeypatch):
    """The heading of what read writes says how many there are."""
    monkeypatch.setattr(linear, "SUMS", {})
    assert linear.simplify(HARD, "f", said := {})[1] and not said  # a solver shows it
    monkeypatch.setattr(linear, "SUMS", {})
    monkeypatch.setattr(refuted, "MOST", 0)
    for _ in range(2):  # the second time from what is remembered
        assert linear.simplify(HARD, "f", said := {})[1] and said == {"sums": {"entry": {"a sum of 1 values in place of 6 operations"}}}


PRODUCTS = {  # what no solver proves in a second, and what it is
    "the algebra": ("""  %n = xor i64 %a, -1
  %p = mul i64 %n, -1723560259
  %q = mul i64 %a, -1723560258
  %s = add i64 %p, -1723560252
  %r = add i64 %s, %q""", (7, {"%a": 1})),
    "parts of 16 bits": ("""  %l = trunc i64 %a to i16
  %m = xor i16 %l, -1
  %z = zext i16 %m to i64
  %h = and i64 %a, -65536
  %i = xor i64 %h, -65536
  %n = or disjoint i64 %i, %z
  %o = and i64 %n, %b
  %p = mul i64 %o, 987654321
  %q = and i64 %a, %b
  %s = mul i64 %q, 987654321
  %r = add i64 %p, %s""", (0, {"%b": 987654321})),
    "of an address": ("""  %n = xor i64 %b, -1
  %p = and i64 %a, %n
  %q = and i64 %a, %b
  %r = add i64 %p, %q""", (0, {"%a": 1})),
}


@pytest.mark.parametrize("how", PRODUCTS)
def test_sums_that_no_solver_has_to_prove(monkeypatch, how):
    """A few of these took most of the time that read has for a function, and the heading had them as only tried."""
    monkeypatch.setattr(refuted, "TIMEOUT", 0)
    lines, (constant, factors) = PRODUCTS[how]
    expressions = linear.Expressions(lines.split("\n"))
    if how == "of an address":
        expressions.definitions["%r"] = ir.formula("{0} + {1}", 64, ("%p", "%q"))
    assert refuted.no_sum(expressions, "%r", constant, factors, linear.STACK) is None
    for wrong in (constant + 1, factors), (constant, {v: f + 2**40 for v, f in factors.items()}), (constant, {}):
        assert refuted.no_sum(expressions, "%r", *wrong, linear.STACK) is not None


def test_each_bit_by_itself_proves_only_what_is_so():
    """What it takes for sums of what the bits at each place add gives what that says for all values."""
    rng, proven = random.Random(1), 0
    for number in range(300):
        lines, names = [], ["%a", "%b"]
        for k in range(rng.randrange(2, 9)):
            op, x = rng.choice(("and", "or", "xor", "add", "sub", "mul", "shl", "lshr", "ashr")), rng.choice(names)
            y = str(rng.randrange(1, 5)) if op in ("mul", "shl", "lshr", "ashr") else rng.choice((*names, "-1", "255", "-256"))
            lines.append(f"  %v{k} = {op} i64 {x}, {y}")
            names.append(f"%v{k}")
        expressions = linear.Expressions(lines)
        root = names[-1]
        operations, inputs = expressions.order(root)
        at = lambda **given: expressions.value(operations, root, {"%a": 0, "%b": 0} | {f"%{v}": k for v, k in given.items()})
        constant = at()
        factors = {"%a": (at(a=1) - constant) % 2**64, "%b": (at(b=1) - constant) % 2**64}
        if places.is_sum(expressions, root, constant, factors):
            proven += 1
            for _ in range(40):
                a, b = (rng.choice((rng.getrandbits(64), rng.getrandbits(9), 2**64 - 1 - rng.getrandbits(3))) for _ in range(2))
                assert at(a=a, b=b) == (constant + factors["%a"] * a + factors["%b"] * b) % 2**64, lines
    assert proven > 40


def test_a_sum_is_not_taken_for_that_of_another_comparison():
    """Both comparisons are of the same operations, and only what they compare of these differs."""
    ir = """define i64 @f(i64 %x, i64 %y) {
entry:
  %u = add i64 %x, 5
  %w = add i64 %u, 7
  %a = xor i64 %w, %y
  %b = and i64 %w, %y
  %c = shl i64 %b, 1
  %d = add i64 %a, %c
  %p = icmp eq i64 %u, %d
  %q = icmp eq i64 %w, %d
  %r = select i1 %p, i64 1, i64 2
  %s = select i1 %q, i64 3, i64 %r
  ret i64 %s
}
"""
    out, changed = linear.simplify(ir, "f")
    assert changed == 3
    of = linear.Expressions(out.splitlines(), lambda v: True)
    assert [of.value(of.order("%s")[0], "%s", {"%x": 9, "%y": y}) for y in (0, -7 % 2**64, 1)] == [3, 1, 2]


@pytest.mark.parametrize("nothing", ["undef", "poison"])
def test_a_way_on_which_a_value_is_not_defined(nothing):
    ir = f"""define i64 @f(i64 %x, i64 %y, i1 %c) {{
entry:
  br i1 %c, label %one, label %two
one:
  %n = and i64 %x, 255
  br label %two
two:
  %p = phi i64 [ %n, %one ], [ {nothing}, %entry ]
  %a = or i64 %p, 256
  %b = xor i64 %a, 1024
  %d = and i64 %b, %y
  %e = or i64 %d, 4096
  %r = xor i64 %e, %y
  ret i64 %r
}}
"""
    assert linear.masks(ir, "f")[1] == 0
    expressions = linear.Expressions([f"  %a = add i64 {nothing}, %x", "  %b = icmp ult i64 %a, 5", "  %d = add i64 %a, 7"])
    assert proved.prove(expressions, "%d") == (7, [(1, "%x")])
    ask = lambda number: refuted.counterexample(expressions, "%b", lambda asked: asked.compares("ult", "%x", number, 64), linear.STACK)
    assert ask("5") is None and ask("6") == {"%x": 5}


def test_what_replaces_a_value_is_asked_of_the_solver(monkeypatch):
    """The bits above 16 of `(x + 16858 & 0xffff) - 23` are 0 for all but 23 in 2^16 values, and none of these was tried."""
    lines = ["  %k = add i64 %x, 16858", "  %l = and i64 %k, 65535", "  %a = add i64 %l, -23", "  %r = and i64 %a, 4294901760", "  %s = and i64 %a, 255", "  %t = xor i64 %s, 255"]
    expressions = linear.Expressions(lines)
    ask = lambda v, *new: refuted.replaced(expressions, v, [f"  {line}" for line in new], linear.STACK)
    other = ask("%r", "%m = and i64 %x, 0", "%r = xor i64 %m, 0")
    assert (other["%x"] + 16858) % 2**16 < 23 and expressions.definitions["%r"].op == "and" and not expressions.definitions["%m"]
    assert ask("%t", "%m = sub i64 -16836, %x", "%t = and i64 %m, 255") is None
    assert ask("%t", "%m = xor i64 %a, -1", "%t = and i64 %m, 255") is None  # of a value on the way
    assert ask("%t", "%m = xor i64 %a, -1", "%t = and i64 %m, 511")
    more = ["  %b = and i64 %x, 255", "  %c = or i64 %r, %b", "  %d = xor i64 %c, 3", "  %e = xor i64 %d, 1", "  ret i64 %e", "}"]
    ir = "\n".join(["define i64 @f(i64 %x) {", "entry:", *lines[:4], *more, ""])
    assert linear.masks(ir, "f", said := {})[1] == 0 and not said
    monkeypatch.setattr(linear, "MASKS", {})
    monkeypatch.setattr(refuted, "MOST", 0)
    assert linear.masks(ir, "f", said)[1] and "a mask in place of" in "".join(said["sums"]["entry"])
