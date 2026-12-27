"""What conditions of a single value ask for (sets.py)."""

import itertools
import re

import pytest

from deobf.base import plugin
from deobf.reading import linear, locals, refuted, sets
from deobf.reading.linear import Expressions


def rewritten(body, root="%z"):
    ir = f"@ram = external global [0 x i8]\ndefine i1 @sub_1000(i64 %rcx, i64 %rdx) {{\nentry:\n{body}\n  ret i1 {root}\n}}\n"
    out, changed = sets.conditions(ir, "sub_1000")
    return out, changed


def agrees(body, out, numbers):
    """Whether both say the same of all the numbers."""
    of = lambda text: linear.Expressions(locals.split_function(text, "sub_1000")[1], lambda v: True)
    a, b = of(f"define i1 @sub_1000(i64 %rcx, i64 %rdx) {{\nentry:\n{body}\n}}\n"), of(out)
    return all(a.value(a.order("%z")[0], "%z", {"%rcx": x}) == b.value(b.order("%z")[0], "%z", {"%rcx": x}) for x in numbers)


NOT_ZERO = """  %big = icmp ugt i64 %rcx, 63
  %by = call i64 @llvm.umin.i64(i64 %rcx, i64 63)
  %s = lshr i64 %rcx, %by
  %t = select i1 %big, i64 0, i64 %s
  %u = sub i64 %t, %rcx
  %v = or i64 %u, %rcx
  %z = icmp slt i64 %v, 0"""
OF_TWO = "  %a = add i64 %rcx, -4\n  %b = and i64 %a, -5\n  %z = icmp eq i64 %b, 0"


@pytest.mark.parametrize("body, wanted", [(NOT_ZERO, "icmp eq i64 %rcx, 0"), (OF_TWO, "icmp eq i64 %rcx, 8"), ("  %a = add i64 %rcx, 5\n  %b = xor i64 %a, -1\n  %z = icmp eq i64 %b, 0", "icmp eq i64 %rcx, -6")])
def test_value_that_a_condition_asks_for(body, wanted):
    out, changed = rewritten(body)
    assert changed and wanted in out
    assert agrees(body, out, [0, 1, 2, 4, 5, 7, 8, 9, 12, 63, 64, 2**63, 2**64 - 1, 2**64 - 6])


def test_what_was_only_tried_is_noted(monkeypatch):
    """Not where all values of the condition were tried, or the solver proves it."""
    ask = refuted.counterexample
    for n, answers, noted in (64, False, {"conditions": {"entry": {"== 4 or 8 in place of 3 operations"}}}), (64, True, {}), (8, False, {}):
        monkeypatch.setattr(refuted, "counterexample", ask if answers else lambda *a, **k: refuted.UNKNOWN)
        monkeypatch.setattr(sets, "SHAPES", {})
        body = f"  %rcx = load i64, ptr @ram\n{OF_TWO}".replace("i64", f"i{n}")
        assert sets.conditions(f"define i1 @f() {{\nentry:\n{body}\n  ret i1 %z\n}}\n", "f", said := {})[1] and said == noted


@pytest.mark.parametrize("body, more", [
    ("  %x = trunc i64 %rcx to i32\n  %a = mul i32 %x, 5\n  %b = icmp eq i32 %a, 19088743\n  %c = icmp eq i32 %x, 7\n  %z = or i1 %b, %c", 0x66A0A77B),
    ("  %x = trunc i64 %rcx to i32\n  %a = mul i32 %x, 9\n  %d = xor i32 %a, 21930\n  %e = add i32 %d, 3\n  %b = icmp ne i32 %e, 124076833\n  %c = icmp ugt i32 %x, 7\n  %z = and i1 %b, %c", 0x39B5E614),
])
def test_a_value_that_is_not_tried(body, more):
    """The part of the condition that holds for one value was left out, as none of those tried is that."""
    out, _ = rewritten(body)
    assert agrees(body, out, [0, 6, 7, 8, more - 1, more, more + 1, more + 2**32, 7 + 2**32, 2**64 - 1])


CASES = [("in", [5], True), ("in", [5, 9], False), ("in", [], True), ("range", [5, 9], True), ("range", [5, 9], False), ("ult", [77], True), ("slt", [77], False)]


@pytest.mark.parametrize("n", [64, 32, 8])
def test_what_is_asked_of_the_solver(n):
    """It has to have the same condition as what is written, for each case of a single bit."""
    for case, other in itertools.product(CASES, CASES):
        lines = [] if n == 64 else [f"  %low = trunc i64 %rcx to i{n}"]
        v = "%rcx" if n == 64 else "%low"
        for k, one in enumerate((case, other)):
            sets.write(f"%c{k}", v, n, one, lines)
        lines += ["  %z = select i1 %bit, i1 %c1, i1 %c0"]
        expressions = Expressions(lines, lambda v: True)
        operations = expressions.order("%z")[0]
        ask = lambda cases: refuted.counterexample(expressions, "%z", lambda question: sets.formula(question, "%rcx", n, cases, ["%bit"]), linear.STACK, cut=(operations, ["%rcx", "%bit"]))
        assert ask([case, other]) is None
        if case != other:
            found = ask([other, case])
            assert bool(expressions.value(operations, "%z", found)) != bool(expressions.value(operations, "%z", {**found, "%bit": 1 - found["%bit"]}))


def test_nothing_is_rewritten_as_itself():
    assert rewritten("  %z = icmp slt i64 %rcx, 0") == (rewritten("  %z = icmp slt i64 %rcx, 0")[0], 0)


@pytest.mark.parametrize("body", [
    "  %a = icmp eq i64 %rdx, 77\n  %b = icmp slt i64 %rcx, 0\n  %z = or i1 %a, %b",  # of another value too, which hardly ever is that
    "  %a = lshr i64 %rcx, 32\n  %b = xor i64 %a, %rcx\n  %c = mul i64 %b, 3922604677469326503\n  %d = icmp eq i64 %c, 123456789\n  %e = icmp slt i64 %rcx, 0\n  %z = or i1 %d, %e",  # and of a hash
])
def test_a_part_that_hardly_ever_holds_is_not_dropped(body):
    out, _ = rewritten(body)
    left = locals.split_function(out, "sub_1000")[1]
    expressions = linear.Expressions(left, lambda v: True)
    assert any("77" in expressions.definitions[v].args or "123456789" in expressions.definitions[v].args for v in expressions.order("%z")[0])


@pytest.mark.parametrize("body", [
    "  %a = and i64 %rcx, 4294967295\n  %z = icmp eq i64 %a, 5",  # 2**32 values, of which few are tried
    "  %a = lshr i64 %rcx, 9\n  %b = and i64 %a, 255\n  %z = icmp eq i64 %b, 3",
    "  %a = and i64 %rcx, 4294967295\n  %z = icmp ult i64 %a, 100",
    "  %a = and i64 %rcx, 281474976710656\n  %z = icmp eq i64 %a, 0",
])
def test_a_condition_of_a_part_stays_one(body):
    out, _ = rewritten(body)
    assert agrees(body, out, [(7 * k << 32 | low) % 2**64 for k in range(50) for low in (0, 5, 99, 100, 1536, 1541, 1 << 48, 1 << 32)])


WITH_A_BIT = """  %c = lshr i64 %rdx, 63
  %n = sub i64 %c, %rcx
  %v = or i64 %n, %rcx
  %w = xor i64 %v, -1
  %s = lshr i64 %w, 63
  %z = icmp eq i64 %s, 0"""  # rcx != 0, and not 1 where rdx is negative


def test_condition_with_a_single_bit():
    out, changed = rewritten(WITH_A_BIT)
    assert changed and "icmp eq i64 %rcx, 1" in out
    of = lambda text: linear.Expressions(locals.split_function(text, "sub_1000")[1], lambda v: True)
    a, b = of(f"define i1 @sub_1000(i64 %rcx, i64 %rdx) {{\nentry:\n{WITH_A_BIT}\n}}\n"), of(out)
    for rcx in (0, 1, 2, 3, 2**63, 2**64 - 1):
        for rdx in (0, 1, 2**63, 2**64 - 1):
            given = {"%rcx": rcx, "%rdx": rdx}
            assert a.value(a.order("%z")[0], "%z", given) == b.value(b.order("%z")[0], "%z", given) == (rcx > (rdx >> 63))


@pytest.mark.parametrize("body", [
    "  %b = trunc i64 %rcx to i8\n  %c = add i8 %b, -1\n  %d = icmp ne i8 %c, 126\n  %e = add i8 %b, -127\n  %f = icmp uge i8 %c, %e\n  %z = and i1 %d, %f",  # 0, or above 0x7f
    "  %b = trunc i64 %rcx to i8\n  %c = icmp ugt i8 %b, 47\n  %d = icmp ult i8 %b, 58\n  %e = and i1 %c, %d\n  %z = xor i1 %e, true",  # no digit
])
def test_range_of_a_byte(body):
    out, changed = rewritten(body)
    assert changed and agrees(body, out, range(300))
    again = plugin.optimize(out, outline=False)
    assert len(re.findall(" = icmp ", again)) == 1 and sets.conditions(again, "sub_1000")[1] == 0  # and it stays


def test_value_that_the_lowest_set_bit_is_looked_for_in():
    lines, last = [], "0"
    for k in range(63, -1, -1):
        lines += [f"  %a{k} = and i64 %rcx, {(1 << k) - (2**64 if k == 63 else 0)}", f"  %c{k} = icmp eq i64 %a{k}, 0", f"  %s{k} = select i1 %c{k}, i64 {last}, i64 {k}"]
        last = f"%s{k}"
    body = "\n".join([*lines, f"  %m = and i64 {last}, %rcx", "  %x = ashr i64 %m, 63", "  %n = sub i64 %x, %rcx", "  %o = or i64 %n, %rcx", "  %z = icmp slt i64 %o, 0"])
    out, changed = rewritten(body)
    assert changed and "icmp eq i64 %rcx, 0" in out and agrees(body, out, [0, 1, 2, 3, 64, 2**63, 2**64 - 1])


def test_low_half_of_a_value():
    body = "  %n = sub i64 0, %rcx\n  %l = and i64 %n, %rcx\n  %m = mul i64 %l, -4294967296\n  %z = icmp slt i64 %m, 0"  # the lowest bit that is set is one of 32
    out, changed = rewritten(body)
    assert changed and re.search(r"trunc i64 %rcx to i32\n.* = icmp eq i32 \S+, 0", out)
    assert agrees(body, out, [0, 1, 2, 2**31, 2**32, 2**33 + 1, 2**63, 2**64 - 1, 7 << 32])


def test_compiled_is_the_same_as_value():
    lines = """  %a = mul i64 %rcx, 366
  %b = trunc i64 %a to i8
  %c = sext i8 %b to i64
  %d = xor i64 %c, -1
  %e = icmp slt i64 %d, %rdx
  %f = select i1 %e, i64 -5, i64 %d
  %g = lshr i64 %f, 3""".splitlines()
    e = Expressions(lines, lambda v: True)
    operations, inputs = e.order("%g")
    function = e.compiled(operations, "%g", inputs)
    for x in (0, 1, 77, 2**63, 2**64 - 1):
        for y in (0, 5, 2**64 - 3):
            given = {"%rcx": x, "%rdx": y}
            assert function(*[given[v] for v in inputs]) == e.value(operations, "%g", given)


def test_a_part_that_what_is_above_matters_to():
    """%m is 0 or -1, by the lowest bit of the value. Its lowest byte was looked at alone, each with another
    number above, and the condition taken to compare it with 1, which it never is."""
    body = """  %n = or i64 %rcx, -2
  %m = add nsw i64 %n, 1
  %a = and i64 %m, 6442461793
  %b = and i64 %m, 6442461599
  %c = xor i64 %b, 6442461599
  %s = add nuw nsw i64 %c, %a
  %z = icmp eq i64 %s, 6442461599"""
    assert agrees(body, rewritten(body)[0], [0, 1, 2, 3, 2**64 - 1, 2**64 - 2])
