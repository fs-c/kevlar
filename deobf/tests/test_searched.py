"""The search of what tests of hashes ask for (searched.py), on each way to them (junk.py)."""

import itertools
import re
import types

import pytest

import support  # noqa: F401, for how far it searches here

from deobf import junk, linear, locals, plugin, proved, resolver, searched

A, B = 0x366FE42BDAD84CA7, 0x6A09E667F3BCC909


def hashed(x):
    x = (x ^ x >> 32) * A % 2**64
    x = (x << 20 | x >> 44) % 2**64
    x = x * (x << 32 | x >> 32) % 2**64  # which no solver inverts
    return (x ^ x >> 29) * B % 2**64


HASH = f"""  %a = lshr i64 %x, 32
  %b = xor i64 %a, %x
  %c = mul i64 %b, {A}
  %d = call i64 @llvm.fshl.i64(i64 %c, i64 %c, i64 20)
  %e = call i64 @llvm.fshl.i64(i64 %d, i64 %d, i64 32)
  %f = mul i64 %d, %e
  %g = lshr i64 %f, 29
  %h = xor i64 %g, %f
  %i = mul i64 %h, {B}
"""


def decided(body, returns):
    """The IR of a function after the tests of hashes in it are decided."""
    ir = f"declare i64 @llvm.fshl.i64(i64, i64, i64)\n@ram = external global [0 x i8]\ndefine i64 @sub_1000(i64 %rcx, i64 %rdx, i64 %r8, i64 %r9) {{\nentry:\n{body}  {returns}\n}}\n"
    presumed = {}
    for _ in range(3):  # each may leave something for the next
        ir = plugin.optimize(junk.tests(ir, "sub_1000", presumed)[0], outline=False)
    return ir, presumed


@pytest.mark.parametrize("compared, want", [(hashed(5), "icmp eq i64 %rcx, 5"), (hashed(-7 % 2**64), "icmp eq i64 %rcx, -7"), (hashed(1 << 50), None), (0x123456789ABCDEF1, None)])
def test_point_of_a_hash(compared, want):
    out, presumed = decided(HASH.replace("%x", "%rcx") + f"  %z = icmp eq i64 %i, {compared - 2**64 if compared >> 63 else compared}\n  %y = zext i1 %z to i64\n  %r = add i64 %rcx, %y\n", "ret i64 %r")  # used also, or it is taken for no argument
    assert want in out if want else "ret i64 %rcx" in out and presumed


def test_a_hash_that_there_is_no_time_for_stays(monkeypatch):
    """Nothing is known of it: it was not looked at, which is not that no value was found."""
    clock = resolver.Clock()
    clock.stop()
    body = HASH.replace("%x", "%rcx") + f"  %z = icmp eq i64 %i, {(hashed(1234) ^ 1 << 63) - (1 << 63)}\n  %y = zext i1 %z to i64\n  %r = add i64 %rcx, %y\n"  # a number of no other test: what is known is used
    with monkeypatch.context() as patched:
        patched.setattr(searched, "CLOCK", clock)
        patched.setattr(searched, "UNTRIED", set())
        out, presumed = decided(body, "ret i64 %r")
        assert "mul" in out and not presumed and len(searched.UNTRIED) == 1
    out, _ = decided(body, "ret i64 %r")
    assert "mul" not in out and "icmp eq i64 %rcx, 1234" in out


def test_two_values_that_are_compared_can_be_equal():
    """No two small numbers are, where one is xored with a constant."""
    lines = {"%a": f"xor i64 %rcx, {0x1D3C5B7A99E8D7C6}", "%b": "add i64 %rdx, 12"}
    question = searched.Question(types.SimpleNamespace(definitions=lines), "%a", "%b", 64)
    searched.answer([question])
    assert question.never is None and question.result() is None


@pytest.mark.parametrize("wanted", [6, 0x5A4D, None])
def test_hash_of_the_upper_half(wanted):
    """Small numbers there are far from 0 as ones of the whole value, which may be any that has them."""
    want = hashed(wanted) if wanted else 0x123456789ABCDEF1
    out, presumed = decided("  %x = lshr i64 %rcx, 32\n" + HASH + f"  %z = icmp eq i64 %i, {want - 2**64 if want >> 63 else want}\n  %y = zext i1 %z to i64\n  %r = add i64 %rcx, %y\n", "ret i64 %r")
    assert bool(presumed) == (wanted is None) and ("ret i64 %rcx" in out) == (wanted is None)


@pytest.mark.parametrize("numbers, want", [((5, 9), {"left": 1, "right": 0}), ((9, 5), {"left": 0, "right": 1}), ((9, 8), {"left": 0, "right": 0}), ((5, 5), {"left": 1, "right": 1})])
@pytest.mark.parametrize("nested", [False, True])
def test_hash_of_numbers_from_several_ways(numbers, want, nested):
    """Of constants that phis hand on, it is known on each way what the comparison is."""
    left = "br label %join" if not nested else "br label %inner\ninner:\n  %k = phi i64 [ " + str(numbers[0]) + ", %left ]\n  br label %join"
    body = f"""  %way = icmp eq i64 %rdx, 0
  br i1 %way, label %left, label %right
left:
  {left}
right:
  br label %join
join:
  %x = phi i64 [ {'%k, %inner' if nested else f'{numbers[0]}, %left'} ], [ {numbers[1]}, %right ]
{HASH}  %z = icmp eq i64 %i, {hashed(5) - 2**64 if hashed(5) >> 63 else hashed(5)}
  %r = zext i1 %z to i64
"""
    out, _ = decided(body, "ret i64 %r")
    lines = locals.split_function(out, "sub_1000")[1]
    value = re.search(r"ret i64 (\S+)", out)[1]
    expressions = linear.Expressions(lines, lambda v: True)
    for rdx, side in ((0, "left"), (3, "right")):
        got = int(value) if value.isdigit() else expressions.value(*(lambda o: (o[0], value))(expressions.order(value)), {"%rdx": rdx})
        assert got == want[side]


def test_hash_from_the_pass_of_a_loop_before():
    """What comes into a phi on the way back is of another pass, which may be of the phi itself."""
    body = f"""  br label %loop
loop:
  %x = phi i64 [ 0, %entry ], [ %next, %loop ]
  %next = add i64 %x, 1
{HASH}  %z = icmp eq i64 %i, {hashed(5) - 2**64 if hashed(5) >> 63 else hashed(5)}
  br i1 %z, label %done, label %loop
done:
"""
    out, _ = decided(body, "ret i64 %x")
    assert "mul" not in out


def test_translation_agrees_with_the_evaluator():
    lines = ("entry:\n" + HASH.replace("%x", "%rcx")).splitlines()
    definitions = {m[1]: m[2] for line in lines if (m := locals.DEFINITION.match(line))}
    made = searched.Expression(definitions)
    node = made.node("%i", 64)
    (leaf,) = made.expr.inputs(node)
    for x in (0, 1, 5, 2**64 - 1, 0x123456789ABCDEF):
        assert made.expr.evaluate(node, {leaf: x}) == hashed(x)


@pytest.mark.parametrize("name", ["umin", "umax", "smin", "smax", "usub.sat", "uadd.sat"])
def test_proofs_know_the_intrinsics_that_linear_does(name):
    lines = f"entry:\n  %v = call i64 @llvm.{name}.i64(i64 %rcx, i64 %rdx)".splitlines()
    expressions = linear.Expressions(lines, lambda v: True)
    whole = proved.Translated(expressions, "%v")
    numbers = (0, 1, 5, 2**63 - 1, 2**63, 2**64 - 1)
    for a, b in itertools.product(numbers, numbers):
        given = {"%rcx": a, "%rdx": b}
        got = whole.expr.evaluate(whole.root, {whole.nodes[v]: x for v, x in given.items()})
        assert got == expressions.value(whole.operations, "%v", given)


@pytest.mark.parametrize("part, holds", [
    ("trunc i64 %rcx to i32", lambda x: x % 2**32 == 5),  # 5 is one of 2**32
    ("and i64 %rcx, 1", lambda x: x % 2 == 1),  # more than the search lists
])
def test_a_hash_of_a_part_is_not_a_few_values(part, holds):
    narrow = "trunc" in part
    body = f"  %p = {part}\n" + ("  %x = zext i32 %p to i64\n" if narrow else "  %x = add i64 %p, 0\n") + HASH
    wanted = hashed(5 if narrow else 1)
    body += f"  %z = icmp eq i64 %i, {wanted - 2**64 if wanted >> 63 else wanted}\n  %r = zext i1 %z to i64\n"
    out, _ = decided(body, "ret i64 %r")
    value = re.search(r"ret i64 (\S+)", out)[1]
    expressions = linear.Expressions(locals.split_function(out, "sub_1000")[1], lambda v: True)
    for x in (0, 1, 2, 3, 5, 77, 2**32 + 5, 2**40 + 5, 2**63 + 1, 2**64 - 1):
        assert expressions.value(expressions.order(value)[0], value, {"%rcx": x}) == holds(x), x


def test_bound_of_a_hash():
    """LLVM writes `h == 0 || h == 1` as `h < 2`: the hash of 5 is made to be 1 here."""
    body = HASH.replace("%x", "%rcx") + f"  %j = sub i64 %i, {hashed(5) - 1 - (2**64 if hashed(5) >> 63 else 0)}\n  %z = icmp ult i64 %j, 2\n  %y = zext i1 %z to i64\n  %r = add i64 %rcx, %y\n"
    out, _ = decided(body, "ret i64 %r")
    assert "icmp eq i64 %rcx, 5" in out and "mul" not in out


def test_hash_after_a_switch_with_several_edges_to_it():
    body = f"""  switch i64 %rdx, label %other [
    i64 1, label %join
    i64 2, label %join
  ]
other:
  store i64 1, ptr @ram
  br label %join
join:
  %x = phi i64 [ 9, %entry ], [ 9, %entry ], [ %rcx, %other ]
{HASH}  %z = icmp eq i64 %i, {hashed(5) - 2**64 if hashed(5) >> 63 else hashed(5)}
  %y = zext i1 %z to i64
  %r = add i64 %rcx, %y
"""
    out, _ = decided(body, "ret i64 %r")
    assert "mul" not in out and "icmp eq i64 %rcx, 5" in out


def test_a_value_that_another_can_always_fit():
    """From a program where a state goes on by whether `(a & 7) == 3`: the sum of the state was not known yet, and no value found for it."""
    lines = """entry:
  %low = and i64 %a, 7
  %h1 = mul i64 %low, -2632320973932422621
  %h2 = lshr i64 %h1, 35
  %h3 = xor i64 %h2, %h1
  %h4 = mul i64 %h3, -7510621757687004651
  %is = icmp eq i64 %h4, 1547414729745630054
  %by = select i1 %is, i64 -75, i64 0
  %next = add i64 %state, %by
  %left = tail call i64 @left_by_call.i64(i64 1, i64 8)
  %junk = add i64 %left, %by""".splitlines()
    for value, never in (("%next", False), ("%junk", True)):
        question = searched.Question(junk.hashed.Tests(lines, ()), value, "6442457132", 64)
        searched.answer([question])
        assert (question.never is not None) == never, (value, question.never)
