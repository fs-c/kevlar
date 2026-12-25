"""What `feedback --read` finds: jumps that are calls, by the address that is on top of the stack."""

import json

from support import function

from deobf import analysis, feedback, linear

HIDDEN = """sub rsp, 0x28
 lea rax, [rip + back]
 push rax
 mov rax, [rip + there]
site: jmp rax
back:
 add rax, 3
 add rsp, 0x28
 ret"""


def looked(p, name, names):
    return feedback.look_reading(p.image, p.directory / f"{name}.json", p.symbols[name], {p.symbols[at]: text for at, text in names.items()})


def test_a_jump_that_is_a_call(program):
    p = program(function("f", HIDDEN) + ".data\nthere: .quad 0\n")
    p.resolve("f")
    left, _, failed, called, _ = looked(p, "f", {"there": "Report"})
    assert not failed and called == {p.symbols["site"]: (None, p.symbols["back"])}
    feedback.go_on(p.image, p.directory / "f.json", {}, p.directory / "f.json", 1, called)
    resolver = analysis.load(p.image, p.directory / "f.json")
    assert p.symbols["back"] in resolver.blocks
    text = p.shown("f", {"there": "Report"})
    assert "Report(rcx, rdx, r8, r9);" in text and "return result + 3;" in text


def test_a_jump_that_leaves_is_no_call_that_returns_here(program):
    p = program(function("f", "mov rax, [rip + there]\nsite: jmp rax") + ".data\nthere: .quad 0\n")
    p.resolve("f")
    assert looked(p, "f", {"there": "Report"})[3] == {}


def test_what_was_found_is_kept_in_the_file(program):
    p = program(function("f", HIDDEN) + ".data\nthere: .quad 0\n")
    p.resolve("f")
    path = p.directory / "f.json"
    feedback.go_on(p.image, path, {}, path, 1, {p.symbols["site"]: (None, p.symbols["back"])})
    assert [None, p.symbols["back"]] in [call for _, call in json.loads(path.read_text(encoding="utf-8"))["analysis"]["tailcalls"]]


def test_all_that_a_value_comes_to():  # x < 2 ? 5000 + x * (x - 1) * y : 6000
    lines = """  %x = load i64, ptr %p
  %y = load i64, ptr %q
  %less = add i64 %x, -1
  %a = mul i64 %x, %less
  %b = mul i64 %a, %y
  %one = add i64 %b, 5000
  %low = icmp ult i64 %x, 2
  %where = select i1 %low, i64 %one, i64 6000
  %always = add i64 %b, 1""".splitlines()
    expressions, fine = linear.Expressions(lines, lambda v: True), lambda v: v % 1000 == 0
    assert linear.outcomes(expressions, "%where", fine, {}) == {5000, 6000}
    assert linear.outcomes(expressions, "%always", fine, {}) is None


def test_all_that_a_value_comes_to_by_the_ways_into_its_block():
    lines = """  %x = phi i64 [ 2, %first ], [ 3, %second ]
  %y = phi i64 [ 500, %first ], [ 1000, %second ]
  %where = mul i64 %x, %y""".splitlines()
    expressions = linear.Expressions(lines, lambda v: True)
    assert linear.outcomes(expressions, "%where", lambda v: v % 1000 == 0, {"%x": "b", "%y": "b"}) == {1000, 3000}
    assert not expressions.taken


def test_a_value_of_a_loop_does_not_come_to_a_few():
    lines = """  %x = phi i64 [ 1000, %first ], [ %next, %b ]
  %next = add i64 %x, 1000
  %where = mul i64 %x, 3""".splitlines()
    assert linear.outcomes(linear.Expressions(lines, lambda v: True), "%where", lambda v: v % 1000 == 0, {"%x": "b"}) is None
