"""What `feedback --read` finds: jumps that are calls, by the address that is on top of the stack."""

import json

from support import function

from deobf import analysis, feedback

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
    left, _, failed, called = looked(p, "f", {"there": "Report"})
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
