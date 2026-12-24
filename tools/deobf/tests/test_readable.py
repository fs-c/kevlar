"""What makes the output of `read` easier to read: names, variables of their own, loops and conditions."""

import re

import pytest
from support import function
from test_read import same

from deobf import lifetimes, named, plugin, show


def test_a_table_of_constants_is_in_place_of_its_loads(program):
    body = "xor eax, eax\n lea r8, [rip + table]\n2:\n cmp ecx, [r8 + rax * 8]\n je 3f\n inc rax\n cmp rax, 3\n jb 2b\n mov eax, 1\n ret\n3:\n mov eax, [r8 + rax * 8 + 4]\n ret"
    p = program(function("f", body) + ".section .rdata, \"dr\"\ntable: .long 5, 50, 6, 60, 9, 90\n")
    same(p, "f", arguments=lambda rng: {"rcx": rng.randrange(4, 11)})


FILLED = """declare i64 @ObReferenceObjectByHandle(...)
declare i64 @other(...)
declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)
@uninitialized = external constant [0 x i8]
define i64 @f(i64 %rcx) {{
entry:
  %local_20 = alloca [8 x i8], align 16
  store i64 %rcx, ptr %local_20
  %s = call i64 (...) @ObReferenceObjectByHandle(i64 %rcx, i64 0, i64 0, i8 1, ptr %local_20, i64 0)
  %t = trunc i64 %s to i32
  %c = icmp slt i32 %t, 0
  br i1 %c, label %failed, label %fine
failed:
  {failed}
fine:
  %object = load i64, ptr %local_20
  store i64 7, ptr %local_20
  %again = load i64, ptr %local_20
  %r = call i64 (...) @other(i64 %object, i64 %again)
  ret i64 %r
}}
"""


@pytest.mark.parametrize("failed, kept", [("ret i64 0", False), ("%old = load i64, ptr %local_20\n  ret i64 %old", True)])
def test_what_a_function_fills_in_was_nothing_before(failed, kept):
    ir, changed = lifetimes.apart(FILLED.format(failed=failed), "f")
    assert changed and ("store i64 %rcx" in ir) == kept
    assert re.search(r"%own\d+_20 = alloca \[8 x i8\]", ir)  # what is 7 is another variable
    plugin.optimize(ir, outline=False)


def test_a_local_that_an_unknown_function_gets_is_left_alone():
    ir = FILLED.format(failed="ret i64 0").replace("@ObReferenceObjectByHandle", "@another")
    assert lifetimes.apart(ir, "f") == (ir, 0)


def test_a_byte_put_into_what_a_register_is_left_with(program):
    p = program(function("f", "mov rax, [rcx]\n test rax, rax\n je 2f\n cmp dword ptr [rax], 5\n mov al, 1\n je 3f\n mov al, 0\n3:\n ret\n2:\n mov al, 0\n ret"))
    text = p.shown("f")
    assert text.startswith(("bool ", "u8 ")) and "0xffffff" not in text


def test_a_store_relative_to_the_buffer_that_is_read(program):  # [rsp + p - rdx] for a p that walks rdx
    body = "sub rsp, 0x48\n mov r9, rsp\n sub r9, rdx\n mov r10, rdx\n mov ecx, 4\n2:\n mov r8, [r10]\n not r8\n mov [r9 + r10], r8\n add r10, 8\n dec ecx\n jne 2b\n mov rax, [rsp]\n xor rax, [rsp + 0x18]\n add rsp, 0x48\n ret"
    p = program(function("f", body))
    same(p, "f")
    assert "rsp" not in p.shown("f")


@pytest.mark.parametrize(
    "text, wanted",
    [("a == b", "a != b"), ("a", "!a"), ("!a", "a"), ("(s32)a < f(b < c)", "(s32)a >= f(b < c)"), ("a < b && c", "!(a < b && c)"), ("a & 1", "!(a & 1)"), ("!(a & b)", "(a & b)")],
)
def test_opposites(text, wanted):
    assert show.opposite(text) == wanted


def test_loops_with_their_condition():
    assert show.looped(["a();", "if (x == 0) {", "    break;", "}"]) == ["do {", "    a();", "} while (x != 0);"]
    assert show.looped(["if (x == 0) {", "    break;", "}", "a();"]) == ["while (x != 0) {", "    a();", "}"]
    assert show.looped(["if (y) {", "    continue;", "}", "a();", "if (x) {", "    break;", "}"])[0] == "for (;;) {"  # a continue would test x


def test_conditions_that_go_together():
    assert show.guarded("a", ["if (b || c) {", "    d();", "}"], False) == ["if (a && (b || c)) {", "    d();", "}"]
    assert show.guarded("a", ["if (b) {", "    d();", "} else {", "    e();", "}"], False)[1] == "    if (b) {"
    assert show.merged(["if (a) {", "    return 0;", "}", "if (b) {", "    return 0;", "}"]) == ["if (a || b) {", "    return 0;", "}"]
    assert len(show.merged(["if (a) {", "    c();", "}", "if (b) {", "    c();", "}"])) == 6


def test_names_of_numbers():
    assert named.status(0xC0000010) == "STATUS_INVALID_DEVICE_REQUEST" and named.status(-0x3FFFFFF0) == named.status(0xC0000010)
    assert named.rights(0x28, "EPROCESS *") == "PROCESS_VM_OPERATION | PROCESS_VM_WRITE" and named.rights(0x4, "EPROCESS *") is None
    assert named.control_code(0x222004) == "CTL_CODE(0x22, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)"
    assert named.characters(0x54524543, 4) == "CERT" and named.characters(0x12345678, 4) is None
