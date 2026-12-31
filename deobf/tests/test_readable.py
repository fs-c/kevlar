"""What makes the output of `read` easier to read: names, variables of their own, loops and conditions."""

import random
import json
import os
import re
import subprocess
import sys
import types
from pathlib import Path

import pytest
from support import Program, function
from test_read import same

from deobf.base import plugin, store
from deobf.base.ir import BINARY, formula
from deobf.checking import check_read
from deobf.program import named, structs
from deobf.program.jumps import Jump, JumpsFile
from deobf.reading import adders, constants, feedback, guesses, hashed, junk, lifetimes, linear, locals, loops, merged, mixed, parts, passes, pieces, read, refuted, show
from deobf.resolving import analysis, points, resolve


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


SHOWN = "u64 sub_1000(u64 rcx)\n{\n    u64 v1 = *(u64 *)(rcx + 8);\n    u64 v11 = v1 + g_2000;\n    return v11;\n}\n"


def test_guesses_count_while_what_they_go_by_is_there():
    text = "# comment\n0x1000\tv1\tcount\tu64 v1 = *(u64 *)(rcx + 8);\tadded up\n0x1000\tv11\ttotal\tu64 v11 = v2;\tno more\n0x2000\tv1\tother\t\telsewhere\n*\tg_2000\tbias\t\tadded to counts\n"
    shown, said, why = guesses.apply(SHOWN, 0x1000, guesses.load(text))
    assert "u64 count = *(u64 *)(rcx + 8);" in shown and "u64 v11 = count + bias;" in shown
    assert "count (was v1): added up" in said and len(why) == 1 and "v11 -> total" in why[0]


def test_guesses_do_not_make_two_names_one():
    for new in ("rcx", "v11"):
        shown, said, why = guesses.apply(SHOWN, 0x1000, [guesses.Guess(0x1000, "v1", new, "", "")])
        assert (shown, said) == (SHOWN, "") and why
    with pytest.raises(ValueError):
        guesses.load("0x1000 v1 count")


CALLEE = "mov rax, [rcx]\n test rax, rax\n je 2f\n inc rax\n2:\n ret"  # with a branch, or it would be part of its caller


def test_a_result_that_is_only_looked_at_as_32_bits_has_no_more(program):
    body = "push rbx\n sub rsp, 0x20\n mov rbx, rcx\n call g\n test eax, eax\n jne 2f\n mov rcx, rbx\n call g\n test eax, eax\n jne 2f\n xor eax, eax\n2:\n add rsp, 0x20\n pop rbx\n ret"
    text = program(function("f", body) + function("g", CALLEE)).shown("f")
    assert text.startswith("u32 sub_") and re.search(r"u32 result(;| = )", text) and "(u32)" not in text


def test_a_result_that_is_used_whole_keeps_its_bits(program):
    body = "sub rsp, 0x28\n call g\n test eax, eax\n jne 2f\n mov rax, [rax]\n2:\n add rsp, 0x28\n ret"
    text = program(function("f", body) + function("g", CALLEE)).shown("f")
    assert text.startswith("u64 sub_") and re.search(r"u64 result(;| = )", text)


def test_calls_by_way_of_control_flow_guard(program):
    body = "sub rsp, 0x28\n mov rax, [rip + slot]\n call dispatch\n add rsp, 0x28\n ret"
    p = program(function("f", body) + ".text\ndispatch:\n jmp rax\n int3\n.data\nslot: .quad 0\n")
    assert re.search(r"\(\*g_[0-9a-f]+\)\(rcx", p.shown("f")) and "IoGetCurrentProcess()" in p.shown("f", {"slot": "IoGetCurrentProcess"})


def test_a_breakpoint_saves_no_registers(program):
    text = program(function("f", "mov [rcx], rdx\n int3\n int3")).shown("f")
    assert "__debugbreak();" in text and "state" not in text


def test_fastfail_does_not_return(program):
    text = program(function("f", "test rcx, rcx\n je 2f\n mov ecx, 7\n int 0x29\n mov [rdx], rcx\n2:\n mov eax, 1\n ret")).shown("f")
    assert "__fastfail(7);" in text and "return 1;" in text and "rdx" not in text and "state" not in text and "unreachable" not in text


def test_a_cascade_goes_to_its_end():
    lines = ["a();", "if (!x) {", "    b();", "    if (y == 0) {", "        c();", "    }", "}"]
    assert show.flat(lines, "goto L;") == ["a();", "if (x) {", "    goto L;", "}", "b();", "if (y != 0) {", "    goto L;", "}", "c();"]
    assert show.flat(["if (x) {", "    b();", "} else {", "    c();", "}"], "goto L;")[0] == "if (x) {"


def test_equal_by_way_of_halves():  # x + 48 == y, with the halves of x + 44 put together again
    body = """define i64 @f(i64 %x, i64 %y) {
entry:
  %a = add i64 %x, 44
  %b = trunc i64 %a to i32
  %c = add i32 %b, 4
  %d = zext i32 %c to i64
  %e = add nsw i64 %d, -4
  %g = and i64 %e, 4294967295
  %h = and i64 %a, -4294967296
  %i = or disjoint i64 %h, %d
  %j = add i64 %i, %g
  %k = add i64 %y, %e
  %l = icmp eq i64 %j, %k
  %m = zext i1 %l to i64
  ret i64 %m
}
"""
    ir, changed = linear.simplify(body, "f")
    short = plugin.optimize(ir, outline=False)
    assert changed == 1 and "trunc" not in short and "48" in short


def test_a_mask_that_is_applied_part_by_part(program):
    body = "mov eax, ecx\n not eax\n mov edx, eax\n shr edx, 16\n movzx edx, dl\n xor edx, 0xff\n shl edx, 16\n mov r8d, ecx\n and r8d, 0xff000000\n or r8d, edx\n shr eax, 8\n movzx eax, al\n xor eax, 0xff\n shl eax, 8\n and eax, 0xfb00\n or eax, r8d\n and ecx, 0xc5\n or eax, ecx\n ret"
    p = program(function("f", body))
    same(p, "f")
    assert re.search(r"return (\(u32\))?rcx & 0xfffffbc5;", p.shown("f"))


def test_an_array_that_memmove_fills_the_start_of(program):  # and an index goes on from there
    body = "sub rsp, 0x88\n mov [rsp + 0x80], rbx\n mov rbx, rdx\n mov rdx, rcx\n lea rcx, [rsp + 0x20]\n mov r8d, 0x10\n call copy\n mov r9, rbx\n xor eax, eax\n2:\n mov rcx, [rsp + rax * 8 + 0x20]\n add rcx, [rsp + rax * 8 + 0x28]\n mov [rsp + rax * 8 + 0x30], rcx\n inc rax\n cmp rax, r9\n jb 2b\n mov rax, [rsp + 0x58]\n mov rbx, [rsp + 0x80]\n add rsp, 0x88\n ret"
    p = program(function("f", body) + function("copy", CALLEE))
    text = p.shown("f", {"copy": "memmove"})
    assert "frame" not in text and "rsp" not in text and re.search(r"u8 local_68\[0x[4-6]", text)


def test_an_array_is_no_number(program):  # `table == 0` would compare its address
    body = "mov rax, [rip + table]\n test rax, rax\n je 2f\n lea rax, [rip + table]\n mov rax, [rax + rcx * 8]\n add rax, [rip + one]\n2:\n ret"
    text = program(function("f", body) + ".data\ntable: .quad 1, 2, 3\none: .quad 5\n").shown("f")
    name = re.search(r"u64 (\w+)\[\];", text)[1]
    assert f"{name}[0]" in text and f"{name}[rcx]" in text and not re.search(rf"\b{name}\b(?!\[)", text) and re.search(r"^u64 \w+;  //", text, re.M)


# A slot of an import table, as a linker leaves it.
SLOT = '.section .rdata,"dr"\nname: .asciz "xxencrypted"\n.p2align 3\nend: .quad 0\nslot: .long name@IMGREL\n.long 0\n.quad 0\n'


def test_an_import_that_is_put_back_is_not_shown(program):
    body = "sub rsp, 0x28\n mov rax, [rip + slot]\n mov [rip + slot], rax\n mov ecx, 5\n call [rip + slot]\n mov [rip + other], rax\n add rsp, 0x28\n ret"
    text = program(function("f", body) + SLOT + ".data\nother: .quad 0\n").shown("f", {"slot": "Sleep", "other": "g_Other"})
    assert "Sleep(5" in text and "Sleep = " not in text and "0x7e" not in text


def test_text_that_is_put_together_on_the_stack(program):
    text = "RtlInit"
    wide = (text + "\0").encode("utf-16-le")
    stores = "".join(f" mov rax, {int.from_bytes(wide[k:k + 8], 'little'):#x}\n mov [rsp + {0x20 + k:#x}], rax\n" for k in range(0, 16, 8))
    p = program(function("f", f"sub rsp, 0x48\n{stores} lea rcx, [rsp + 0x20]\n call [rip + use]\n add rsp, 0x48\n ret") + ".data\nuse: .quad 0")
    assert re.search(r'memcpy\(local_\w+, L"RtlInit", 0x10\);', p.shown("f", {"use": "Use"}))


def test_characters_that_a_string_on_the_stack_points_to(program):  # they are read by the callee, by way of the string
    body = "sub rsp, 0x58\n mov rax, 0x64636261\n mov [rsp + 0x40], rax\n lea rax, [rsp + 0x40]\n mov dword ptr [rsp + 0x20], 0x50004\n mov [rsp + 0x28], rax\n lea rcx, [rsp + 0x20]\n call [rip + use]\n add rsp, 0x58\n ret"
    text = program(function("f", body) + ".data\nuse: .quad 0").shown("f", {"use": "MmGetSystemRoutineAddress"})
    assert '"abcd' in text and "escapes" not in text


def test_a_jump_out_through_a_pointer_is_a_call(program):
    p = program(function("f", "mov edx, 7\n mov rax, [rip + there]\n add rax, r8\n sub rax, r8\nsite: jmp rax") + ".data\nthere: .quad 0\n")
    p.resolve("f")
    assert "Report(rcx, 7, r8, r9);" in p.shown("f", {"there": "Report"})


def test_functions_that_the_unwind_data_does_not_list(program):  # as they save nothing
    p = program(function("f", "sub rsp, 0x28\n call g\n call g\n call h\n add rsp, 0x28\n ret") + "ret\ng: mov eax, 1\n ret\nh: mov eax, 2\n ret\n")
    assert p.symbols["g"] not in p.image.functions() and p.image.helpers() == {p.symbols["g"]}  # h: one call only


def test_a_comparison_that_random_values_never_meet():  # the end of a table, by way of flags with noise
    lines = """  %more = add i64 %at, 4
  %end = icmp eq i64 %more, 5368875660
  %z = select i1 %end, i16 64, i16 0
  %flags = or disjoint i16 %z, %noise
  %bit = and i16 %flags, 64
  %go = icmp eq i16 %bit, 0
  %noise = and i16 %left, 128""".splitlines()
    expressions = linear.Expressions(lines, lambda v: True)
    assert expressions.outcomes("%go") == {1}
    assert expressions.outcomes("%go", {"%at"}) == {0, 1}
    assert expressions.outcomes("%go", {"%left"}) == {1}


@pytest.mark.parametrize("text, bits", [
    ("call range(i32 0, 33) i32 @llvm.ctpop.i32(i32 %x)", 32),
    ("tail call range(i32 0, 33) i32 @llvm.ctpop.i32(i32 %x)", 32),
    ("tail call noundef i32 @f()", 32),
    ("tail call i64 (...) @g(i64 1)", 64),
    ("extractvalue { i32, i1 } %x, 0", 32),
    ("extractvalue { i32, i1 } %x, 1", 1),
    ("extractelement <4 x i32> %x, i64 0", 32),
    ("extractelement <2 x i64> %x, i64 0", 64),
    ("load atomic i32, ptr %x seq_cst, align 4", 32),
    ("load volatile i32, ptr %x", 32),
    ("phi i32 [ 0, %a ]", 32),
    ("trunc nuw nsw i64 %x to i32", 32),
    ("icmp samesign ult i32 %x, 4", 1),
    ("atomicrmw add ptr %x, i32 1 seq_cst, align 4", 32),
])
def test_the_bits_of_a_value(text, bits):
    assert linear.Expressions([f"  %v = {text}"]).width_of("%v") == bits


def test_text_that_is_decoded_on_the_stack(program):
    written = "\n".join(f" mov dword ptr [rsp + {0x20 + 4 * n}], {hex(int.from_bytes(bytes(255 - b for b in 'Logger'.encode('utf-16-le')[4 * n : 4 * n + 4]), 'little'))}" for n in range(3))
    body = f"sub rsp, 0x48\n mov rbx, rcx\n{written}\n xor eax, eax\n2:\n not word ptr [rsp + rax * 2 + 0x20]\n inc rax\n cmp rax, 6\n jb 2b\n mov word ptr [rsp + 0x2c], 0\n lea rcx, [rsp + 0x20]\n call [rip + there]\n add rsp, 0x48\n ret"
    text = program(function("f", body) + ".data\nthere: .quad 0\n").shown("f", {"there": "Open"})
    assert 'L"Logger"' in text and "for (" not in text and "while" not in text


def test_a_loop_over_what_was_passed_stays(program):
    ir = """define void @f(i64 %rcx) {
entry:
  %local_20 = alloca [16 x i8], align 16
  store i64 %rcx, ptr %local_20
  br label %loop
loop:
  %n = phi i64 [ %rcx, %entry ], [ %next, %loop ]
  %p = getelementptr i8, ptr %local_20, i64 %n
  %v = load i8, ptr %p
  %w = xor i8 %v, -1
  store i8 %w, ptr %p
  %next = add i64 %n, 1
  %go = icmp ult i64 %next, 8
  br i1 %go, label %loop, label %out
out:
  ret void
}
"""
    assert constants.unrolled(ir, "f")[1] == 0
    assert constants.unrolled(ir.replace("[ %rcx, %entry ]", "[ 0, %entry ]"), "f")[1] == 0  # nothing constant in it
    assert constants.unrolled(ir.replace("[ %rcx, %entry ]", "[ 0, %entry ]").replace("store i64 %rcx", "store i64 77"), "f")[1] == 1


def test_a_variable_in_two_halves_and_flags_that_two_ways_set(program):  # a search in a sorted table
    body = """mov r10d, 0
 mov r11d, edx
2:
 lea eax, [r10 + r11]
 shr eax, 1
 cmp r8b, byte ptr [rcx + rax]
 je 5f
 jb 3f
 lea r10d, [rax + 1]
 jmp 4f
3:
 lea r11d, [rax - 1]
4:
 cmp r11d, r10d
 jge 2b
 mov eax, -1
5:
 ret"""
    p = program(function("f", body))
    text = p.shown("f")
    assert ">> 0x10" not in text and "^" not in text


SIGNS = """define i64 @f(i64 %rcx, i64 %rdx, i8 %a, i8 %b) {
entry:
  %p = add i8 %a, 0
  %q = add i8 %b, 0
  %c = icmp eq i64 %rcx, 0
  br i1 %c, label %one, label %two
one:
  %r = sub i8 %p, %q
  %x = xor i8 %r, %p
  %y = xor i8 %q, %p
  %z = and i8 %x, %y
  %s = xor i8 %z, %r
  br label %out
two:
  br label %out
out:
  %sign = phi i8 [ %s, %one ], [ -1, %two ]
  %less = icmp slt i8 %sign, 0
  %v = zext i1 %less to i64
  ret i64 %v
}
"""


def test_a_sign_that_is_of_a_comparison_on_one_way():
    ir, changed = linear.comparisons(SIGNS, "f")
    assert changed == 1 and re.search(r"icmp slt i8 %p, %q\n  br label %out", ir)
    assert re.search(r"%sign\S+ = phi i1 \[ %sign\S+, %one \], \[ true, %two \]", ir)
    plugin.optimize(ir, outline=False)


def test_a_hash_that_decides_nothing():
    lines = """  %h = mul i64 %left, 7046029254386353131
  %i = lshr i64 %h, 32
  %j = xor i64 %h, %i
  %flag = icmp slt i64 %j, 0
  %over = icmp slt i32 %n, -2147483646
  %t = add i32 %n, -2
  %s = lshr i32 %t, 24
  %high = select i1 %flag, i32 33792, i32 512
  %low = select i1 %flag, i32 1664, i32 -1
  %f = or i32 %high, %s
  %g = and i32 %f, %low
  %b = and i32 %g, 128
  %m = icmp ne i32 %b, 0
  %go = xor i1 %over, %m""".splitlines()
    expressions = linear.Expressions(["  %left = phi i64 [ 0, %a ]", "  %n = load i32, ptr %p", *lines], lambda v: True)
    del expressions.definitions["%left"]
    assert linear.condition(expressions, "%go") == ("sge", 32, "1", "%n")
    rare = linear.Expressions([*lines[:-1], "  %n = load i32, ptr %p", "  %one = icmp eq i32 %n, 305419896", "  %go = xor i1 %m, %one"], lambda v: True)
    assert linear.condition(rare, "%go") is None  # what makes a difference for one value only


def test_a_sum_of_less_than_64_bits(program):  # n + 1, by way of the bits that n and what is left in r9 share
    body = "mov eax, ecx\n and eax, r9d\n mov edx, r9d\n not edx\n and edx, ecx\n add eax, edx\n mov r8d, ecx\n imul r8d, r8d, 0x363440a3\n imul eax, eax, 0x49cbbf5e\n or eax, 1\n add eax, r8d\n imul ecx, ecx, 0x80000000\n add eax, ecx\n ret"
    p = program(function("f", body))
    text = p.shown("f")
    assert "r9" not in text.split("{")[1] and "*" not in text
    same(p, "f")


def test_an_address_by_way_of_where_a_loop_started():
    lines = """  %start = load i64, ptr %p
  %v = phi i64 [ %start, %entry ], [ %on, %loop ]
  %on = add i64 %v, 128
  %a = and i64 %start, 1
  %b = and i64 %v, 1
  %c = sub i64 %a, %b
  %d = mul i64 %c, 1193046
  %e = xor i64 %v, -1
  %f = sub i64 95, %e
  %root = add i64 %d, %f""".splitlines()
    expressions = linear.Expressions(lines)
    assert expressions.sum("%root") is None
    assert expressions.sum_by_turns("%root") == (96, {"%v": 1}) and not expressions.turning


def test_a_value_that_is_one_on_the_way_to_it_again():  # -8 - (a & b), with noise of what makes no difference
    noise = "\n".join(f"  %n{k} = xor i64 %n{k - 1}, %a\n  %m{k} = and i64 %n{k}, 0" for k in range(1, 9))
    lines = f"""  %w = and i64 %a, %b
  %not = xor i64 %w, -1
  %n0 = mul i64 %b, 77
{noise}
  %more = or i64 %m7, %m8
  %off = add i64 %not, %more
  %root = add i64 %off, -7""".splitlines()
    expressions = linear.Expressions(lines)
    assert expressions.sum("%root") is None and expressions.alike("%root") == ["%w"]
    assert expressions.sum("%root", ("%w",)) == (2**64 - 8, {"%w": 2**64 - 1})


def test_a_wide_text_with_room_behind_it():
    text = "Protocol".encode("utf-16-le")
    assert named.written(text + b"\0" * 6) == 'L"Protocol\\0\\0"' and named.written(text + b"\0" * 20) is None


def test_a_sum_that_is_the_same_by_either_way():  # a + b, with a & b computed in two ways
    lines = """  %both = and i64 %a, %b
  %na = xor i64 %a, -1
  %nb = xor i64 %b, -1
  %neither = or i64 %na, %nb
  %other = xor i64 %neither, -1
  %merged = phi i64 [ %both, %one ], [ %other, %two ]
  %either = or i64 %a, %b
  %root = add i64 %merged, %either""".splitlines()
    expressions = linear.Expressions(lines)
    assert expressions.sum("%root") is None and expressions.sum_by_ways("%root") == (0, {"%a": 1, "%b": 1})
    assert not expressions.taken and expressions.sum("%root") is None
    lines[4] = "  %other = xor i64 %neither, -2"
    assert linear.Expressions(lines).sum_by_ways("%root") is None


def test_a_sum_that_comes_in_two_parts_by_either_way():  # a + 48, or (a & ~b) + (a & b) + 48
    lines = """one:
  br label %b
two:
  %nb = xor i64 %b, -1
  %some = and i64 %a, %nb
  %rest = and i64 %a, %b
  %more = add i64 %rest, 48
  br label %b
b:
  %x = phi i64 [ 0, %one ], [ %some, %two ]
  %y = phi i64 [ 48, %one ], [ %more, %two ]
  %z = phi i64 [ %a, %one ], [ 0, %two ]
  %xy = add i64 %x, %y
  %root = add i64 %xy, %z""".splitlines()
    expressions = linear.Expressions(lines)
    assert expressions.sum_by_ways("%root") is None  # the ways of phis of different blocks go together as they like
    expressions.homes = dict.fromkeys(("%x", "%y", "%z"), "b")
    assert expressions.sum_by_ways("%root") == (48, {"%a": 1}) and expressions.size("%root") == 6


def test_a_number_where_it_is_chosen():
    lines = """  %x = load i64, ptr %p
  %h = lshr i64 %x, 31
  %k = xor i64 %h, %x
  %n = mul i64 %k, 123456789
  %z = and i64 %n, %y
  %w = add i64 %z, 77
  %is = icmp eq i64 %x, 0
  %root = select i1 %is, i64 %w, i64 5""".splitlines()
    ir = "\n".join(["define i64 @f(ptr %p, i64 %y) {", "entry:", *lines, "  ret i64 %root", "}", ""])
    out, changed = linear.under(ir, "f")
    assert changed == 1 and "select i1 %is, i64 77, i64 5" in out
    assert linear.under(ir.replace("icmp eq", "icmp ne"), "f")[1] == 0
    assert "i64 5, i64 77" in linear.under(ir.replace("icmp eq", "icmp ne").replace("i64 %w, i64 5", "i64 5, i64 %w"), "f")[0]


def test_the_time_that_the_kernel_shares(program):
    p = program(function("f", "mov rax, 0xfffff78000000014\n mov rax, [rax]\n ret"))
    p.resolve("f")
    fields = structs.load((read.STRUCTS[0].parent / "shared.h").read_text(encoding="utf-8"))
    assert "return SharedUserData->SystemTime;" in p.shown("f", structs=fields)


def test_an_xor_that_is_a_sum():
    lines = """  %and = and i64 %a, %b
  %not = xor i64 %a, -1
  %rest = and i64 %b, %not
  %less = sub i64 %rest, %and
  %root = add i64 %less, %a""".splitlines()
    ir = "\n".join(["define i64 @f(i64 %a, i64 %b) {", "entry:", *lines, "  ret i64 %root", "}", ""])
    out, changed = linear.masks(ir, "f")
    assert changed == 1 and re.search(r"%root = xor i64 (%a, %b|%b, %a)\n", out)
    assert linear.masks(ir.replace("add i64 %less, %a", "add i64 %less, %b"), "f")[1] == 0


def test_a_value_that_only_one_of_two_matters_for():  # (a & ~M) + (a & M ^ M) in parts, with b in it
    lines = """  %in = and i64 %a, 4080
  %out = and i64 %a, -4081
  %nb = xor i64 %b, -1
  %one = and i64 %out, %b
  %two = and i64 %out, %nb
  %flip = xor i64 %in, 4080
  %three = add i64 %one, %flip
  %root = add i64 %two, %three""".splitlines()
    ir = "\n".join(["define i64 @f(i64 %a, i64 %b) {", "entry:", *lines, "  ret i64 %root", "}", ""])
    out, changed = linear.masks(ir, "f")
    assert changed == 1 and "ret i64 %1" in (text := plugin.optimize(out, outline=False)) or "= xor i64 %a, 4080" in text
    assert linear.masks(ir.replace("%one = and i64 %out, %b", "%one = or i64 %out, %b"), "f")[1] == 0


MERGED = """define i64 @f(i64 %a, i64 %b, i1 %c) {
entry:
  br i1 %c, label %one, label %two
one:
  %x1 = load i64, ptr %p1
  %k1 = and i64 %x1, 255
  %n1 = xor i64 %k1, 255
  %s1 = shl nuw i64 %a, 3
  %t1 = add i64 %s1, %n1
  br label %end
two:
  %x2 = load i64, ptr %p2
  %k2 = and i64 %x2, 255
  %n2 = xor i64 %k2, 255
  %s2 = shl i64 %a, 3
  %t2 = add i64 %s2, %n2
  br label %end
end:
  %n = phi i64 [ %n1, %one ], [ %n2, %two ]
  %x = phi i64 [ %x1, %one ], [ %x2, %two ]
  %t = phi i64 [ %t1, %one ], [ %t2, %two ]
  %other = phi i64 [ %n1, %one ], [ %k2, %two ]
  ret i64 %t
}
"""


def test_what_two_ways_compute_alike_is_computed_after_them():
    out, changed = merged.phis(MERGED, "f")
    assert changed == 2, out
    end = out.split("\nend:\n")[1]
    assert "%x = phi" in end and "%other = phi" in end and "%n = xor i64" in end and "%t = add i64" in end
    text = plugin.optimize(out.replace("i1 %c)", "i1 %c, ptr %p1, ptr %p2)"), outline=False)
    assert text.count(" xor ") == 1 and text.count(" shl ") == 1, text
    assert merged.phis(MERGED.replace("  %x = phi i64 [ %x1, %one ], [ %x2, %two ]\n", ""), "f")[1] == 1  # only t, of n


def test_a_range_of_what_only_sums_have(program):  # the shift is no variable of its own: x * 2 - 14 < 10 and x * 2 + 2
    p = program(function("f", "add rcx, rcx\n mov [rdx + rcx], cl\n lea rax, [rcx - 14]\n mov r8, [rdx + rcx + 2]\n cmp rax, 10\n jb .Lin\n mov [rdx], r8\n.Lin: mov [rdx + rcx + 8], rax\n ret"))
    p.resolve("f")
    assert "if (" in p.shown("f")


def test_what_nothing_uses_is_not_written():
    lines = ["    u64 v1 = *(u64 *)r8;", "    u64 v2 = v1 * 3;", "    u8 v3 = rotl9(v2, 1) & 0xff;", "    u64 v4 = f(v1);", "    u64 result = v1;"]
    assert show.without_unused(lines) == [lines[0], *lines[3:]]


def test_a_larger_one_that_has_the_bits_of_both():
    lines = """  %or = or i64 %a, %b
  %a.h = lshr i64 %a, 40
  %or.h = lshr i64 %or, 40
  %p = trunc i64 %a.h to i8
  %q = trunc i64 %or.h to i8
  %m = tail call i8 @llvm.umax.i8(i8 %p, i8 %q)
  %root = zext i8 %m to i64""".splitlines()
    ir = "\n".join(["declare i8 @llvm.umax.i8(i8, i8)", "define i64 @f(i64 %a, i64 %b) {", "entry:", *lines, "  ret i64 %root", "}", ""])
    out, changed = linear.larger(ir, "f")
    assert changed == 1 and "%m = add i8 %q, 0" in out
    assert linear.larger(ir.replace("%or.h = lshr i64 %or, 40", "%or.h = lshr i64 %or, 32"), "f")[1] == 0


def test_a_sum_that_is_one_as_far_as_a_test_lets_it_come():
    lines = """entry:
  %n = load i32, ptr %p
  %high = icmp ugt i32 %n, 3856
  br i1 %high, label %out, label %in
in:
  %w = zext i32 %n to i64
  %low = and i64 %w, 65535
  %root = add i64 %low, %a
  ret i64 %root
out:
  ret i64 0""".splitlines()
    expressions = linear.Expressions(lines)
    expressions.bounds = linear.bounded(lines)
    assert expressions.bounds == {"%n": [(3856, {"in"})]}
    assert expressions.sum("%root", ("%w",)) is None
    expressions.at = "in"
    assert expressions.sum("%root", ("%w",)) == (0, {"%w": 1, "%a": 1})


def test_the_smaller_of_two():
    lines = """  %a = add i64 %n, -64
  %b = sub i64 64, %n
  %c = or i64 %a, %b
  %d = sub i64 63, %n
  %e = or i64 %d, %n
  %f = and i64 %c, %e
  %g = lshr i64 %f, 57
  %h = and i64 %g, 64
  %more = icmp ugt i64 %n, 64
  %i = select i1 %more, i64 0, i64 %n
  %root = or i64 %h, %i""".splitlines()
    assert linear.Expressions(lines).limited("%root") == ("umin", "%n", 64)
    assert linear.Expressions(lines).limited("%i") is None
    ir = "\n".join(["define i64 @f(i64 %n) {", "entry:", *lines, "  ret i64 %root", "}", ""])
    assert "@llvm.umin.i64(i64 %n, i64 64)" in plugin.optimize(linear.simplify(ir, "f")[0], outline=False)


def test_a_condition_that_is_one_bit():  # of %status, with a sign that is taken out again
    lines = """  %status = load i64, ptr %p
  %hash = load i64, ptr %q
  %up = lshr i64 %status, 24
  %byte = and i64 %up, 255
  %negative = icmp slt i64 %hash, 0
  %high = select i1 %negative, i64 32768, i64 1024
  %both = or i64 %byte, %high
  %less = and i64 %both, 1152
  %flags = select i1 %negative, i64 %less, i64 %both
  %top = lshr i64 %flags, 8
  %all = or i64 %top, %flags
  %bit = and i64 %all, 128
  %root = icmp ne i64 %bit, 0""".splitlines()
    assert linear.one_bit(linear.Expressions(lines, lambda v: True), "%root") == ("set", 64, "%status", "31")


def test_a_sum_with_what_is_extended_with_shifts():
    lines = """  %up = shl i64 %b, 32
  %s = ashr exact i64 %up, 32
  %or = or i64 %a, %s
  %and = and i64 %a, %s
  %twice = shl i64 %and, 1
  %xor = xor i64 %or, %and
  %sum = add i64 %xor, %twice
  %root = add i64 %sum, 7""".splitlines()
    ir = "\n".join(["define i64 @f(i64 %a, i64 %b) {", "entry:", *lines, "  ret i64 %root", "}", ""])
    out, changed = linear.simplify(ir, "f")
    text = plugin.optimize(out, outline=False)
    assert changed and " or i64" not in text and " xor i64" not in text and "ashr exact i64" in text, text


def test_an_xor_in_halves():
    lines = """  %or = or i64 %a, %b
  %and = and i64 %a, %b
  %or.h = lshr i64 %or, 32
  %and.h = lshr i64 %and, 32
  %h = sub i64 %or.h, %and.h
  %high = shl i64 %h, 32
  %or.l = trunc i64 %or to i32
  %and.l = trunc i64 %and to i32
  %l = sub i32 %or.l, %and.l
  %low = zext i32 %l to i64
  %root = or i64 %high, %low""".splitlines()
    ir = "\n".join(["define i64 @f(i64 %a, i64 %b) {", "entry:", *lines, "  ret i64 %root", "}", ""])
    out, changed = linear.masks(ir, "f")
    assert changed and re.search(r"%root = xor i64 (%a, %b|%b, %a)\n", out)
    assert not linear.masks(ir.replace("%high = shl i64 %h, 32", "%high = shl i64 %h, 33"), "f")[1]


def test_a_limit_that_is_one_of_two():  # not i <= 22, which differs only for i of 22 and a version up to 3
    lines = """  %version = load i32, ptr %p
  %i = load i32, ptr %q
  %new = icmp ugt i32 %version, 3
  %limit = select i1 %new, i32 22, i32 21
  %left = sub i32 %limit, %i
  %root = or i32 %left, %i""".splitlines()
    how, a, b = linear.comparison(linear.Expressions(lines), "%root", 32)
    assert (how, a, b) == ("ult", "%limit", "%i")


def test_a_comparison_that_is_more_than_it_seems():
    """Of the values that are tried, only -0x1234567 meets it. 0x101234567 does, too."""
    lines = """  %x = load i64, ptr %p
  %up = lshr i64 %x, 32
  %high = trunc i64 %up to i32
  %low = trunc i64 %x to i32
  %product = mul i32 %high, %low
  %root = icmp eq i32 %product, 19088743""".splitlines()
    assert linear.comparison(linear.Expressions(lines, lambda v: True), "%root", 64) is None
    others = [*lines[:-1], "  %test = icmp ne i32 %product, 19088743", "  %fifth = and i64 %x, 16", "  %bit = icmp ne i64 %fifth, 0", "  %root = and i1 %bit, %test"]
    assert linear.one_bit(linear.Expressions(others, lambda v: True), "%root") is None  # nor is it only the bit
    assert linear.one_bit(linear.Expressions([*others[:-1], "  %root = xor i1 %bit, true"], lambda v: True), "%root") == ("clear", 64, "%x", "4")


def test_a_limit_that_is_off_by_one():
    """It came out as < 63: no value that was tried is 63."""
    lines = """  %last = phi i64 [ -1, %a ], [ %n, %b ]
  %p = phi i64 [ %q, %a ], [ %r, %b ]
  %n = add i64 %last, 1
  %twice = shl i64 %n, 1
  %size = add i64 %twice, 2
  %end = add i64 %p, 530
  %aligned = and i64 %end, -16
  %start = add i64 %p, 498
  %back = sub i64 %start, %aligned
  %left = add i64 %back, %size
  %root = icmp ult i64 %left, 64""".splitlines()
    how, n, a, b = linear.condition(linear.Expressions(lines, lambda v: True), "%root")
    holds = lambda left: linear.COMPARE[how](*(left if v == "%left" else int(v) for v in (a, b)), n)
    assert "%left" in (a, b) and [left for left in range(256) if holds(left)] == list(range(64))


def test_a_comparison_without_a_proof_is_noted(monkeypatch):
    """The heading of what read writes says how many there are."""
    ir = """define i1 @f(i64 %a, i64 %b) {
entry:
  %d = sub i64 %a, %b
  %x = xor i64 %d, %a
  %y = xor i64 %a, %b
  %z = and i64 %x, %y
  %s = xor i64 %z, %d
  %c = icmp slt i64 %s, 0
  ret i1 %c
}
"""
    assert linear.comparisons(ir, "f", said := {})[1] and not said  # a solver shows it
    linear.CONDITIONS.clear()
    monkeypatch.setattr(refuted, "TIMEOUT", 0)
    monkeypatch.setattr(refuted, "MOST", 0)
    assert linear.comparisons(ir, "f", said)[1] and said == {"conditions": {"entry": {"< in place of 5 operations"}}}


def test_a_counterexample_is_one_that_can_be():
    """x is not below 200 for all bytes, but for those that the phi can be."""
    lines = """  %x = phi i32 [ 7, %a ], [ 199, %b ]
  %y = phi i32 [ 7, %a ], [ 200, %b ]
  %more = add i32 %x, 1
  %other = add i32 %y, 1
  %below = icmp ult i32 %more, 201
  %not = icmp ult i32 %other, 201""".splitlines()
    of = linear.Expressions(lines, lambda v: True)
    ask = lambda x, a, most="200": refuted.counterexample(of, x, lambda asked: asked.compares("ult", a, most, 32), linear.STACK)
    assert ask("%below", "%x") is None and ask("%not", "%y") is None  # it is the same as y < 200
    assert ask("%not", "%y", "300") == {"%y": 200}


def test_the_solver_is_asked_for_what_the_code_does():
    rng, lines, casts = random.Random(1), [], []
    for n in (8, 32, 64):
        names = f"%x{n}", f"%y{n}", f"%z{n}"
        lines += [f"  {v} = load i{n}, ptr %p" for v in names]
        a, b, c = names
        lines += [f"  %by.{n} = and i{n} {b}, {n - 1}"]  # by more it is not defined
        lines += [f"  %{op}.{n} = {op} i{n} {a}, {f'%by.{n}' if 'sh' in op else b}" for op in BINARY]
        lines += [f"  %{how}.{n} = icmp {how} i{n} {a}, {b}" for how in linear.COMPARE]
        lines += [f"  %{op}.{n} = tail call i{n} @llvm.{op}.i{n}(i{n} {a}, i{n} {b}, i{n} {c})" for op in ("fshl", "fshr")]
        lines += [f"  %{op}.{n} = tail call i{n} @llvm.{op}.i{n}(i{n} {a}, i{n} {b})" for op in ("umin", "umax", "smin", "smax", "usub.sat", "uadd.sat")]
        lines += [f"  %select.{n} = select i1 %ult.{n}, i{n} {b}, i{n} -3"]
    lines += ["  %up = sext i8 %x8 to i32", "  %wide = zext i32 %x32 to i64", "  %less = trunc i64 %x64 to i8"]
    of = linear.Expressions(lines, lambda v: True)
    of.definitions["%turns"] = formula("{0} + 24 * ({1} & 0xFFFF) + {1}", 64, ("%x64", "%y64"))
    asked, values = refuted.Question(of), {}
    inputs = [v for v in of.definitions if of.definitions[v].op == "load"]
    for v in inputs:
        asked.input(v, False)
    operations = [v for v in of.definitions if v not in inputs]
    for v in operations:
        asked.add(v)
    assert all(asked.nodes[v] is not None for v in operations) and not asked.limits
    for number in range(60):
        given = {v: rng.choice((rng.getrandbits(64), rng.randrange(70), -rng.randrange(1, 70), 1 << rng.randrange(64))) % 2 ** of.width_of(v) for v in inputs}
        for k, v in asked.variables.items():
            asked.ctx.setConcreteVariableValue(asked.ctx.getSymbolicVariable(k), given[v])
        values = of.values_by(operations, given)
        assert not {v: (values[v], asked.nodes[v].evaluate()) for v in operations if values[v] != asked.nodes[v].evaluate()}


def test_what_nothing_was_written_to():
    ir = """@uninitialized = external constant [0 x i8]
define i64 @f() {
entry:
  %v = load i32, ptr getelementptr inbounds nuw (i8, ptr @uninitialized, i64 8), align 1
  %w = zext i32 %v to i64
  %x = shl nuw i64 %w, 32
  %y = or disjoint i64 %x, 7
  ret i64 %y
}
"""
    assert "ret i64 7" in plugin.optimize(junk.unset(ir, "f", noted := {})[0], outline=False)
    assert noted == {"unset": {"entry": {"some bits of a local, as shl takes them"}}}
    given = ir.replace("  ret i64 %y", "  %z = call i64 (...) @other(i64 %y)\n  ret i64 %z")
    assert junk.unset(given, "f", noted := {})[1] and not noted  # a callee gets them above an argument of 32 bits


def test_calls_that_differ_in_where_they_return_to_only():
    class Image:
        base, imports = 0x140000000, {0x2000: "ExFreePoolWithTag"}

    ir = "  %t = load i64, ptr getelementptr (i8, ptr @ram, i64 5368717312), align 1\n  %back = select i1 %c, i64 16, i64 32\n  %r = tail call i64 (...) @call_pointer(i64 %t, i64 %back, i64 %p)\n"
    assert passes.pointers(Image, ir) == {16: 0x2000, 32: 0x2000}


def test_a_shift_out_of_16_bits_is_cut_off_in_the_text(program):
    p = program(function("f", "movzx eax, cx\n xor eax, edx\n shl ax, 3\n movzx eax, ax\n add rax, r8\n ret"))
    text = p.shown("f")
    assert "(u16)(" in text or "& 0xfff8" in text


def test_a_rotation_of_two_values():
    ir = "declare i16 @llvm.fshl.i16(i16, i16, i16)\ndefine i64 @sub_1000(i64 %rcx, i64 %rdx) {\nentry:\n  %a = trunc i64 %rcx to i16\n  %b = trunc i64 %rdx to i16\n  %v = call i16 @llvm.fshl.i16(i16 %a, i16 %b, i16 3)\n  %w = zext i16 %v to i64\n  ret i64 %w\n}\n"
    assert "(u16)(rcx << 3 | (u16)rdx >> 0xd)" in show.Printer(ir, "sub_1000").show()


def test_a_variable_that_is_used_after_the_loop_that_sets_it():
    lines = ["    for (;;) {", "        u32 v8 = f();", "        u32 v9 = v8 + 1;", "        if (v9) {", "            break;", "        }", "    }", "    return v8;"]
    above, body = show.hoisted(lines)
    assert above == ["    u32 v8;"] and body[1:3] == ["        v8 = f();", "        u32 v9 = v8 + 1;"]


def test_structures():
    fields = structs.load("typedef struct _OBJECT_ATTRIBUTES {\n    ULONG Length;\n    HANDLE RootDirectory;\n    PUNICODE_STRING ObjectName;\n    ULONG Attributes;\n    PVOID SecurityDescriptor;\n} OBJECT_ATTRIBUTES;\n")
    assert [structs.find(fields, "OBJECT_ATTRIBUTES", at)[0] for at in (0x10, 0x18, 0x20)] == ["ObjectName", "Attributes", "SecurityDescriptor"]
    headers = structs.load("".join(path.read_text() for path in read.STRUCTS))
    assert structs.find(headers, "IMAGE_NT_HEADERS", 0x50, 4)[0] == "OptionalHeader.SizeOfImage"
    assert structs.find(headers, "IMAGE_NT_HEADERS", 0x88, 4)[0] == "OptionalHeader.DataDirectory[0].VirtualAddress"


HALVES = """define i64 @f(i64 %rcx, i32 %rdx) {
entry:
  %a = trunc i64 %rcx to i16
  %b = lshr i64 %rcx, 16
  %c = trunc i64 %b to i48
  br label %loop
loop:
  %low = phi i16 [ %a, %entry ], [ %d, %loop ]
  %high = phi i48 [ %c, %entry ], [ %f, %loop ]
  %l = zext i16 %low to i64
  %h = zext i48 %high to i64
  %s = shl nuw i64 %h, 16
  %v = or disjoint i64 %s, %l
  %next = call i32 @g(i64 %v)
  %d = trunc i32 %next to i16
  %e = lshr i32 %next, 16
  %f = zext i32 %e to i48
  %go = icmp eq i32 %next, %rdx
  br i1 %go, label %loop, label %out
out:
  ret i64 %v
}
declare i32 @g(i64)
"""


def test_halves_that_come_from_a_value_of_32_bits_on_one_way():
    ir, changed = parts.joined(HALVES, "f")
    assert changed == 1
    assert " or " not in (out := plugin.optimize(ir, outline=False)) and "phi i64" in out


def test_a_part_that_is_kept_next_to_the_whole():
    ir = """define i64 @f(i64 %rcx, i1 %c) {
entry:
  %low = trunc i64 %rcx to i16
  %b = lshr i64 %rcx, 16
  %high = trunc i64 %b to i32
  br label %loop
loop:
  %v = phi i64 [ %rcx, %entry ], [ %next, %loop ]
  %l = phi i16 [ %low, %entry ], [ %d, %loop ]
  %h = phi i32 [ %high, %entry ], [ %f, %loop ]
  %k = phi i16 [ 5, %entry ], [ %d, %loop ]
  %next = call i64 @g(i16 %l, i32 %h, i16 %k)
  %d = trunc i64 %next to i16
  %e = lshr i64 %next, 16
  %f = trunc i64 %e to i32
  br i1 %c, label %loop, label %out
out:
  ret i64 %v
}
declare i64 @g(i16, i32, i16)
"""
    out, changed = parts.doubled(ir, "f")
    assert changed == 2 and re.search(r"%h.of = lshr i64 %v, 16", out) and "%k = phi i16" in out
    plugin.optimize(out, outline=False)


def test_a_number_has_no_more_bits_than_its_phi():
    """Above the highest byte of the wide one there is 0, and above that of -1 is not."""
    ir = """define i64 @f(i64 %x, i1 %c) {
entry:
  br i1 %c, label %a, label %b
a:
  %s = lshr i64 %x, 56
  %t = trunc i64 %s to i16
  %u = trunc i64 %s to i8
  br label %m
b:
  br label %m
m:
  %p = phi i16 [ %t, %a ], [ -1, %b ]
  %o = phi i8 [ %u, %a ], [ -1, %b ]
  %q = phi i64 [ %x, %a ], [ -1, %b ]
  %z = zext i16 %p to i64
  %y = zext i8 %o to i64
  %v = mul i64 %z, %y
  %r = xor i64 %v, %q
  ret i64 %r
}
"""
    out, changed = parts.doubled(ir, "f")
    assert changed == 1 and "%p = phi i16" in out, out


def test_a_jump_to_what_a_call_returned(program):
    p = program(function("f", "sub rsp, 0x28\n call [rip + find]\n add rsp, 0x28\n jmp rax") + ".data\nfind: .quad 0\n")
    p.resolve("f")
    text = p.shown("f", {"find": "Find"})
    assert "result = Find(rcx" in text and "result_2 = (*result)(" in text and "return result_2;" in text, text


def test_sums_that_one_is_chosen_of():
    lines = """  %or = or i64 %a, %b
  %and = and i64 %a, %b
  %xor = xor i64 %a, %b
  %twice = add i64 %and, %and
  %less = sub i64 %xor, %or
  %more = add i64 %less, %and
  %zero = add i64 %more, 5000
  %is = icmp eq i64 %b, 77
  %root = select i1 %is, i64 %zero, i64 6000""".splitlines()
    ir = "\n".join(["define i64 @f(i64 %a, i64 %b) {", "entry:", *lines, "  ret i64 %root", "}", ""])
    out, changed = linear.simplify(ir, "f")
    assert changed and "select i1 %is, i64 5000, i64 6000" in plugin.optimize(out, outline=False)


UNUSED = """define i64 @f(i64 %a, i64 %b, ptr %p) {
entry:
  br label %loop
loop:
  %x = phi i64 [ %a, %entry ], [ %x2, %more ]
  %y = phi i64 [ %b, %entry ], [ %y2, %more ]
  %both = and i64 %x, %y
  %done = icmp eq i64 %both, 0
  br i1 %done, label %end, label %more
more:
  %x2 = xor i64 %x, %y
  %y2 = shl i64 %both, 1
  br label %loop
end:
  %r = phi i64 [ %b, %loop ]
  ret i64 %r
}
"""


def test_a_loop_whose_numbers_nothing_uses_is_left_out():
    out, changed = adders.unused(UNUSED, "f", said := {})
    text = plugin.optimize(out, outline=False)
    assert changed == 1 and "ret i64 %b" in text and "br " not in text, text
    assert said == {"loops": {"loop": {"left out, as nothing uses what it computes"}}}  # and it is taken to end
    assert adders.unused(UNUSED.replace("[ %b, %loop ]", "[ %x, %loop ]"), "f")[1] == 0  # used
    assert adders.unused(UNUSED.replace("%both = and i64 %x, %y", "%both = load i64, ptr %p"), "f")[1] == 0  # may wait
    assert adders.unused(UNUSED.replace("br i1 %done, label %end, label %more", "br label %more"), "f")[1] == 0  # never ends


def test_what_is_wide_without_need_is_computed_in_64_bits():
    ir = """define i16 @f(i64 %a) {
entry:
  %w = zext i64 %a to i128
  %o = or i128 %w, 17716876994014946434
  %n = and i128 %w, 17716876994014946434
  %o1 = lshr i128 %o, 48
  %o2 = trunc i128 %o1 to i16
  %n1 = lshr i128 %n, 48
  %n2 = trunc i128 %n1 to i16
  %r = sub i16 %o2, %n2
  ret i16 %r
}
"""
    out, changed = parts.narrow(ir, "f")
    assert changed == 6 and "i128" not in plugin.optimize(out, outline=False), out
    assert parts.narrow(ir.replace("zext i64 %a to i128", "mul i128 3, 5"), "f")[1] == 0


PIECES = """define i64 @f(i64 %a, i64 %c) {
entry:
  %v = mul i64 %a, 12345677
  %w = mul i64 %c, 7654323
  %o = or i64 %v, OTHER
  %n = and i64 %v, OTHER
  %o1 = trunc i64 %o to i32
  %n1 = trunc i64 %n to i32
  %low = sub i32 %o1, %n1
  %o2 = lshr i64 %o, 32
  %n2 = lshr i64 %n, 32
  %high = sub i64 %o2, %n2
  %high1 = shl i64 %high, 32
  %low1 = zext i32 %low to i64
  %r = or disjoint i64 %high1, %low1
  ret i64 %r
}
"""


def test_an_xor_in_parts_of_what_is_computed_is_one():
    for other, wanted in (("-729867079694605182", " = xor i64 %v, -729867079694605182"), ("%w", " = xor i64 %w, %v")):
        text = plugin.optimize(linear.masks(PIECES.replace("OTHER", other), "f")[0], outline=False)
        assert (wanted in text or " = xor i64 %v, %w" in text) and " or " not in text, text
    assert linear.masks(PIECES.replace("OTHER", "%w").replace("%high = sub", "%high = add"), "f")[1] == 0


def test_an_or_in_parts_with_what_is_cleared_first():  # (y & ~(x & bit)) + (x & bit), by halves
    ir = """define i64 @f(i64 %x, i64 %bit, i64 %y) {
entry:
  %o = and i64 %x, %bit
  %not = xor i64 %o, -1
  %c = and i64 %y, %not
  %c1 = trunc i64 %c to i32
  %o1 = trunc i64 %o to i32
  %low = add i32 %c1, %o1
  %c2 = lshr i64 %c, 32
  %o2 = lshr i64 %o, 32
  %high = add i64 %c2, %o2
  %high1 = shl i64 %high, 32
  %low1 = zext i32 %low to i64
  %r = or disjoint i64 %high1, %low1
  ret i64 %r
}
"""
    text = plugin.optimize(linear.masks(ir, "f")[0], outline=False)
    assert re.search(r" = or i64 (%o, %y|%y, %o)", text) and " add " not in text, text
    # Where a mask says that x & bit has nothing in the high half, that is y's.
    small = ir.replace("%o = and i64 %x, %bit", "%m = and i64 %x, 65535\n  %o = and i64 %m, %bit").replace("add i64 %c2, %o2", "add i64 %c2, 0")
    text = plugin.optimize(linear.masks(small, "f")[0], outline=False)
    assert re.search(r" = or i64 (%o, %y|%y, %o)", text) and " add " not in text, text


def test_a_way_into_a_block_that_brings_a_place_of_the_program():
    assert hashed.Tests(["  %p = phi ptr [ getelementptr (i8, ptr @ram, i64 5368884512), %b_1 ], [ %q, %b_2 ]"]).ways("%p") == [("getelementptr (i8, ptr @ram, i64 5368884512)", "b_1"), ("%q", "b_2")]
    ir = MERGED.replace("%n = phi i64 [ %n1, %one ], [ %n2, %two ]", "%n = phi ptr [ getelementptr (i8, ptr @ram, i64 8), %one ], [ %p2, %two ]")
    assert "%n = phi ptr [ getelementptr (i8, ptr @ram, i64 8), %one ], [ %p2, %two ]" in merged.phis(ir, "f")[0]


# f copies with a piece of the protector, in a section of its own: this saves what callees may change, computes where
# to, does the first instruction of memmove itself, and jumps into it, which then returns for the piece.
COPIES = function("f", "sub rsp, 0x28\n mov r8, rdx\n mov rdx, rcx\n call piece\n mov eax, 7\n add rsp, 0x28\n ret") + function("memmove", """
 mov rax, rcx
inside: test r8, r8
 je .Ldone
.Lnext: mov r9b, [rdx + r8 - 1]
 mov [rcx + r8 - 1], r9b
 dec r8
 jne .Lnext
.Ldone: ret""") + function("other", "sub rsp, 0x28\n call memmove\n call memmove\n add rsp, 0x28\n ret") + """
.section .prot,"xr"
piece: push r9
 push r10
 lea rcx, [rip + room]
 pop r10
 pop r9
 mov rax, rcx
 jmp inside
.data
room: .space 64
"""


def test_a_piece_that_goes_on_in_a_known_function_calls_it(program, tmp_path):
    p = program(COPIES)
    jumps = p.file("f")
    names = {p.symbols["memmove"]: "memmove"}
    files = pieces.fetch(p.image, analysis.load(p.image, p.jumps), tmp_path / "pieces").files
    assert [f.name for f in files] == [f"piece-{p.symbols['piece']:x}.points.json"]
    _, ir, _ = read.read(p.image, jumps, p.symbols["f"], names, files)
    text = show.Printer(ir, f"sub_{p.symbols['f']:x}", p.image, names, {}, None).show()
    assert re.search(r"memmove\(\S*room\S*|memmove\(\S*g_[0-9a-f]+, rcx, rdx\)", text) and "for (" not in text and "while" not in text, text
    assert "return 7;" in text
    # Without the piece, the heading says that what it does is missing.
    for given in ((), files):
        reader, ir, presumed = read.read(p.image, jumps, p.symbols["f"], names, given)
        assert ("--pieces" in read.heading(p.symbols["f"], reader, ir, presumed)) == (not given)
    names = {p.symbols["memmove"]: "memmove"}
    ends, bad, *_ = check_read.check(p.image, jumps, p.symbols["f"], 10, 1, tmp_path, names=names, pieces=files)
    assert ends == {"same": 10}, (ends, bad)


@pytest.mark.parametrize("kind", ["i64", "[8 x i8]", "ptr"])
def test_a_slot_that_llvm_left_alone_is_a_local(kind):
    """It has a type, not a number of bytes, and its address is one of two."""
    ir = f"""@ram = external global [0 x i8]
define i64 @f(i64 %rcx, i64 %rdx, i64 %r8, i64 %r9) {{
entry:
  %slot = alloca {kind}, align 8
  store i64 %rcx, ptr %slot, align 8
  %which = icmp eq i64 %rdx, 0
  br i1 %which, label %a, label %b
a:
  %other = getelementptr i8, ptr @ram, i64 %r8
  store i64 5, ptr %other, align 8
  br label %b
b:
  %p = phi ptr [ %slot, %entry ], [ %other, %a ]
  %v = load i64, ptr %p, align 8
  ret i64 %v
}}
"""
    text = show.Printer(ir, "f", None, {}, {}, None).show()
    assert "slot = rcx;" in text and "&slot" in text and "not understood" not in text, text


def test_what_is_never_written_is_not_shown_as_a_value_of_a_local():
    ir = """@uninitialized = external constant [0 x i8]
declare void @other(ptr)
define void @f() {
entry:
  %local_8 = alloca [4 x i8], align 4
  %v = load i64, ptr getelementptr inbounds nuw (i8, ptr @uninitialized, i64 8), align 1
  %low = trunc i64 %v to i32
  store i32 %low, ptr %local_8, align 4
  call void @other(ptr %local_8)
  ret void
}
"""
    text = show.Printer(ir, "f", None, {}, {}, None).show()
    assert "uninitialized" not in text and "other(" in text, text


def filled(before="", after="", glue=""):
    """A function that gives a struct to a callee, which sets two of its fields, and asks for these."""
    f = f"""{glue}
 sub rsp, 0x68
 {before}
 and qword ptr [rsp + 0x20], 0
 mov byte ptr [rsp + 0x50], 0
 lea rcx, [rsp + 0x20]
 call fills
 cmp byte ptr [rsp + 0x50], 0
 je 1f
 mov ecx, [rsp + 0x4c]
 call uses
 {after}
 add rsp, 0x68
 ret
1: xor eax, eax
 {after}
 add rsp, 0x68
 ret"""
    fills = "push rbx\n sub rsp, 0x20\n mov rbx, rcx\n call [rip + slot]\n mov byte ptr [rbx + 0x30], 1\n mov dword ptr [rbx + 0x2c], 22\n add rsp, 0x20\n pop rbx\n ret"
    return function("f", f) + function("fills", fills) + function("uses", "sub rsp, 0x28\n call [rip + slot]\n add rsp, 0x28\n ret") + "\n.data\nslot: .quad 0\n"


@pytest.mark.parametrize("size, before, after", [
    (0x48, "", ""),
    (0x34, "mov [rsp + 0x54], rbx", "mov rbx, [rsp + 0x54]"),
    (0x34, "mov rax, [rip + slot]\n lea rdx, [rsp + 0x10]\n xor rax, rdx\n mov [rsp + 0x54], rax", "mov rcx, [rsp + 0x54]\n lea rdx, [rsp + 0x10]\n xor rcx, rdx\n call uses"),
    (0x48, "mov rax, [rip + slot]\n lea rdx, [rsp + 0x10]\n xor rax, rdx\n mov [rsp + 0x54], rax", "mov rcx, [rsp + 0x54]\n call uses"),
    (0x48, "mov [rsp + 0x38], rbx", ""),
    (0x40, "mov [rsp + 0x38], rbx\n mov [rsp + 0x60], rbx", "mov rbx, [rsp + 0x60]"),
], ids=["nothing", "a register", "the cookie", "no cookie", "what does not come back", "what comes back from elsewhere"])
def test_a_struct_ends_before_what_the_function_gives_back(program, size, before, after):
    text = program(filled(before, after)).shown("f")
    assert "[0x30] == 0" in text or "[0x30] != 0" in text, text
    assert re.search(rf"u8 local_48\[{size:#x}\];", text), text


def test_a_struct_where_glue_pushed_registers(program):
    """It ended at one of them, and of what the callee sets behind that the function was shown to know that it is 0."""
    registers = ("rax", "rbx", "rdx", "rsi", "rdi", "rbp")
    p = program(filled(glue="\n ".join([*(f"push {r}" for r in registers), *(f"pop {r}" for r in reversed(registers))])))
    text = p.shown("f")
    assert re.search(r"if \(local_48\[0x30\] [!=]= 0\)", text) and "local_48[0x2c])" in text, text
    assert "at_entry" not in text and "= rdx" not in text, text


ZERO = "mov byte ptr [rsp + {:#x}], 0\n ".format


def give(at, to="sets"):
    return f"lea rcx, [rsp + {at:#x}]\n call {to}\n "


KEEP = "lea rax, [rsp + {:#x}]\n mov [rip + slot], rax\n ".format
OR_ELSE = "test r8d, r8d\n je 2f\n {}\n2: call sets\n ".format


@pytest.mark.parametrize("at, before, names", [
    (0x50, ZERO(0x50) + give(0x20), {}),
    (0x50, give(0x20), {}),
    (0x70, ZERO(0x70) + give(0x20), {}),
    (0x70, give(0x20), {}),
    (0x70, give(0x40, "other") + ZERO(0x70) + give(0x20), {}),
    (0x70, give(0x40, "other") + ZERO(0x70) + give(0x20), {"other": "KeInitializeEvent"}),
    (0x70, give(0x20, "other") + ZERO(0x70) + give(0x20), {"other": "KeInitializeEvent"}),
    (0x70, "lea rcx, [rsp + 0x20]\n xor edx, edx\n mov r8d, 0x28\n call other\n " + ZERO(0x70) + give(0x20), {"other": "memset"}),
    (0x30, ZERO(0x30) + give(0x40), {}),
    (0x30, give(0x40), {}),
    (0x50, give(0x20, "other") + ZERO(0x50) + "mov ecx, 5\n call sets\n ", {}),
    (0x50, give(0x20) + ZERO(0x50) + give(0x30, "other"), {"other": "KeInitializeEvent"}),
    (0x50, ZERO(0x50) + KEEP(0x20) + "mov ecx, 5\n call sets\n ", {}),
    (0x90, ZERO(0x90) + "lea rax, [rsp + 0x60]\n mov [rsp + 0x28], rax\n " + give(0x20), {}),
    (0x90, ZERO(0x90) + "and edx, 3\n lea rcx, [rsp + rdx*8 + 0x20]\n call sets\n ", {}),
], ids=["behind", "that only the callee writes", "behind another", "behind another, that only the callee writes", "behind one from before", "behind an event in it", "behind an event at its start",
        "behind what memset gets", "before", "before, that only the callee writes", "of an address that was kept", "of an address that was kept, with an event in it", "of an address in a global",
        "of an address in another struct", "with an index"])
def test_a_field_that_a_callee_sets(program, at, before, names):
    """The local that the callee gets ended before the field, and the function was shown to know what is in it. In most cases because
    another struct starts between them, for all that is known: it gets a call of its own later."""
    body = f"sub rsp, 0xa8\n {before}cmp byte ptr [rsp + {at:#x}], 0\n je 1f\n {give(0x40, 'last') if at > 0x50 else ''}mov eax, 7\n add rsp, 0xa8\n ret\n1: xor eax, eax\n add rsp, 0xa8\n ret"
    callee = "sub rsp, 0x28\n call [rip + slot]\n add rsp, 0x28\n ret"
    text = program(function("f", body) + function("sets", callee) + function("other", callee) + function("last", callee) + "\n.data\nslot: .quad 0\n").shown("f", names)
    assert re.search(r"local_\w+\[\w+\] [!=]= 0", text), text


@pytest.mark.parametrize("name", ["KeInitializeEvent", "memset"])
@pytest.mark.parametrize("first, then", [("other", "sets"), ("sets", "other")])
def test_a_callee_takes_more_than_another(program, name, first, then):
    """One takes 0x18 bytes, and of the other it is not known. The field behind these was taken to be another variable."""
    body = f"push rbx\n sub rsp, 0x60\n mov ebx, edx\n mov [rsp + 0x38], ebx\n {''.join('xor edx, edx' + chr(10) + ' mov r8d, 0x18' + chr(10) + ' ' + give(0x20, to) for to in (first, then))}mov eax, [rsp + 0x38]\n add rsp, 0x60\n pop rbx\n ret"
    callee = "sub rsp, 0x28\n call [rip + slot]\n add rsp, 0x28\n ret"
    text = program(function("f", body) + function("sets", callee) + function("other", callee) + "\n.data\nslot: .quad 0\n").shown("f", {"other": name})
    assert "= (u32)rdx;" in text and "&local_48[0x18];" in text, text


@pytest.mark.parametrize("attempts, settled", [(1, False), (passes.ATTEMPTS, True)])
def test_too_few_attempts_at_the_stack_are_told(program, monkeypatch, attempts, settled):
    """The first one takes all to be elsewhere, and finds out what is not. Where that was the last, nothing said that the text rests on it."""
    p = program(function("f", f"sub rsp, 0x68\n {give(0x20)}mov eax, [rsp + 0x30]\n add rsp, 0x68\n ret") + function("sets", "sub rsp, 0x28\n call [rip + slot]\n add rsp, 0x28\n ret") + "\n.data\nslot: .quad 0\n")
    p.resolve("f")
    monkeypatch.setattr(passes, "ATTEMPTS", attempts)
    found = read.written(p.image, p.file("f"), p.symbols["f"])
    assert (found.read.why is None) == settled and ("warning[search]: the local variables were still changing" not in found.text) == settled, found


@pytest.mark.parametrize("body, name, case", [
    ("lea rcx, [rsp + 0x20]\n call [rip + g]\n mov dword ptr [rsp + 0x30], 5\n inc dword ptr [rax + 0x10]\n", "Find", "what Find gives back"),
    ("lea rcx, [rsp + 0x20]\n lea rdx, [rsp + 0x40]\n call [rip + g]\n mov rdx, [rsp + 0x40]\n mov dword ptr [rsp + 0x30], 5\n inc dword ptr [rdx]\n", "Find", "what is in local_28"),
    ("lea rcx, [rsp + 0x20]\n mov edx, 0x41\n mov r8d, 8\n call [rip + g]\n mov dword ptr [rsp + 0x30], 5\n", "Find", None),
    ("call [rip + g]\n inc dword ptr [rax + 0x10]\n lea rcx, [rsp + 0x20]\n call [rip + h]\n mov dword ptr [rsp + 0x30], 5\n", "Find", None),
    ("lea rcx, [rsp + 0x20]\n lea rdx, [rsp + 0x40]\n call [rip + g]\n mov rdx, [rsp + 0x40]\n mov dword ptr [rsp + 0x30], 5\n inc dword ptr [rdx]\n", "PsLookupProcessByProcessId", None),
], ids=["a result", "left in another", "nothing uses it", "before a callee got one", "a documented one, of an object"])
def test_an_address_of_a_local_that_may_come_back(program, body, name, case):
    """It is taken to be elsewhere, so that the 5 is still there: the heading says so."""
    p = program(function("f", f"sub rsp, 0x68\n {body} mov eax, [rsp + 0x30]\n add rsp, 0x68\n ret") + "\n.data\ng: .quad 0\nh: .quad 0\n")
    p.resolve("f")
    found = read.written(p.image, p.file("f"), p.symbols["f"], names={p.symbols["g"]: name, p.symbols["h"]: "Later"})
    assumed = [[one.short for one in assumed.cases] for assumed in read.assumptions(p.symbols["f"], *found.read) if assumed.kind == "callee-pointer"]
    assert assumed == ([[case]] if case else []) and ("assume[callee-pointer]" in found.text) == bool(case), found.text


def test_an_address_that_only_looks_like_one_of_the_stack(program):
    """It is computed from rsp, and taken to be elsewhere."""
    p = program(function("f", "mov rax, rsp\n imul rax, rax, 3\n mov [rax], rcx\n ret"))
    text = read.written(p.image, p.file("f"), p.symbols["f"]).text
    assert "assume[stack-address] x1" in text, text


SET = "mov dword ptr [rsp + {:#x}], 0x1234567\n ".format


@pytest.mark.parametrize("before, names", [
    (give(0x40, "other") + SET(0x70) + give(0x20), {}),
    (give(0x20, "other") + SET(0x70) + give(0x20), {"other": "KeInitializeEvent"}),
    ("lea rcx, [rsp + 0x20]\n xor edx, edx\n mov r8d, 0x28\n call other\n " + SET(0x70) + give(0x20), {"other": "memset"}),
    (SET(0x30) + give(0x40), {}),
    (give(0x20) + SET(0x70) + "mov ecx, 5\n call other\n ", {}),
    (KEEP(0x20) + give(0x40) + SET(0x70) + "mov ecx, 5\n call other\n ", {}),
    (SET(0x90) + "lea rcx, [rsp + 0x20]\n " + OR_ELSE("lea rcx, [rsp + 0x60]"), {}),
    (SET(0x30) + "lea rcx, [rsp + 0x40]\n " + OR_ELSE("mov rcx, r9"), {}),
], ids=["behind another", "behind an event at its start", "behind what memset gets", "before", "of an address that was kept", "of an address in a global",
        "of one of two", "before one of two, if it is a local"])
def test_a_field_that_is_set_for_a_callee(program, before, names):
    """The function itself never reads it, so LLVM left it out."""
    callee = "sub rsp, 0x28\n call [rip + slot]\n add rsp, 0x28\n ret"
    text = program(function("f", f"sub rsp, 0xa8\n {before}mov eax, 7\n add rsp, 0xa8\n ret") + function("sets", callee) + function("other", callee) + "\n.data\nslot: .quad 0\n").shown("f", names)
    assert re.search(r"local_\w+(\[\w+\])? = 0x1234567;", text), text


@pytest.mark.parametrize("before", [
    "mov [rsp + 0x70], rcx\n xor ecx, ecx\n call sets\n ",
    "mov qword ptr [rsp + 0x20], 0x1234567\n " + give(0x30),
], ids=["no callee has an address", "an argument that it does not take"])
def test_what_is_stored_for_nobody(program, before):
    text = program(function("f", f"sub rsp, 0xa8\n {before}mov eax, 7\n add rsp, 0xa8\n ret") + function("sets", "mov byte ptr [rcx], 1\n ret")).shown("f")
    assert "0x1234567" not in text and "= rcx" not in text, text


def test_a_request_that_the_driver_below_fills_in(program):
    """The function gives its KEVENT and IO_STATUS_BLOCK to what makes the request, and another call changes them. What the
    function stored there before was taken to be still there."""
    f = """push rbx
 push rdi
 push rsi
 sub rsp, 0x80
 mov rbx, rcx
 mov rsi, rdx
 lea rcx, [rsp + 0x50]
 xor edx, edx
 xor r8d, r8d
 call [rip + setup]
 lea rax, [rsp + 0x70]
 mov [rsp + 0x40], rax
 lea rax, [rsp + 0x50]
 mov [rsp + 0x38], rax
 mov byte ptr [rsp + 0x30], 0
 mov dword ptr [rsp + 0x28], 0
 mov qword ptr [rsp + 0x20], 0
 xor r9d, r9d
 xor r8d, r8d
 mov rdx, rbx
 mov ecx, 0x2d1080
 call [rip + build]
 mov [rsp + 0x78], rsi
 mov rcx, rbx
 mov rdx, rax
 call [rip + send]
 mov edi, eax
 cmp eax, 0x103
 jne 1f
 lea rcx, [rsp + 0x50]
 xor edx, edx
 xor r8d, r8d
 xor r9d, r9d
 mov qword ptr [rsp + 0x20], 0
 call [rip + wait]
 mov edi, [rsp + 0x70]
1: mov rax, [rsp + 0x78]
 mov [rbx + 0x10], rax
 mov eax, edi
 add rsp, 0x80
 pop rsi
 pop rdi
 pop rbx
 ret"""
    p = program(function("f", f) + "\n.data\nsetup: .quad 0\nbuild: .quad 0\nsend: .quad 0\nwait: .quad 0\n")
    text = p.shown("f", {"setup": "KeInitializeEvent", "build": "IoBuildDeviceIoControlRequest", "send": "IofCallDriver", "wait": "KeWaitForSingleObject"})
    assert "FALSE, local_48, local_28);" in text and "*(u64 *)&local_28[8] = rdx;" in text and "*(u64 *)(rcx + 0x10) = *(u64 *)&local_28[8];" in text, text
    assert "return *(u32 *)local_28;" in text, text


@pytest.mark.parametrize("name, kept", [("other", True), ("IoAllocateMdl", True), ("IofCallDriver", False), ("RtlGetVersion", False)])
def test_what_later_calls_may_change(program, name, kept):
    """Of functions that are not known, any may keep an address that it gets."""
    f = f"push rbx\n sub rsp, 0x60\n mov rbx, rdx\n lea rcx, [rsp + 0x20]\n call [rip + first]\n mov [rsp + 0x30], rbx\n call [rip + second]\n mov rax, [rsp + 0x30]\n add rsp, 0x60\n pop rbx\n ret"
    text = program(function("f", f) + "\n.data\nfirst: .quad 0\nsecond: .quad 0\n").shown("f", {"first": name, "second": "KeGetCurrentIrql"})
    assert ("return *(u64 *)&local_48[0x10];" in text and "= rdx;" in text) == kept and ("return rdx;" in text) != kept, text


def test_what_was_popped_can_be_used_again(program):
    p = program(function("f", "push rcx\n pop rdx\n mov rax, [rsp - 8]\n sub rsp, 0x28\n add rsp, 0x28\n ret"))
    assert "return rcx;" in p.shown("f")
    same(p, "f")


@pytest.mark.parametrize("register, size", [("xmm2", 0x58), ("xmm8", 0x20)])
def test_a_buffer_ends_where_a_register_is_that_a_function_has_to_keep(program, register, size):
    f = f"sub rsp, 0x88\n movups [rsp + 0x50], {register}\n lea rcx, [rsp + 0x30]\n call other\n movups {register}, [rsp + 0x50]\n add rsp, 0x88\n ret"
    text = program(function("f", f) + function("other", "jmp [rip + slot]") + "\n.data\nslot: .quad 0\n").shown("f")
    assert f"u8 local_58[{size:#x}];" in text, text


ONE_EDGE = """declare i64 @KeReleaseMutex(...)
declare i64 @other(...)
define i64 @f(i64 %rcx) {
entry:
  %exits = icmp eq i64 %rcx, 0
  %state = call i64 (...) @KeReleaseMutex(i64 4096, i64 0)
  br i1 %exits, label %done, label %start
start:
  %r = phi i64 [ %state, %entry ], [ 5, %again ]
  %n = call i64 (...) @other(i64 %rcx)
  %more = icmp eq i64 %n, 9
  br i1 %more, label %again, label %out
again:
  %x = call i64 (...) @other(i64 3)
  br label %start
out:
  ret i64 %r
done:
  %q = call i64 (...) @other(i64 1)
  ret i64 %q
}
"""


def test_a_call_whose_result_only_one_way_uses(program):
    """The mutex that the process callback releases was shown as released on one of its two ways only."""
    text = show.Printer(ONE_EDGE, "f", None).show()
    assert re.search(r"^    (\w+ = )?KeReleaseMutex\(.*\n    if ", text, re.M), text
    # As machine code: what the function gives back is what the first call did, but on a way that does not say.
    body = """push rbx
 sub rsp, 0x20
 mov rbx, rcx
 call g
 cmp rbx, 7
 je 3f
2:
 mov [rip + slot], rax
 mov rcx, rbx
 call g
 cmp eax, 9
 jne 4f
 mov eax, 5
 jmp 2b
3:
 mov ecx, 1
 call g
4:
 xor eax, eax
 add rsp, 0x20
 pop rbx
 ret"""
    p = program(function("f", body) + function("g", ".rept 30\n add rdx, rcx\n .endr\n jmp h\nh:\n mov rax, rdx\n ret") + ".data\nslot: .quad 0\n")
    ends, bad, *_ = check_read.check(p.image, p.file("f"), p.symbols["f"], 60, 1, p.directory)
    assert not bad and ends["same"] > 10


def test_the_results_of_an_instruction_have_names(program):
    p = program(function("f", "push rbx\n mov r8, rdx\n mov eax, 7\n xor ecx, ecx\n cpuid\n mov [r8], ebx\n mov eax, ecx\n shr eax, 31\n pop rbx\n ret"))
    text = p.shown("f")
    assert re.search(r"cpuid (\w+) = x86_cpuid\(7, 0\);(.|\n)*\1\.ebx(.|\n)*\1\.ecx >> 0x1f", text) and "extractvalue" not in text, text


def test_a_function_without_a_frame_shows_none(program):
    text = program(function("f", "mov eax, [rcx]\n mov dword ptr [rdx], eax\n xor eax, eax\n ret")).shown("f")
    assert "frame" not in text and "return_address" not in text and "*(u32 *)rdx = *(u32 *)rcx;" in text, text


def test_offsets_that_follow_from_sizes():
    """Every field after one of a type without a known size had the offset of that one."""
    text = """typedef struct _ENTRY {
    LIST_ENTRY Links;
    PVOID Base;
    LATER Later;
    KIND Kind;
    unsigned char Name[0x100];
    UNICODE_STRING Text;
    ulong Last;
} ENTRY, *PENTRY;
typedef struct _LATER {
    ULONG64 A;
    _LARGE_INTEGER B;
} LATER;
typedef enum _KIND
{
    One,
} KIND;
struct _UNICODE_STRING {
    USHORT Length; //at 0x0
    USHORT MaximumLength; //at 0x2
    WCHAR* Buffer; //at 0x8
};
struct _OTHER {
    NOT_KNOWN X;
    ULONG Y;
};
"""
    fields = structs.load(text)
    assert [(f.name, f.offset) for f in fields["ENTRY"]] == [("Links", 0), ("Base", 0x10), ("Later", 0x18), ("Kind", 0x28), ("Name", 0x2C), ("Text", 0x130), ("Last", 0x140)]
    assert structs.unknown(fields) == ["NOT_KNOWN"]


def test_a_structure_ends_where_its_largest_part_asks():
    """A structure of two ULONG has 8 bytes, but starts at any multiple of 4, as does what it is in."""
    fields = structs.load("struct TIME {\n    ULONG Low;\n    ULONG High;\n};\nstruct FOUND {\n    ULONG Flags;\n    struct TIME Made;\n    UCHAR Name[2];\n};\n")
    assert [f.offset for f in fields["FOUND"]] == [0, 4, 12] and structs.sum_size(fields["FOUND"], fields) == 16


def test_the_structures_of_the_repository_have_sizes():
    fields = structs.load((Path(__file__).parents[2] / "kevlar/src/nt/ntoskrnl_struct.h").read_text(encoding="utf-8"))
    assert not structs.unknown(fields)
    at = {name: {f.name: f.offset for f in fields[name]} for name in ("LDR_DATA_TABLE_ENTRY", "SYSTEM_MODULE_EX", "OBJECT_ATTRIBUTES")}
    assert at["LDR_DATA_TABLE_ENTRY"]["DllBase"] == 0x30 and at["SYSTEM_MODULE_EX"]["FullDllName"] == 0x30 and at["OBJECT_ATTRIBUTES"]["Attributes"] == 0x18


@pytest.mark.parametrize("what", ["mov eax, 1", "mov eax, 0x80000001", "movzx eax, dl", "mov eax, edx", "xor eax, eax\n cmp rdx, r8\n sete al", "mov eax, edx\n and eax, 0xfff"])
def test_a_shift_to_the_left_is_one_of_64_bits(program, tmp_path, what):
    """`1 << n` is a shift of 32 bits in C: the bits above were lost."""
    p = program(function("f", f"{what}\n shl rax, cl\n ret"))
    jumps = p.file("f")
    ends, bad, *_ = check_read.check(p.image, jumps, p.symbols["f"], 60, 1, tmp_path)
    assert not bad and ends


def test_loops_that_copy_32_bits_are_values(program):
    """A loop over the bits of a value that is kept in 64."""
    body = "mov edx, ecx\n not edx\n xor r8d, r8d\n mov eax, 1\n.Lf.1:\n mov r9, rax\n and r9, rdx\n or r8, r9\n test eax, 0x7fffffff\n lea eax, [rax + rax]\n jne .Lf.1\n mov rax, r8\n ret"
    text = program(function("f", body)).shown("f")
    assert "for (" not in text and "while" not in text and "return ~rcx;" in text, text


def test_what_a_loop_computes_from_its_counter_is_no_variable_of_its_own(program):
    body = "push rbx\n push rsi\n sub rsp, 0x28\n mov rsi, rcx\n xor ebx, ebx\n mov edx, 7\n.Lf.1:\n mov ecx, ebx\n call [rip + g]\n inc ebx\n mov edx, ebx\n not edx\n imul edx, edx, 5\n add edx, 12\n cmp ebx, esi\n jne .Lf.1\n add rsp, 0x28\n pop rsi\n pop rbx\n ret"
    text = program(function("f", body) + ".data\ng: .quad 0\n").shown("f")
    assert len(re.findall(r"^    u\d+ v\d+;", text, re.M)) == 1, text


def test_two_cpuid_that_llvm_merges():
    ir = """declare { i32, i32, i32, i32 } @x86_cpuid(i32, i32)
define i64 @f(i64 %rcx) {
entry:
  %a = tail call { i32, i32, i32, i32 } @x86_cpuid(i32 0, i32 0)
  %c = icmp eq i64 %rcx, 0
  br i1 %c, label %b_1, label %b_2

b_1:
  %b = tail call { i32, i32, i32, i32 } @x86_cpuid(i32 1, i32 0)
  br label %b_2

b_2:
  %p = phi { i32, i32, i32, i32 } [ %a, %entry ], [ %b, %b_1 ]
  %x = extractvalue { i32, i32, i32, i32 } %p, 1
  %y = zext i32 %x to i64
  ret i64 %y
}
"""
    text = show.Printer(ir, "f").show()
    assert "info.ebx" in text and "info_2.ebx" in text and "ecx" not in text, text


@pytest.mark.parametrize("known", [True, False])
def test_a_number_that_two_ways_make_and_hide(known):
    """0x9e6c: a pointer is kept with some bits flipped, and what takes that back was mixed with hashes of both ways."""
    ir = f"""declare i64 @call_pointer(...)
define i64 @f(i64 %rcx, i64 %rdx) {{
entry:
  %old = load i64, ptr @g, align 1
  %c = icmp eq i64 {'%old' if known else '%rdx'}, 0
  br i1 %c, label %b_1, label %b_2

b_1:
  %new = call i64 (...) @call_pointer(i64 1, i64 2)
  %k = xor i64 %new, 81985529216486895
  %n = xor i64 %new, -81985529216486896
  br label %b_3

b_2:
  %o = xor i64 %old, -1
  %s = add i64 %old, 77
  %t = and i64 %o, %s
  br label %b_3

b_3:
  %v = phi i64 [ %k, %b_1 ], [ %old, %b_2 ]
  %w = phi i64 [ %n, %b_1 ], [ %o, %b_2 ]
  %z = phi i64 [ 0, %b_1 ], [ 0, %b_2 ]
  %u = phi i64 [ %n77, %b_1 ], [ %t, %b_2 ]
  %plus = add i64 %old, 77
  %a = and i64 %v, 81985529216486895
  %b = and i64 %w, 81985529216486895
  %c1 = and i64 %v, -81985529216486896
  %d = and i64 %w, %plus
  %e = sub i64 %d, %u
  %f1 = or i64 %b, %c1
  %r = add i64 %f1, %e
  ret i64 %r
}}
@g = external global i64
"""
    ir = ir.replace("  br label %b_3\n\nb_2", "  %n77 = and i64 %n, 77\n  br label %b_3\n\nb_2")
    out, changed = linear.masks(ir, "f")
    assert bool(changed) == known and bool(re.search(r"%r = xor i64 %bits\S+, -?81985529216486\d+$", out, re.M)) == known, out


def test_a_range_of_16_bits_that_is_hidden(program):
    """Build numbers from 7600 to 18962."""
    body = "mov eax, 0x1daf\n sub ax, cx\n lea edx, [rcx - 0x4a13]\n and ax, dx\n shr ax, 15\n movzx eax, ax\n test eax, eax\n je 1f\n mov eax, 7\n ret\n1: mov eax, 9\n ret"
    text = program(function("f", body)).shown("f")
    assert re.search(r"v1 < 0x1db0 \|\| v1 > 0x4a12", text), text


def test_addresses_of_the_stack_need_no_doubts():
    """In 0x16dd they are hidden by comparisons that hold for no stack pointer."""
    ir = """declare i64 @at_entry.i64(i64)
@ram = external global [0 x i8]
define void @f(i64 %rcx) {
entry:
  %s = call i64 @at_entry.i64(i64 15)
  %a = add i64 %s, -104
  %t = trunc i64 %a to i16
  %u = sext i16 %t to i32
  %v = lshr i32 %u, 7
  %w = and i32 %v, 3
  %c = icmp eq i32 %w, 9
  %d = select i1 %c, i64 77, i64 0
  %n = xor i64 %a, -1
  %e = mul i64 %a, 5
  %f = mul i64 %n, 4
  %g = add i64 %e, %f
  %h = add i64 %g, %d
  %p = getelementptr i8, ptr @ram, i64 %h
  store i64 %rcx, ptr %p, align 1
  ret void
}
"""
    out, changed = linear.simplify(ir, "f")
    assert changed and "-108" in out and "i64 77" not in out.split("%h = ")[1], out


@pytest.mark.parametrize("flag, number, shown", [("", -68, "(u8)(*(u8 *)rcx - 0x44)"), ("nuw ", -68, "(u8)(*(u8 *)rcx - 0x44)"), ("", 68, "(u8)(*(u8 *)rcx + 0x44)"), ("nuw ", 68, "*(u8 *)rcx + 0x44")])
def test_arithmetic_of_bytes_that_goes_below_0(flag, number, shown):
    """In C it is done as int: `x | (u8)y - 0x44` was all ones above the byte. nuw says that the sum fits, also that with 188, which
    is written as -68: then the difference is one below 0."""
    ir = f"""define i64 @f(i64 %rcx, i64 %rdx) {{
entry:
  %x = and i64 %rdx, -256
  %p = inttoptr i64 %rcx to ptr
  %a = load i8, ptr %p, align 1
  %b = add {flag}i8 %a, {number}
  %z = zext i8 %b to i64
  %o = or disjoint i64 %x, %z
  ret i64 %o
}}
"""
    assert f"| {shown};" in show.Printer(ir, "f").show()


LOOPS = {
    "or of two, 32 bits": "mov r9d, edx\n and r9d, ecx\n xor eax, eax\n mov r10d, 1\n1: mov r11d, r9d\n and r11d, r10d\n and r11d, r8d\n or eax, r11d\n shl r10d, 1\n jne 1b\n ret",
    "sum, 32 bits": "1: mov eax, ecx\n and eax, edx\n xor ecx, edx\n lea edx, [rax + rax]\n test eax, 0x7fffffff\n jne 1b\n mov eax, ecx\n ret",
    "sum, 8 bits": "1: mov eax, ecx\n and eax, edx\n xor ecx, edx\n lea edx, [rax + rax]\n test al, 0x7f\n jne 1b\n movzx eax, cl\n ret",
    "by carries": "not ecx\n mov eax, edx\n mov r10d, 1\n1: mov r11d, eax\n not r11d\n and r11d, ecx\n and r11d, r10d\n add eax, r11d\n add r10d, r10d\n jne 1b\n ret",
    "clears": "mov eax, r8d\n mov r10d, 1\n1: mov r11d, ecx\n xor r11d, edx\n and r11d, r10d\n not r11d\n and eax, r11d\n add r10d, r10d\n jne 1b\n ret",
}


@pytest.mark.parametrize("body", LOOPS.values(), ids=LOOPS)
def test_loops_that_are_formulas(program, body):
    p = program(function("f", body))
    text = p.shown("f")
    assert "for (" not in text and "while" not in text, text
    same(p, "f")


def test_what_is_asked_only_otherwise_is_an_else_if(program):
    p = program(function("f", "test ecx, ecx\n je 1f\n cmp r9d, 5\n je 2f\n mov [rdx], ecx\n jmp 3f\n1: mov [rdx + 8], rdx\n jmp 3f\n2: mov [rdx + 16], rdx\n3: mov [r8], ecx\n ret"))
    assert "} else if (" in p.shown("f"), p.shown("f")


def test_a_loop_that_is_no_formula_stays(program):
    body = "xor eax, eax\n1: lea eax, [rax + rcx + 1]\n imul eax, eax\n shr ecx, 1\n jne 1b\n ret"
    assert "for (" in program(function("f", body)).shown("f")


def test_a_limit_that_no_number_says():
    """0x20818 goes on where `(x * 2 | 1) < 512` and `x < 256`: it was read as `x * 2 <= 0x1fc`."""
    ir = """define i64 @f(i64 %rcx) {
entry:
  %v = trunc i64 %rcx to i32
  %d = shl i32 %v, 1
  %o = or disjoint i32 %d, 1
  %s = sub i32 %o, 512
  %n = icmp slt i32 %s, 0
  %a = icmp sge i32 %o, 0
  %b = xor i32 %o, %s
  %c = and i32 %b, %o
  %e = icmp slt i32 %c, 0
  %g = xor i1 %n, %e
  %r = select i1 %g, i64 1, i64 2
  ret i64 %r
}
"""
    text = show.Printer(plugin.optimize(linear.comparisons(ir, "f")[0], outline=False), "f").show()
    assert re.search(r"<= 0x1f[ef]|< 0x(200|1ff)|> 0x1f[ef]|>= 0x(200|1ff)", text), text


def test_sums_of_bitwise_expressions():
    """With a value that makes no difference."""
    ir = """define i8 @f(i64 %rcx, i64 %rdx, i64 %r8) {
entry:
  %x = trunc i64 %rcx to i8
  %y = trunc i64 %rdx to i8
  %junk = trunc i64 %r8 to i8
  %nx = xor i8 %x, -1
  %ny = xor i8 %y, -1
  %nj = xor i8 %junk, -1
  %a = and i8 %x, %y
  %a1 = and i8 %a, %junk
  %a2 = and i8 %a, %nj
  %b = and i8 %x, %ny
  %c = and i8 %nx, %y
  %s1 = mul i8 %a1, 12
  %s2 = mul i8 %a2, 12
  %s3 = mul i8 %b, 5
  %s4 = mul i8 %c, 7
  %t1 = add i8 %s1, %s2
  %t2 = add i8 %t1, %s3
  %t3 = add i8 %t2, %s4
  %t4 = add i8 %t3, 9
  ret i8 %t4
}
"""
    out, changed = mixed.sums(ir, "f")
    out = plugin.optimize(out, outline=False)
    assert changed == 1 and "trunc i64 %r8" not in out and " and " not in out and re.search(r"mul i8 \S+, 5", out) and re.search(r"mul i8 \S+, 7", out), out


def test_rep_with_any_count(program):
    body = "push rdi\n push rsi\n mov rdi, rcx\n mov rsi, rdx\n mov rcx, r8\n and ecx, 0x3f\n rep movsb\n mov ecx, r9d\n and ecx, 7\n mov eax, 0x55\n rep stosb\n lea rax, [rdi + 8]\n pop rsi\n pop rdi\n ret"
    p = program(function("f", body))
    text = p.shown("f")
    assert "memcpy(rcx, rdx, v1)" in text and "v1 = r8 & 0x3f" in text and re.search(r"memset\(\S+.*, 0x55, ", text), text
    same(p, "f")


def test_sums_with_the_complement_of_an_address():
    """x + y, by way of rsp - 0x68 and 0x67 - rsp."""
    ir = """define i64 @f(i64 %x, i64 %y, i64 %z) {
entry:
  %a = add i64 %z, -104
  %na = sub i64 103, %z
  %xy = and i64 %x, %y
  %one = and i64 %xy, %a
  %two = and i64 %xy, %na
  %both = add i64 %one, %two
  %twice = mul i64 %both, 2
  %other = xor i64 %x, %y
  %o1 = and i64 %other, %a
  %o2 = and i64 %other, %na
  %o = add i64 %o1, %o2
  %sum = add i64 %twice, %o
  ret i64 %sum
}
"""
    out, changed = mixed.sums(ir, "f")
    out = plugin.optimize(out, outline=False)
    assert changed == 1 and " and " not in out and "xor" not in out and "add i64 %y, %x" in out, out


def test_a_hash_of_a_few_bits_is_not_taken_to_be_all_ones():
    """The end of a loop that adds with carries was taken to come at once."""
    ir = """define i64 @f(i64 %x) {
entry:
  %h1 = mul i64 %x, -1587073923963460909
  %h2 = lshr i64 %h1, 37
  %h3 = xor i64 %h2, %h1
  %h4 = mul i64 %h3, -5300186944557499335
  %s = lshr i64 %h4, 31
  %a = and i64 %s, 5397697152
  %b = and i64 %s, 9324
  %c = add i64 %a, 20519524822466
  %d = mul i64 %b, 3
  %h = add i64 %c, %d
  %no = xor i64 %h, -1
  %m = and i64 %no, 5398102027
  %t = icmp eq i64 %m, 0
  %r = select i1 %t, i64 1, i64 2
  ret i64 %r
}
"""
    lines = locals.split_function(ir, "f")[1]
    expressions = linear.Expressions(lines, lambda v: True)
    operations, inputs = expressions.order("%t")
    holds = expressions.compiled(operations, "%t", inputs)
    assert not any(holds(k) for k in range(1000))
    assert hashed.Tests(lines).solve("%m", "0", 64) != []


def test_a_condition_with_more_than_equations_is_not_taken_for_those():
    lines = """  %hash = mul i64 %x, -5300186944557499335
  %a = icmp eq i64 %hash, 1234
  %b = icmp ult i64 %y, 5
  %both = select i1 %a, i1 %b, i1 false
  %z = zext i1 %both to i64
  %w = zext i1 %a to i64""".splitlines()
    assert hashed.Tests(lines).solve("%w", "1", 64)
    assert hashed.Tests(lines).solve("%z", "1", 64) in (None, [[("%z", 64, 1)]])


def test_expressions_compile_to_what_they_are():
    kinds, rng = [], random.Random(5)
    for n in (8, 32, 64):
        kinds += [f"{op} i{n} %x{n}, %y{n}" for op in BINARY] + [f"icmp {op} i{n} %x{n}, %y{n}" for op in linear.COMPARE]
        kinds += [f"{op} i{n} %x{n}, 3" for op in ("shl", "lshr", "ashr")] + [f"select i1 %c, i{n} %x{n}, i{n} %y{n}", f"zext i{n} %x{n} to i128", f"sext i{n} %x{n} to i128"]
        kinds += [f"call i{n} @llvm.{op}.i{n}(i{n} %x{n}, i{n} %y{n})" for op in ("umin", "umax", "smin", "smax", "usub.sat", "uadd.sat")]
        kinds += [f"call i{n} @llvm.{op}.i{n}(i{n} %x{n}, i{n} %y{n}, i{n} {by})" for op in ("fshl", "fshr") for by in (0, 5, n + 1)]
    kinds += ["trunc i64 %x64 to i8"]
    lines = [f"  %v{k} = {e}" for k, e in enumerate(kinds)]
    expressions = linear.Expressions(lines, lambda v: True)
    for k, e in enumerate(kinds):
        operations, inputs = expressions.order(f"%v{k}")
        compiled = expressions.compiled(operations, f"%v{k}", inputs)
        for _ in range(50):
            given = {v: rng.choice((rng.getrandbits(64), rng.getrandbits(3), 2**64 - 1 - rng.getrandbits(3))) % 2 ** (1 if v == "%c" else int(v[2:])) for v in inputs}
            assert compiled(*(given[v] for v in inputs)) == expressions.value(operations, f"%v{k}", given), (e, given)


def test_a_bit_that_is_cleared_stays_cleared():
    """Random numbers of 32 bits hardly ever are the number of a bit, and the text had x for this."""
    lines = """  %k = phi i32 [ 0, %a ], [ %next, %b ]
  %next = and i32 %n, 7
  %x = load i8, ptr %p
  %x4 = zext i8 %x to i32
  %up = xor i32 %k, 7
  %by = lshr i32 %x4, %up
  %set = trunc i32 %by to i1
  %bit = ashr exact i32 -128, %k
  %bit1 = trunc nsw i32 %bit to i8
  %less = add i8 %x, %bit1
  %most = select i1 %set, i8 %less, i8 -1
  %out = and i8 %most, %x""".splitlines()
    expressions = linear.Expressions(lines, lambda v: True)
    assert expressions.width("%k") == 3
    assert expressions.sum("%out") is None


def test_a_bit_by_its_number(program):
    body = "mov ecx, ecx\n and ecx, 7\n mov eax, 0x80\n shr al, cl\n and al, dl\n movzx eax, al\n ret"
    p = program(function("f", body))
    text = p.shown("f")
    assert "0x80 >> " in text and "-0x80" not in text, text
    same(p, "f")


@pytest.mark.parametrize("what", ["or", "xor"])
def test_words_that_are_made_in_lanes(what):
    """x | y == 0 and x ^ y == 0, as paddw and psubw do them."""
    if what == "or":
        words = "  %w = add i64 %x, 77\n  %no = sub i64 -78, %x\n  %u = and i64 %no, %y\n"
    else:
        words = "  %u = or i64 %x, %y\n  %w = and i64 %x, %y\n"
    lanes, last = "", "0"
    for k in range(4):
        lanes += f"  %a{k}.s = lshr i64 %u, {16 * k}\n  %a{k} = trunc i64 %a{k}.s to i16\n  %b{k}.s = lshr i64 %w, {16 * k}\n  %b{k} = trunc i64 %b{k}.s to i16\n"
        lanes += f"  %c{k} = {'add' if what == 'or' else 'sub'} i16 %a{k}, %b{k}\n  %d{k} = or i16 %c{k}, {last}\n"
        last = f"%d{k}"
    ir = plugin.optimize(f"define i1 @f(i64 %x, i64 %y) {{\nentry:\n{words}{lanes}  %r = icmp eq i16 {last}, 0\n  ret i1 %r\n}}\n", outline=False)
    for _ in range(3):
        for step in (parts.lanes, parts.joined, parts.doubled, parts.narrow, linear.simplify):
            ir = plugin.optimize(step(ir, "f")[0], outline=False)
    assert "i16" not in ir and "lshr" not in ir, ir
    expressions = linear.Expressions(locals.split_function(ir, "f")[1], lambda v: True)
    v = re.search(r"ret i1 (\S+)", ir)[1]
    for x, y in ((-77 % 2**64, 0), (-77 % 2**64, 1 << 40), (5, 5), (5, 6), (1 << 60, 0)):
        assert expressions.value(expressions.order(v)[0], v, {"%x": x, "%y": y}) == ((x + 77) % 2**64 | y == 0 if what == "or" else x == y)


def test_a_loop_of_two_blocks_that_is_a_formula():
    """x & 0x7f, bit by bit, with a test before each."""
    ir = """define i64 @f(i64 %x, i64 %from) {
entry:
  %c = icmp eq i64 %from, 0
  %first = select i1 %c, i64 4294967041, i64 1
  br label %head
head:
  %out = phi i64 [ 0, %entry ], [ %more, %body ]
  %bit = phi i64 [ 1, %entry ], [ %next, %body ]
  %low = and i64 %bit, 127
  %end = icmp eq i64 %low, 0
  br i1 %end, label %done, label %body
body:
  %some = and i64 %bit, %x
  %more = or i64 %some, %out
  %twice = shl i64 %bit, 1
  %next = and i64 %twice, 254
  br label %head
done:
  ret i64 %out
}
"""
    out, changed = loops.formulas(ir, "f", said := {})
    assert said == {"loops": {"head": {"a formula for what it gives"}}}
    out = plugin.optimize(out, outline=False)
    assert changed == 1 and "phi" not in out and re.search(r"and i64 %x, 127", out), out


def test_a_loop_that_is_no_formula_for_a_shift_by_nothing():
    """`x = -x >> n` in each round leaves 0 or 1 of nearly all x, but x where n is 0."""
    ir = """define i32 @f(i32 %x, i32 %by) {
entry:
  %n = and i32 %by, 31
  br label %b
b:
  %y = phi i32 [ %x, %entry ], [ %more, %b ]
  %left = phi i32 [ 66, %entry ], [ %less, %b ]
  %minus = sub i32 0, %y
  %more = ashr i32 %minus, %n
  %less = add i32 %left, -1
  %end = icmp eq i32 %less, 0
  br i1 %end, label %out, label %b
out:
  ret i32 %more
}
"""
    assert loops.formulas(ir, "f")[1] == 0


def test_a_formula_is_the_same_in_each_run():
    """The order of a set of texts is another one in each process."""
    ir = """define i32 @f(i32 %x, i32 %y, i32 %z) {
entry:
  br label %b
b:
  %some = phi i32 [ %x, %entry ], [ %or, %b ]
  %other = phi i32 [ %y, %entry ], [ %carried, %b ]
  %third = phi i32 [ %z, %entry ], [ %or, %b ]
  %or = xor i32 %some, %other
  %and = and i32 %some, %other
  %carried = shl i32 %and, 1
  %is = icmp eq i32 %and, 0
  br i1 %is, label %out, label %b
out:
  ret i32 %or
}
"""
    code = f"from deobf.reading import loops; print(*loops.formulas({ir!r}, 'f'))"
    runs = {subprocess.run([sys.executable, "-c", code], env={**os.environ, "PYTHONPATH": str(plugin.ROOT), "PYTHONHASHSEED": str(seed)}, capture_output=True, text=True, check=True).stdout for seed in range(4)}
    assert len(runs) == 1 and "%loop" in runs.pop()


def test_a_choice_that_makes_no_difference():
    """`(a & b) * 4 == 0 ? 0 : (b - (b & ~a)) * 4`."""
    ir = """define i8 @f(i8 %a, i8 %b) {
  %x1 = and i8 %a, %b
  %x = mul i8 %x1, 4
  %t = icmp eq i8 %x, 0
  %na = xor i8 %a, -1
  %y1 = and i8 %b, %na
  %y2 = sub i8 %b, %y1
  %y = mul i8 %y2, KKK
  %r = select i1 %t, i8 0, i8 %y
  ret i8 %r
}
"""
    assert mixed.chosen(ir.replace("KKK", "4"), "f")[1] == 1
    assert mixed.chosen(ir.replace("KKK", "5"), "f")[1] == 0


def test_sums_of_low_bits_are_done_in_those():
    """LLVM leaves the constant as it is where the sum has several uses."""
    ir = """define i8 @f(i8 %a, i64 %b, i64 %c) {
  %one = add i8 %a, -25
  %wide = zext i8 %one to i64
  %sum = add i64 %wide, 253403070405
  %x = trunc i64 %sum to i8
  %y1 = and i64 %sum, %b
  %y = trunc i64 %y1 to i8
  %z1 = xor i64 %sum, %c
  %z = and i64 %z1, 255
  %z8 = trunc i64 %z to i8
  %r1 = mul i8 %x, %y
  %r = add i8 %r1, %z8
  ret i8 %r
}
"""
    out, changed = parts.cut(ir, "f")
    out = plugin.optimize(out, outline=False)
    assert changed and "253403070405" not in out and re.search(r"add i8 %a, -84", out), out
    assert parts.cut(ir.replace("ret i8 %r", "store i64 %sum, ptr @ram\n  ret i8 %r"), "f")[0].count("253403070405") == 1


def test_what_low_bits_are_used_of_may_overflow_then():
    """The sum has 0 above its low bits then, and what took it to be negative was poison."""
    ir = """define i32 @f(i32 %a, i64 %b) {
  %wide = sext i32 %a to i64
  %sum = add i64 %wide, -253403070464
  %next = add nsw i64 %sum, -1
  %more = shl nsw i64 %next, 1
  %x = trunc nsw i64 %more to i32
  %y = trunc i64 %sum to i32
  %other = add nsw i64 %b, 1
  %z = trunc nsw i64 %other to i32
  %r = xor i32 %x, %y
  %s = add nsw i32 %r, %z
  ret i32 %s
}
"""
    out, changed = parts.cut(ir, "f")
    assert changed and [line.split()[0] for line in out.split("\n") if "nsw" in line] == ["%other", "%z", "%s"], out
    plugin.optimize(out, outline=False)


def test_bitwise_operations_of_low_bits_are_left_alone():
    """LLVM writes them with all bits again, so that no step would ever be the last."""
    ir = """define i32 @f(i64 %a, i64 %b, i64 %c) {
  %v = and i64 %a, %b
  %x = xor i64 %v, %c
  %y = or i64 %v, %c
  %x4 = trunc i64 %x to i32
  %y4 = trunc i64 %y to i32
  %r = mul i32 %x4, %y4
  ret i32 %r
}
"""
    assert parts.cut(ir, "f")[1] == 0


def test_a_sum_that_is_written_as_one_is_left_alone():
    """Else simplify writes it anew each time, and LLVM takes it back."""
    ir = """define i64 @f(i64 %p, i64 %q) {
entry:
  %a = trunc i64 %p to i16
  %b = trunc i64 %q to i48
  br label %next
next:
  %a1 = phi i16 [ %a, %entry ]
  %b1 = phi i48 [ %b, %entry ]
  %x = zext i16 %a1 to i64
  %y1 = zext i48 %b1 to i64
  %y = shl i64 %y1, 16
  %r = or disjoint i64 %x, %y
  ret i64 %r
}
"""
    assert linear.simplify(ir, "f")[1] == 0
    longer = ir.replace("%r = or disjoint i64 %x, %y", "%r1 = xor i64 %x, %y\n  %r2 = and i64 %x, %y\n  %r3 = shl i64 %r2, 1\n  %r = add i64 %r1, %r3")
    assert linear.simplify(longer, "f")[1] == 1


def test_steps_that_llvm_takes_back_do_not_go_on():
    """A step whose change is undone, or done in another order, ends."""
    calls = []

    def swap(ir):
        calls.append(1)
        return ir.replace("mul i8 %a, 2", "add i8 %a, %a"), 1

    ir = plugin.optimize("define i8 @f(i8 %a) {\n  %r = shl i8 %a, 1\n  ret i8 %r\n}\n", outline=False)
    passes.run(ir, (swap,) * 50, 1)
    assert len(calls) <= 2


def test_a_local_or_an_argument_for_a_call():
    """`name = is_wow64 ? L"ntdll.dll" : name`, a string that was dropped."""
    size = locals.FRAME + locals.ABOVE
    ir = f"""@ram = external global [0 x i8]
declare i64 @use(...)
define i64 @f(i64 %rcx, i1 %c, ptr %state) {{
entry:
  %frame = alloca [{size} x i8]
  %rsp = call i64 {passes.RSP}
  %p = getelementptr i8, ptr %frame, i64 {locals.FRAME - 0x28}
  store i64 1684234849, ptr %p
  %at = add i64 %rsp, -40
  br i1 %c, label %one, label %two
one:
  call i64 (...) @use(i64 1)
  br label %two
two:
  %v = phi i64 [ %rcx, %entry ], [ %at, %one ]
  %r = call i64 (...) @use(i64 %v)
  ret i64 %r
}}
"""
    out, _ = locals.split(ir, "f", passes.RSP)
    assert re.search(r"%v = phi i64 \[ %rcx, %entry \], \[ %w", out) and "ptr %local_28, i64 0" in out, out


def test_a_call_of_what_has_a_name_with_other_signs_in_it():
    """Imports of C++, and those that a program knows by their number only."""
    for name in ("?swap@@YAHPEAX@Z", "#17"):
        ir = f"""@ram = external global [0 x i8]
declare i64 @"{name}"(...)
define i64 @f(i64 %rcx) {{
entry:
  %rsp = call i64 {passes.RSP}
  %at = add i64 %rsp, -40
  %p = getelementptr i8, ptr @ram, i64 %at
  store i64 %rcx, ptr %p
  %r = call i64 (...) @"{name}"(i64 %at)
  %v = load i64, ptr %p
  ret i64 %v
}}
"""
        for step in (locals.to_frame, locals.split):
            ir = plugin.optimize(step(ir, "f", passes.RSP)[0], outline=False)
        assert f"    {name}(local_28);\n" in show.Printer(ir, "f").show(), ir


def test_one_of_two_addresses_of_the_program():
    ir = """@ram = external global [0 x i8]
define i64 @f(i64 %rcx) {
entry:
  %c = icmp eq i64 %rcx, 0
  %p = select i1 %c, ptr getelementptr (i8, ptr @ram, i64 5368717312), ptr getelementptr (i8, ptr @ram, i64 5368717328)
  %v = load i64, ptr %p
  ret i64 %v
}
"""
    assert "return *(u64 *)(rcx == 0 ? 0x140002000 : 0x140002010);" in show.Printer(ir, "f").show()


def test_an_address_of_a_local_after_the_frame_is_split():
    """A sum of an address that a way chose was written with %frame, which was not there any more."""
    ir = f"""@ram = external global [0 x i8]
define void @f(i64 %x) {{
entry:
  %local_40 = alloca [64 x i8]
  %a = xor i64 %x, -1
  %b = add i64 %a, 9
  %c = mul i64 %b, 1
  %q = getelementptr i8, ptr %local_40, i64 %x
  %p = getelementptr i8, ptr %q, i64 %c
  store i64 1, ptr %p
  ret void
}}
"""
    out, changed = linear.simplify(ir, "f")
    assert "%frame" not in out, out
    plugin.optimize(out, outline=False)


def test_steps_that_take_back_what_is_proved_end(monkeypatch):
    rounds = []

    def run(ir, steps, *_):
        rounds.append(ir)
        return "proved" if len(steps) == 1 else "settled"

    monkeypatch.setattr(passes, "run", run)
    assert passes.settle("start", "sub_1000", {}, ()) == "proved"
    assert rounds == ["start", "settled", "proved"]


def test_the_check_of_the_cookie_by_a_computed_address(program):
    """It was shown as a call whose result the function gives."""
    body = "sub rsp, 0x28\n lea rax, [rip + check]\n mov r10, r8\n not r10\n add rax, r10\n lea rax, [rax + r8 + 1]\n mov rbx, rax\n mov eax, 7\n call rbx\n add rsp, 0x28\n ret"
    p = program(function("f", body) + function("check", "ret"))
    text = p.shown("f", {"check": "__security_check_cookie"})
    assert "return 7;" in text and "check_cookie" not in text, text
    assert "sub_" in p.shown("f").split("{", 1)[1], "a function without that name is called"


def test_a_sum_with_what_a_loop_goes_on_with():
    """In place of the phi, a value is computed from itself, and what computes it had no order."""
    lines = ["entry:", "  br label %loop", "loop:", "  %x = phi i64 [ %a, %entry ], [ %z, %loop ]", "  %y = or i64 %x, 3", "  %z = add i64 %y, 5"]
    expressions = linear.Expressions(lines, lambda v: True)
    assert not expressions.circular("%z")
    with expressions.assume({"%x": "%z"}):
        assert expressions.circular("%z")
    with expressions.assume({"%x": "%a"}):
        assert not expressions.circular("%z")


# A record of a byte and what comes after it, which a call before gets the address of alone; both go to the last call, with their size.
RECORD = """push rbx
 sub rsp, 0x60
 mov rbx, rcx
 mov [rsp + 0x31], rcx
 lea rcx, [rsp + 0x31]
 mov edx, 8
 call other
 add rbx, rax
 mov byte ptr [rsp + 0x30], 0x16
 lea rcx, [rsp + 0x30]
 mov edx, 9
 call third
 add rax, rbx
 add rsp, 0x60
 pop rbx
 ret"""
TAKES = "".join(function(name, f".rept 30\n add rdx, [rcx]\n .endr\n jmp {name}_2\n{name}_2:\n mov rax, rdx\n ret") for name in ("other", "third"))


def test_a_record_of_which_a_call_gets_a_part(program):
    """The first byte was a local of its own, or one that overlaps the rest, and what is written to it was lost."""
    p = program(function("f", RECORD) + TAKES)
    text = p.shown("f")
    assert len(re.findall(r"^ +u8 local_\w+\[", text, re.M)) == 1 and "[0] = 0x16;" in text and "[1], 8)" in text, text
    assert "at_entry" not in text, text  # the buffer ends where rbx is saved
    same(p, "f")


def test_one_buffer_of_two_that_overlap():
    ir = f"""@uninitialized = external constant [0 x i8]
declare i64 @sub_10(...)
define void @f() {{
entry:
  %frame = alloca [{locals.FRAME + locals.ABOVE} x i8], align 16
  %local_a7 = alloca [32 x i8], align 16
  call void @llvm.memcpy.p0.p0.i64(ptr align 16 %local_a7, ptr align 1 @uninitialized, i64 32, i1 false)
  %all = getelementptr i8, ptr %frame, i64 {locals.FRAME - 0xa8}
  %n = ptrtoint ptr %local_a7 to i64
  store i64 %n, ptr @uninitialized
  %r = call i64 (...) @sub_10(ptr %all, i64 33)
  ret void
}}
"""
    out, _ = locals.split(ir, "f", passes.RSP)
    assert "%local_a7 = getelementptr i8, ptr %local_a8, i64 1" in out and "%local_a7 = alloca" not in out and "%local_a8 = alloca [33 x i8]" in out, out


def test_a_number_between_two_locals_is_no_size():
    """Which device, where in its registers, where to put it, how many bytes."""
    ir = f"""declare i64 @sub_10(...)
define void @f() {{
entry:
  %frame = alloca [{locals.FRAME + locals.ABOVE} x i8], align 16
  %device = getelementptr i8, ptr %frame, i64 {locals.FRAME - 0x48}
  %kind = getelementptr i8, ptr %frame, i64 {locals.FRAME - 0x44}
  %r = call i64 (...) @sub_10(ptr %device, i64 14, ptr %kind, i64 1)
  ret void
}}
"""
    out, _ = locals.split(ir, "f", passes.RSP)
    assert "%local_48 = alloca [4 x i8]" in out and "%local_44 = alloca" in out, out


def test_a_question_next_to_what_is_left_over():
    """Whether a size is 4 or 8 was taken to be never, as no value was found for which it is, and with it went all that is checked
    of these. What a register is left with is in it, but cancels out once the phi is what it comes from."""
    ir = """declare i64 @left_by_call.i64(i64, i64)
define i64 @f(i64 %p, i64 %q) {
entry:
  %j = tail call i64 @left_by_call.i64(i64 1, i64 8)
  %h1 = lshr i64 %j, 23
  %h2 = xor i64 %h1, %j
  %h3 = mul i64 %h2, -3885776480467049847
  %h4 = lshr i64 %h3, 47
  %h5 = xor i64 %h4, %h3
  %h6 = mul i64 %h5, 1119288948772492299
  %hash = icmp eq i64 %h6, -6867563073781708737
  %s = select i1 %hash, i64 817030589025345058, i64 0
  %m = and i64 %j, %q
  %none = icmp eq i64 %m, 0
  br i1 %none, label %both, label %some
some:
  br label %both
both:
  %part = phi i64 [ 0, %entry ], [ %m, %some ]
  %d0 = mul i64 %p, 530898307
  %d = add i64 %d0, 1234567890123
  %a = and i64 %d, 4
  %b1 = add i64 %d, %s
  %m3 = mul i64 %m, 530898309
  %b2 = add i64 %b1, %m3
  %part3 = mul i64 %part, 530898309
  %b = sub i64 %b2, %part3
  %c = icmp eq i64 %a, %b
  br i1 %c, label %yes, label %no
yes:
  ret i64 1
no:
  ret i64 2
}
"""
    out, _ = junk.tests(ir, "f", {})
    assert "br i1 false, label %yes" not in out and re.search(r"br i1 %\S+, label %yes", out), out


def test_a_first_block_that_is_not_called_entry():
    """LLVM made one of the first block and the next, and all that was printed was `unreachable`."""
    ir = """define i64 @f(i64 %rcx) {
b_10.preheader:
  %c = icmp eq i64 %rcx, 5
  br i1 %c, label %b_20, label %b_10

b_10:
  %i = phi i64 [ 0, %b_10.preheader ], [ %n, %b_10 ]
  %n = add i64 %i, 3
  %d = icmp ugt i64 %n, %rcx
  br i1 %d, label %b_20, label %b_10

b_20:
  %r = phi i64 [ 7, %b_10.preheader ], [ %n, %b_10 ]
  ret i64 %r
}
"""
    text = show.Printer(ir, "f", None, {}, {}, None).show()
    assert "unreachable" not in text and "rcx == 5" in text and re.search(r"\+=? 3;", text), text
    lines = locals.split_function(ir, "f")[1]
    assert lines[1] == "entry:" and "b_10.preheader" not in "\n".join(lines) and "b_10:" in lines, lines


def test_a_mask_that_a_loop_makes_bit_by_bit_from_a_condition():
    """The jump goes to one of two addresses, by a mask that 63 rounds make."""
    ir = """define i64 @f(i64 %rcx) {
entry:
  %c = icmp slt i64 %rcx, 5
  br label %loop

loop:
  %bit = phi i64 [ 1, %entry ], [ %twice, %loop ]
  %mask = phi i64 [ 0, %entry ], [ %more, %loop ]
  %rest = and i64 %bit, 9223372036854775807
  %last = icmp eq i64 %rest, 0
  %one = select i1 %c, i64 0, i64 %bit
  %more = or i64 %mask, %one
  %twice = shl i64 %bit, 1
  br i1 %last, label %after, label %loop

after:
  %low = and i64 %mask, 33760648
  %other = select i1 %c, i64 34449978, i64 0
  %to = or i64 %low, %other
  ret i64 %to
}
"""
    out, changed = adders.ran(ir, "f")
    assert changed == 1 and re.search(r"select i1 %c, i64 0, i64 9223372036854775807", out), out
    text = show.Printer(plugin.optimize(out, outline=False), "f", None, {}, {}, None).show()
    assert "for (" not in text and "while" not in text and "0x2032588" in text and "0x20daa3a" in text, text
    # Another number from outside takes part, too: nothing is known.
    assert adders.ran(ir.replace("i64 0, i64 %bit", "i64 0, i64 %rcx"), "f")[1] == 0


def test_what_a_condition_that_seldom_holds_changes_is_not_dropped():
    """Values tried hit `x == N` three times in 200, and the one bit that this adds was not seen in them."""
    for number in range(2, 16):
        ir = f"""define i64 @f(i64 %rcx, i64 %rdx, i64 %r8, i64 %r9) {{
entry:
  %is = icmp eq i64 %rcx, {number}
  %bit = and i64 %rdx, 1
  %a = select i1 %is, i64 %bit, i64 0
  %b = and i64 %r8, %a
  %c = or i64 %b, %r9
  %d = add i64 %c, %r8
  %e = sub i64 %d, %r8
  ret i64 %e
}}
"""
        lines = locals.split_function(ir, "f")[1]
        assert linear.Expressions(lines).sum("%c") is None, number
        assert linear.Expressions(lines).sum("%e") is None, number


def test_a_comparison_with_where_an_open_jump_goes_is_no_junk():
    """It was taken to fail, as one of a hash of what a call leaves, and what is behind it was gone."""
    ir = """declare i64 @left_by_call.i64(i64, i64)
declare void @jump_unresolved(i64, i64, i64)
define i64 @f(i64 %rcx) {
entry:
  %l = call i64 @left_by_call.i64(i64 4096, i64 7)
  %a = mul i64 %l, 3935559000370003845
  %b = lshr i64 %a, 29
  %c = xor i64 %b, %a
  %to = mul i64 %c, -7046029254386353131
  %is = icmp eq i64 %to, 5396589781
  br i1 %is, label %known, label %elsewhere

known:
  ret i64 %rcx

elsewhere:
  call void @jump_unresolved(i64 %to, i64 4096, i64 0)
  unreachable
}
"""
    assert "%is = icmp eq i64 %to, 5396589781" in junk.tests(ir, "f", {})[0]
    assert "%is = icmp eq i64 %to, 5396589781" not in junk.tests(ir.replace("(i64 %to, i64 4096", "(i64 %rcx, i64 4096"), "f", {})[0]


def test_a_piece_that_sets_registers_for_what_calls_it(program, tmp_path):
    """It restores no register that callees may change, as a function, but only moved code calls it."""
    p = program(function("f", "jmp moved") + function("g", "sub rsp, 0x28\n call body\n add rsp, 0x28\n ret") + """
.section .prot,"xr"
moved: push rbx
 sub rsp, 0x20
 call piece
 mov rax, rbx
 call body
 add rax, rbx
 add rsp, 0x20
 pop rbx
 ret
piece: push rsi
 mov rsi, rcx
 lea rbx, [rsi + rsi * 2]
 pop rsi
 ret
body: push rsi
 mov rsi, rcx
 lea rax, [rsi + 9]
 pop rsi
 ret
""")
    p.resolve("f")
    files = pieces.fetch(p.image, analysis.load(p.image, p.jumps), tmp_path / "pieces").files
    assert [f.name for f in files] == [f"piece-{p.symbols['piece']:x}.points.json"]


def test_a_large_piece_is_used_where_it_was_closed_before(program, tmp_path, monkeypatch):
    """0x13c48 calls one of thousands of blocks: looking into its open jumps takes too long here, but may have been done."""
    p = program(function("f", "sub rsp, 0x28\n call piece\n add rsp, 0x28\n ret") + """
.section .prot,"xr"
piece: push r9
 lea rcx, [rcx + rcx * 2]
 pop r9
 ret
""")
    p.resolve("f")
    fetch = lambda: pieces.fetch(p.image, analysis.load(p.image, p.jumps), tmp_path).files
    assert fetch()
    piece = tmp_path / f"piece-{p.symbols['piece']:x}.json"
    done = piece.read_text(encoding="utf-8")
    file = JumpsFile.load(piece)
    end = p.symbols["piece"], 3
    file.ends[end[0]], file.points[end], file.results[end] = end, (file.blocks[end[0]].site, "ret"), Jump([], "solver gave up")
    file.save(piece)
    piece.with_suffix(".points.json").unlink()
    monkeypatch.setattr(pieces, "LARGEST_OPEN", 0)
    assert not fetch()
    closed, made = piece.with_suffix(".closed.json"), json.loads(done)["made"]
    closed.write_text(done, encoding="utf-8")  # by another command
    assert fetch()
    closed.write_text("null", encoding="utf-8")
    assert not fetch()
    closed.write_text('{"open": true}', encoding="utf-8")
    assert not fetch()
    closed.write_text(json.dumps({**json.loads(done), "made": {**made, "program": {**made["program"], "identity": "another"}}}), encoding="utf-8")
    assert not fetch()


def test_files_of_pieces_are_used_for_the_same_program_and_code_only(program, tmp_path, monkeypatch, capsys):
    code = """
.section .prot,"xr"
piece: push r9
 lea rcx, [rcx + rcx * {}]
 pop r9
 ret
"""
    made, notes, directory = [], [], tmp_path / "pieces"
    for command, name in ((resolve, "resolve"), (points, "presume")):
        monkeypatch.setattr(command, name, lambda *given, command=command, whole=getattr(command, name), **options: made.append(command) or whole(*given, **options))

    def fetch(p):
        made.clear()
        jumps = p.directory / "f.json"
        if not jumps.exists():
            p.resolve("f")
        files, notes[:], _ = pieces.fetch(p.image, analysis.load(p.image, jumps), directory)
        assert [f.name for f in files] == [f"piece-{p.symbols['piece']:x}.points.json"]
        return made[:]

    p = program(function("f", "sub rsp, 0x28\n call piece\n add rsp, 0x28\n ret") + code.format(2))
    assert fetch(p) == [resolve, points] and not fetch(p)
    (tmp_path / "other").mkdir()
    other = Program(tmp_path / "other", function("f", "sub rsp, 0x28\n call piece\n add rsp, 0x28\n ret") + code.format(4))
    assert fetch(other) == [resolve, points] and len(notes) == 1 and "of another program" in notes[0]
    with monkeypatch.context() as patched:
        patched.setattr(store, "version", lambda stage: f"new code of {stage}")
        assert fetch(other) == [resolve, points] and not fetch(other)
    # Those of a version that did not say what they are of are used.
    for file in directory.glob("*.json"):
        file.write_text(json.dumps({key: value for key, value in json.loads(file.read_text()).items() if key != "made"}))
    capsys.readouterr()
    assert not fetch(other) and capsys.readouterr().err.count("does not say what it was made from") == 1
    # One that is not whole is not there, as where a process was killed.
    for file in directory.glob("*.json"):
        file.unlink()
    monkeypatch.setattr(points, "presume", lambda *given, whole=points.presume, **options: whole(*given, **options)._replace(why="1 conjuncts were not looked at"))
    assert not pieces.fetch(other.image, analysis.load(other.image, other.directory / "f.json"), directory).files
    assert [file.name for file in directory.iterdir()] == [f"piece-{other.symbols['piece']:x}.json"]


def test_a_piece_is_followed_where_points_shows_a_jump_to_go(program, tmp_path, monkeypatch):
    """The jump went to code of which it had nothing: all that came then was missing."""
    p = program(function("f", "sub rsp, 0x28\n call piece\n add rsp, 0x28\n ret") + """
.section .prot,"xr"
piece: push r9
 test ecx, ecx
 je out
hidden: mov rax, [rip + slot]
 jmp rax
behind: lea rcx, [rcx + rcx * 2]
out: pop r9
 ret
.data
slot: .quad 0
""")
    p.resolve("f")
    monkeypatch.setattr(points, "presume", lambda *given, whole=points.presume, **options: shown(whole(*given, **options)))
    asked = []

    def shown(found):  # as by what it presumes
        asked.append(found)
        found.file.settled[p.symbols["hidden"]] = [p.symbols["behind"]]
        return found

    monkeypatch.setattr(pieces, "closed", lambda *given, **options: feedback.go_on(*given, **options).file)  # as if it was
    fetch = lambda: pieces.fetch(p.image, analysis.load(p.image, p.directory / "f.json"), tmp_path / "pieces").files
    file = JumpsFile.load(fetch()[0])
    assert p.symbols["behind"] in file.blocks and [made["command"] for made in file.made["from"]] == ["feedback"] and len(asked) == 2
    assert fetch() and len(asked) == 2  # which is still the one that is made of the piece


def test_status_codes_have_names_and_lfence_is_not_shown(program):
    """0x103 has one next to a status only, and 0x80000005 none where it may be a leaf of cpuid."""
    body = "sub rsp, 0x28\n call [rip + slot]\n cmp eax, 0x103\n je 1f\n cmp eax, 0xc0000004\n lfence\n jne 2f\n mov eax, 0xc0000022\n jmp 3f\n1:\n mov eax, 0x103\n2:\n lfence\n3:\n add rsp, 0x28\n ret"
    text = program(function("f", body) + ".data\nslot: .quad 0\n").shown("f", {"slot": "ZwClose"})
    assert re.search(r"[!=]= STATUS_PENDING", text) and re.search(r"[!=]= STATUS_INFO_LENGTH_MISMATCH", text) and "STATUS_ACCESS_DENIED" in text
    assert "lfence" not in text and "goto" not in text
    text = program(function("f", "xor eax, eax\n cmp ecx, 0x103\n je 1f\n cmp ecx, 0x80000005\n jne 2f\n1:\n mov eax, 7\n2:\n ret")).shown("f")
    assert "STATUS" not in text


def test_a_store_at_one_of_two_places_is_one_at_each():
    """LLVM makes one of the last stores of two ways (0xab89). The load got what nothing had stored."""
    ir = """declare i64 @at_entry.i64(i64)
@ram = external global [0 x i8]
define i64 @f(i64 %rcx, i64 %rdx, i1 %c) {
entry:
  %rsp = call i64 @at_entry.i64(i64 15)
  %stack = getelementptr i8, ptr @ram, i64 %rsp
  br i1 %c, label %a, label %b
a:
  br label %b
b:
  %at = phi i64 [ -280, %a ], [ -288, %entry ]
  %v = phi i64 [ %rcx, %a ], [ %rdx, %entry ]
  %p = getelementptr i8, ptr %stack, i64 %at
  store i64 %v, ptr %p, align 1
  %q = getelementptr i8, ptr %stack, i64 -288
  %x = load i64, ptr %q, align 1
  %y = load i64, ptr %p, align 1
  %sum = sub i64 %x, %y
  %r = select i1 %c, i64 %y, i64 %sum
  ret i64 %r
}
"""
    out = plugin.optimize(locals.to_frame(ir, "f", passes.RSP)[0], outline=False)
    body = out[out.index("define i64 @f"):]
    assert "load" not in body and re.search(r"select i1 %c, i64 %rcx, i64 0", body), body


def test_a_round_of_an_addition_that_is_hidden(tmp_path):
    """b goes on by its lowest bit's number, and has only those of its bits that it had. LLVM leaves
    out bit 0, as what is carried is even."""
    ir = """define i64 @f(i64 %x, i64 %y) {
entry:
  %start = shl i64 %y, 1
  br label %loop
loop:
  %a = phi i64 [ %x, %entry ], [ %a.next, %loop ]
  %b = phi i64 [ %start, %entry ], [ %b.next, %loop ]
  %both = and i64 %a, %b
  %b.next = shl i64 %both, 1
  %two = and i64 %b, 2
  %is = icmp eq i64 %two, 0
  %four = and i64 %b, 4
  %is4 = icmp eq i64 %four, 0
  %n4 = select i1 %is4, i64 0, i64 2
  %n = select i1 %is, i64 %n4, i64 1
  %more = add i64 %b, %n
  %same = and i64 %more, %b
  %or = or i64 %same, %a
  %a.next = sub i64 %or, %both
  %end = icmp eq i64 %b.next, 0
  br i1 %end, label %out, label %loop
out:
  ret i64 %a.next
}
"""
    out, changed = adders.rounds(ir, "f")
    assert changed == 1
    out = plugin.optimize(adders.sums(plugin.optimize(out, outline=False), "f")[0], outline=False)
    assert "phi" not in out and re.search(r"add i64 %(start, %x|x, %start)", out), out
    assert adders.rounds(ir.replace("shl i64 %y, 1", "add i64 %y, 1"), "f")[1] == 0  # may be odd
    rare = "%is9 = icmp eq i64 %a, 987654321012\n  %odd = zext i1 %is9 to i64\n  %most = or i64 %same, %a\n  %or = xor i64 %most, %odd"
    assert adders.rounds(ir.replace("%or = or i64 %same, %a", rare), "f")[1] == 0  # no value tried is that


def test_a_test_that_the_next_one_makes_of_no_use(program):
    """The first is needed if it is of something else as well."""
    body = "mov rax, rcx\n and rax, 0x11905\n cmp rax, {}\n je 1f\n test rcx, rcx\n je 2f\n1:\n mov [rdx], rcx\n mov eax, 7\n ret\n2:\n mov eax, 3\n ret"
    text = program(function("f", body.format("0x11905"))).shown("f")
    assert "0x11905" not in text and re.search(r"if \(rcx [!=]= 0\)", text), text
    assert "& 0x11905" in program(function("f", body.format("r8"))).shown("f")


def test_a_number_of_two_is_no_index(program):
    body = "push rbx\n xor ebx, ebx\n test rcx, rcx\n je 1f\n call g\n mov ebx, 1\n1:\n mov eax, ebx\n pop rbx\n ret"
    text = program(function("f", body) + function("g", "mov [rdx], rcx\n ret")).shown("f")
    assert "index" not in text


def test_what_is_left_over_on_every_way_into_a_merge():
    """A hash of r9, or of what a call in the loop left there. An argument on one way may be one."""
    lines = """  %left = call i64 @left_by_call.i64(i64 5, i64 3)
  %v = phi i64 [ %r9, %entry ], [ %left, %b ], [ %v, %c ]
  %w = phi i64 [ %rcx, %entry ], [ %left, %b ]
  %a = mul i64 %v, 6700417670041767004
  %b = mul i64 %a, 9145637289145637289
  %c = mul i64 %w, 6700417670041767004
  %d = mul i64 %c, 9145637289145637289""".splitlines()
    tests = hashed.Tests(lines, {"r9"})
    assert tests.meaningless("%b") == {"%v"} and not tests.meaningless("%d")


def test_a_rotation_of_a_size_that_no_register_has():  # there is no rotl9()
    ir = """declare i9 @llvm.fshl.i9(i9, i9, i9)
define i64 @sub_1000(i64 %rcx) {
entry:
  %few = trunc i64 %rcx to i9
  %turned = call i9 @llvm.fshl.i9(i9 %few, i9 %few, i9 8)
  %r = zext i9 %turned to i64
  ret i64 %r
}
"""
    text = show.Printer(ir, "sub_1000").show()
    assert "rot" not in text and "(rcx << 8 | (rcx & 0x1ff) >> 1) & 0x1ff" in text, text


@pytest.mark.parametrize("given, wanted", [("%rdx", "max(rcx, rdx) - rdx"), ("%called", "max(rcx, result) - result"), ("%long", "usub_sat64(rcx, (rdx ^")], ids=["short", "call", "long"])
def test_only_what_is_short_is_there_twice(given, wanted):
    ir = f"""declare i64 @llvm.usub.sat.i64(i64, i64)
declare i64 @g(i64)
define i64 @sub_1000(i64 %rcx, i64 %rdx) {{
entry:
  {"%called = call i64 @g(i64 %rdx)" if given == "%called" else "%mixed = xor i64 %rdx, 1311768467463790320"}
  {"" if given == "%called" else "%long = mul i64 %mixed, 7046029254386353131"}
  %r = call i64 @llvm.usub.sat.i64(i64 %rcx, i64 {given})
  ret i64 %r
}}
"""
    text = show.Printer(ir, "sub_1000").show()
    assert wanted in text and text.count("g(rdx)") == (given == "%called") and text.count("rdx ^") == (given == "%long"), text


@pytest.mark.parametrize("start, found", [("%rsp", True), ("%other", False)])
def test_a_sum_of_what_goes_on_with_a_phi(start, found):  # %at is rsp + %n for both ways into the loop, if it starts there
    ir = f"""define i64 @f(i64 %x, i64 %other) {{
entry:
  %rsp = call i64 {passes.RSP}
  br label %loop
loop:
  %n = phi i64 [ 0, %entry ], [ %next, %loop ]
  %at = phi i64 [ {start}, %entry ], [ %later, %loop ]
  %a = xor i64 %at, %x
  %b = and i64 %at, %x
  %c = shl i64 %b, 1
  %d = add i64 %a, %c
  %e = sub i64 %d, %x
  %root = add i64 %e, 32
  %p = getelementptr i8, ptr @ram, i64 %root
  %v = load i64, ptr %p, align 1
  %next = and i64 %v, 1048575
  %later = add i64 %rsp, %next
  %more = icmp ne i64 %v, 0
  br i1 %more, label %loop, label %out
out:
  ret i64 %v
}}
"""
    lines = locals.split_function(ir, "f")[1]
    expressions = linear.Expressions(lines)
    expressions.homes.update({"%n": "loop", "%at": "loop"})
    assert expressions.sum_with("%root", "%n", {"%n": {"entry": "0", "loop": "%next"}, "%at": {"entry": start, "loop": "%later"}}, ["entry", "loop"]) == ((32, {"%rsp": 1, "%n": 1}) if found else None)


@pytest.mark.parametrize("base, constant, term, found", [
    ("@arguments", 24, "%n", {"%p": None}), ("%frame", 65472, "%n", {"%p": None}), ("%frame", 65472, "0", {"%p": -64}), ("@ram", 24, "%n", {})])
def test_what_is_known_of_a_watched_address_goes_to_the_next_attempt(base, constant, term, found):  # also that it varies
    ir = f"""define i64 @f(i64 %n) {{
entry:
  %frame = alloca [65576 x i8], align 16
  %q = getelementptr i8, ptr {base}, i64 {term}
  %other = getelementptr i8, ptr %q, i64 {constant}
  call void @same_address(ptr %other, i64 -1)
  %v = load i64, ptr %other, align 1
  ret i64 %v
}}
"""
    doubts = locals.Doubts()
    after, wrong = locals.verdicts(ir, "f", {}, ["%p"], doubts)
    assert doubts.late == found and not wrong and "@same_address(" not in after


def test_an_input_that_a_value_of_many_is_again():  # rsp + 32, by ((rsp ^ x) + 2 * (rsp & x)) - x for many x
    lines, last = ["define i64 @f() {", "entry:", f"  %rsp = call i64 {passes.RSP}"], "%rsp"
    for k in range(linear.MOST_INPUTS + 2):
        lines += [f"  %x{k} = load i64, ptr getelementptr (i8, ptr @ram, i64 {k * 8}), align 1", f"  %a{k} = xor i64 {last}, %x{k}", f"  %b{k} = and i64 {last}, %x{k}",
                  f"  %c{k} = shl i64 %b{k}, 1", f"  %d{k} = add i64 %a{k}, %c{k}", f"  %e{k} = sub i64 %d{k}, %x{k}"]
        last = f"%e{k}"
    lines += [f"  %root = add i64 {last}, 32", "  %p = getelementptr i8, ptr @ram, i64 %root", "  %v = load i64, ptr %p, align 1", "  ret i64 %v", "}"]
    out, changed = linear.simplify("\n".join(lines) + "\n", "f")
    assert changed and re.search(r"%root = add i64 %\S+, 0", out) and re.search(r"= mul i64 %rsp, 1\n.* = add i64 %\S+\.f, 32", out), out
    wrong = "\n".join(lines).replace("%e3 = sub i64 %d3, %x3", "%e3 = sub i64 %d3, %x4") + "\n"
    assert not re.search(r"= mul i64 %rsp, 1\n.* = add i64 %\S+\.f, 32", linear.simplify(wrong, "f")[0])


def test_what_nothing_wrote_has_a_size(program):
    """It was shown as a number of 64 bits, also where the function takes 32 bits of it."""
    p = program(function("f", "sub rsp, 0x48\n mov eax, [rsp + 0x20]\n add rax, rdx\n add rsp, 0x48\n ret"))
    p.resolve("f")
    assert "return rdx + (u32)uninitialized;" in p.shown("f")


def test_constant_data_at_one_of_two_numbers():
    """The phi has fewer bits than the address, as an index often does."""
    ir = """@ram = external global [0 x i8]
define i64 @f(i64 %rcx) {
entry:
  %c = icmp eq i64 %rcx, 3
  br i1 %c, label %one, label %two
one:
  br label %two
two:
  %i = phi i32 [ 1, %one ], [ 5, %entry ]
  %w = zext i32 %i to i64
  %at = add i64 %w, 4096
  %p = getelementptr i8, ptr @ram, i64 %at
  %v = load i8, ptr %p, align 1
  %out = zext i8 %v to i64
  ret i64 %out
}
"""
    image = types.SimpleNamespace(base=4096, imports={}, data=bytes(range(100, 110)), is_constant=lambda rva: True)
    out, changed = constants.loads(ir, "f", image)
    assert changed == 1 and "phi i8 [ 101, %one ], [ 105, %entry ]" in out and "load" not in out, out


@pytest.mark.parametrize("first, changed", [("%n", 1), ("%rcx", 0)])
def test_a_result_that_a_loop_only_hands_on(first, changed):
    """It is what the loop began with: left over from before the call, or not."""
    ir = f"""declare i64 @at_entry.i64(i64)
define i64 @f(i64 %rcx) {{
entry:
  %n = call i64 @at_entry.i64(i64 0)
  br label %loop
loop:
  %v = phi i64 [ %v, %loop ], [ {first}, %entry ]
  %k = phi i64 [ %m, %loop ], [ 0, %entry ]
  %m = add i64 %k, 1
  %c = icmp eq i64 %m, %rcx
  br i1 %c, label %end, label %loop
end:
  ret i64 %v
}}
"""
    out, times = junk.result(ir, "f", {})
    assert times == changed and ("ret i64 poison" in out) == bool(changed), out


def test_one_of_two_conditions_and_not_both():
    ir = """define i64 @f(i64 %rcx, i64 %rdx) {
entry:
  %a = icmp slt i64 %rcx, 5
  %b = icmp slt i64 %rdx, 7
  %x = xor i1 %a, %b
  br i1 %x, label %one, label %two
one:
  ret i64 1
two:
  ret i64 2
}
"""
    printed = lambda ir: show.Printer(ir, "f").show()
    assert "if ((s64)rcx < 5 ^ (s64)rdx < 7) {" in printed(ir), printed(ir)
    ir = ir.replace("  br i1 %x", "  %y = xor i1 %x, true\n  br i1 %y")
    assert "if (!((s64)rcx < 5 ^ (s64)rdx < 7)) {" in printed(ir), printed(ir)


def test_the_size_of_a_value_is_found_once(monkeypatch):
    """It was found along each way to it, of which each step of this doubles the number: a long function took hours to print."""
    steps = "".join(f"  %a{n + 1} = add i64 %a{n}, %b{n}\n  %b{n + 1} = lshr i64 %a{n + 1}, 1\n" for n in range(40))
    ir = f"define i64 @f(i64 %rcx, i64 %rdx) {{\nentry:\n  %a0 = and i64 %rcx, 255\n  %b0 = and i64 %rdx, 255\n{steps}  ret i64 %a40\n}}\n"
    asked, real = [], show.Printer.bound

    def bound(self, *arguments):
        asked.append(arguments)
        return real(self, *arguments) if len(asked) < 10**5 else pytest.fail("each way is looked at")

    monkeypatch.setattr(show.Printer, "bound", bound)
    printer = show.Printer(ir, "f")
    printer.show()
    assert [printer.bound(v) for v in ("%a0", "%a1", "%b1", "%a2")] == [255, 510, 255, 765]
