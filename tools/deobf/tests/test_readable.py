"""What makes the output of `read` easier to read: names, variables of their own, loops and conditions."""

import re

import pytest
from support import function
from test_read import same

from deobf import guesses, lifetimes, linear, named, plugin, show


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
    assert "count (v1): added up" in said and len(why) == 1 and "v11 -> total" in why[0]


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
