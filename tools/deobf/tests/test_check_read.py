"""That `check-read` finds what is wrong in the code for reading, and the mistakes that it found."""

import json
import re

import pytest
from support import function

from deobf import check_read, read, show, structs


def checked(p, name, runs=30, printed=False):
    """(how the runs ended, what differs)"""
    path = p.directory / f"{name}.json"
    jumps = p.resolve(name)
    return check_read.check(p.image, path, jumps, p.symbols[name], runs, 1, p.directory, printed)


CALLS = """push rbx
 sub rsp, 0x40
 mov rbx, rcx
 mov ecx, 5
 lea rdx, [rsp + 0x30]
 call g
 mov [rbx], rax
 mov rcx, rax
 mov edx, 7
 call [rip + slot]
 add rax, 3
 add rsp, 0x40
 pop rbx
 ret"""
G = function("g", ".rept 30\n add rdx, rcx\n .endr\n jmp h\nh:\n mov rax, rdx\n ret") + ".data\nslot: .quad 0x7ff812345678\n"


def test_calls_and_results_are_the_same(program):
    ends, bad = checked(program(function("f", CALLS) + G), "f")
    assert not bad and ends["same"] > 10


@pytest.mark.parametrize("line, wrong", [
    (" add i64 ", " sub i64 "), ("i64 7", "i64 8"), ("store i64 ", "; store i64 "), ("call i64 (...) @call_pointer(", "add i64 0, 0 ; ("),
], ids=["result", "argument", "memory", "call"])
def test_what_is_wrong_is_found(program, monkeypatch, line, wrong):
    p, real = program(function("f", CALLS) + G), read.read

    def mistaken(*arguments):
        reader, ir, presumed = real(*arguments)
        lines = ir.splitlines()
        at = max(n for n, text in enumerate(lines) if line in text)
        lines[at] = lines[at].replace(line, wrong).replace("tail add", "add")
        return reader, "\n".join(lines), presumed

    monkeypatch.setattr(read, "read", mistaken)
    ends, bad = checked(p, "f")
    assert bad and not ends["same"]


def test_a_callee_that_keeps_rax_gives_no_result(program):
    """The function that probes the stack takes the size of the frame in rax, and leaves it there."""
    probe = "push rcx\n mov rcx, rsp\nagain:\n sub rcx, 0x1000\n test [rcx], ecx\n cmp rcx, rsp\n ja again\n pop rcx\n ret"
    p = program(function("f", "mov eax, 0x2000\n call probe\n sub rsp, rax\n mov [rsp + 0x1ff0], rcx\n mov rax, [rsp + 0x1ff0]\n add rsp, 0x2000\n ret") + function("probe", probe))
    ends, bad = checked(p, "f")
    assert not bad and ends["same"]
    assert "return rcx;" in p.shown("f")


def test_what_is_above_the_frame_is_the_callers(program):
    """Arguments on the stack, and pieces of the protector that write to the frame of who calls them."""
    p = program(function("f", "mov rax, [rsp]\n mov [rsp + 0x18], rax\n mov rax, [rsp + 0x28]\n add rax, [rsp + 0x30]\n mov [rsp + 0x80], rcx\n ret"))
    ends, bad = checked(p, "f")
    assert not bad and ends["same"]
    text = p.shown("f")
    assert "u64 arg5, u64 arg6)" in text and "arg6 + arg5" in text and "*(u64 *)(rsp_at_entry + 0x80) = rcx;" in text


def test_the_return_address(program):
    p = program(function("f", "sub rsp, 0x18\n mov rax, [rsp + 0x18]\n mov [rcx], rax\n add rsp, 0x18\n ret"))
    ends, bad = checked(p, "f")
    assert not bad and ends["same"]
    assert "*(u64 *)rcx = return_address;" in p.shown("f")


def test_a_copy_that_crosses_the_edge_of_the_frame(program):
    p = program(function("f", "push rdi\n push rsi\n push rcx\n lea rdi, [rsp + 0x20]\n lea rsi, [rsp + 0x280]\n mov ecx, 0x78\n rep movsb\n pop rcx\n pop rsi\n pop rdi\n ret"))
    ends, bad = checked(p, "f")
    assert not bad and ends["same"]


def test_a_first_block_that_llvm_named_after_another(tmp_path):
    from deobf import locals

    ir = "@ram = external global [0 x i8]\ndefine i64 @sub_1000(i64 %rcx, i64 %rdx, i64 %r8, i64 %r9) {\nb_1010:\n  %rsp = call i64 @at_entry.i64(i64 15)\n  %p = getelementptr i8, ptr @ram, i64 %rsp\n  %q = getelementptr i8, ptr %p, i64 -8\n  store i64 %rcx, ptr %q\n  %v = load i64, ptr %q\n  ret i64 %v\n}\n"
    out, changed = locals.to_frame(ir, "sub_1000", read.RSP)
    assert changed and out.index("b_1010:") < out.index("= alloca")


def test_only_the_low_bits_of_a_small_argument_have_to_agree():
    assert check_read.narrower(1, 0x5230_0000_0000_0001) and check_read.narrower(0x1234, 0xFFFF_1234)
    assert not check_read.narrower(1, 0x5230_0000_0000_0002) and not check_read.narrower(0x1_0000_0001, 0x2_0000_0001)


def test_the_command(program, capsys):
    p = program(function("f", CALLS) + G)
    p.resolve("f")
    assert check_read.main(["--runs", "5", str(p.path), str(p.jumps)]) == 0
    assert "same" in capsys.readouterr().out
    assert json.loads(p.jumps.read_text(encoding="utf-8"))["entries"] == [p.symbols["f"]]


PRINTED = "push rbx\n sub rsp, 0x20\n mov rbx, rcx\n call g\n test eax, eax\n je 3f\n xor ecx, ecx\n2:\n mov al, [rbx + rcx]\n cmp al, 0xe3\n je 3f\n movsx eax, al\n add [rip + total], eax\n inc ecx\n cmp ecx, 8\n jb 2b\n3:\n add rsp, 0x20\n pop rbx\n ret"


@pytest.mark.parametrize("change", [None, ("(rcx + 1)", "(rcx + 2)"), ("(s8)", "")])
def test_what_is_printed_is_checked_too(program, monkeypatch, change):
    p, real = program(function("f", PRINTED) + G.replace("slot:", "total: .long 0, 0\nslot:")), show.Printer.show
    if change:
        monkeypatch.setattr(show.Printer, "show", lambda self: real(self).replace(*change))
    ends, bad = checked(p, "f", printed=True)
    assert bool(bad) == bool(change) and (change or ends["same"] > 10)


def test_a_loop_that_is_shown_as_a_call(program):
    p = program(function("f", "xor eax, eax\n2:\n cmp byte ptr [rcx + rax], 0\n je 3f\n inc rax\n jmp 2b\n3:\n ret"))
    ends, bad = checked(p, "f", printed=True)
    assert not bad and ends["same"] > 10 and "strlen(rcx" in p.shown("f")


def test_a_copy_to_memory_is_printed(program):  # it was dropped, as other functions of LLVM are
    p = program(function("f", "movups xmm0, [rcx]\n movups [rdx], xmm0\n mov rax, [rcx + 0x10]\n mov [rdx + 0x10], rax\n xor eax, eax\n ret"))
    ends, bad = checked(p, "f", printed=True)
    assert not bad and ends["same"] > 10 and "memcpy(" in p.shown("f")


def test_a_run_that_ends_in_fastfail(program):
    body = "sub rsp, 0x28\n call g\n test al, 1\n je 2f\n mov ecx, 7\n int 0x29\n2:\n add rsp, 0x28\n ret"
    for printed in (False, True):
        ends, bad = checked(program(function("f", body) + G), "f", printed=printed)
        assert not bad and ends["same"] > 10


SECTIONS = """movsxd rax, dword ptr [rcx + 0x3c]
 movzx r8d, word ptr [rcx + rax + 6]
 movzx edx, word ptr [rcx + rax + 0x14]
 add rax, rcx
 lea rdx, [rdx + rax + 0x24]
 xor eax, eax
 and r8d, 7
 je 3f
2:
 add eax, [rdx]
 add eax, [rdx + 0x18]
 add rdx, 0x28
 dec r8d
 jne 2b
3:
 ret"""


def test_the_sections_of_an_image(program):  # with a pointer that starts at a field of the first
    p = program(function("f", SECTIONS))
    text = p.shown("f", structs=structs.load("".join(path.read_text() for path in read.STRUCTS)))
    assert "(IMAGE_DOS_HEADER *rcx)" in text and "IMAGE_NT_HEADERS *ntHeader = rcx + rcx->e_lfanew;" in text
    assert "ntHeader + ntHeader->FileHeader.SizeOfOptionalHeader + 0x18" in text
    assert re.search(r"(\w+)->Characteristics.*\1->VirtualAddress|(\w+)->VirtualAddress.*\2->Characteristics", text)
    for printed in (False, True):
        ends, bad = checked(p, "f", printed=printed)
        assert not bad, bad


def test_what_is_tested_for_failure_is_a_status(program):
    p = program(function("f", "sub rsp, 0x28\n call g\n test eax, eax\n js 2f\n call g\n mov [rip + slot], eax\n2:\n xor eax, eax\n add rsp, 0x28\n ret") + G)
    ends, bad = checked(p, "f", printed=True)
    assert not bad and ends["same"] > 10 and "NT_SUCCESS(sub_" in p.shown("f")
