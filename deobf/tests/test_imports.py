"""Imports: which slots deobf takes for them, and what unpack.py finds for a program that
resolves its own."""

import re
import subprocess
import sys
from pathlib import Path

import pytest
from support import function

from deobf.base import cli
from deobf.checking import check_read
from deobf.lifting import origins
from deobf.program.image import Image
from deobf.reading import read
from deobf.resolving import resolve

UNPACK = Path(__file__).resolve().parents[1] / "unpack.py"
# A slot as a linker leaves it, with nothing in the headers that says so.
SLOTS = '.section .rdata,"dr"\nname: .asciz "xxencrypted"\n.p2align 3\nend: .quad 0\nslot: .long name@IMGREL\n.long 0\nother: .long name@IMGREL\n.long 0\n.quad 0\nvalue: .quad 7\n'


def test_slot_that_is_not_resolved_is_an_import(program):
    p = program(function("f", "sub rsp, 0x28\nsite: call qword ptr [rip + slot]\n add rsp, 0x28\n mov rax, qword ptr [rip + other]\n test rax, rax\n ret") + SLOTS)
    assert p.image.imports == {p.symbols["slot"]: None, p.symbols["other"]: None}
    assert p.targets(p.resolve("f"), "site") == (set(), "import")
    code, text = p.check_units("f")
    assert code == 0, text


def test_a_slot_that_is_read_is_not_written(program):
    """Each operand is written back, and LLVM kept that where the value is known: check-read said that the function does not do it."""
    p = program(function("f", "push rbx\n sub rsp, 0x20\n mov rbx, qword ptr [rip + slot]\n call rbx\n call rbx\n add rax, qword ptr [rip + value]\n add rsp, 0x20\n pop rbx\n ret") + SLOTS)
    p.resolve("f")
    assert not [name for name in ("slot", "value") if str(p.image.base + p.symbols[name]) in p.lifted("f")[0]]
    assert check_read.check(p.image, p.file("f"), p.symbols["f"], 20).ends == {"same": 20}


def test_names_of_imports_can_have_been_among_code(program):
    """As in the INIT section of a driver. A slot with an address in the image is none."""
    slots = '.section INIT,"xr"\nname: .asciz "xxencrypted"\n.section .rdata,"dr"\n.p2align 3\nend: .quad 0\nslot: .long name@IMGREL\n.long 0\n.quad 0\nown: .quad g\n'
    p = program(function("f", "test ecx, ecx\n je other\nsite: jmp qword ptr [rip + slot]\nother: jmp qword ptr [rip + own]") + function("g", "mov eax, 1\n ret") + slots)
    assert p.image.imports == {p.symbols["slot"]: None}
    assert p.targets(p.resolve("f"), "site") == (set(), "import")


def test_names_of_imports_are_read(program):
    p = program(function("f", "sub rsp, 0x28\nsite: call qword ptr [rip + slot]\n add rsp, 0x28\n ret") + SLOTS)
    Path(f"{p.path}.pointers.tsv").write_text(f"{p.symbols['slot']:#x}\tKERNEL32.DLL!Sleep\n", encoding="utf-8")
    image = Image(str(p.path))
    assert image.imports == {p.symbols["slot"]: "KERNEL32.DLL!Sleep", p.symbols["other"]: None}
    p.resolve("f")
    out = subprocess.run([sys.executable, "-m", "deobf", "resolve", p.path, hex(p.symbols["f"])], cwd=UNPACK.parent, capture_output=True, text=True).stdout
    assert "KERNEL32.DLL!Sleep (import)" in out
    out = subprocess.run([sys.executable, "-m", "deobf", "lift", p.path, p.jumps, hex(p.symbols["f"])], cwd=UNPACK.parent, capture_output=True, text=True).stdout
    assert any("@call_indirect(" in line and line.endswith("; KERNEL32.DLL!Sleep") for line in out.splitlines()), out


def test_imports_without_names_are_told(program, capsys):
    """With an empty file, calls lost their names without a word."""
    p = program(function("f", "call qword ptr [rip + slot]\n ret") + SLOTS)
    path, slot = Path(f"{p.path}.pointers.tsv"), p.symbols["slot"]
    assert capsys.readouterr().err == f"2 import slots, 0 have names: {path} is missing (unpack.py writes such a file)\n"
    for text, said in ("", "is empty"), (f"{slot + 0x100000:#x}\tNTDLL.DLL!NtClose\n", "names none of them"):
        path.write_text(text, encoding="utf-8")
        Image(str(p.path)), Image(str(p.path))
        assert capsys.readouterr().err == f"2 import slots, 0 have names: {path} {said}\n"
    path.write_text(f"# from a run\n{slot:#x}\tNTDLL.DLL!NtClose\n", encoding="utf-8")
    assert Image(str(p.path)).imports[slot] == "NTDLL.DLL!NtClose" and not capsys.readouterr().err


@pytest.mark.parametrize("line", ["0x1000 NTDLL.DLL!NtClose", "NTDLL.DLL!NtClose\t0x1000", "0x1000\t", "0x1000"])
def test_a_line_that_names_nothing_is_an_error(program, capsys, line):
    p = program(function("f", "ret"))
    names, wrong = p.directory / "names.tsv", ", line 3 is not "
    names.write_text(f"# names\n0x2000\tg\tHANDLE h\n{line}\n", encoding="utf-8")
    with pytest.raises(ValueError, match=re.escape(f"{names}{wrong}")):
        read.load_names([names])
    path = Path(f"{p.path}.pointers.tsv")
    names.rename(path)
    for command in (resolve, ["--quiet", str(p.path), "0x1000"]), (origins, [str(p.path), str(p.path), "0x1000"]):
        assert command[0].main(command[1]) == cli.BAD_INPUT and f"{path}{wrong}" in capsys.readouterr().err


# Finds NtProtectVirtualMemory in ntdll and its number, as the functions of system calls lie in
# the order of their numbers, calls it directly, and then fills the slot. r8: ntdll, r9: exports.
RESOLVES = """
.section .stub,"xr"
.globl start
start: jmp main
.text
main:
 sub rsp, 0x48
 call resolve
resolved:
 call qword ptr [rip + slot]
 int3
resolve:
 mov rax, qword ptr gs:[0x60]
 mov rax, qword ptr [rax + 0x18]
 mov rax, qword ptr [rax + 0x10]
 mov rax, qword ptr [rax]
 mov r8, qword ptr [rax + 0x30]
 mov eax, dword ptr [r8 + 0x3c]
 mov r9d, dword ptr [r8 + rax + 0x88]
 add r9, r8
 mov r11, qword ptr [rip + nt]
 call find
 mov r14, rax
 mov r11, qword ptr [rip + zw]
 call find
 cmp rax, r14
 jne bad
 xor r12d, r12d
 xor ecx, ecx
count:
 cmp ecx, dword ptr [r9 + 0x18]
 je counted
 call at
 inc ecx
 cmp word ptr [r10], 0x775a
 jne count
 cmp rax, r14
 jae count
 inc r12d
 jmp count
counted:
 mov eax, r12d
 mov r10, -1
 sub rsp, 0x38
 lea r8, [rsp + 0x30]
 mov qword ptr [rsp + 0x28], r8
 syscall
 add rsp, 0x38
 test eax, eax
 jne bad
 mov qword ptr [rip + slot], r14
 ret
bad: int 0x29
find:
 xor ecx, ecx
next:
 cmp ecx, dword ptr [r9 + 0x18]
 je bad
 call at
 inc ecx
 cmp qword ptr [r10], r11
 jne next
 ret
at:
 mov r10d, dword ptr [r9 + 0x20]
 add r10, r8
 mov r10d, dword ptr [r10 + 4*rcx]
 add r10, r8
 mov eax, dword ptr [r9 + 0x24]
 add rax, r8
 movzx eax, word ptr [rax + 2*rcx]
 mov edx, dword ptr [r9 + 0x1c]
 add rdx, r8
 mov eax, dword ptr [rdx + 4*rax]
 add rax, r8
 ret
.section .rdata,"dr"
nt: .ascii "NtProtec"
zw: .ascii "ZwProtec"
name: .asciz "xxencrypted"
.p2align 3
.quad 0
slot: .long name@IMGREL
.long 0
.quad 0
"""


def test_program_that_resolves_its_imports(program, tmp_path):
    p = program(RESOLVES, flags=("/entry:start", "/subsystem:console"))
    names = ["NtClose", "NtProtectVirtualMemory", "NtWaitForSingleObject", "RtlFreeHeap"]
    names += [f"Zw{n[2:]}" for n in names if n.startswith("Nt")]
    libraries, out = tmp_path / "lib", tmp_path / "out.exe"
    libraries.mkdir()
    (tmp_path / "ntdll.def").write_text("LIBRARY ntdll.dll\nEXPORTS\n" + "\n".join(names) + "\n", encoding="utf-8")
    subprocess.run(["llvm-dlltool", "-m", "i386:x86-64", "-d", tmp_path / "ntdll.def", "-l", libraries / "ntdll.lib"], check=True)
    run = lambda *options: subprocess.run([sys.executable, UNPACK, *options, "-o", out, p.path], capture_output=True, text=True)
    done = run("--until", hex(p.symbols["resolved"]), "--exports", libraries)
    assert done.returncode == 0, done.stderr
    image = Image(str(out))
    assert image.imports[p.symbols["slot"]] == "ntdll.dll!NtProtectVirtualMemory"
    # Without the names, it stops where the program gives up, and says that it got to the program.
    done = run("--until", hex(p.symbols["resolved"]))
    assert done.returncode == 1 and "interrupt 0x29" in done.stderr
    done = run()
    assert done.returncode == 0 and f"starts at {p.symbols['main']:#x}; 0 pointers" in done.stdout
    assert "out.exe.pointers.tsv is empty" in done.stderr and "--until" in done.stderr


BRANCHES = "test edx, edx\n je both\n nop"
CARRIES = "mov r9, 0x1111\n sub r8, r9\nagain: mov r10, r8\n xor r10, r9\n and r9, r8\n add r9, r9\n mov r8, r10\n test r9, r9\n jne again"
POPS = "mov r9, rdx\n and r9, 1\n or r9, 2\nagain: pop rax\n sub r9, 1\n jne again"  # which does not leave at once


@pytest.mark.parametrize("order", [(0, 1), (1, 0)], ids=["place last", "import last"])
@pytest.mark.parametrize("ends, between", [("jmp", BRANCHES), ("jmp", CARRIES), ("jmp", POPS), ("call", BRANCHES)], ids=["jump", "after a loop", "after a loop that is unrolled", "call"])
def test_a_place_and_an_import_on_two_ways(program, order, ends, between):
    """The way that was looked at last said for both whether control leaves the function, or the import, which has no targets, was left out."""
    ways = ["mov r8, qword ptr [rip + slot]", "lea r8, [rip + there]"]
    end = "add rsp, 0x28\nsite: jmp r8" if ends == "jmp" else "nop\nsite: call r8\n add rsp, 0x28\n ret"
    p = program(function("f", f"sub rsp, 0x28\n test ecx, ecx\n je second\n {ways[order[0]]}\n jmp to\nsecond: {ways[order[1]]}\nto: {between}\nboth: {end}")
                + function("there", "mov eax, 1\n ret") + function("direct", "jmp qword ptr [rip + slot]") + SLOTS)
    assert p.targets(p.resolve("f"), "site") == ({"there"}, "partial" if ends == "jmp" else "pointer")
    ir, there = p.lifted("f"), p.symbols["there"]
    assert (f"label %b_{there:x}" in ir and "@jump_unresolved(" in ir) if ends == "jmp" else ("@call_indirect(" in ir)
