"""Imports: which slots deobf takes for them, and what unpack.py finds for a program that
resolves its own."""

import collections
import re
import subprocess
import sys
from pathlib import Path

import pytest
from support import function
from test_feedback import recording

from deobf.base import cli
from deobf.checking import check_jumps, check_read
from deobf.lifting import origins
from deobf.program.image import Image
from deobf.program.jumps import JumpsFile
from deobf.reading import feedback, notes, read
from deobf.resolving import resolve, resolver, summaries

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


# What a protector puts in place of an import: a function that finds it, which itself takes too long to look at, and a call of what it gives.
LOOKUP = function("find", ".rept 30\n add rdx, rcx\n .endr\n mov rax, [rdx]\n ret")
LOOKS_UP = function("f", """push rbx
 sub rsp, 0x20
 mov ebx, ecx
 call find
 {}
 mov ecx, ebx
 mov edx, 7
 call rax
 add eax, ebx
2:
 add rsp, 0x20
 pop rbx
 ret""")


def looked_up(p, tmp_path, name="find"):
    """The text of f in a program where find gives NtClose, by the commands, and what they say of the function."""
    names, jumps = tmp_path / "names.tsv", tmp_path / "jumps.json"
    names.write_text(f"{p.symbols['find']:#x}\t{name}\t-> ntdll!NtClose\n", encoding="utf-8")
    f = f"{p.symbols['f']:#x}"
    assert resolve.main(["--quiet", "--names", str(names), "-o", str(jumps), str(p.path), f]) == cli.INCOMPLETE  # it does not know what is called
    file = JumpsFile.load(jumps)
    assert file.gives == {p.symbols["find"]: "ntdll!NtClose"} and not file.given_up
    return read.written(p.image, file, p.symbols["f"], names=read.load_names([names])[0]).text, file, names


def test_a_call_of_what_a_lookup_gives_is_one_of_the_import(program, tmp_path):
    p = program(LOOKS_UP.format("") + LOOKUP)
    text, file, names = looked_up(p, tmp_path)
    assert "= NtClose(rcx & 0xffffffff, 7);" in text and "assume[import-lookup] x1" in text and "(*" not in text, text
    assert "find" not in text.split("\n{")[1]  # nothing else needs it
    found = check_read.check(p.image, file, p.symbols["f"], names=read.load_names([names])[0])
    assert found.ends["same"] > 5 and not found.ends["differ"], found


def test_a_lookup_that_can_fail_stays(program, tmp_path):
    p = program(LOOKS_UP.format("test rax, rax\n je 2f") + LOOKUP)
    text, file, names = looked_up(p, tmp_path)
    assert "= NtClose(rcx & 0xffffffff, 7);" in text and "if (!find()) {" in text, text
    found = check_read.check(p.image, file, p.symbols["f"], names=read.load_names([names])[0])
    assert found.ends["same"] > 5 and not found.ends["differ"] and not found.missed, found


def test_a_lookup_is_not_looked_at(program, tmp_path, monkeypatch):
    looked_at = []
    monkeypatch.setattr(summaries.Summaries, "explore", lambda self, rva: looked_at.append(rva) or (None, "not in this test"))
    looked_up(program(LOOKS_UP.format("") + LOOKUP), tmp_path)
    assert not looked_at


@pytest.mark.parametrize("what", ["-> NtClose", "->", "-> a b!c"])
def test_a_lookup_of_no_import_is_an_error(program, tmp_path, capsys, what):
    p, names = program(function("f", "ret")), tmp_path / "names.tsv"
    names.write_text(f"0x1000\tfind\t{what}\n", encoding="utf-8")
    assert resolve.main(["--quiet", "--names", str(names), str(p.path), "0x1000"]) == cli.BAD_INPUT
    assert f"{names}: what 0x1000 gives is not -> MODULE!NAME" in capsys.readouterr().err


# Stubs as protectors make them: they compute where to go on, so the lookup has no direct call. The lookup jumps to what nothing is known of.
FINDS = ".text\nfind: mov rax, [rcx]\n test rax, rax\n je 2f\n jmp rax\n2:\n xor eax, eax\n ret\n"
LEAVES_FOR_IT = function("f", "mov edx, 5\n lea rax, [rip + find - 0x40]\n add rax, 0x40\nsite: jmp rax")
CALLS_BY_JUMP = function("f", "sub rsp, 0x28\n mov edx, 5\n lea r10, [rip + back]\n push r10\n lea rax, [rip + find - 0x40]\n add rax, 0x40\nsite: jmp rax\nback: add rax, 3\n add rsp, 0x28\n ret")


def taken(p, tmp_path, what):
    """The JumpsFile of f, as resolve makes it with a file of names that says what find gives."""
    names, jumps = tmp_path / "names.tsv", tmp_path / "jumps.json"
    names.write_text(f"{p.symbols['find']:#x}\tfind\t-> {what}\n", encoding="utf-8")
    assert resolve.main(["--quiet", "--names", str(names), "-o", str(jumps), str(p.path), f"{p.symbols['f']:#x}"]) == cli.DONE
    return JumpsFile.load(jumps)


@pytest.mark.parametrize("what, call", [("?", r"find\(rcx, 5, r8, r9\)"), ("ntdll!NtClose", r"find\(\)")])
def test_a_jump_to_a_lookup_leaves_the_function(program, tmp_path, what, call):
    p = program(LEAVES_FOR_IT + FINDS)
    file = taken(p, tmp_path, what)
    assert p.symbols["find"] not in file.blocks and file.jumps()[p.symbols["site"]].status == "import"
    text = read.written(p.image, file, p.symbols["f"], names={p.symbols["find"]: "find"}).text
    assert re.search(rf"result = {call};.*\n    return result;", text), text
    found = check_read.check(p.image, file, p.symbols["f"], names={p.symbols["find"]: "find"})
    assert found.ends["same"] > 5 and not found.ends["differ"], found
    ran = {p.symbols["site"]: {p.symbols["find"]: 1}}
    assert not check_jumps.compare(file, ran, {}).wrong_targets
    assert check_jumps.compare(file, {p.symbols["site"]: {p.symbols["f"]: 1}}, {}).wrong_targets


def test_a_jump_to_a_lookup_can_be_a_call(program, tmp_path):
    p = program(CALLS_BY_JUMP + FINDS)
    file = taken(p, tmp_path, "?")
    assert p.symbols["find"] not in file.blocks and p.symbols["back"] in file.blocks
    text = read.written(p.image, file, p.symbols["f"], names={p.symbols["find"]: "find"}).text
    assert re.search(r"= find\(.*5.*\);", text) and "+ 3;" in text, text
    assert "not looked at, as a file of names says that it gives imports" in text


def test_feedback_finds_the_calls_of_a_lookup_that_resolve_leaves_open(program, tmp_path):
    """Where the stack is aligned, resolve does not know what is on top of it, so not where the lookup returns to."""
    p = program(CALLS_BY_JUMP.replace("sub rsp, 0x28", "push rbp\n mov rbp, rsp\n and rsp, -16", 1).replace("add rsp, 0x28", "mov rsp, rbp\n pop rbp", 1) + FINDS)
    names, jumps, more = (tmp_path / name for name in ("names.tsv", "jumps.json", "more.json"))
    names.write_text(f"{p.symbols['find']:#x}\tfind\t-> ?\n", encoding="utf-8")
    f, site = f"{p.symbols['f']:#x}", p.symbols["site"]
    assert resolve.main(["--quiet", "--names", str(names), "-o", str(jumps), str(p.path), f]) == cli.INCOMPLETE
    file = JumpsFile.load(jumps)
    assert file.jumps()[site].status == resolver.UNSURE and p.symbols["find"] not in file.blocks
    assert feedback.main(["--read", "-o", str(more), str(p.path), str(jumps), f]) == cli.DONE
    file = JumpsFile.load(more)
    assert file.jumps()[site].status in ("call", "settled") and file.tailcalls[p.symbols["f"]] == (p.symbols["find"], p.symbols["back"]) and p.symbols["back"] in file.blocks and p.symbols["find"] not in file.blocks
    assert "+ 3;" in read.written(p.image, file, p.symbols["f"], names={}).text


def test_a_run_into_a_lookup_is_not_followed(program, tmp_path):
    p = program(CALLS_BY_JUMP.replace("sub rsp, 0x28", "push rbp\n mov rbp, rsp\n and rsp, -16", 1).replace("add rsp, 0x28", "mov rsp, rbp\n pop rbp", 1).replace("lea rax, [rip + find - 0x40]\n add rax, 0x40", "mov rax, [rcx]") + FINDS)
    find, f, site = (p.symbols[label] for label in ("find", "f", "site"))
    file = resolve.resolve(p.image, [f], gives={find: "?"}).file
    runs = [({site: collections.Counter({find: 2})}, {})]
    assert site in feedback.go_on(p.image, file, f, runs=runs, rounds=0).open  # where it returns to is not known
    assert find not in feedback.go_on(p.image, file, f, runs=runs, rounds=0).file.blocks
    file.gives = {}
    assert find in feedback.go_on(p.image, file, f, runs=runs, rounds=0).file.blocks


KEY = 0x123456789ABCDEF1


def kept_in(slot, label, number, decode=f"sub rax, r8\n rol rax, 54\n xor rax, r8"):
    """A call of an import that is looked up the first time, and kept encoded in a global."""
    return f""" mov rax, [rip + {slot}]
 mov r8, {KEY:#x}
 test rax, rax
 jne {label}kept
 mov ecx, {number}
 call find
 test rax, rax
 je {label}done
 mov r8, {KEY:#x}
 mov rdx, rax
 xor rdx, r8
 rol rdx, 10
 add rdx, r8
 mov [rip + {slot}], rdx
 jmp {label}done
{label}kept: {decode}
{label}done: mov ecx, ebx
 mov edx, {number}
{label}call: call rax
 add ebx, eax
"""


def keeps(program, *calls, more=""):
    """A program whose f calls what is kept in g, then what is kept in h, then the first again."""
    data = ".data\n.p2align 3\ng: .quad 0\nh: .quad 0\n"
    calls = "".join(calls) or kept_in("g", "first", 1) + kept_in("h", "second", 2) + kept_in("g", "third", 1)
    return program(function("f", f"push rbx\n sub rsp, 0x20\n mov ebx, ecx\n{calls}{more} mov eax, ebx\n add rsp, 0x20\n pop rbx\n ret") + LOOKUP + data)


@pytest.mark.parametrize("gives, wanted", [("?", ["import_{g:x}", "Sleep", "import_{g:x}"]), ("ntdll!NtClose", ["NtClose", "Sleep", "NtClose"])])
def test_an_import_that_is_kept_in_a_global_is_called_by_name(program, gives, wanted):
    """Without what looks it up, encodes and decodes it. A file of names can say which one is in a global."""
    p = keeps(program)
    f, g, h = (p.symbols[label] for label in "fgh")
    file = resolve.resolve(p.image, [f], gives={p.symbols["find"]: gives}).file
    names = {p.symbols["find"]: "find", h: "kernel32!Sleep"}
    text = read.written(p.image, file, f, names=names).text
    assert re.findall(r"= (\w+)\(", text) == [name.format(g=g) for name in wanted], text
    assert "rotl64" not in text and "find(" not in text and "if (" not in text and "assume[import-kept] x2" in text
    found = check_read.check(p.image, file, f, names=names)
    assert found.ends["same"] > 5 and not found.ends["differ"], found


@pytest.mark.parametrize("calls, more", [
    ((kept_in("g", "first", 1),), " mov qword ptr [rip + g], 0\n"),
    ((kept_in("g", "first", 1),), " mov dword ptr [rip + g + 4], ecx\n"),
    ((kept_in("g", "first", 1, "sub rax, r8\n rol rax, 53\n xor rax, r8"),), ""),
    ((kept_in("g", "first", 1), kept_in("g", "second", 2, "xor rax, r8")), "")], ids=["emptied", "written in part", "decoded to another address", "decoded in two ways"])
def test_what_is_not_only_the_address_of_an_import_stays(program, calls, more):
    p = keeps(program, *calls, more=more)
    f = p.symbols["f"]
    file = resolve.resolve(p.image, [f], gives={p.symbols["find"]: "?"}).file
    text = read.written(p.image, file, f, names={p.symbols["find"]: "find"}).text
    assert "find(" in text and "import-kept" not in text and f"g_{p.symbols['g']:x} = " in text, text


def test_a_lookup_that_is_called_like_a_chunk(program):
    """`call find` right before `jmp r15` looks like a piece of the function, which goes on where that says. It is a call, which keeps r15,
    but in a file that has it as a piece it stays one: there, what comes after it is known that way."""
    p = program(function("f", "push r15\n sub rsp, 0x20\n lea r15, [rip + on]\nsite: call find\n jmp r15\non: add rax, 3\n add rsp, 0x20\n pop r15\n ret") + LOOKUP)
    f, find, site = (p.symbols[label] for label in ("f", "find", "site"))
    fresh, before = (resolve.resolve(p.image, [f], gives=gives).file for gives in ({find: "?"}, None))
    assert find not in fresh.blocks and find in before.blocks
    before.gives = {find: "?"}
    for file in fresh, before:
        text = read.written(p.image, file, f, names={find: "find"}).text
        assert "+ 3;" in text and "jump_unresolved" not in text, text
        assert not check_read.check(p.image, file, f, names={find: "find"}).ends["differ"]


def test_a_kept_import_is_named_by_where_a_run_went(program):
    """Also where that did not run: it is the same one."""
    p = keeps(program)
    f, g, h = (p.symbols[label] for label in "fgh")
    file = resolve.resolve(p.image, [f], gives={p.symbols["find"]: "?"}).file
    file.takes_runs([{p.symbols["firstcall"]: {"outside the driver: kernel32.dll!Sleep": 3}, p.symbols["secondcall"]: {"outside the driver: 0x7ff012345678": 1}}])
    text = read.written(p.image, file, f).text
    assert re.findall(r"= (\w+)\(", text) == ["Sleep", f"import_{h:x}", "Sleep"], text
    assert "assume[callee-ran]" not in text  # what is assumed is that the global is filled
    assert not check_read.check(p.image, file, f).ends["differ"]


def test_a_call_is_named_by_where_runs_went(program, tmp_path):
    """Of what the callee is, the code says nothing. KEVLAR writes the name of a function outside that a thread leaves to."""
    p = program(function("f", "sub rsp, 0x28\nsite: call [rcx]\nback: add eax, 1\n add rsp, 0x28\n ret"))
    f, site = p.symbols["f"], p.symbols["site"]
    p.resolve("f")
    path, out = tmp_path / "f.json", tmp_path / "out.json"
    written = lambda file: read.written(p.image, file, f).text
    assert "(*" in written(JumpsFile.load(path))
    for number, (name, known) in enumerate([("kernel32.dll!Sleep", "kernel32.dll!Sleep"), ("kernel32.dll!Sleep", "kernel32.dll!Sleep"), ("ntdll.dll!NtClose", "?")]):
        recording(p, tmp_path / f"run{number}", ["f", (name, "back")], enters=["site"])
        feedback.main(["--rounds", "0", "--ran", str(tmp_path / f"run{number}"), "-o", str(out), str(p.path), str(path), hex(f)])
        file, path = JumpsFile.load(out, p.image), out
        assert file.ran_to == {site: known}
        text = written(file)
        assert ("Sleep(" in text and f"{notes.MARK} assume[callee-ran]" in text.replace("    //", "//")) == (known != "?") and ("(*" in text) == (known == "?"), text
        assert not check_read.check(p.image, file, f).ends["differ"]
