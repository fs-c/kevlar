"""That `check-read` finds what is wrong in the code for reading, and the mistakes that it found."""

import hashlib
import json
import re
import struct
from pathlib import Path

import pytest
from support import function

from deobf.base import cli
from deobf.checking import check_read
from deobf.program import prototypes, recorded, structs
from deobf.reading import feedback, junk, locals, passes, pieces, read, show
from deobf.resolving import analysis, resolve
from deobf.running import trace


def checked(p, name, runs=30, **options):
    """(how the runs ended, what differs)"""
    p.resolve(name)
    return check_read.check(p.image, p.file(name), p.symbols[name], runs, 1, p.directory, **options)[:2]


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

    def mistaken(*arguments, **options):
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


@pytest.mark.parametrize("last", ["jmp rax", "jmp [rip + slot]"], ids=["register", "memory"])
def test_a_piece_that_ends_in_a_function_outside(program, tmp_path, last):
    """What a piece of the protector jumps to returns to where the piece was called."""
    piece = f"""
.section .prot,"xr"
piece: push r9
 push r10
 pop r10
 pop r9
 mov rcx, rdx
 mov rax, [rip + slot]
 {last}
"""
    p = program(function("f", "push rbx\n sub rsp, 0x20\n mov rbx, rcx\n call piece\n mov [rbx], rax\n mov rcx, rax\n call g\n add rax, 3\n add rsp, 0x20\n pop rbx\n ret") + G + piece)
    jumps = p.file("f")
    files = pieces.fetch(p.image, analysis.load(p.image, p.jumps), tmp_path / "pieces").files
    assert files
    ends, bad, *_ = check_read.check(p.image, jumps, p.symbols["f"], 10, 1, tmp_path, pieces=files)
    assert not bad and ends["same"], (ends, bad)


def test_what_is_above_the_frame_is_the_callers(program):
    """Arguments on the stack, and pieces of the protector that write to the frame of who calls them."""
    p = program(function("f", "mov rax, [rsp]\n mov [rsp + 0x18], rax\n mov rax, [rsp + 0x28]\n add rax, [rsp + 0x30]\n mov [rsp + 0x80], rcx\n ret"))
    ends, bad = checked(p, "f")
    assert not bad and ends["same"]
    text = p.shown("f")
    assert "u64 arg5, u64 arg6)" in text and "arg6 + arg5" in text and "*(u64 *)(rsp_at_entry + 0x80) = rcx;" in text


def test_a_local_in_the_space_for_registers(program):
    """What is there at the start is no more known than the rest of the frame."""
    p = program(function("f", "push rbx\n sub rsp, 0x20\n mov rbx, r8\n lea r8, [rsp + 0x48]\n call g\n mov eax, [rsp + 0x48]\n mov [rbx], eax\n xor eax, eax\n add rsp, 0x20\n pop rbx\n ret") + G)
    ends, bad = checked(p, "f")
    assert not bad and ends["same"] > 10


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
    from deobf.reading import locals

    ir = "@ram = external global [0 x i8]\ndefine i64 @sub_1000(i64 %rcx, i64 %rdx, i64 %r8, i64 %r9) {\nb_1010:\n  %rsp = call i64 @at_entry.i64(i64 15)\n  %p = getelementptr i8, ptr @ram, i64 %rsp\n  %q = getelementptr i8, ptr %p, i64 -8\n  store i64 %rcx, ptr %q\n  %v = load i64, ptr %q\n  ret i64 %v\n}\n"
    out, changed = locals.to_frame(ir, "sub_1000", passes.RSP)
    assert changed and out.index("entry:") < out.index("= alloca") and "b_1010" not in out


def test_an_argument_of_which_nothing_wrote_the_high_bits(program):
    """The callee takes no more than the function wrote."""
    p = program(function("f", "sub rsp, 0x38\n mov dword ptr [rsp + 0x20], 1\n call other\n add rsp, 0x38\n ret")
                + function("other", "sub rsp, 0x28\n mov eax, [rsp + 0x50]\n mov [rip + there], eax\n call [rip + slot]\n add rsp, 0x28\n ret") + ".data\nslot: .quad 0x7ff812345678\nthere: .quad 0\n")
    p.resolve("f")
    found = check_read.check(p.image, p.file("f"), p.symbols["f"], 30, 1, p.directory)
    assert found.ends["same"] == 30 and not found.unsure and ", 1)" in p.shown("f"), (found, p.shown("f"))


@pytest.mark.parametrize("name, differ, said", [
    ("ZwClose", True, ""),
    ("PsTerminateSystemThread", False, ""),
    (None, False, "argument 1 of {other} is"),
], ids=["a handle", "a status", "of a callee that is not known"])
def test_an_argument_without_its_high_bits(program, monkeypatch, name, differ, said):
    """That was taken to be right whatever the callee is."""
    p = program(function("f", "sub rsp, 0x28\n mov rcx, rdx\n call other\n add rsp, 0x28\n ret") + function("other", "jmp [rip + slot]") + ".data\nslot: .quad 0x7ff812345678\n")
    p.resolve("f")
    names, was = {p.symbols["other"]: name} if name else {}, read.read

    def low(*args, **more):
        reader, ir, presumed = was(*args, **more)
        ir, n = re.subn(r"^(.* call i64 \(\.\.\.\) @\w+\()i64 (%rdx)", r"  %low = and i64 \2, 4294967295\n\1i64 %low", ir, flags=re.M)
        assert n == 1, ir
        return reader, ir, presumed

    monkeypatch.setattr(read, "read", low)
    found = check_read.check(p.image, p.file("f"), p.symbols["f"], 30, 1, p.directory, names=names)
    assert bool(found.ends["differ"]) == differ and found.ends["differ"] + found.ends["same"] == 30, found
    assert len(found.unsure) == bool(said) and all(line.startswith(said.format(other=f"sub_{p.symbols['other']:x}")) for line in found.unsure), found


def test_the_command(program, capsys):
    p = program(function("f", CALLS) + G)
    p.resolve("f")
    assert check_read.main(["--runs", "5", str(p.path), str(p.jumps)]) == 0
    assert "same" in capsys.readouterr().out
    assert json.loads(p.jumps.read_text(encoding="utf-8"))["entries"] == [p.symbols["f"]]


RARE = """mov rax, 0x123456789
 cmp rcx, rax
 jne 2f
 mov dword ptr [rdx], 1
2:
 cmp dword ptr [rdx + 8], 0xC0000185
 jne 2f
 mov dword ptr [rdx + 4], 2
2:
 mov r8, [rdx + 0x10]
 cmp r8, [rip + owner]
 jne 2f
 cmp word ptr [rdx + 0x18], 0x5A4D
 jne 2f
 mov dword ptr [rdx + 0x20], 3
2:
 xor eax, eax
 ret"""


@pytest.mark.parametrize("line", [None, "store i32 1,", "store i32 2,", "store i32 3,"])
def test_what_only_rare_values_reach_is_checked(program, monkeypatch, line):
    """No random argument is 0x123456789: a store after such a comparison could be lost unnoticed."""
    p, real = program(function("f", RARE) + ".data\nowner: .quad 0\n"), read.read

    def mistaken(*arguments, **options):
        reader, ir, presumed = real(*arguments)
        assert not line or line in ir
        return reader, ir.replace(line, "; " + line) if line else ir, presumed

    monkeypatch.setattr(read, "read", mistaken)
    p.resolve("f")
    found = check_read.check(p.image, p.file("f"), p.symbols["f"], 100, 1, p.directory)
    assert bool(found.bad) == bool(line) == bool(found.ends["differ"]) and found.ends["same"] > 10 and found.compared == 100 - found.ends["faulted"]
    assert found.blocks > 4 and not found.missed and not found.incomplete, found


def test_blocks_that_did_not_run_are_told(program, capsys):
    body = "mov eax, [rcx]\n imul eax, eax\n add eax, [rcx + 4]\n imul eax, [rcx + 8]\n cmp eax, 0x1234567\n jne 2f\n mov dword ptr [rdx], 1\n2:\n xor eax, eax\n ret"
    p = program(function("f", body))
    p.resolve("f")
    assert check_read.main(["--runs", "20", "--verbose", str(p.path), str(p.jumps)]) == 0
    out = capsys.readouterr().out
    assert re.search(r"same; (\d) of its (?!\1)\d blocks ran\n  did not run: 0x", out), out


SPECIAL = {
    "cpuid": "push rbx\n mov r8, rdx\n mov eax, 1\n xor ecx, ecx\n cpuid\n mov [r8], ebx\n mov [r8 + 4], edx\n mov eax, ecx\n shr eax, 31\n pop rbx\n ret",
    "rdtsc": "rdtsc\n shl rdx, 32\n or rax, rdx\n mov r8, rax\n lfence\n rdtsc\n shl rdx, 32\n or rax, rdx\n sub rax, r8\n ret",
    "xgetbv": "xor ecx, ecx\n xgetbv\n shl rdx, 32\n or rax, rdx\n ret",
    "rdmsr": "mov ecx, 0xC0000082\n rdmsr\n shl rdx, 32\n or rax, rdx\n ret",
    "wbinvd": "mov [rcx], rdx\n wbinvd\n mov eax, 1\n ret",
    "hlt": "mov [rcx], rdx\n hlt\n mov [rcx + 8], rdx\n mov eax, 1\n ret",
}


@pytest.mark.parametrize("name", SPECIAL)
def test_instructions_with_made_up_results(program, name):
    ends, bad = checked(program(function("f", SPECIAL[name])), "f")
    assert "again" not in ends  # a run that only found where to put a hook
    assert not bad and ends["same"] > 10, ends


def test_a_clock_is_read_twice(program):
    """A difference of two reads of the system time was 0: LLVM takes both to give the same."""
    body = "mov r8, 0xFFFFF78000000014\n mov r9, [r8]\n mov ecx, 100\n2:\n pause\n dec ecx\n jne 2b\n mov rax, [r8]\n sub rax, r9\n ret"
    p = program(function("f", body))
    text = p.shown("f")
    assert text.count("0xfffff78000000014") >= 2 and "return 0;" not in text, text
    ends, bad = checked(p, "f")
    assert not bad and ends["same"] > 10


PRINTED = "push rbx\n sub rsp, 0x20\n mov rbx, rcx\n call g\n test eax, eax\n je 3f\n xor ecx, ecx\n2:\n mov al, [rbx + rcx]\n cmp al, 0xe3\n je 3f\n movsx eax, al\n add [rip + total], eax\n inc ecx\n cmp ecx, 8\n jb 2b\n3:\n add rsp, 0x20\n pop rbx\n ret"


@pytest.mark.parametrize("change", [None, ("(rcx + 1)", "(rcx + 2)"), ("(s8)", "")])
def test_what_is_printed_is_checked_too(program, monkeypatch, change):
    p, real = program(function("f", PRINTED) + G.replace("slot:", "total: .long 0, 0\nslot:")), show.Printer.show
    if change:
        monkeypatch.setattr(show.Printer, "show", lambda self: real(self).replace(*change))
    ends, bad = checked(p, "f")
    assert bool(bad) == bool(change) and (change or ends["same"] > 10)


def test_what_differs_says_where(program, monkeypatch):
    """The text was only compared on demand, so that `go` said nothing of a mistake of what prints it."""
    p, real = program(function("f", "lea rax, [rcx + rdx + 5]\n ret")), show.Printer.show
    monkeypatch.setattr(show.Printer, "show", lambda self: real(self).replace("+ 5;", "+ 6;"))
    p.resolve("f")
    found = lambda: check_read.check(p.image, p.file("f"), p.symbols["f"], 10, 1, p.directory)
    said = lambda: found().bad
    assert len(said()) == 10 and all(re.match(r"run \d+: text: rax is ", line) for line in said()) and found().where == ("text",)
    assert not checked(p, "f", only=check_read.IR)[1] and len(checked(p, "f", only=check_read.TEXT)[1]) == 30
    monkeypatch.setattr(show.Printer, "show", real)
    monkeypatch.setattr(read, "read", lambda *a, real=read.read, **k: (lambda found: found._replace(ir=re.sub(r", 5$", ", 6", found.ir, flags=re.M)))(real(*a, **k)))
    assert all(re.match(r"run \d+: IR and text: rax is ", line) for line in said()) and len(said()) == 10


def test_a_text_that_does_not_compile(program, monkeypatch, capsys):
    """Its IR is compared, and the end says that the text was not."""
    p, real = program(function("f", "lea rax, [rcx + rdx + 5]\n ret")), show.Printer.show
    monkeypatch.setattr(show.Printer, "show", lambda self: real(self).replace("+ 5;", "+ ;"))
    p.resolve("f")
    options = ["--runs", "5", str(p.path), str(p.jumps)]
    assert check_read.main(options) == cli.INCOMPLETE
    said = capsys.readouterr()
    assert "5 same" in said.out and "the text does not compile: " in said.out and f"the text of {p.symbols['f']:#x} does not compile" in said.err
    assert check_read.main(["--only", "ir", *options]) == cli.DONE and check_read.main(["--only", "text", *options]) == cli.NOTHING


LOCAL = """sub rsp, 0x68
 mov qword ptr [rsp + 0x20], 0
 mov byte ptr [rsp + 0x30], 7
 lea rcx, [rsp + 0x20]
 call g
 movzx eax, byte ptr [rsp + 0x38]
 add rsp, 0x68
 ret"""


@pytest.mark.parametrize("change", [None, (r" *local_\w+\[0x10\] = 7;\n", ""), (r"(?m)^( *)(local_\w+)(\[0x10\] = 7;)", r"\1\2\3 \2[0x11] = 7;")], ids=["", "less", "more"])
def test_what_nothing_wrote_in_a_local(program, monkeypatch, change):
    """The callee gets the same bytes there in all three, or a store that only one of them has would not show."""
    p, real = program(function("f", LOCAL) + G), show.Printer.show
    if change:
        assert re.search(change[0], p.shown("f"))
        monkeypatch.setattr(show.Printer, "show", lambda self: re.sub(*change, real(self)))
    ends, bad = checked(p, "f")
    assert not bad and ends["same"] > 10 if not change else len(bad) == ends["differ"] > 10 and all("text: 1 bytes behind argument 1 of call 1" in line for line in bad)


def test_a_local_is_filled_at_once(program, monkeypatch):
    """Where it was done byte by byte, Unicorn called two hooks for each: a check of this took 20 times as long, and a run had fewer steps left."""
    body = "sub rsp, 0x88\n and ecx, 3\n mov [rsp + 0x20], rdx\n mov [rsp + rcx*8 + 0x20], r8\n mov rax, [rsp + 0x28]\n add rsp, 0x88\n ret"
    real, runs = check_read.together, []
    monkeypatch.setattr(check_read, "together", lambda want, got, entry: runs.append(got) or real(want, got, entry))
    ends, bad = checked(program(function("f", body)), "f", 10)
    assert ends == {"same": 10} and not bad and len(runs) == 20
    assert max(8 * trace.STEPS - got.steps for got in runs) < 50


def test_a_result_of_one_byte(program):
    """The heading says that the rest is left over. The text was compared with all of it."""
    p = program(function("f", "mov rax, rcx\n mov al, dl\n ret"))
    assert junk.RESULT in p.read("f")[1]
    ends, bad = checked(p, "f")
    assert not bad and ends["same"] == 30


@pytest.mark.parametrize("body, lost", [
    ("cmp ecx, 7\n je 1f\n lea eax, [rcx + rcx*4]\n cmp eax, 0x1234567\n je 1f\n xor eax, eax\n ret\n1: mov eax, 1\n ret", 0x66A0A77B),
    ("mov eax, [rcx]\n cmp eax, 7\n je 1f\n mov r8d, 0x4711\n cmp eax, r8d\n je 1f\n xor eax, eax\n ret\n1: mov eax, 1\n ret", 0x4711),
])
def test_a_comparison_that_is_missing(program, monkeypatch, body, lost):
    """The runs aimed only at what read shows, so the check missed what read did."""
    p, real = program(function("f", body)), read.read
    assert not checked(p, "f")[1]

    def mistaken(*arguments, **options):
        reader, ir, presumed = real(*arguments, **options)
        ir, n = re.subn(rf"icmp eq i32 (%\S+), {lost}\b", r"icmp ult i32 \1, 0", ir)
        assert n == 1, ir
        return read.Read(reader, ir, presumed)

    monkeypatch.setattr(read, "read", mistaken)
    ends, bad = checked(p, "f", 100)
    assert ends["differ"] and ends["same"] > 50, ends


CALLS_G = "sub rsp, 0x28\n call g\n add rsp, 0x28\n"


@pytest.mark.parametrize("body, names, shown", [
    ("mov rax, [rip + one]\n add rax, [rip + two]\n mov [rip + two], rcx\n ret", {"one": "Thing", "two": "Thing"}, r"u64 Thing;.*u64 Thing_{two:x};.*Thing_{two:x} = rcx;"),
    ("mov rax, [rip + one]\n add rax, [rip + two]\n imul rax, rcx\n mov [rip + three], rax\n mov rax, [rip + two]\n ret", {"one": "rcx", "two": "result", "three": "v1"},
     r"u64 rcx_{one:x};.*u64 result;.*u64 v1;.*u64 result_2 = result;.*v1 = \(result_2 \+ rcx_{one:x}\) \* rcx;.*return result_2;"),
    (f"push rbx\n mov rbx, [rip + one]\n {CALLS_G} add rax, rbx\n mov [rip + one], rax\n mov rcx, rax\n {CALLS_G} test rax, rax\n jne 1f\n mov rax, [rip + two]\n1: pop rbx\n ret", {"one": "result", "two": "v2", "g": "v1"},
     r"u64 result;.*u64 v2;.* v1\("),
    (f"{CALLS_G} mov rcx, rax\n sub rsp, 0x28\n call other\n add rsp, 0x28\n ret", {"g": "helper", "other": "helper"}, r" helper\(.* helper_{other:x}\("),
], ids=["two of one name", "names of the text", "names of locals", "two functions"])
def test_names_that_are_there_already(program, tmp_path, body, names, shown):
    """The text had `u64 result = result;`, and two globals called Thing."""
    p = program(function("f", body) + G + ".text\n" + function("other", "sub rsp, 0x28\n call [rip + slot]\n add rsp, 0x28\n ret") + ".data\none: .quad 5\ntwo: .quad 6\nthree: .quad 7\n.text")
    p.resolve("f")
    (tmp_path / "names").write_text("".join(f"{p.symbols[k]:#x}\t{name}\n" for k, name in names.items()))
    given = read.load_names([tmp_path / "names"])[0]
    text = read.written(p.image, p.file("f"), p.symbols["f"], names=given).text
    assert re.search(shown.format(**p.symbols), text, re.S), text
    declared = re.findall(r"^ *(?:u\d+|bool) (\w+)(?: = .*)?;", text, re.M)
    assert len(declared) == len(set(declared)), text
    found = check_read.check(p.image, p.file("f"), p.symbols["f"], 20, 1, p.directory, names=given)
    assert found.ends["same"] > 10 and not found.bad and not found.apart, (found, text)


@pytest.mark.parametrize("body, lost", [
    ("test ecx, ecx\n je 1f\n mov eax, 5\n1: ret", ["0x5"]),
    ("test ecx, ecx\n je 1f\n mov eax, 5\n ret\n1: inc rax\n ret", ["0x5"]),
    (f"test ecx, ecx\n je 1f\n {CALLS_G}1: ret", ["what {g} gave"]),
    (f"test ecx, ecx\n je 1f\n {CALLS_G} lea rax, [rax + rax*2]\n ret\n1: test edx, edx\n je 2f\n mov eax, 7\n2: ret", ["0x7", "a value that is computed"]),
    ("rcr rcx, 5\n mov rax, rcx\n ret", ["a value that is left over in part"]),
    ("mov [rcx], rdx\n ret", []),
    ("test ecx, ecx\n je 1f\n lea rax, [rip + 2f]\n jmp rax\n1: ret\n2: mov [rcx], rdx\n ret", []),
    (f"{CALLS_G} mov rax, r10\n ret", []),
])
def test_a_result_that_is_not_shown(program, capsys, body, lost):
    """Where it is left over on one way, the text returns nothing on all of them. Neither the heading nor the check said so."""
    p = program(function("f", body) + G)
    ir = p.read("f")
    presumed, g = read.read(p.image, p.file("f"), p.symbols["f"], {}).presumed, f"sub_{p.symbols['g']:x}"
    assert "ret i64 poison" in ir[0] and "void sub_" in p.shown("f")
    assert sorted(case.split(": ")[1] for case in junk.lost(presumed, p.image)) == [case.format(g=g) for case in lost], presumed
    said = f"assume[no-result] x{len(lost)}:"
    assert (said in read.written(p.image, p.file("f"), p.symbols["f"]).text) == bool(lost)
    found = check_read.check(p.image, p.file("f"), p.symbols["f"], 10, 1, p.directory)
    assert not found.ends["differ"] and bool(found.unsaid) == bool(lost)
    check_read.main([str(p.path), str(p.directory / "f.json"), hex(p.symbols["f"]), "--runs", "10"])
    assert ("what it returns was not compared" in capsys.readouterr().out) == bool(lost)


@pytest.mark.parametrize("whole", [True, False])
def test_a_result_that_is_tested_as_32_bits_and_returned(program, whole):
    """It was a u32 in the text, also where the function gives 64 bits: the upper half was gone."""
    p = program(function("f", f"push rbx\n sub rsp, 0x20\n mov rbx, rcx\n call g\n test eax, eax\n jne 2f\n mov {'rax, [rbx]' if whole else 'eax, 5'}\n2:\n add rsp, 0x20\n pop rbx\n ret") + G)
    assert ("u64 sub_" in p.shown("f")) == whole and ("u32 result" in p.shown("f")) != whole
    ends, bad = checked(p, "f")
    assert not bad and ends["same"] > 10


AGAIN = {
    "after a store to it": "mov rax, [rcx]\n inc rax\n mov [rcx], rax\n ret",
    "after a store to anything": "mov rax, [rcx]\n add rax, 8\n mov [rdx], rax\n mov byte ptr [r8], 1\n ret",
    "after a call": "push rbx\n sub rsp, 0x20\n mov rbx, [rcx]\n inc rbx\n mov [rcx], rbx\n call g\n mov rax, rbx\n add rsp, 0x20\n pop rbx\n ret",
}


@pytest.mark.parametrize("name", AGAIN)
def test_what_was_loaded_is_not_loaded_again_later(program, name):
    """A value of one term is written at each place that uses it. What it loads was then loaded there, after the store."""
    p = program(function("f", AGAIN[name]) + G)
    assert p.shown("f").count("(u64 *)rcx") == 1 + ("[rcx], r" in AGAIN[name])
    ends, bad = checked(p, "f")
    assert not bad and ends["same"] > 10


def test_a_loop_that_is_shown_as_a_call(program):
    p = program(function("f", "xor eax, eax\n2:\n cmp byte ptr [rcx + rax], 0\n je 3f\n inc rax\n jmp 2b\n3:\n ret"))
    ends, bad = checked(p, "f")
    assert not bad and ends["same"] > 10 and "strlen(rcx" in p.shown("f")


def test_a_copy_to_memory_is_printed(program):  # it was dropped, as other functions of LLVM are
    p = program(function("f", "movups xmm0, [rcx]\n movups [rdx], xmm0\n mov rax, [rcx + 0x10]\n mov [rdx + 0x10], rax\n xor eax, eax\n ret"))
    ends, bad = checked(p, "f")
    assert not bad and ends["same"] > 10 and "memcpy(" in p.shown("f")


def test_a_run_that_ends_in_fastfail(program):
    body = "sub rsp, 0x28\n call g\n test al, 1\n je 2f\n mov ecx, 7\n int 0x29\n2:\n add rsp, 0x28\n ret"
    ends, bad = checked(program(function("f", body) + G), "f")
    assert not bad and ends["same"] > 10


def test_calls_that_are_missing_in_a_loop_without_an_end(program, monkeypatch):
    """Of runs that take too long nothing was compared, so a text that returns there was as good as another."""
    body = "push rbx\n sub rsp, 0x20\n mov rbx, rcx\n2:\n mov rcx, rbx\n call g\n {}\n add rsp, 0x20\n pop rbx\n ret"
    p, real = program(function("f", body.format("jmp 2b")) + function("once", body.format("nop")) + G), read.read
    monkeypatch.setattr(trace, "LONGEST", 0.3)
    ends, bad = checked(p, "f", 2)
    assert not bad and ends["took too long"] == 2

    def mistaken(image, jumps, rva, *arguments, **options):
        reader, ir, presumed = real(image, p.file("once"), p.symbols["once"], *arguments, **options)
        return real(image, jumps, rva, *arguments, **options).reader, ir.replace(f"@sub_{p.symbols['once']:x}(", f"@sub_{rva:x}("), presumed

    monkeypatch.setattr(read, "read", mistaken)
    ends, bad = checked(p, "f", 2)
    assert ends["differ"] == 2 and "IR and text: returned after 1 calls, but the function makes more" in bad[0]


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
    ends, bad = checked(p, "f")
    assert not bad, bad


def test_what_is_tested_for_failure_is_a_status(program):
    p = program(function("f", "sub rsp, 0x28\n call g\n test eax, eax\n js 2f\n call g\n mov [rip + slot], eax\n2:\n xor eax, eax\n add rsp, 0x28\n ret") + G)
    ends, bad = checked(p, "f")
    assert not bad and ends["same"] > 10 and "NT_SUCCESS(sub_" in p.shown("f")


@pytest.mark.parametrize("store", ["movups xmm0, [rdx]\n movups [rip + owner], xmm0", "mov eax, [rdx]\n mov [rip + owner], eax"], ids=["16", "4"])
def test_a_store_of_another_size_to_a_global_of_a_known_type(program, monkeypatch, store):
    """Two handles that one instruction copies were written as one."""
    p = program(function("f", f"mov rcx, rdx\n {store}\n mov rax, [rip + owner]\n ret") + ".data\n.balign 16\nowner: .quad 1, 2\n")
    monkeypatch.setattr(show.Printer, "__init__", lambda self, *a, real=show.Printer.__init__: (real(self, *a), self.types.update({p.symbols["owner"]: "HANDLE"}))[0])
    ends, bad = checked(p, "f")
    assert not bad and ends["same"] > 10


@pytest.mark.parametrize("body, shown", [
    ("mov eax, [rip + g]\n mov byte ptr [rip + g], cl\n ret", r"\*\(u8 \*\)&(g_\w+) = \(u8\)rcx;"),
    ("mov byte ptr [rip + g], 0\n mov dword ptr [rip + g], ecx\n mov byte ptr [rip + g], dl\n mov eax, ecx\n ret", r"\*\(u8 \*\)&(g_\w+) = \(u8\)rdx;"),
    ("mov [rip + g], rcx\n lock or dword ptr [rsp - 0x40], 0\n movzx eax, word ptr [rip + g]\n ret", None),
    ("mov [rip + g], rcx\n mov [rdx], r8\n movzx eax, word ptr [rip + g]\n ret", r"\(u16\)(g_\w+)"),
])
def test_a_part_of_a_global(program, body, shown):
    """The text wrote all of the global, as it was declared with the size of the widest access."""
    p = program(function("f", body) + "\n.data\ng: .quad 0x1122334455667788, 0\n.text")
    text = p.shown("f")
    assert not shown or re.search(shown, text), text
    assert set(check_read.check(p.image, p.file("f"), p.symbols["f"], 30, 1, p.directory).ends) <= {"same", "faulted"}


@pytest.mark.parametrize("body", [
    "add rdx, r8\n rcl ecx, 3\n mov eax, ecx\n ret", "add rdx, r8\n rcr rcx, 5\n mov rax, rcx\n ret", "add rdx, r8\n rcl cl, 3\n movzx eax, cl\n ret",
    "add edx, r8d\n rcr cx, 4\n movzx eax, cx\n ret", "add edx, r8d\n rcl ecx, 3\n rcr dx, 2\n mov eax, ecx\n xor eax, edx\n ret",
    "mov eax, edx\n mov ecx, r8d\n shld eax, r9d, cl\n ret", "mov eax, ecx\n mul edx\n shrd rax, rdx, 7\n ret",
])
def test_rotations_through_the_carry(program, body):
    """They have 9, 17, 33 and 65 bits, which no type of C has."""
    p = program(function("f", body))
    found = check_read.check(p.image, p.file("f"), p.symbols["f"], 60, 1, p.directory)
    assert found.ends == {"same": 60} and not found.apart, (found, p.shown("f"))


def test_blocks_without_a_name_are_not_counted():
    """clang numbers a block that nothing goes to, and LLVM takes no address of it: 0x2ce8 could not be checked."""
    table = check_read.reached(["define i64 @sub_10() {", "entry:", "  br label %b", "178:", "  unreachable", "b:", "  ret i64 0", "}"], 0x10)
    assert "%b)" in table and "178" not in table


def test_a_ret_that_is_taken_to_return(program, tmp_path):
    """The end of a function that is in a piece of the protector: it gives rsp in r11, and the rest pops from there."""
    p = program(function("f", "push rbx\n sub rsp, 0x20\n mov [rcx], rdx\n call far\n mov rsp, r11\n pop rbx\nend: ret") + function("far", "lea r11, [rsp + 0x28]\n jmp r8"))
    p.shown("f")
    reader, *_ = read.read(p.image, p.file("f"), p.symbols["f"], {})
    assert reader.returns == [p.symbols["end"]]
    ends, bad, *_ = check_read.check(p.image, p.file("f"), p.symbols["f"], 30, 1, tmp_path)
    assert ends["same"] > 10 and not bad, (ends, bad)


def test_what_is_in_a_local_that_a_call_gets(program, monkeypatch):
    p = program(function("f", "sub rsp, 0x48\n mov byte ptr [rsp + 0x30], 5\n mov byte ptr [rsp + 0x31], cl\n lea rcx, [rsp + 0x30]\n call other\n add rsp, 0x48\n ret") + function("other", ".rept 30\n add rdx, [rcx]\n .endr\n jmp more\nmore:\n mov rax, rdx\n ret"))
    assert not checked(p, "f")[1]
    was = read.read

    def wrong(*args, **more):
        reader, ir, presumed = was(*args, **more)
        assert (changed := re.sub(r"store i8 5,", "store i8 6,", ir)) != ir, ir
        return reader, changed, presumed

    monkeypatch.setattr(read, "read", wrong)
    assert "1 bytes behind argument 1 of call 1" in checked(p, "f")[1][0]


def test_a_store_that_is_too_wide_where_nothing_but_zeros_is(program, monkeypatch):
    """What it writes too much is there already, as globals start as they are in the file."""
    p, was = program(function("f", "mov byte ptr [rip + g], 5\n ret") + "\n.data\ng: .quad 0\n.text"), read.read
    assert checked(p, "f") == ({"same": 30}, [])

    def wrong(*args, **more):
        reader, ir, presumed = was(*args, **more)
        assert (changed := ir.replace("store i8 5,", "store i64 5,")) != ir, ir
        return reader, changed, presumed

    monkeypatch.setattr(read, "read", wrong)
    assert "7 bytes of memory are written, first at" in checked(p, "f")[1][0]


@pytest.mark.parametrize("only", [check_read.TEXT, check_read.IR, None])
def test_what_a_callee_before_got_is_changed_by_a_later_one(program, monkeypatch, only):
    """The first keeps the address. What the function stores there then was taken to be still there after the second."""
    callee = "sub rsp, 0x28\n call [rip + slot]\n add rsp, 0x28\n ret"
    p = program(function("f", "push rbx\n sub rsp, 0x60\n mov rbx, rdx\n lea rcx, [rsp + 0x20]\n call first\n mov [rsp + 0x30], rbx\n call second\n mov rax, [rsp + 0x30]\n add rsp, 0x60\n pop rbx\n ret")
                + function("first", callee) + function("second", callee) + ".data\nslot: .quad 0x7ff812345678\n")
    p.resolve("f")
    assert checked(p, "f", only=only) == ({"same": 30}, [])
    with monkeypatch.context() as before:
        before.setattr(prototypes, "keeps", lambda *_: False)
        wrong = read.read(p.image, p.file("f"), p.symbols["f"], {})
    monkeypatch.setattr(read, "read", lambda *_, **__: wrong)
    bad = checked(p, "f", only=only)[1]
    assert all(line.split(": ")[1] == (only or f"{check_read.IR} and {check_read.TEXT}") for line in bad), bad
    assert any("may have kept the address of, at call 2" in line for line in bad) and any("rax is" in line for line in bad), bad


def with_struct(ask):
    """A function that gives a struct to a callee, and then another one behind it. In between, it asks for what is at 0x30 in the first."""
    callee = "sub rsp, 0x28\n call [rip + slot]\n add rsp, 0x28\n ret"
    f = f"""push rbx
 mov rbx, rdx
 sub rsp, 0x80
 mov rax, [rip + slot]
 xor rax, rsp
 mov [rsp + 0x70], rax
 {'mov' if 'rbx' in ask else 'and'} qword ptr [rsp + 0x50], {'rbx' if 'rbx' in ask else 0}
 lea rcx, [rsp + 0x20]
 call one
 {ask}
 lea rcx, [rsp + 0x40]
 call two
 mov rcx, [rsp + 0x70]
 xor rcx, rsp
 call cookie
 mov eax, 7
 add rsp, 0x80
 pop rbx
 ret
9: mov eax, 1
 add rsp, 0x80
 pop rbx
 ret"""
    return function("f", f) + "".join(function(name, callee) for name in ("one", "two", "cookie")) + ".data\nslot: .quad 0x7ff812345678\n"


FIELD = "cmp qword ptr [rsp + 0x50], 0\n je 9f"
COPY = "lea rsi, [rsp + 0x50]\n lea rdi, [rsp + 0x60]\n mov ecx, 8\n rep movsb"
COPIED = COPY + "\n mov rcx, [rsp + 0x60]\n mov [rbx], rcx"


def test_a_callee_sets_what_it_is_given(program):
    """Without that, what the function does if the field is not 0 did not run."""
    p = program(with_struct(FIELD))
    p.resolve("f")
    found = check_read.check(p.image, p.file("f"), p.symbols["f"], 30, 1, p.directory)
    assert found.ends["same"] == 30 and found.blocks == 2 and not found.missed and not found.unsure, found


@pytest.mark.parametrize("ask, written, differs", [
    (FIELD, True, False),
    (FIELD.replace("0x50", "0x58"), False, True),
    ("mov rcx, [rsp + 0x50]\n mov [rbx], rcx", True, False),
    (COPY, False, False),
    (COPIED, True, False),
    (COPIED.replace("0x50", "0x58"), False, True),
], ids=["a field that the function sets, too", "a field that only the callee sets", "a variable of the function",
        "a copy that is not used", "a copy of what the function sets, too", "a copy of what only the callee sets"])
def test_what_is_read_behind_a_local_that_is_too_short(program, monkeypatch, ask, written, differs):
    """The callee writes there in neither, so all else is the same."""
    monkeypatch.setattr(locals, "asked", lambda *_: frozenset())
    p = program(with_struct(ask))
    p.resolve("f")
    found = check_read.check(p.image, p.file("f"), p.symbols["f"], 30, 1, p.directory)
    assert bool(found.unsure) == written and bool(found.bad) == differs, found


@pytest.mark.parametrize("body, said", [
    ("lea rcx, [rsp + 0x40]\n call one\n mov dword ptr [rsp + 0x70], 5\n lea rcx, [rsp + 0x20]\n call one", "nothing here reads"),
    ("lea rcx, [rsp + 0x20]\n call one\n mov dword ptr [rsp + 0x70], 5\n mov ecx, 1\n call one", "nothing here reads"),
    ("and dword ptr [rsp + 0x30], 0\n lea rcx, [rsp + 0x40]\n call one\n cmp dword ptr [rsp + 0x30], 0\n je 9f", "the same in all runs"),
], ids=["a field that is set", "a field that is set, of an address that was kept", "a field before what is given"])
def test_what_only_callees_have_a_use_for(program, monkeypatch, body, said):
    """The text has it in no local that a callee gets, and LLVM leaves it out."""
    p = program(function("f", f"sub rsp, 0xa8\n {body}\n mov eax, 7\n add rsp, 0xa8\n ret\n9: mov eax, 1\n add rsp, 0xa8\n ret") + function("one", "sub rsp, 0x28\n call [rip + slot]\n add rsp, 0x28\n ret") + ".data\nslot: .quad 0x7ff812345678\n")
    p.resolve("f")
    check = lambda name: check_read.check(p.image, p.file("f"), p.symbols["f"], 30, 1, p.directory / name)
    found = check("now")
    assert found.ends["same"] == 30 and not found.unsure, found
    monkeypatch.setattr(locals, "asked", lambda *_: frozenset())
    monkeypatch.setattr(prototypes, "keeps", lambda *_: False)
    found = check("before")
    assert len(found.unsure) == 1 and said in found.unsure[0] and found.why, found


def test_what_glue_leaves_on_the_stack_is_for_nobody(program):
    """No callee has an address of the frame."""
    p = program(function("f", "sub rsp, 0xa8\n mov [rsp + 0x70], rcx\n xor ecx, ecx\n call [rip + slot]\n add rsp, 0xa8\n ret") + ".data\nslot: .quad 0x7ff812345678\n")
    p.resolve("f")
    found = check_read.check(p.image, p.file("f"), p.symbols["f"], 30, 1, p.directory)
    assert found.ends["same"] == 30 and not found.unsure, found


def test_the_address_of_a_function_with_a_name(program):
    """It was taken to be what is stored there."""
    from deobf.checking import compiled
    text = "u64 sub_10(u64 rcx)\n{\n    return rcx == DispatchRead ? 1 : g_Pointer;\n}\n"
    code, _ = compiled.source(text, 0x10, 0x140000000, names={0x1ECA: "DispatchRead", 0x2A000: "g_Pointer"}, code={0x1ECA})
    assert "== 0x140001ecaul" in code and "*(u64 *)0x14002a000ul" in code, code


def recording(run, p, states, base=0xFFFFF80100000000, thread=4):
    """Writes what KEVLAR records of a thread at some places: [(label, {register: value}, [(address, 8 bytes that it reads there)])]."""
    run.mkdir(exist_ok=True)
    for number, (label, registers, reads) in enumerate(states, 1):
        there = base + p.symbols[label]
        out = b"S" + struct.pack("<BQ16Q", 0, there, *(registers.get(r, 0) for r in recorded.REGISTERS)) + bytes(8 + 16 * 16) + struct.pack("<H", 0)
        out += b"C" + struct.pack("<QB", there, 1) + b"\x90" + b"I" + struct.pack("<Q", there)
        out += b"".join(b"R" + struct.pack("<QBQ", at, 8, value) for at, value in reads)
        (run / f"record-{thread}{f'-{number}' if number > 1 else ''}.bin").write_bytes(out)
    (run / "kevlar.log").write_text(f"Mapped 'DriverImage' at {base:#x} (size {len(p.image.data):#x})\n")
    return run


MULTIPLIED = """push rbx
 push rsi
 sub rsp, 0x28
 mov rbx, rcx
 call g
first: mov esi, eax
 call g
after: {}
 imul eax, esi
 cmp eax, 0x123465D
 jne 1f
 mov ecx, 77
 call g
last: mov [rbx], rax
1: add rsp, 0x28
 pop rsi
 pop rbx
 ret"""
FACTORS = 127, 0x123465D // 127  # of what is compared


def replayed(p, states, runs=8, change=None, monkeypatch=None):
    """(how the runs ended, what differs, the blocks that did not run)"""
    jumps, run = p.file("f"), recording(p.directory / "run", p, states)
    if change:
        real = read.read
        monkeypatch.setattr(read, "read", lambda *a, **k: (lambda reader, ir, presumed: (reader, change(ir), presumed))(*real(*a, **k)))
    return check_read.check(p.image, jumps, p.symbols["f"], runs, 1, p.directory, replays=check_read.replays_of(p.image, p.symbols["f"], [run] if states else []))[:3]


@pytest.mark.parametrize("line, after", [
    ("nop", [("after", {"rax": FACTORS[1]}, [])]),
    ("mov rax, [rip + there]", [("after", {"rax": 1}, [("there", FACTORS[1])])]),
    ("mov rax, [rbx + 0x18]", [("after", {"rax": 1}, [(0x7FF812340018, FACTORS[1])])]),
], ids=["result", "global", "memory"])
def test_a_recording_leads_to_what_no_random_value_does(program, monkeypatch, line, after):
    """What a call gave, or what was in memory after it, times what another one gave has to be some number."""
    p = program(function("f", MULTIPLIED.format(line)) + G + "there: .quad 0\n")
    base = 0xFFFFF80100000000
    after = [(label, registers, [(base + p.symbols[at] if isinstance(at, str) else at, value) for at, value in reads]) for label, registers, reads in after]
    states = [("f", {"rcx": 0x7FF812340000, "rsp": 0xFFFFA70000100000}, []), ("first", {"rax": FACTORS[0]}, []), *after]
    ends, bad, missed = replayed(p, [], 30)
    assert not bad and missed  # nothing random gets there
    ends, bad, missed = replayed(p, states)
    assert not bad and not missed and ends["same"] == 8, (ends, bad, missed)
    ends, bad, _ = replayed(p, states, change=lambda ir: ir.replace("i64 77", "i64 78"), monkeypatch=monkeypatch)
    assert "argument 1 of call 3" in bad[0], (ends, bad)


def test_the_state_at_the_entry_is_replayed(program):
    """rcx leads to a pointer into the image, which was somewhere else in the run."""
    p = program(function("f", "sub rsp, 0x28\n mov rax, [rcx]\n lea r8, [rip + there]\n cmp rax, r8\n jne 1f\n mov ecx, 7\n call g\n mov [r8], rax\n1: add rsp, 0x28\n ret") + G + "there: .quad 0\n")
    assert replayed(p, [], 1)[2]
    ends, bad, missed = replayed(p, [("f", {"rcx": 0x7FF812340000, "rsp": 0xFFFFA70000100000}, [(0x7FF812340000, 0xFFFFF80100000000 + p.symbols["there"])])], 1)
    assert ends == {"same": 1} and not bad and not missed, (ends, bad, missed)


def test_an_address_of_the_frame_is_not_replayed(program):
    """The frame of what read wrote is somewhere else: what a call gave of it is made up, as without a recording."""
    code = "push rbx\n sub rsp, 0x30\n lea rcx, [rsp + 0x28]\n call g\nafter: mov rbx, rax\n mov rcx, [rax]\n call g\n mov [rbx], rax\n add rsp, 0x30\n pop rbx\n ret"
    p = program(function("f", code) + G)
    rsp = 0xFFFFA70000100000
    ends, bad, _ = replayed(p, [("f", {"rsp": rsp}, []), ("after", {"rax": rsp - 0x10}, [(rsp - 0x10, 5)])])
    assert not bad and ends["same"] == 8, (ends, bad)


def test_a_loop_goes_on_after_what_was_recorded(program):
    """KEVLAR records a place when the thread is there first. Then the loop goes on for some of the runs, and ends."""
    code = "push rbx\n sub rsp, 0x20\n xor ebx, ebx\nagain: mov ecx, ebx\n call g\nafter: inc ebx\n cmp eax, 0x259\n je again\n cmp ebx, 4\n jb 1f\n mov ecx, 9\n call g\n1: add rsp, 0x20\n pop rbx\n ret"
    p = program(function("f", code) + G)
    ends, bad, missed = replayed(p, [("after", {"rax": 0x259}, [])], 30)
    assert not bad and not missed and ends["same"] >= 25, (ends, bad, missed)


def test_the_command_follows_a_recording(program, capsys):
    p = program(function("f", MULTIPLIED.format("nop")) + G)
    p.resolve("f")
    assert check_read.main([str(p.path), str(p.jumps), "--places", "file.sys"]) == 0
    assert capsys.readouterr().out.splitlines() == [f'--record "file.sys+{p.symbols[at]:#x} file.sys+0x10 limit=300"' for at in ("f", "first", "after", "last")]
    run = recording(p.directory / "run", p, [("f", {"rcx": 0x7FF812340000, "rsp": 0xFFFFA70000100000}, []), ("first", {"rax": FACTORS[0]}, []), ("after", {"rax": FACTORS[1]}, [])])
    blocks = lambda *more: (check_read.main([str(p.path), str(p.jumps), "--runs", "4", *more]), re.search(r"(\d+) of its (\d+) blocks", capsys.readouterr().out).groups())
    assert blocks() == (0, ("2", "3")) and blocks("--recorded", str(run)) == (0, ("3", "3"))
    for file in run.glob("record-*.bin"):
        file.unlink()
    assert check_read.main([str(p.path), str(p.jumps), "--recorded", str(run)]) == 2 and "no record-*.bin" in capsys.readouterr().err
    header = recorded.HEADER.pack(recorded.MAGIC, 1, recorded.HEADER.size, recorded.ONLY_JUMPS, 0, 4, 4, 0xFFFFF80100000000, len(p.image.data), hashlib.sha256(Path(p.path).read_bytes()).digest(), p.path.name.encode())
    (run / "record-4.bin").write_bytes(header)
    assert check_read.main([str(p.path), str(p.jumps), "--recorded", str(run)]) == 2 and "only has jumps" in capsys.readouterr().err


def test_the_calls_before_an_open_jump_are_checked(program, monkeypatch):
    """What comes after it is not known, but that before it was not compared either, though it counted as run."""
    p = program(function("f", "push rbx\n sub rsp, 0x20\n mov rbx, rcx\n mov ecx, 77\n call g\n mov rax, [rbx]\n add rax, [rbx + 8]\n add rsp, 0x20\n pop rbx\n jmp rax") + G)
    states = [("f", {"rcx": 0x7FF812340000, "rsp": 0xFFFFA70000100000}, [])]
    ends, bad, _ = replayed(p, states)
    assert not bad and ends["left open"] == 8, (ends, bad)
    ends, bad, _ = replayed(p, states, change=lambda ir: ir.replace("i64 77", "i64 78"), monkeypatch=monkeypatch)
    assert "argument 1 of call 1" in bad[0], (ends, bad)


def test_a_jump_that_can_go_elsewhere_is_left_open_where_it_does(program):
    """The text goes on where a recorded run did, as its heading says. Random values lead to no code, which counted as a difference."""
    p = program(function("f", "mov rax, [rcx]\n add rax, [rdx]\nsite: jmp rax\none: mov eax, 1\n ret"))
    p.resolve("f")
    jumps = feedback.add(p.image, p.file("f"), {p.symbols["site"]: [p.symbols["one"]]}, basis={p.symbols["site"]: "ran"})[0]
    found = check_read.check(p.image, jumps, p.symbols["f"], 20)
    assert found.ends["left open"] and not found.bad and not found.compared and "came to what is left open" in found.why


def test_what_stops_at_the_least_and_the_most_is_printed(program):  # LLVM's names for it have one more dot
    p = program(function("f", """xor r10d, r10d
 mov rax, rcx
 sub rax, rdx
 cmovb rax, r10
 mov r11d, r8d
 sub r11d, 1
 cmovb r11d, r10d
 imul r11, r11, 3
 xor rax, r11
 mov r10, -1
 add r9, 40
 cmovb r9, r10
 xor rax, r9
 ret"""))
    ends, bad = checked(p, "f")
    shown = p.shown("f")
    assert not bad and ends["same"] > 10 and "max(" in shown and "min(" in shown, shown


def test_what_a_function_only_fills_in_is_not_compared(program):
    """What was in a local before ZwOpenKey opens a key into it does not reach that, and read leaves it out: as it succeeds, it writes there."""
    p = program(function("f", """sub rsp, 0x38
 mov qword ptr [rsp + 0x20], 77
 mov r8, rdx
 mov edx, 1
 lea rcx, [rsp + 0x20]
 call [rip + slot]
 test eax, eax
 js bad
 mov rcx, [rsp + 0x20]
 call [rip + other]
bad: add rsp, 0x38
 ret""") + "\n.data\n.p2align 3\nslot: .quad 0\nother: .quad 0\n")
    names = {p.symbols["slot"]: "ZwOpenKey", p.symbols["other"]: "ZwClose"}
    file, f = resolve.resolve(p.image, [p.symbols["f"]]).file, p.symbols["f"]
    text = read.written(p.image, file, f, names=names).text
    assert "77" not in text and "0x4d" not in text, text
    found = check_read.check(p.image, file, f, names=names)
    assert not found.ends["differ"] and found.ends["same"], found.bad[:2]


@pytest.mark.parametrize("name, number, results", [("ZwOpenKey", 0, [0, 1]), ("KeInitializeEvent", 0, [0, 1, 0xC0000005]), ("ZwReadFile", 4, []), ("ZwClose", 0, []), ("Unknown", 0, [])])
def test_functions_fill_in_what_they_say_they_did(name, number, results):
    """Not ZwReadFile, which may do so later: what it gets for that may be kept."""
    assert [result for result in (0, 1, 0xC0000005) if prototypes.fills(name, number, result)] == results
