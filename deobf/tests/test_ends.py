"""That `read` loses nothing without a word: each way through a function is in the text with what it does, however it ends,
or the heading says that it is not. LLVM drops all that leads to nothing but `unreachable`, the branch to it, too."""

import json
import re
from pathlib import Path

import pytest
from support import function
from test_every_instruction import every_kind

from deobf import __main__ as entry
from deobf.base import cli
from deobf.machine import segment, semantics
from deobf.program.jumps import JumpsFile
from deobf.reading import read
from deobf.resolving import resolver

FORMS = (Path(__file__).parent / "forms.txt").read_text(encoding="utf-8").splitlines()
SIZE = 300  # of these in one function
# How a way can end, by the kind of its last block. rbx has where to write, rdi any value.
ENDS = {
    "ret": ["ret", "push rdi\n ret"],
    "stop": ["int3", "ud2", "iretq"],
    "loop": ["2: jmp 2b", "2: pause\n jmp 2b", "2: add dword ptr [rbx + 8], 1\n jmp 2b", "jmp 3f\n2: mov dword ptr [rbx + 8], 1\n3: add dword ptr [rbx + 12], 2\n jmp 2b"],
    "branch": ["2: add dword ptr [rbx + 8], 1\n test edi, edi\n je 2b\n add dword ptr [rbx + 12], 1\n jmp 2b", "test edi, edi\n jne 2f\n ud2\n2: int3"],
    "jump": ["jmp rdi", "mov rax, [rip + pointer]\n jmp rax", "lea rax, [rip + 2f]\n xor rax, rdi\n xor rax, rdi\n jmp rax\n2: int3"],
    "chunk": ["call 3f\n jmp r8\n3: lea r8, [rip + 2f]\n ret\n2: ud2"],
    "bad code": [".byte 0x06, 0x07, 0x1e", "jmp pointer"],
    "too long": ["add eax, 1\n" * 80 + "int3"],
}
# What need not come back, or what LLVM could take to be impossible.
MORE = ["hlt\n int3", "sti\n hlt\n int3", "mov ecx, 5\n int 0x29", "int 0x2c\n int3", "syscall\n int3", "call never\n int3", "call never\n ud2", "jmp never", "xor ecx, ecx\n div ecx\n int3", "xor eax, eax\n mov [rax], eax\n jmp out",
        "xor eax, eax\n jmp rax", "xor eax, eax\n call rax\n int3", "mov rsp, rdi\n ret", "call f\n int3", "mov eax, dword ptr [rsp - 0x100]\n test eax, eax\n je out\n int3"]
MARK, APART = 0x5100, 7  # numbers in ecx for which it goes a way of its own, none next to another
# What a way does first, and how the text shows it. With a call, LLVM keeps what is before it.
STORE, CALL = "mov dword ptr [rbx + 4], {0:#x}\n ", "mov ecx, {0:#x}\n call g\n nop\n "
STORED, CALLED, WENT = r"\*\(u32 \*\)\(\w+ \+ 4\) = {}\b", r"sub_[0-9a-f]+\({}\b", r"(case|==|!=) {}\b"


def ways(them, first):
    """A function that goes each of these ways for another number in ecx."""
    marks = [MARK + APART * n for n in range(len(them))]
    code = "".join(f"cmp esi, {mark:#x}\n jne next{n}\nway{n}:\n {first.format(mark)}{way}\nnext{n}:\n" for n, (mark, way) in enumerate(zip(marks, them)))
    others = function("g", "test ecx, ecx\n je 1f\n mov [rcx], edx\n1: ret") + function("never", "2: pause\n jmp 2b") + ".data\npointer: .quad 0\nbehind: .quad 0\n"
    return function("f", f"mov rbx, rdx\n mov esi, ecx\n mov rdi, r9\n {code}out:\n mov eax, 3\n ret") + others, dict(zip(marks, them))


def missing(p, marks, *signs):
    """The ways of ways() that are not in the text, though the heading does not say so. signs: what it has to have of each, with {} for its mark."""
    text = read.written(p.image, p.file("f"), p.symbols["f"]).text
    unlifted = {int(at, 16) for line in re.findall(r"^// deobf: warning\[not-lifted\]: (.*)$", text, re.M) for at in re.findall(r"(0x[0-9a-f]+) \(", line)}
    return [(way, sign) for n, (mark, way) in enumerate(marks.items()) for sign in signs if not re.search(sign.format(f"{mark:#x}"), text) and p.symbols[f"way{n}"] not in unlifted]


@pytest.mark.parametrize("first, sign", [(STORE, STORED), (CALL, CALLED), ("", WENT)], ids=["store", "call", "branch"])
def test_each_way_is_in_the_text(program, monkeypatch, first, sign):
    monkeypatch.setattr(resolver, "MAX_BLOCK", 60)
    them = [way for those in ENDS.values() for way in those] + MORE
    code, marks = ways(them if first else [way for way in them if not way.endswith("ret")], first)  # what only returns is not there without them
    p = program(code)
    assert not missing(p, marks, sign)
    assert {block.kind for block in p.file("f").blocks.values()} == ENDS.keys()


def test_all_kinds_of_blocks_are_among_these():
    """A new one needs an example in ENDS."""
    kinds = re.findall(r'\bkind(?:, \w+)* = "([^"]+)"', Path(resolver.__file__).read_text(encoding="utf-8"))
    assert set(kinds) == ENDS.keys()


@pytest.mark.parametrize("start", [None, *(pytest.param(at, marks=pytest.mark.thorough) for at in range(0, len(FORMS), SIZE))])
def test_a_way_goes_on_behind_each_instruction(program, start):
    """start: of forms.txt, or None for those of the system."""
    of_system = (segment.SYSTEM | segment.HELPERS | semantics.LEAVES | semantics.UNKNOWN_RESULTS) - set(ENDS["stop"])
    them = FORMS[start : start + SIZE] if start is not None else [f".byte {','.join(map(str, code))}" for (mnemonic, *_), code in every_kind().items() if mnemonic in of_system]
    assert len(them) > 60
    code, marks = ways([f"{line}\n mov dword ptr [rip + behind], {MARK + APART * n:#x}\n int3" for n, line in enumerate(them)], STORE + CALL)
    assert not missing(program(code), marks, STORED, CALLED, r"g_[0-9a-f]+ = {}\b")


@pytest.mark.parametrize("before, again", [("", "jmp 2b"), ("", "test edi, edi\n je 2b\n jmp 2b"), ("mov r8d, [rbx]\n ", "mov eax, r8d\n imul eax, eax\n and eax, 3\n cmp eax, 2\n jne 2b")],
                         ids=["one block", "several blocks", "an end that LLVM rules out"])
def test_what_a_loop_without_an_end_does_is_in_it(program, before, again):
    """LLVM drops what such a loop stores, or keeps the first time only: nothing reads it afterwards."""
    text = program(function("f", f"mov rbx, rdx\n mov rdi, r9\n {before}2: add dword ptr [rbx + 8], 5\n {again}\n mov eax, 3\n ret")).shown("f")
    assert re.search(r"for \(;;\) \{[^{}]*\*\(u32 \*\)\(rdx \+ 8\) = [^{}]*\}", text) and "goes_round" not in text, text


def ends_with(end):
    return function("f", f"test ecx, ecx\n jne 1f\nway: mov [rdx], ecx\n {end}\n1: mov eax, 3\n ret") + ".data\npointer: .quad 0\n"


@pytest.mark.parametrize("end, says", [(".byte 0x06, 0x07, 0x1e", "run into bytes that are no code"), ("jmp pointer", "run into bytes that are no code"), ("add eax, 1\n" * 80 + "ret", "are too long to follow")],
                         ids=["no instruction", "no code", "too long"])
def test_what_is_not_followed_is_reported(program, monkeypatch, capsys, end, says):
    """The text had `return 3;` and nothing else, `read` and `check-read` ended with 0, and go called the function complete."""
    monkeypatch.setattr(resolver, "MAX_BLOCK", 60)
    p = program(ends_with(end))
    p.resolve("f")
    call, out, says = [str(p.path), str(p.jumps), hex(p.symbols["f"])], str(p.directory / "out"), f"1 blocks {says} ({p.symbols['way']:#x})"
    assert p.file("f").lacks() == [says]
    assert entry.main(["read", *call]) == cli.INCOMPLETE and says in capsys.readouterr().out
    assert entry.main(["check-read", *call]) == cli.INCOMPLETE and says in capsys.readouterr().err
    assert entry.main(["go", "--budget", "1m", "--out", out, str(p.path), call[-1]]) == cli.INCOMPLETE and says in capsys.readouterr().out
    entry.main(["status", out])
    said = capsys.readouterr().out
    assert says in said and f"{call[-1]} incomplete" in said and "complete" not in said.replace("incomplete", "")


@pytest.mark.parametrize("times, says", [(5, False), (4, True)], ids=["never", "for some"])
def test_a_target_that_is_no_code_and_never_gone_to(program, times, says):
    """feedback had taken one for a target, as the bits that an address is computed from seemed to be independent. 3 * (0, 1, 8 or 9) + 1
    is never 5 * (0, 2, 4 or 6) + 2, but 4 * (0, 2, 4 or 6) + 4 for some."""
    p = program(function("f", f"and ecx, 9\n lea eax, [rcx + rcx*2 + 1]\n and edx, 6\n imul edx, edx, {times}\n add edx, {2 if times == 5 else 4}\n cmp eax, edx\n lea r8, [rip + there]\n"
                         " lea r9, [rip + data]\n cmove r8, r9\nleave: jmp r8\nthere: mov eax, 5\n ret\ndata: .byte 6, 6, 6, 6"))
    data = p.resolve("f")
    there, no, found = p.symbols["there"], p.symbols["data"], data["analysis"]
    if not says:
        assert found["results"][0][1] == [[there], "proven"]
        found["results"][0][1], found["blocks"] = [[there, no], "partial"], [*found["blocks"], [no, "bad code", no, []]]
        data["jumps"][hex(p.symbols["leave"])] = {"targets": [there, no], "status": "partial", "basis": "read"}
        p.jumps.write_text(json.dumps(data), encoding="utf-8")
    why = f"1 blocks run into bytes that are no code ({no:#x})"
    assert p.file("f").lacks() == [why]
    found = read.written(p.image, p.file("f"), p.symbols["f"])
    assert (why in found.text, why in found.why, "no_code(" in found.text) == (says,) * 3 and "return 5;" in found.text, found.text


def test_a_piece_that_runs_into_no_code(program):
    p = program(function("f", "push rax\n push rcx\n call piece\n pop rcx\n pop rax\n mov eax, 3\n ret") + function("other", "ret")
                + "piece:\n push rax\n push r11\n test ecx, ecx\n jne 1f\n mov [rdx], ecx\nno: .byte 6, 7\n1: call other\n pop r11\n pop rax\n ret\n")
    p.resolve("piece")
    piece = p.jumps
    assert read.read(p.image, p.file("f"), p.symbols["f"], {}, [piece]).why == f"1 ways in pieces that it calls run into bytes that are no code ({p.symbols['no']:#x})"


@pytest.mark.parametrize("end, block", [("no: hlt\n mov dword ptr [rdx + 4], 7", ["stop", "no", []]), ("2: add dword ptr [rdx + 4], 1\nno: jmp 2b", ["loop", "no", []])], ids=["hlt", "loop"])
def test_a_file_from_before_that_ends_too_early(program, capsys, end, block):
    """resolve took a hlt, and a jump back into the block, for the end of the function."""
    p = program(ends_with(end))
    whole, way = p.resolve("f"), p.symbols["way"]
    before, call = json.loads(p.jumps.read_text(encoding="utf-8")), [str(p.path), str(p.jumps), hex(p.symbols["f"])]
    before["analysis"]["blocks"] = [[at, *rest] if at != way else [at, block[0], p.symbols[block[1]], block[2]] for at, *rest in before["analysis"]["blocks"] if rest[0] != "loop" or at == way]
    p.jumps.write_text(json.dumps(before), encoding="utf-8")
    capsys.readouterr()
    assert entry.main(["read", *call]) == cli.INCOMPLETE
    said = capsys.readouterr()
    assert "`resolve --from` follows it" in said.err and "1 places were not looked at" in said.out and "*(u32 *)(rdx + 4) = " in said.out
    assert entry.main(["resolve", "--from", str(p.jumps), "-o", str(p.jumps), str(p.path)]) == cli.DONE
    assert json.loads(p.jumps.read_text(encoding="utf-8"))["analysis"]["blocks"] == whole["analysis"]["blocks"] and not JumpsFile.load(p.jumps, p.image).lacks()
