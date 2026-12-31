"""What runs from values that are varied show of functions whose jumps resolve leaves open, and what becomes of it."""

import json

import pytest
from support import function

from deobf.base import cli
from deobf.program.jumps import JumpsFile
from deobf.reading import feedback, read
from deobf.resolving import resolve, resolver
from deobf.running import trace, vary

# r11 is x * (x + 1) * (x + 2) % 3, which is always 0, and which the solver does not find out in time.
OPAQUE = """mov r10, rdx
 movzx eax, cx
 lea r8, [rax + 1]
 imul rax, r8
 inc r8
 imul rax, r8
 xor edx, edx
 mov r8d, 3
 div r8
 shl rdx, 12
 mov r11, rdx
 mov rdx, r10
"""
# Two jumps that are open, one behind the other. The way to the first is behind a global that is 0 in the file, and a field with a number.
LAYERS = OPAQUE + """ mov rax, [rip + set]
 test rax, rax
 je plain
 cmp dword ptr [rcx + 0x10], 5
 jne plain
 lea rax, [rip + first]
 lea r8, [rip + second]
 cmp byte ptr [rdx], 1
 cmove rax, r8
 add rax, r11
one: jmp rax
first: mov eax, 1
 ret
second: lea rax, [rip + third]
 add rax, r11
two: jmp rax
third: mov eax, 3
 ret
plain: xor eax, eax
 ret"""
DATA = ".data\n.balign 8\nset: .quad 0\n"


@pytest.fixture(autouse=True)
def impatient(monkeypatch):
    monkeypatch.setattr(resolver, "PATIENT_TIMEOUT", 50)
    monkeypatch.setattr(resolver, "LAST_TIMEOUT", 50)


def opened(program, code=LAYERS, data=DATA):
    p = program(function("f", code) + data)
    return p, resolve.resolve(p.image, [p.symbols["f"]], timeout=50).file


def test_it_goes_through_all_that_is_open(program):
    """A run does not end at the first jump that resolve does not know of. Random values never got there: the global is 0 in the file, and stays so."""
    p, file = opened(program)
    f, one, two, first, second, third = (p.symbols[name] for name in ("f", "one", "two", "first", "second", "third"))
    assert {one, two} & file.jumps().keys() == {one} and file.jumps()[one].status not in ("proven", "partial") and second not in file.blocks
    assert one not in trace.trace(p.image, file, f, 300, 20)["targets"]
    found = vary.vary(p.image, file, f, 20)
    assert set(found.seen[0][one]) == {first, second} and set(found.seen[0][two]) == {third} and found.ended
    went = feedback.go_on(p.image, file, f, varied=[found.seen], rounds=0)
    assert {first, second, third} <= went.file.blocks.keys() and went.file.varied == {one: sorted([first, second])}
    jumps = json.loads(went.file.text())["jumps"]
    assert jumps[hex(one)]["basis"] == "varied" and third in jumps[hex(two)]["targets"] and jumps[hex(two)]["status"] == "proven"  # with the code there, the solver can say so


def test_jobs_make_no_difference(program):
    p, file = opened(program)
    few, many = (vary.vary(p.image, file, p.symbols["f"], 60, jobs) for jobs in (1, 4))
    assert few.ended and many.ended and few == many


def test_a_run_of_the_program_counts_for_more(program):
    """What the program did is no longer said to be made up, whichever is known first. The rest is."""
    p, file = opened(program)
    f, one, first, second = (p.symbols[name] for name in ("f", "one", "first", "second"))
    varied = [({one: {first: 1, second: 1}}, {})]
    for ran, left, basis in ({second: 1}, {one: [first]}, "varied"), ({first: 1, second: 1}, {}, "ran"):
        runs = [({one: ran}, {})]
        at_once = feedback.go_on(p.image, file, f, runs=runs, varied=varied, rounds=0).file
        later = feedback.go_on(p.image, feedback.go_on(p.image, file, f, varied=varied, rounds=0).file, f, runs=runs, rounds=0).file
        for found in at_once, later:
            assert found.varied == left and json.loads(found.text())["jumps"][hex(one)] == {"targets": sorted([first, second]), "status": "partial", "basis": basis}


def test_it_says_nothing_against_a_proof(program):
    """The values may be ones that the program never has: a proof goes by what holds there."""
    p, file = opened(program, "lea rax, [rip + there]\nsite: jmp rax\nthere: ret\nother: ret", "")
    site, there, other = (p.symbols[name] for name in ("site", "there", "other"))
    assert file.jumps()[site].status == "proven"
    found = feedback.go_on(p.image, file, p.symbols["f"], varied=[({site: {there: 1, other: 1}}, {})], rounds=0).file
    assert found.jumps()[site] == file.jumps()[site] and not found.varied


@pytest.mark.parametrize("to, taken", [("[rdx]", False), ("[rip + table]", True)], ids=["what is made up", "the program's own"])
def test_an_address_that_is_made_up_is_no_target(program, to, taken):
    """An index into the code that is taken as it comes goes to many places, and none of them says anything."""
    p, file = opened(program, f"mov rax, {to}\n and eax, 0xF\n lea r8, [rip + there]\n add rax, r8\nsite: jmp rax\nthere:\n" + " nop\n" * 16 + " ret", ".data\n.balign 8\ntable: .quad 3\n")
    seen = vary.plausible(p.image, {p.symbols["site"]: {p.symbols["there"] + n: 1 for n in range(16 if not taken else 2)}})
    assert (p.symbols["site"] in seen) == taken
    if not taken:
        assert p.symbols["site"] not in vary.vary(p.image, file, p.symbols["f"], 20).seen[0]


def test_a_call_by_a_jump_is_found(program):
    """The address on top of the stack is one in the function, where the function outside comes back to."""
    p, file = opened(program, "sub rsp, 0x28\n lea rax, [rip + back]\n push rax\n mov rax, [rip + there]\nsite: jmp rax\nback: add rsp, 0x28\n mov eax, 7\n ret", ".data\nthere: .quad 0\n")
    site, back = p.symbols["site"], p.symbols["back"]
    found = vary.vary(p.image, file, p.symbols["f"], 20)
    assert found.seen[1][site] == {(back, None)}
    assert back in feedback.go_on(p.image, file, p.symbols["f"], varied=[found.seen], rounds=0).file.blocks


def test_the_command_and_the_text(program, capsys):
    """The text says at each of these jumps that the program may never go there, and where to."""
    p, _ = opened(program)
    p.resolve("f", timeout=50)
    f, out = hex(p.symbols["f"]), p.directory / "out.json"
    assert feedback.main(["--vary", "20", "--rounds", "0", "-o", str(out), str(p.path), str(p.directory / "f.json"), f]) == cli.INCOMPLETE
    assert "runs from made-up values, until nothing new came" in capsys.readouterr().out
    file = JumpsFile.load(out, p.image)
    text = read.written(p.image, file, p.symbols["f"], names={}).text
    assert "assume[made-up-way] x1:" in text and f"// deobf: assume[made-up-way]: {p.symbols['one']:#x} to {p.symbols['first']:#x}, {p.symbols['second']:#x}\n" in text, text
    assert file.copy().varied == file.varied
