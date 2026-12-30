"""The comments that `read` generates (notes.py): what is assumed, where it matters, and that nobody takes them for words of a person."""

import re

import pytest
from support import function

from deobf.reading import notes, read, show
from deobf.reading.notes import Assumed, Case, Line, place

# A test that `points` takes to go one way is in a branch, and what its other way does is gone.
BRANCHES = "test ecx, ecx\n je 2f\nhere: cmp edx, 5\n je 1f\n mov dword ptr [r8], 7\n jmp 2f\n1: mov dword ptr [r8], 9\n2: mov eax, 1\n ret"


def read_with_presumption(p, at):
    p.resolve("f")
    file, leader = p.file("f"), p.symbols[at]
    never, keep = file.blocks[leader].next
    file.presumed[leader] = {"kind": "branch", "never": never, "keep": keep, "inputs": ["edx"], "target": "0x0", "searched": "|v| < 2^32", "facts": file.hash_of_facts(leader)}
    return read.written(p.image, file, p.symbols["f"])


def test_an_assumption_is_said_where_it_matters(program):
    """All were in the heading alone, and one had to look for the place by its address."""
    p = program(function("f", BRANCHES))
    text = read_with_presumption(p, "here").text
    site = p.file("f").blocks[p.symbols["here"]].site
    lines = text.splitlines()
    at = next(n for n, line in enumerate(lines) if line.strip().startswith("// deobf: assume[opaque-branch]: "))
    assert lines[at].endswith(f": {site:#x}") and lines[at - 2].strip() == "return 1;" and lines[at + 1].strip().startswith("*(u32 *)") and lines[at].index("/") == len(lines[at + 1]) - len(lines[at + 1].lstrip()), text
    assert "assume[opaque-branch] x1: branch always goes the same way" in text.split("{\n")[0]


def test_the_comments_change_nothing_else_and_all_say_that_they_are_generated(program):
    p = program(function("f", f"mov r9d, [rip + g]\n{BRANCHES}") + ".data\ng: .long 5\n")
    written = read_with_presumption(p, "here")
    _, ir, _ = written.read
    plain = show.Printer(ir, f"sub_{p.symbols['f']:x}", p.image, {}, {}, read.known_fields()).show()
    without = lambda text: [line.split("  //")[0] for line in text.splitlines() if line.strip() and not line.strip().startswith("//")]
    assert without(written.text) == without(plain)
    first, *others = re.findall(r"//.*", written.text)
    assert first == notes.GENERATED and all(comment.startswith((notes.MARK, "// rva 0x")) for comment in others), others


@pytest.mark.parametrize("at, before", [(0x20, "b"), (0x28, "b"), (0x30, "a"), (0x99, None)], ids=["its own", "one that is gone", "one behind another way", "not of the function"])
def test_a_line_is_in_front_of_what_is_left_of_the_blocks_before(at, before):
    """0x28 comes after 0x20 alone, and 0x30 after both ways from the start. Nothing of these two is left."""
    lines = [Line("    a;", "entry"), "    if (x) {", Line("        b;", "b_20.i"), "    }", "    c;"]
    out = place(lines, [Assumed("leftover-test", [Case(at, "it")])], 0x10, {0x10: [0x20, 0x30], 0x20: [0x28], 0x28: [0x30]})
    assert [line for line in out if "assume" not in line] == lines
    assert [(out[n + 1].strip()[0], line.index("/")) for n, line in enumerate(out) if "assume" in line] == ([(before, 8 if before == "b" else 4)] if before else [])


def test_many_of_a_kind_are_one_line():
    out = place([Line("a;", "entry")], [Assumed("opaque-branch", [Case(0x10, hex(n)) for n in range(9)])], 0x10, {})
    assert out == ["// deobf: assume[opaque-branch] x9: 0x0, 0x1, 0x2, 0x3, and 5 more", "a;"]


def test_a_line_knows_its_block_when_it_is_moved():
    line = Line("    a;", "b_20")
    assert [(moved, moved.block) for moved in ("    " + line, line[4:])] == [("        a;", "b_20"), ("a;", "b_20")]


def test_what_is_said_of_callees_is_behind_their_calls():
    lines = ["    v1 = sub_10(sub_100(1));", "    // sub_10(", "    sub_20();"]
    assert notes.behind_calls(lines, {"sub_10": ("callee-partial", "why")}) == [f"{lines[0]}  // deobf: assume[callee-partial]: sub_10: why", *lines[1:]]
