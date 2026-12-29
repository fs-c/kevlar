"""survey: which functions of a program a protector changed, by a rule of thumb, and which are worth reading first."""

import json
import re

import pytest

from support import function
from test_feedback import recording

from deobf import __main__ as entry
from deobf.base import cli
from deobf.program.jumps import sha256
from deobf.steps import folder, survey

SWITCH = """sub rsp, 0x28
 cmp ecx, 3
 ja 1f
 mov eax, ecx
 lea rdx, [rip + table]
 mov ecx, [rdx + rax*4]
 add rcx, rdx
 add rsp, 0x28
 jmp rcx
1: xor eax, eax
 add rsp, 0x28
 ret"""
GLUE = "push rcx\n push rdx\n push r8\n imul rax, rcx\n pop r8\n pop rdx\n pop rcx\n ret"
FLAGS = "seto cl\n lahf\n add rax, 5\n sahf\n ret"
COMPUTED = "sub rsp, 0x28\n lea rax, [rip + plain]\n xor rax, rcx\n jmp rax"
CALLS_GLUE = "sub rsp, 0x28\n call glue\n add rsp, 0x28\n ret"
MOVED = "sub rsp, 0x28\n jmp computed"
WRAPPER = "sub rsp, 0x28\n call plain\n add rsp, 0x28\n jmp computed"  # a call at the end, in any program
PLAIN = "push rcx\n mov eax, ecx\n pop rcx\n ret"  # as compilers get 8 bytes of the stack
FUNCTIONS = {"plain": PLAIN, "switch": SWITCH, "glue": GLUE, "flags": FLAGS, "computed": COMPUTED, "calls_glue": CALLS_GLUE, "moved": MOVED, "wrapper": WRAPPER}
STUB = "stub: jmp calls_glue\n int3\n"


@pytest.fixture
def surveyed(program):
    code = "".join(function(name, text) for name, text in FUNCTIONS.items()) + STUB
    return program(code + "table: .long 0, 0, 0, 0\n", flags=("/dll", "/noentry", "/export:plain"))


def run_of(p, directory, **more):
    """An output directory of KEVLAR, in which the driver has a dispatch routine that is only a jump, and one of its functions ran."""
    directory.mkdir()
    base, rva = "0xfffff80100000000", lambda name: hex(p.symbols[name])
    (directory / "summary.json").write_text(json.dumps({"drivers": [{"name": "drv", "path": "program.dll", "base": base, "size": hex(len(p.image.data)), "sha256": sha256(p.path)}]}))
    (directory / "coverage-other.sys.json").write_text(json.dumps({"base": "0x1000", "functions": [{"rva": rva("moved"), "calls": 9}], "entry_points": []}))
    (directory / "coverage.json").write_text(json.dumps({"base": base, "functions": [{"rva": rva("computed"), "calls": 7}],
                                                         "entry_points": [{"rva": rva("stub"), "role": "create dispatch routine, read dispatch routine, image load callback"}]} | more))
    return directory


def listed(capsys, *arguments):
    """(the rows of the table, what comes after it)"""
    assert entry.main(["survey", *map(str, arguments)]) == cli.DONE
    table, _, more = capsys.readouterr().out.partition("\n\n")
    titles, *rows = ([cell.strip() for cell in re.split(r"  +", line)] for line in table.splitlines())
    assert titles == list(survey.TITLES)
    return rows, more


def test_what_a_protector_changed(surveyed):
    found = survey.kinds(surveyed.image, surveyed.image.functions())
    assert {name: found[surveyed.symbols[name]] for name in FUNCTIONS} == {
        "plain": "plain", "switch": "plain", "wrapper": "plain", "glue": "glue", "flags": "glue", "computed": "protected", "calls_glue": "protected", "moved": "protected"}


def test_what_is_in_a_section_that_was_added(program):
    """Is a function if code calls it that no protector changed, and else a piece of one."""
    p = program(function("plain", "sub rsp, 0x28\n call whole\n add rsp, 0x28\n ret") + function("f", "sub rsp, 0x28\n call piece\n jmp rax")
                + '.section .added, "xr"\n' + function("whole", "sub rsp, 0x28\n jmp rax") + function("piece", "sub rsp, 0x28\n jmp rax") + function("other", PLAIN) + ".text\n")
    names = ("plain", "f", "whole", "piece", "other")
    assert [survey.kinds(p.image, p.image.functions())[p.symbols[name]] for name in names] == ["plain", "protected", "protected", "piece", "plain"]
    assert survey.kinds(p.image, p.image.functions(), [p.symbols["piece"]])[p.symbols["piece"]] == "protected"


def test_what_to_read_first(surveyed, tmp_path, capsys):
    """What Windows calls before others, then what ran."""
    p, at = surveyed, lambda name: hex(surveyed.symbols[name])
    rows, more = listed(capsys, "--run", run_of(p, tmp_path / "run"), "--out", tmp_path / "out", p.path)
    assert [row[:2] for row in rows] == [[at("calls_glue"), "protected"], [at("computed"), "protected"], [at("moved"), "protected"], [at("plain"), "plain"]]
    assert "create, read dispatch routine, image load callback" in rows[0] and "7" in rows[1] and "export plain" in rows[3]
    assert "2 plain functions without a role" in more and "2 of glue" in more and f"deobf go {p.path} {at('calls_glue')}\n" in more
    assert not (tmp_path / "out").exists()  # it only looks
    recording(p, tmp_path / "run", ["plain"])  # without one, go only says that the run shows no jumps
    assert f"deobf go --run {tmp_path / 'run'} {p.path} {at('calls_glue')}\n" in listed(capsys, "--run", tmp_path / "run", p.path)[1]
    # What go has written comes last, and is not what it says to begin with.
    (tmp_path / "out").mkdir()
    record = {"state": "complete"}
    (tmp_path / "out" / folder.SUMMARY).write_text(json.dumps({"made": {"program": folder.program_of(p.image)}, "functions": {at("calls_glue"): record, at("computed"): {"state": "incomplete"}}}))
    rows, more = listed(capsys, "--all", "--out", tmp_path / "out", p.path)
    assert len(rows) == len(FUNCTIONS) and [row[-1] for row in rows[:3]] == ["incomplete", "-", "complete"] and "not listed" not in more and more.endswith(f"{at('computed')}\n")
    (tmp_path / "out" / folder.SUMMARY).write_text(json.dumps({"made": {"program": folder.program_of(p.image)}, "functions": {at(name): record for name in ("calls_glue", "computed", "moved")}}))
    assert "to read the first one" not in listed(capsys, "--out", tmp_path / "out", p.path)[1]


def test_a_run_without_coverage(surveyed, tmp_path, capsys):
    run = run_of(surveyed, tmp_path / "run", base="0x5000")
    assert entry.main(["survey", "--run", str(run), str(surveyed.path)]) == cli.DONE and "has no coverage of program.dll" in capsys.readouterr().err
    other = run_of(surveyed, tmp_path / "other", functions=[{"rva": hex(surveyed.symbols[name]), "size": size, "calls": 1} for name, size in (("computed", 0x5000), ("moved", 0x5001))])
    for path, why in (tmp_path / "nothing", "is no output directory of KEVLAR"), (tmp_path, "is no output directory of KEVLAR"), (other, "is it a run of another file?"):
        assert entry.main(["survey", "--run", str(path), str(surveyed.path)]) == cli.BAD_INPUT and why in capsys.readouterr().err
    (tmp_path / "broken").write_text("{")
    assert entry.main(["survey", str(tmp_path / "broken")]) == cli.BAD_INPUT and capsys.readouterr().err.count("\n") == 1
