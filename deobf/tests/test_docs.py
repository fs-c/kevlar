"""The commands of README.md, on a small function. kevlar/tests/docs.py compares the options and lists of the documents."""

import json
import re
import shlex
import shutil
from pathlib import Path

import pytest
from support import function
from test_points import HASHED, MASK, hashed

from deobf import __main__ as entry
from deobf.base import cli
from deobf.program.jumps import sha256
from deobf.reading import searched

README = Path(__file__).resolve().parent.parent / "README.md"
GUIDE = README.parent.parent / "docs/getting-started.md"
CODE = 0x40000000  # points tries numbers of 24 bits, and likely this one
MIXED = f"{HASHED}\n mov r10, rax\n rol r10, 32\n imul rax, r10"  # which no algebra takes back


def mixed(x):
    x = hashed(x)
    return x * (x << 32 | x >> 32) & MASK


@pytest.fixture
def driver(program, tmp_path, monkeypatch):
    """The RVA of a function of a driver.sys in the current directory, instead of 0x1400."""
    p = program(function("f", f"mov rax, rcx\n {MIXED}\n mov r11, {mixed(CODE)}\n cmp rax, r11\n je 2f\n lea rax, [rcx + 3]\n ret\n2:\n mov eax, 7\n ret"))
    shutil.copy(p.path, tmp_path / "driver.sys")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(searched, "BITS", 31)  # more than the tests have, or it does not find that either
    return hex(p.symbols["f"])


def commands_below(heading, rva, document=README):
    """Runs the first commands below a heading. {command: exit code}"""
    lines = re.search(rf"\n##+ {heading}\n.*?\n```sh\n(.*?)```", document.read_text(encoding="utf-8"), re.DOTALL)[1].replace("/path/to/", "")
    commands = [shlex.split(line)[1:] for line in lines.splitlines()]
    return {command: entry.main([command, *(rva if argument == "0x1400" else argument for argument in arguments)]) for command, *arguments in commands}


def test_from_a_program_to_a_text(driver, capsys):
    assert commands_below("From a program to a text", driver) == {"survey": cli.DONE, "go": cli.DONE, "status": cli.DONE}
    assert "return rcx == 0x40000000 ? 7 : rcx + 3;" in Path(f"deobf-out/driver.sys/{driver}.c").read_text(encoding="utf-8")
    assert re.search(rf"^{driver} +complete ", capsys.readouterr().out, re.MULTILINE)


def test_the_guide_for_a_driver(driver, capsys):
    """With a run of the driver, in which the function is a dispatch routine."""
    run, base = Path("kevlar-out/driver.sys"), "0xfffff80100000000"
    run.mkdir(parents=True)
    (run / "summary.json").write_text(json.dumps({"drivers": [{"path": "driver.sys", "base": base, "size": "0x5000", "sha256": sha256("driver.sys")}]}))
    (run / "coverage.json").write_text(json.dumps({"base": base, "functions": [], "entry_points": [{"rva": driver, "role": "read dispatch routine"}]}))
    assert commands_below("5. Read an obfuscated function", driver, GUIDE) == {"survey": cli.DONE, "go": cli.DONE}
    said = capsys.readouterr().out
    assert re.search(rf"^{driver} .* read dispatch routine ", said, re.MULTILINE) and re.search(rf"^  text +deobf-out/driver.sys/{driver}.c$", said, re.MULTILINE)


def test_the_steps(driver):
    assert commands_below("The steps", driver) == {"resolve": cli.DONE, "points": cli.DONE, "likely": cli.DONE, "read": cli.DONE}
    assert "return rcx == 0x40000000 ? 7 : rcx + 3;" in Path("1400.c").read_text(encoding="utf-8")
