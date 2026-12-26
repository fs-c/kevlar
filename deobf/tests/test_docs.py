"""The commands of README.md, on a small function. kevlar/tests/docs.py compares the options and lists of the documents."""

import re
import shlex
import shutil
from pathlib import Path

from support import function
from test_points import HASHED, MASK, hashed

from deobf import __main__ as entry
from deobf import cli, searched

README = Path(__file__).resolve().parent.parent / "README.md"
CODE = 0x40000000  # points tries numbers of 24 bits, and likely this one
MIXED = f"{HASHED}\n mov r10, rax\n rol r10, 32\n imul rax, r10"  # which no algebra takes back


def mixed(x):
    x = hashed(x)
    return x * (x << 32 | x >> 32) & MASK


def test_from_a_program_to_a_text(program, tmp_path, monkeypatch):
    p = program(function("f", f"mov rax, rcx\n {MIXED}\n mov r11, {mixed(CODE)}\n cmp rax, r11\n je 2f\n lea rax, [rcx + 3]\n ret\n2:\n mov eax, 7\n ret"))
    shutil.copy(p.path, tmp_path / "driver.sys")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(searched, "BITS", 31)  # more than the tests have, or it does not find that either
    steps = re.search(r"\n## From a program to a text\n.*?\n```sh\n(.*?)```", README.read_text(encoding="utf-8"), re.DOTALL)[1]
    ended = {}
    for line in steps.splitlines():
        command, *arguments = shlex.split(line)[1:]
        ended[command] = entry.main([command, *(hex(p.symbols["f"]) if argument == "0x1400" else argument for argument in arguments)])
    assert ended == {"resolve": cli.DONE, "points": cli.DONE, "likely": cli.DIFFERS, "read": cli.DONE}
    assert "return rcx == 0x40000000 ? 7 : rcx + 3;" in Path("1400.c").read_text(encoding="utf-8")
