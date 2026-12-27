"""That shrink.py leaves what shows a mistake, and only that."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from support import function

SHRINK = Path(__file__).with_name("shrink.py")
BODY = """push rbx
 sub rsp, 0x20
 mov rbx, rcx
 cmp edx, 7
 jne 2f
 lea rax, [rip + 1f]
 xor rax, 0x33
 xor rax, 0x33
 jmp rax
1:
 mov eax, ebx
 {}
 imul r9, r9
 mov [rbx], eax
 jmp 3f
2:
 call g
 add rax, 5
3:
 mov rcx, [rip + table]
 mov [rbx + 8], rcx
 add rsp, 0x20
 pop rbx
 ret"""
MORE = function("g", "mov rax, rdx\n ret") + ".data\ntable: .quad 77\n"


@pytest.fixture
def shrink(program, tmp_path):
    def run(body, *options, code=None):
        p = program(function("f", body) + MORE)
        p.resolve("f")
        done = subprocess.run([sys.executable, SHRINK, p.path, tmp_path / "f.json", hex(p.symbols["f"]), "-o", tmp_path / "out", *options], capture_output=True, text=True, timeout=100,
                              env={**os.environ, **({"DEOBF_CODE": str(code)} if code else {})})
        return done.returncode, done.stdout.split("\n\n")[0].strip().splitlines(), done.stderr

    return run


@pytest.mark.parametrize("wanted, says, left", [("rol eax, 9", r"rotl", ["rol eax, 9"]), ("add eax, [rip + table]", r"= .*g_\w+", ["g_"])], ids=["one way", "with data"])
def test_what_is_in_the_text(shrink, tmp_path, wanted, says, left):
    code, body, said = shrink(BODY.format(wanted), "--says", says, "--jobs", "2")
    assert code == 0, said
    assert len(body) <= 4 and body[-1].strip() == "ret" and all(any(part in line for line in body) for part in left), body
    case = (tmp_path / "out" / "case.s").read_text()
    assert all(line in case for line in body)
    assert json.loads((tmp_path / "out" / "jumps.json").read_text())["entries"] and (tmp_path / "out" / "text.c").exists() and (tmp_path / "out" / "program.dll").exists()


def test_what_check_read_finds(shrink, tmp_path):
    """In a copy of deobf that shows each rotation by 9 as one by 8."""
    copy, root = tmp_path / "code", SHRINK.parent.parent
    (copy / "deobf").mkdir(parents=True)
    for name in (".build", "native", "include"):
        (copy / name).symlink_to(root / name)
    subprocess.run(["cp", "-r", root / "deobf", copy], check=True)
    checking = copy / "deobf" / "checking" / "compiled.py"
    checking.write_text(checking.read_text().replace('    head, _, body = text.partition("\\n{\\n")\n', '    head, _, body = text.replace(", 9)", ", 8)").partition("\\n{\\n")\n'))
    code, body, said = shrink(BODY.format("rol eax, 9"), "--runs", "10", "--jobs", "2", code=copy)
    assert code == 0 and "rol eax, 9" in "".join(body) and len(body) <= 4, (body, said)


def test_a_function_without_a_mistake(shrink, tmp_path):
    code, _, said = shrink(BODY.format("rol eax, 9"), "--runs", "10", "--jobs", "2")
    assert code == 2 and "nothing shows a mistake there" in said and not (tmp_path / "out").exists()


@pytest.mark.thorough
def test_two_ways_that_meet_again(shrink):
    """As the text has to have something of both."""
    code, body, said = shrink(BODY.format("rol eax, 9"), "--says", r"(?s)\{(?=.*rotl).*\+ 5;", "--jobs", "2")
    assert code == 0, said
    text = "\n".join(body)
    assert all(part in text for part in ("rol eax, 9", "add rax, 5", "jne .L", "jmp .L")) and "mov rcx" not in text and text.count("ret") == 1, text
