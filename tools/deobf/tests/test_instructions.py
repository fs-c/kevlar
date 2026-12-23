"""Each instruction form of forms.txt, lifted, against Unicorn: check-lift on one block for each.

forms.txt has one instruction for each combination of mnemonic and operand kinds (and of the
immediates of SSE instructions) in a third of the protected functions of the samples, and some
more that they do not have. An instruction that lift refuses is fine, one that it gets wrong is not.
"""

import re
from pathlib import Path

import pytest
from support import function

FORMS = (Path(__file__).parent / "forms.txt").read_text(encoding="utf-8").splitlines()
SIZE = 24
# Wrong as of b1b9f19, each checked against a processor or the SDM: (pattern, example, why).
KNOWN = [
    (r"mov r\w+, [cd]r\d", "mov rax, cr4", "control and debug registers read as 0, a constant"),
    (r"mov \w+, [fg]s$", "mov ax, gs", "the selector is taken from the segment's base"),
]


def differing(program, lines):
    """{instruction: what differs} of those that lift takes, and how many were checked."""
    p = program(function("f", "\n".join(f"i{k}: {line}\n je j{k}\nj{k}:" for k, line in enumerate(lines)) + "\n ret"))
    p.resolve("f")
    _, text = p.check_units("f")
    at = {p.symbols[f"i{k}"]: line for k, line in enumerate(lines)}
    found = {at[int(m[1], 16)]: m[2] for m in re.finditer(r"^t_([0-9a-f]+) \(.*?\): (.*)$", text, re.M)
             if int(m[1], 16) in at and "[reads undefined" not in m[2]}
    return found, int(re.search(r"(\d+) checked in", text)[1])


@pytest.mark.parametrize("start", range(0, len(FORMS), SIZE))
def test_forms(program, start):
    lines = [f for f in FORMS[start : start + SIZE] if not any(re.match(pattern, f) for pattern, _, _ in KNOWN)]
    if lines:
        found, checked = differing(program, lines)
        assert not found
        assert checked


@pytest.mark.parametrize("line", [pytest.param(line, marks=pytest.mark.xfail(strict=True, reason=why)) for _, line, why in KNOWN])
def test_known(program, line):
    found, checked = differing(program, [line])
    assert not found
