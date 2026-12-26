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


def differing(program, lines, trials=8):
    """{instruction: what differs} of those that lift takes, and how many were checked."""
    p = program(function("f", "\n".join(f"i{k}: {line}\n je j{k}\nj{k}:" for k, line in enumerate(lines)) + "\n ret"))
    p.resolve("f")
    _, text = p.check_units("f", trials)
    at = {p.symbols[f"i{k}"]: line for k, line in enumerate(lines)}
    found = {at[int(m[1], 16)]: m[2] for m in re.finditer(r"^t_([0-9a-f]+) \(.*?\): (.*)$", text, re.M)
             if int(m[1], 16) in at and "[reads undefined" not in m[2]}
    return found, int(re.search(r"(\d+) checked in", text)[1])


@pytest.mark.parametrize("start", range(0, len(FORMS), SIZE))
def test_forms(program, request, start):
    # Of 67 forms that were wrong before c720c75, 4 trials find 65.
    found, checked = differing(program, FORMS[start : start + SIZE], 8 if request.config.getoption("--thorough") else 4)
    assert not found
    assert checked
