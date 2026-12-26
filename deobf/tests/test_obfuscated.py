"""The functions of programs.c, obfuscated with a few seeds: see obfuscate.py, which tries others."""

import pytest
from obfuscate import FIRST, FUNCTIONS, TRANSFORMS, check

SIMPLE = [t for t in FIRST if t not in ("masks", "loops", "shared")]
# With all transforms: seeds that use each of them, and that resolve is quick with.
ALL = [(10, "checksum"), (11, "scan"), (12, "rewrite"), (13, "rewrite"), (13, "divide"), (14, "checksum"), (15, "weigh"), (16, "choose"),
       (100, "rewrite"), (101, "caller"), (102, "divide"), (103, "scan")]
# Seeds in which resolve once took a ret to an address that was pushed for the function's end.
WITHOUT_LOOPS = [(1, "choose"), (3, "divide"), (6, "choose"), (7, "choose")]
# The same with the later transforms, too.
LATER = [(200, "divide"), (210, "caller"), (211, "caller"), (215, "choose"), (216, "caller"), (200, "weigh"), (201, "weigh"), (202, "scan"), (202, "weigh"), (202, "checksum"), (203, "checksum")]
CASES = [(seed, name, SIMPLE) for seed in range(6) for name in FUNCTIONS]
CASES += [(seed, name, FIRST) for seed, name in ALL]
CASES += [(seed, name, [t for t in FIRST if t != "loops"]) for seed, name in WITHOUT_LOOPS]
CASES += [(seed, name, TRANSFORMS) for seed, name in LATER]


@pytest.mark.parametrize("seed, name, transforms", [pytest.param(*case, id=f"{case[1]}-{case[0]}-{len(case[2])}") for case in CASES])
def test_obfuscated(tmp_path, seed, name, transforms):
    mistakes, counts = check(seed, name, tmp_path, transforms)
    assert not mistakes
    assert counts["ran"]
    # Not a mistake, but these are all found: fewer is a loss.
    assert counts["exact"] == counts["computed"], counts
