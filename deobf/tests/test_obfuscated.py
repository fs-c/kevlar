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
# Quicker ones than those above that reach the same.
CASES += [(302, "choose", SIMPLE), (307, "checksum", SIMPLE), (302, "scan", FIRST), (301, "scan", TRANSFORMS)]

# What runs without --thorough: WITHOUT_LOOPS, and the fewest seconds of the others that reach what no other test does, by the lines
# and branches of deobf that coverage.py says (all but three branches, which took a minute). A seed that finds a mistake belongs here,
# too, unless a small function in another file finds it as well, which is better.
QUICK = {"rewrite-0-6", "rewrite-1-6", "choose-5-6", "choose-302-6", "checksum-307-6", "choose-1-8", "divide-3-8", "choose-6-8", "choose-7-8",
         "scan-302-9", "divide-102-9", "weigh-201-20", "scan-202-20", "checksum-202-20", "caller-216-20", "scan-301-20"}


def case(seed, name, transforms):
    label = f"{name}-{seed}-{len(transforms)}"
    return pytest.param(seed, name, transforms, id=label, marks=[] if label in QUICK else [pytest.mark.thorough])


@pytest.mark.parametrize("seed, name, transforms", [case(*c) for c in CASES])
def test_obfuscated(tmp_path, seed, name, transforms):
    mistakes, counts = check(seed, name, tmp_path, transforms)
    assert not mistakes
    assert counts["ran"] and counts["traced"] and counts["read"], counts
    # Not a mistake, but these are all found: fewer is a loss.
    assert counts["exact"] == counts["computed"], counts
