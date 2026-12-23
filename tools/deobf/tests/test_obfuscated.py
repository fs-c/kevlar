"""The functions of programs.c, obfuscated with a few seeds: see obfuscate.py, which tries others."""

import pytest
from obfuscate import FUNCTIONS, check

SEEDS = range(6)


@pytest.mark.parametrize("seed, name", [(seed, name) for seed in SEEDS for name in FUNCTIONS])
def test_obfuscated(tmp_path, seed, name):
    mistakes, counts = check(seed, name, tmp_path)
    assert not mistakes
    assert counts["ran"]
    # Not a mistake, but these are all found as of b1b9f19: fewer is a loss.
    assert counts["exact"] == counts["computed"], counts
