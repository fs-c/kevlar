"""Runs the tests against the package next to them, or the one in $DEOBF_CODE, such as that of
a worktree of an older commit: a test for a mistake that was fixed has to fail there."""

import os
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path[:0] = [os.environ.get("DEOBF_CODE", str(HERE.parent)), str(HERE)]


@pytest.fixture
def program(tmp_path):
    from support import Program

    return lambda assembly, **options: Program(tmp_path, assembly, **options)
