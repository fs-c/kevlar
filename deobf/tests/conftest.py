"""Runs the tests against the package next to them, or the one in $DEOBF_CODE, such as that of
a worktree of an older commit: a test for a mistake that was fixed has to fail there.

Tests marked as thorough run with --thorough, or where a test is named (FILE::TEST): they take long, and reach next
to nothing that the others do not. See test_obfuscated.py for how they were chosen."""

import importlib.util
import os
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path[:0] = [os.environ.get("DEOBF_CODE", str(HERE.parent)), str(HERE)]


def pytest_addoption(parser):
    parser.addoption("--thorough", action="store_true", help="run the tests that take long, too")


def pytest_configure(config):
    config.addinivalue_line("markers", "thorough: takes long, and reaches next to nothing that the others do not")


def pytest_collection_modifyitems(config, items):
    if config.getoption("--thorough") or any("::" in argument for argument in config.args):
        return
    config.hook.pytest_deselected(items=[item for item in items if item.get_closest_marker("thorough")])
    items[:] = [item for item in items if not item.get_closest_marker("thorough")]


@pytest.fixture(autouse=True)
def cache(tmp_path, monkeypatch):
    """Each test has a cache of its own: what one keeps is not what another one, or a run of other code, finds."""
    place = tmp_path / "cache"
    monkeypatch.setenv("DEOBF_CACHE", str(place))
    # For a deobf that does not look there:
    for module, name, value in ("remembered", "KEPT_IN", place), ("kept", "KEPT_IN", place), ("searched", "CACHE", place / "searched"):
        if importlib.util.find_spec(f"deobf.{module}") and (was := getattr(importlib.import_module(f"deobf.{module}"), name, None)):
            monkeypatch.setattr(f"deobf.{module}.{name}", value)
            if module == "remembered":
                init = sys.modules["deobf.remembered"].Remembered.__init__
                monkeypatch.setattr(init, "__defaults__", tuple(value if default == was else default for default in init.__defaults__))


@pytest.fixture
def program(tmp_path):
    from support import Program

    return lambda assembly, **options: Program(tmp_path, assembly, **options)
