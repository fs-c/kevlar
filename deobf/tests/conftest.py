"""Runs the tests against the package next to them, or the one in $DEOBF_CODE, such as that of
a worktree of an older commit: a test for a mistake that was fixed has to fail there.

Tests marked as thorough run with --thorough, or where a test is named (FILE::TEST): they take long, and reach next
to nothing that the others do not. See test_obfuscated.py for how they were chosen."""

import os
import signal
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path[:0] = [os.environ.get("DEOBF_CODE", str(HERE.parent)), str(HERE)]


def pytest_addoption(parser):
    parser.addoption("--thorough", action="store_true", help="run the tests that take long, too")


def pytest_configure(config):
    config.addinivalue_line("markers", "thorough: takes long, and reaches next to nothing that the others do not")
    signal.signal(signal.SIGINT, signal.default_int_handler)  # what a script starts with & ignores it, and so would all that the tests start


def pytest_sessionstart():
    """Says once what each file would else fail with. An older deobf, in $DEOBF_CODE, builds what it needs itself."""
    from deobf.base import cli, plugin

    if hasattr(plugin, "BUILT_FROM"):
        try:
            plugin.library("termination.c")
        except cli.Unusable as error:
            pytest.exit(str(error), cli.BAD_INPUT)


def pytest_collection_modifyitems(config, items):
    if config.getoption("--thorough") or any("::" in argument for argument in config.args):
        return
    config.hook.pytest_deselected(items=[item for item in items if item.get_closest_marker("thorough")])
    items[:] = [item for item in items if not item.get_closest_marker("thorough")]


@pytest.fixture(autouse=True)
def cache(tmp_path):
    """Each test has a cache of its own: what one keeps is not what another one, or the user, finds. Not by the monkeypatch
    that the test has, whose undo() would lead it to that of the user. What is read in less than a second is not kept, as
    many tests read a function again with other code in place of a step, which no key can tell."""
    with pytest.MonkeyPatch.context() as patched:
        patched.setenv("DEOBF_CACHE", str(tmp_path / "cache"))
        patched.setattr("deobf.base.store.WORTH_SMALL", 1000, raising=False)  # an older deobf has none
        yield


@pytest.fixture
def program(tmp_path):
    from support import Program

    return lambda assembly, **options: Program(tmp_path, assembly, **options)
