"""What commands say on a terminal while something takes long."""

import signal
import sys
import time

import pytest

from deobf.base import progress


@pytest.mark.parametrize("terminal", [True, False])
def test_a_terminal_sees_what_takes_long(terminal, monkeypatch, capfd):
    monkeypatch.setattr(progress, "EVERY", 0.05)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: terminal, raising=False)
    blocks, before = [1, 2], signal.getsignal(signal.SIGALRM)
    try:
        progress.begin()
        with progress.doing(lambda: f"{len(blocks)} blocks"), progress.doing("looking at the callee 0x10"):
            time.sleep(0.12)
        time.sleep(0.1)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, before)
    said = capfd.readouterr().err.splitlines()
    assert set(said) == ({"2 blocks (0 s), looking at the callee 0x10 (0 s)"} if terminal else set()) and len(said) <= 3
