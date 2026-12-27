"""What a command does while it does something slow, on a terminal: a line on stderr now and then."""

import contextlib
import os
import signal
import sys
import time

EVERY = 10  # seconds
DOING = []  # [(what is done, as text or a function that gives it, since when)], the outermost first


@contextlib.contextmanager
def doing(what):
    """Says what runs in it."""
    DOING.append((what, time.time()))
    try:
        yield
    finally:
        DOING.pop()


def begin():
    """Prints a line every few seconds from now on. By a signal, as threads and forks do not go together; forks of this process print nothing."""
    if sys.stderr.isatty():
        signal.signal(signal.SIGALRM, tell)
        signal.setitimer(signal.ITIMER_REAL, EVERY, EVERY)


def tell(*_):
    now = time.time()
    if parts := [f"{what if isinstance(what, str) else what()} ({now - since:.0f} s)" for what, since in list(DOING)]:
        os.write(sys.stderr.fileno(), f"{', '.join(parts)}\n".encode())  # not by print(), which this may have interrupted
