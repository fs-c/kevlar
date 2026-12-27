"""How a command ends before its work is done: as its time ran out, or as the user asks for it by SIGINT (Ctrl-C) or SIGTERM.

within() ends what runs in it like a signal, once it took so long by the clock on the wall. once_more() is for what is to be done after either.

The first signal does what --stop-after does: what was found until then is written, as far as a command has something that is of use
without the rest, and the exit code is 128 and the number of the signal. The second one ends the process where it is. A file that
was to be written then stays as it was (jumps.write).

The signal only sets a number, which the work asks for between its steps, as do the forks of the process. An exception from the
handler would get lost where Unicorn or Triton called us, and would leave the forks waiting for ever. Python looks at signals only
once these have returned, which can take some seconds.
"""

import contextlib
import ctypes
import mmap
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time

SIGNALS = {signal.SIGINT: "Ctrl-C", signal.SIGTERM: "SIGTERM"}
AT_ONCE = 0.2  # seconds in which a second signal is taken for the first one: `timeout` sends one to its command, and one to all in its group
ASK_EVERY = 0.2  # seconds, while another program or a fork runs
DIES_WITH_PARENT = 1  # PR_SET_PDEATHSIG
ASKED = mmap.mmap(-1, 1)  # the number of the signal, in memory that forks share
OVER = -1  # in place of that, for a time of within()

# Of this process, and of forks that it starts from then on.
until, over = None, None  # when a time of within() is over, by time.monotonic(), and what why() says then
heeded = 0  # the signal that once_more() goes on after


class OutOfTime(BaseException):  # not for those that take any Exception for "not proved"
    """That there is no more time: a Clock has run out, or the user wants the command to end."""


def asked():
    """The number of the signal by which the user asked for the end, or OVER, or 0."""
    return ASKED[0] if ASKED[0] != heeded else OVER if until is not None and time.monotonic() >= until else 0


def left():
    """How many seconds there are until the time of within() is over, or None where it has no end."""
    return None if until is None else max(until - time.monotonic(), 0)


@contextlib.contextmanager
def within(seconds, says="the budget is used up"):
    """Ends what runs in it after so many seconds, or never for None, but not later than one that it runs in does. says: why() then does."""
    global until, over
    before = until, over
    if seconds is not None and (until is None or time.monotonic() + seconds < until):
        until, over = time.monotonic() + seconds, says
    try:
        yield
    finally:
        until, over = before


@contextlib.contextmanager
def once_more(seconds):
    """For what is to be done although the end was asked for, or the time is over, such as writing down what there is. Takes so many seconds at most;
    another signal ends it at once."""
    global until, over, heeded
    before = until, over, heeded
    until, over, heeded = time.monotonic() + seconds, "the time ran out", ASKED[0]
    try:
        yield
    finally:
        until, over, heeded = before


def heed():
    """Ends the work, between two steps of it, if the user wants that."""
    if asked():
        raise OutOfTime


def why():
    """Why there is no more time."""
    return f"{SIGNALS[number]} ended it" if (number := asked()) in SIGNALS else over if number else "the time ran out"


@contextlib.contextmanager
def heard():
    """Lets the signals end what runs in it."""
    process = os.getpid()

    def stop(number, _):
        if os.getpid() != process:  # Ctrl-C comes to the forks, too, which end when this process asks them to, or ends
            return
        ASKED[0] = number
        for each in SIGNALS:
            signal.signal(each, signal.SIG_IGN)
        os.write(2, b"stopping, with what there is: again to end at once\n")  # not by print(), which this may have interrupted
        time.sleep(AT_ONCE)
        for each in SIGNALS:
            signal.signal(each, signal.SIG_DFL)

    if threading.current_thread() is not threading.main_thread():  # as in some tests
        yield
        return
    before = {each: signal.signal(each, stop) for each in SIGNALS}
    try:
        yield
    finally:
        for each, handler in before.items():
            signal.signal(each, handler)
        ASKED[0] = 0


def with_parent():
    """In a fork: ends it when the process that started it ends, however that does. It would wait for more work for ever."""
    if sys.platform == "linux":
        ctypes.CDLL(None).prctl(DIES_WITH_PARENT, signal.SIGKILL)


def end(process):
    """Ends a program with those that it runs, as clang does."""
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)


def run(command, *, input=None, capture_output=False, check=False, partly=False, **options):
    """subprocess.run() of a program, with text as its input, that ends when the user asks for it. partly: to give what it wrote until then,
    where OutOfTime is raised else."""
    if not partly:
        heed()
    if capture_output:
        options.update(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    # The input is in a file, as communicate() forgets what it had not sent when its time was over. The program is in a group of its own, as
    # Ctrl-C comes to all in that of a terminal: what a program says of that would be taken for its answer.
    with tempfile.TemporaryFile("w+", encoding="utf-8") if input else contextlib.nullcontext(subprocess.DEVNULL) as given:
        if input:
            given.write(input)
            given.seek(0)
        with subprocess.Popen(command, stdin=given, process_group=0, **options) as process:
            try:
                while True:
                    try:
                        out, err = process.communicate(timeout=ASK_EVERY)
                        break
                    except subprocess.TimeoutExpired:
                        if asked():
                            end(process)
            except BaseException:
                end(process)
                raise
    if asked() and process.returncode and not partly:
        raise OutOfTime
    if check and process.returncode and not (partly and asked()):
        raise subprocess.CalledProcessError(process.returncode, command, out, err)
    return subprocess.CompletedProcess(command, process.returncode, out, err)
