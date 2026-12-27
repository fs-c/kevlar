"""What Ctrl-C and SIGTERM do: the first one ends a command with what there is, the second one at once."""

import itertools
import json
import multiprocessing
import os
import signal
import subprocess
import sys
import textwrap
import threading
import time
import types

import pytest
from support import function
from test_commands import CHOICE, TWO_WAY
from test_feedback import COUNTED
from test_likely import BOTH, presume
from test_points import HASHED

from deobf import __main__ as entry
from deobf.base import cli, plugin, stopping, workers
from deobf.checking import check_frame, check_read, frame_claims
from deobf.lifting import lift
from deobf.program.jumps import JumpsFile
from deobf.reading import feedback, read
from deobf.resolving import points, resolver
from deobf.running import check_lift, trace
from deobf.steps import likely


@pytest.fixture(autouse=True)
def quickly(monkeypatch):
    monkeypatch.setattr(stopping, "AT_ONCE", 0)


def signalled(module, name, monkeypatch, number=signal.SIGINT, calls=1):
    """Has the process that the test runs in get one signal where a function is called, also in a fork, as often as calls says."""
    here, real, called = os.getpid(), getattr(module, name), itertools.count(1)
    sent = multiprocessing.get_context("fork").Value("i", 0)  # one for all forks: a second signal ends deobf at once

    def wrapped(*arguments, **options):
        if next(called) >= calls and not stopping.asked():
            with sent.get_lock():
                if not sent.value:
                    sent.value = 1
                    os.kill(here, number)
            until = time.time() + 5
            while not stopping.asked() and time.time() < until:
                time.sleep(0.01)
        return real(*arguments, **options)

    monkeypatch.setattr(module, name, wrapped)


def ran_out():
    """Why the end is asked for, or None."""
    try:
        stopping.heed()
    except stopping.OutOfTime:
        return stopping.why()


def test_a_budget_ends_what_runs_in_it_by_the_clock_on_the_wall():
    """Also what looks at no Clock, and other programs, and one that is inside of another one ends no later than that."""
    assert stopping.left() is None and not ran_out()
    with stopping.within(3600):
        assert 3500 < stopping.left() <= 3600 and not ran_out() and not resolver.Clock(3600).ran_out()
        began = time.monotonic()
        with stopping.within(0.3):
            with pytest.raises(stopping.OutOfTime):
                stopping.run(["sleep", "60"])
            assert 0.3 <= time.monotonic() - began < 50 and stopping.left() == 0 and ran_out() == "the budget is used up" and resolver.Clock(3600).ran_out()
            with stopping.within(3600), stopping.within(None):
                assert ran_out() == "the budget is used up"
            results = list(workers.each(lambda item: item, [1, 2], 2, "items"))  # its forks go by it, too
            assert results == [stopping.OutOfTime] * 2 and workers.missing(results, "items") == "the budget is used up: 2 of 2 items were not looked at"
        assert not ran_out() and 3500 < stopping.left() < 3600
    with stopping.within(None):
        assert stopping.left() is None and not ran_out()


def test_what_is_to_be_done_after_the_end_has_a_time_of_its_own(monkeypatch):
    """And another signal ends that, too."""
    with stopping.heard():
        with stopping.within(0):
            assert ran_out() == "the budget is used up"
            with stopping.once_more(3600):
                assert not ran_out() and stopping.left() > 3500
                os.kill(os.getpid(), signal.SIGINT)
                assert ran_out() == "Ctrl-C ended it"
            assert ran_out() == "Ctrl-C ended it"
        with stopping.once_more(3600):
            assert not ran_out() and list(workers.each(lambda item: item, [1, 2], 2, "items")) == [1, 2]
            with stopping.within(0):
                assert ran_out() == "the budget is used up"
        with stopping.once_more(0):
            assert ran_out() == "the time ran out"
        assert stopping.asked() == signal.SIGINT  # which the exit code says
    assert not stopping.asked()


FRAME = "sub rsp, 0x28\n mov [rsp + 0x20], rcx\n mov rax, [rsp + 0x20]\n add rsp, 0x28\n ret"
NONE = "there is nothing yet that is of use, and nothing was written"


@pytest.mark.parametrize("command, module, name, says", [
    ("trace", trace, "start", "of 2 functions were not looked at"), ("trace --jobs 2", trace, "start", "SIGTERM ended it"),
    ("likely", likely, "choices", "Ctrl-C ended it"), ("check-lift --jobs 2", check_lift, "random_state", "units were not looked at"),
    ("check-read", trace, "start", "incomplete: Ctrl-C ended it"), ("check-frame", check_frame, "pointer_state", "there were to be 32 trials"),
    ("read", plugin, "opt", NONE), ("read --assumed", plugin, "opt", NONE), ("lift", lift.Function, "block", NONE), ("lift --opt", plugin, "opt", NONE), ("lift --trusted", lift.Function, "lift_trusted", NONE),
    ("frame-claims", frame_claims, "pointer_state", NONE), ("origins", plugin, "optimize", NONE),
])
def test_the_first_signal_ends_a_command_with_what_there_is(program, monkeypatch, capfd, command, module, name, says):
    """Most ended with a traceback, and trace without a file."""
    p = program(TWO_WAY + function("g", CHOICE) + function("frame", FRAME))
    out, more, (command, *options) = p.directory / "out", [], command.split()
    out.write_text("before", encoding="utf-8")
    if command == "likely":
        p = program(function("f", BOTH))
        jumps = presume(p, "f", ["rcx"], 0x99999999999, None)
    else:
        entry.main(["resolve", "-o", str(jumps := p.directory / "jumps.json"), str(p.path), *(hex(p.symbols[at]) for at in ("f", "g", "frame"))])
    capfd.readouterr()
    given = [str(p.path), str(jumps)]
    if command != "likely":
        given += [hex(p.symbols["frame" if "frame" in command else "f"])] + [hex(p.symbols["g"])] * (command == "trace")
    if options[-1:] in (["--assumed"], ["--trusted"]):
        more = [str(out)]
    elif command in ("trace", "likely", "read", "lift", "frame-claims"):
        more = ["-o", str(out)]
    signalled(module, name, monkeypatch, signal.SIGTERM if "--jobs" in options else signal.SIGINT)
    assert entry.main([command, *options, *more, *given]) == (143 if "--jobs" in options else 130)
    said = capfd.readouterr().err
    assert ("SIGTERM" if "--jobs" in options else "Ctrl-C") + " ended it" in said and says in said and "Traceback" not in said, said
    if says == NONE:
        assert out.read_text(encoding="utf-8") == "before"
    elif more:
        found = json.loads(out.read_text(encoding="utf-8"))
        assert says in (found["stopped"] if command == "trace" else found["made"]["stopped"]["likely"])


LATER = """sub rsp, 0x28
 lea rax, [rip + back]
 push rax
 mov rax, [rip + there]
 jmp rax
back: add rax, 3
 add rsp, 0x28
 ret"""


@pytest.mark.parametrize("command, module, name, calls", [
    ("resolve", resolver.Resolver, "refine", 1), ("resolve --calls", resolver.Resolver, "resolve", 2), ("resolve --calls --jobs 2", resolver.Resolver, "resolve", 2), ("resolve --exact --jobs 2", resolver.Resolver, "exact_sides", 1),
    ("points --bits 16", points, "examine", 2), ("points --bits 16 --jobs 2", points, "examine", 2), ("points --bits 16", plugin, "run", 1),
    ("feedback --read", feedback, "look_reading", 2), ("feedback", plugin, "opt", 1), ("feedback --try 5", feedback, "tried", 1), ("feedback --read --rounds 1", resolver.Resolver, "go_on", 1),
], ids=str)
def test_what_was_found_until_a_signal_is_written(program, monkeypatch, capfd, command, module, name, calls):
    """Of these only resolve did that, with one entry."""
    never = f"mov eax, ecx\n {HASHED}\n mov r11, 0x123456789ABCDEF\n cmp rax, r11\n je 4f\n call g\n lea rdx, [rip + 4f]\n jmp rdx\n4: call g\n mov rax, rbx"  # which points presumes
    monkeypatch.setattr(resolver, "PATIENT_TIMEOUT", 50)
    monkeypatch.setattr(points, "SEARCHED", {})  # what other tests have searched
    p = program(COUNTED.format("nop") if "--try" in command else function("f", LATER) + ".data\nthere: .quad 0\n" if command.startswith("feedback")
                else TWO_WAY.replace("mov rax, rbx", never) + function("g", CHOICE))
    out, jumps, f = p.directory / "out", p.directory / "jumps.json", hex(p.symbols["f"])
    entry.main(["resolve", "-o", str(jumps), str(p.path), f])
    before = len(JumpsFile.load(jumps).blocks)
    out.write_text("before", encoding="utf-8")
    capfd.readouterr()
    signalled(module, name, monkeypatch, calls=calls)
    command, *options = command.split()
    assert entry.main([command, *options, "-o", str(out), str(p.path), *([] if command == "resolve" else [str(jumps)]), *([] if command == "points" else [f])]) == 130
    said, file = capfd.readouterr(), JumpsFile.load(out)
    assert "Ctrl-C ended it" in file.stopped["resolve" if module is resolver.Resolver else command] and "Traceback" not in said.err, (file.stopped, said)
    assert "incomplete: Ctrl-C ended it" in said.err and file.lacks()
    assert len(file.blocks) >= (1 if command == "resolve" else before) and (name != "look_reading" or p.symbols["back"] in file.blocks)


def test_a_check_that_was_ended_after_it_found_a_difference(monkeypatch, capfd):
    """Its last line says why it ended, and its code the same as for the others: what it printed says what differs."""
    def main(arguments):
        os.kill(os.getpid(), signal.SIGINT)
        return cli.finished(stopping.why(), differs=True)

    monkeypatch.setattr(trace, "main", main)
    assert entry.main(["trace"]) == 130 and "incomplete: Ctrl-C ended it" in capfd.readouterr().err
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler  # as it was


def script(text, *arguments):
    """A process of its own group, as a terminal starts one, that runs a program."""
    text = f"import sys\nsys.path.insert(0, {str(cli.ROOT)!r})\nimport os, time, signal\nfrom deobf.base import stopping, workers, plugin\n" + textwrap.dedent(text)
    return subprocess.Popen([sys.executable, "-c", text, *arguments], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)


def gone(pid, seconds=5):
    until = time.time() + seconds
    while time.time() < until:
        try:
            with open(f"/proc/{pid}/stat", encoding="ascii") as file:
                if file.read().rsplit(")", 1)[1].split()[0] == "Z":
                    return True
        except OSError:
            return True
        time.sleep(0.02)
    return False


FORKS = """
def work(number):
    print(os.getpid(), flush=True)
    while True:
        time.sleep(0.01)
        if number:
            stopping.heed()

with stopping.heard():
    print(sum(one is stopping.OutOfTime for one in workers.each(work, [int(sys.argv[1])] * 8, 2, "numbers")), "were not done", stopping.why(), flush=True)
"""


def test_what_is_under_way_and_what_waits_end_with_the_first_signal():
    ran = script(FORKS, "1")
    pids = [int(ran.stdout.readline()) for _ in range(2)]
    os.killpg(ran.pid, signal.SIGINT)  # to the forks, too, as a terminal does
    out, err = ran.communicate(timeout=20)
    assert out == "8 were not done Ctrl-C ended it\n" and "Traceback" not in err and err.count("stopping") == 1 and all(map(gone, pids)), (out, err)


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGKILL], ids=["second", "killed"])
def test_no_fork_is_left_when_the_process_ends_at_once(number):
    """A signal to the process only, as by kill, left the forks waiting for work for ever."""
    ran = script(FORKS, "0")  # whose work never ends
    pids = [int(ran.stdout.readline()) for _ in range(2)]
    if number == signal.SIGINT:
        os.kill(ran.pid, signal.SIGTERM)
        assert "again to end at once" in ran.stderr.readline()
        time.sleep(0.4)
        assert ran.poll() is None and not gone(pids[0], 0.1)
    os.kill(ran.pid, number)
    assert ran.wait(timeout=20) == -number and all(map(gone, pids))


def until_asked(_):
    until = time.monotonic() + 10
    while not stopping.asked() and time.monotonic() < until:
        time.sleep(0.01)


@pytest.mark.parametrize("ends", [lambda pool: pool.done(), lambda pool: None], ids=["result", "end"])
def test_a_signal_is_heard_while_the_process_waits_for_forks(ends):
    """One that came right before it began to wait was not, until a fork was done. One that another thread gets does not end the waiting either."""
    began = time.monotonic()
    with stopping.heard():
        threading.Timer(0.5, lambda: signal.pthread_kill(threading.get_ident(), signal.SIGINT)).start()
        with workers.pool(1, until_asked, ()) as pool:
            pool.start(0, None)
            ends(pool)
        assert stopping.asked() == signal.SIGINT and time.monotonic() - began < 8


def test_two_signals_at_a_time_are_one():
    """`timeout` sends one to its command and one to the group that this is in, which would end it at once."""
    ran = script("""
        with stopping.heard():
            print("begun", flush=True)
            while not stopping.asked():
                time.sleep(0.01)
            time.sleep(0.1)
            print("ended", flush=True)
        """)
    assert ran.stdout.readline() == "begun\n"
    os.kill(ran.pid, signal.SIGTERM)
    time.sleep(0.02)
    os.kill(ran.pid, signal.SIGTERM)
    assert ran.communicate(timeout=20)[0] == "ended\n" and ran.returncode == 0


def test_a_program_that_a_command_waits_for_ends_with_it(tmp_path, monkeypatch, capfd):
    """opt can take minutes, and is not in the group of the terminal: what it says when Ctrl-C ends it is no answer."""
    ran = script("""
        with stopping.heard():
            try:
                stopping.run(["sh", "-c", "echo $$ >&2; exec sleep 60"], input="x" * 300000, capture_output=False)
            except stopping.OutOfTime:
                print("ended", flush=True)
            print(stopping.run(["sh", "-c", "echo some; exec sleep 60"], capture_output=True, text=True, partly=True).stdout, flush=True)
        """)
    pid = int(ran.stderr.readline())
    os.killpg(ran.pid, signal.SIGINT)
    assert ran.communicate(timeout=20)[0] in ("ended\nsome\n\n", "ended\n\n") and gone(pid)


def test_what_a_program_runs_ends_with_it(tmp_path, monkeypatch):
    """clang runs itself again for each file, and that went on for as long as it took."""
    pid = tmp_path / "pid"
    monkeypatch.setattr(stopping, "time", types.SimpleNamespace(monotonic=lambda: int(pid.exists() and pid.read_text().endswith("\n"))))  # its time is over once the other one runs
    with stopping.within(1), pytest.raises(stopping.OutOfTime):
        stopping.run(["sh", "-c", 'sleep 60 & echo $! > "$0"; wait', str(pid)])
    assert gone(int(pid.read_text()))


def test_a_program_gets_all_of_its_input():
    """What it had not read when it was asked for the first time whether the user wants the end was lost."""
    text = "ä" * 300000
    done = stopping.run(["sh", "-c", "sleep 0.5; cat; echo said >&2; exit 3"], input=text, capture_output=True, text=True)
    assert (done.stdout == text, done.stderr, done.returncode) == (True, "said\n", 3)
    with pytest.raises(subprocess.CalledProcessError):
        stopping.run(["false"], check=True)
    assert stopping.run(["cat"], capture_output=True, text=True).stdout == ""  # and never that of deobf


def test_what_a_signal_cut_short_is_not_kept(tmp_path, monkeypatch):
    """What resolve found of a piece until then would be taken for all of it the next time."""
    from deobf.base import store
    from deobf.resolving import analysis

    monkeypatch.setattr(store, "WORTH", 0)
    monkeypatch.setattr(stopping, "ASKED", bytearray(1))
    files = object.__new__(analysis.Files)
    monkeypatch.setattr(analysis, "made", lambda *_: {})
    files.directory, files.image, files.old, files.again = tmp_path, None, 0, 0

    def make(**_):
        stopping.ASKED[0] = signal.SIGINT
        return "none"

    with pytest.raises(stopping.OutOfTime):
        files.get("x.json", "resolve", {}, make)
    assert not list(tmp_path.glob("*.json"))
    assert store.result("read", ("x",), lambda: 1) == 1 and store.load("read", store.key("read", "x")) is None
    stopping.ASKED[0] = 0
    assert store.result("read", ("x",), lambda: 1) == 1 and store.load("read", store.key("read", "x")) == 1
