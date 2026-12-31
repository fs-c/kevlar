"""The commands go and status: of the order of the steps, see test_turns.py."""

import json
import multiprocessing
import os
import re
import signal
import subprocess
import sys
import time

import pytest
from obfuscate import called_as_meant, obfuscate
from support import function
from test_feedback import READ, recording
from test_imports import SLOTS
from test_obfuscated import SIMPLE
from test_steps import HIDDEN_CALL
from test_stopping import signalled
from test_vary import DATA, LAYERS

from deobf import __main__ as entry
from deobf.base import cli, plugin, stopping, store, workers
from deobf.checking import check_read
from deobf.program.jumps import JumpsFile
from deobf.reading import feedback, read
from deobf.resolving import points, resolve, resolver
from deobf.running import trace, vary
from deobf.steps import folder, go, likely, status, turns

OPEN, CLOSED = READ.removeprefix("f:\n "), "test ecx, ecx\n je 1f\n mov eax, 1\n ret\n1: mov eax, 2\n ret"
HASHED = "mov rax, 0x9E3779B97F4A7C15\n imul rcx, rax\n mov rax, 0x123456789ABCDEF\n cmp rcx, rax\n je 1f\n mov eax, 1\n ret\n1: mov eax, 2\n ret"


class Clock:
    """In place of the clock on the wall: it only goes on where a test has it go on, so that a busy machine changes nothing."""

    now = 0

    def monotonic(self):
        return self.now

    def __getattr__(self, name):
        return getattr(time, name)

    def until_asked(self):
        """What takes all the time that it has."""
        while not stopping.asked():
            self.now += 1


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    clock = Clock()
    for module in stopping, go:
        monkeypatch.setattr(module, "time", clock)
    monkeypatch.setattr(stopping, "AT_ONCE", 0)
    monkeypatch.setattr(points, "SEARCHED", {})
    return clock


def goes(p, *arguments, names=("f",)):
    """(the exit code, {function: what summary.json has of it}, the directory)"""
    out = p.directory / "out"
    code = entry.main(["go", "--out", str(out), *map(str, arguments), str(p.path), *(hex(p.symbols[name]) for name in names)])
    return code, json.loads((out / folder.SUMMARY).read_text(encoding="utf-8"))["functions"] if (out / folder.SUMMARY).exists() else {}, out


def test_an_obfuscated_function_is_read_and_checked(program, capsys):
    p = program(obfuscate(302, SIMPLE)[0])
    at = hex(p.symbols["choose"])
    with called_as_meant():
        code, found, out = goes(p, names=["choose"])
    said, one = capsys.readouterr(), found[at]
    assert code == cli.DONE and one["state"] == "complete" and not one["why"] and not one["open"] and not one["next"], said
    assert one["checks"]["text"]["compared"] > 50 and not one["checks"]["text"]["differ"] and one["asked"] == at
    text, file = (out / one["text"]).read_text(encoding="utf-8"), JumpsFile.load(out / one["jumps"], p.image)
    assert f"sub_{p.symbols['choose']:x}(" in text and len(file.ways(p.symbols["choose"])) == one["blocks"] and not (out / folder.RECORD).exists()
    steps = [match[1] for line in said.out.splitlines() if (match := re.match(rf"{at} ([\w-]+): .* \(10:00 left\)$", line))]
    assert steps == ["resolve", "points", "read", "check-read"], said.out  # with no jump open, there is nothing for feedback to do
    assert f"\n{at} is complete\n" in said.out and str(out / one["text"]) in said.out
    # The same command goes on from there, and finds nothing more.
    before = (out / one["jumps"]).read_bytes()
    with called_as_meant():
        assert goes(p, names=["choose"])[0] == cli.DONE
    said = capsys.readouterr().out
    assert f"goes on from there" in said and " resolve:" not in said and (out / one["jumps"]).read_bytes() == before


def test_a_jump_that_stays_open_is_what_kevlar_is_asked_for(program, capsys):
    p = program(function("f", OPEN) + function("g", CLOSED))
    code, found, out = goes(p, names=["f", "g"])
    f, g = (found[hex(p.symbols[name])] for name in "fg")
    site, = f["open"]
    assert code == cli.INCOMPLETE and (f["state"], g["state"]) == ("incomplete", "complete")
    said, record = capsys.readouterr(), out / folder.RECORD
    assert "incomplete: 1 of 2 functions\n" in said.err and f"{record}" in said.out and "1 jumps are not resolved" in f["why"][0]
    options = [line for line in record.read_text(encoding="utf-8").splitlines() if not line.startswith("#")]
    assert options == [f'record "program.dll+{p.symbols["f"]:#x} program.dll+0x10 limit={folder.MOST} jumps"  # open: {site}']
    # What such a run shows.
    recording(p, p.directory / "run", ["f", "two"])
    code, found, _ = goes(p, "--run", p.directory / "run")
    f = found[hex(p.symbols["f"])]
    assert code == cli.INCOMPLETE and f["blocks"] == 2 and f["rests_on"] == {"ran": 1} and f["open"] == {site: "partial"}  # it can go elsewhere, too
    assert f["checks"]["runs"][str(p.directory / "run")]["differ"] == 0 and found.keys() == {hex(p.symbols[name]) for name in "fg"}


def test_runs_are_followed_first(program, capsys):
    """With the first step, as what comes after a jump that takes the solver long is not looked at in time otherwise."""
    p = program(function("f", OPEN))
    recording(p, p.directory / "run", ["f", "two"])
    goes(p, "--run", p.directory / "run")
    first = next(line for line in capsys.readouterr().out.splitlines() if line.startswith(hex(p.symbols["f"])))
    assert first == f"{p.symbols['f']:#x} resolve: 2 blocks, 1 jumps open (10:00 left)"


def test_what_hides_behind_an_open_jump_is_found_without_a_recording(program, monkeypatch, capsys):
    """By runs from made-up values, through as many layers as there are."""
    monkeypatch.setattr(resolver, "PATIENT_TIMEOUT", 50)
    monkeypatch.setattr(resolver, "LAST_TIMEOUT", 50)
    p = program(function("f", LAYERS) + DATA)
    _, found, out = goes(p)
    there, said = JumpsFile.load(out / f"{p.symbols['f']:#x}.json"), capsys.readouterr().out
    assert p.symbols["third"] in there.blocks and there.varied == {p.symbols["one"]: sorted([p.symbols["first"], p.symbols["second"]])}
    assert "runs from made-up values; 7 blocks" in said and found[hex(p.symbols["f"])]["rests_on"]["varied"] == 1


def test_a_call_that_goes_on_begins_with_what_finds_the_most(program, monkeypatch):
    """resolve took nearly half of the budget for a file of some hundred blocks, before runs from made-up values found most of what there was."""
    p, real, orders = program(function("f", OPEN)), turns.take, []
    monkeypatch.setattr(turns, "take", lambda best, steps, tell: orders.append([*steps]) or real(best, steps, tell))
    for _ in range(2):
        goes(p)
    assert orders == [["resolve", "vary", "points", "feedback"], ["vary", "resolve", "points", "feedback"]]


def test_a_return_that_is_open_counts(program, capsys):
    """The end said that a jump was not resolved, and below it that none was open."""
    p = program(function("f", "push r14\n sub rsp, 0x20\n call one\nfirst: jmp r14\n int3\nback: add rsp, 0x20\n pop r14\n ret")
                + function("one", "lea r14, [rip + back]\n pop r8\n add r8, [rcx]\n push r8\nsite: ret"))
    code, found, out = goes(p)
    one, site = found[hex(p.symbols["f"])], hex(p.symbols["site"])
    assert code == cli.INCOMPLETE and one["open"] == {site: "a return into the function"} and "1 jumps are not resolved" in one["why"][0]
    assert one["checks"]["text"]["compared"] and re.fullmatch(r"\d+ runs came to what is left open", one["why"][1])
    assert f"  code     4 blocks in use, 1 jumps open\n           {site}: a return into the function\n" in capsys.readouterr().out
    assert f"# open: {site}\n" in (out / folder.RECORD).read_text(encoding="utf-8")


def test_a_run_that_went_elsewhere_is_a_difference(program, capsys):
    """Though the text does the same as the code in all runs of it."""
    p = program(function("f", "lea rax, [rip + one]\nsite: jmp rax\none: mov eax, 1\n ret\ntwo: mov eax, 2\n ret"))
    recording(p, p.directory / "run", ["f", "two"])
    code, found, _ = goes(p, "--run", p.directory / "run")
    one = found[hex(p.symbols["f"])]
    assert code == cli.DIFFERS and one["state"] == "differs" and one["checks"]["runs"] == {str(p.directory / "run"): {"compared": 1, "differ": 1}} and not one["checks"]["text"]["differ"]
    assert "deobf check-jumps" in one["next"][0] and "1 jumps, 1 differ" in capsys.readouterr().out


def test_an_open_jump_that_is_not_in_the_text(program, monkeypatch):
    """Where nothing is missing in the text, code can still be."""
    p = program(function("f", OPEN))
    monkeypatch.setattr(read.Read, "reasons", lambda *_: [])
    monkeypatch.setattr(read.Read, "unresolved", lambda *_: [])
    code, found, _ = goes(p)
    one = found[hex(p.symbols["f"])]
    assert code == cli.INCOMPLETE and one["state"] == "incomplete" and one["why"][0] == "1 jumps are open, but nothing in the text leads there"


def test_a_run_that_says_nothing_of_jumps_is_told(program, capsys):
    p = program(function("f", CLOSED))
    for made, code, why in (False, cli.BAD_INPUT, "is no output directory of KEVLAR"), (True, cli.DONE, "has no recordings"):
        (p.directory / "run").mkdir(exist_ok=True)
        if made:
            (p.directory / "run/summary.json").write_text("{}")
        assert goes(p, "--run", p.directory / "run")[0] == code
        assert why in capsys.readouterr().err


def test_a_text_with_a_mistake_of_what_prints_it_is_found(program, monkeypatch, capsys):
    """Only the IR was compared, so that such a function was complete."""
    p, real = program(function("f", CLOSED)), check_read.show.Printer.show
    monkeypatch.setattr(check_read.show.Printer, "show", lambda self: re.sub(r"\b1\b", "7", real(self)))
    code, found, _ = goes(p)
    assert code == cli.DIFFERS and found[hex(p.symbols["f"])]["state"] == "differs" and re.search(r"\d+ differ in the text", "".join(capsys.readouterr()))


def test_a_text_that_does_something_else_is_found(program, monkeypatch, capsys):
    p, real = program(function("f", CLOSED)), read.read
    monkeypatch.setattr(check_read.reading, "read", lambda *a, **k: (lambda found: found._replace(ir=re.sub(r"i64 1\b", "i64 7", found.ir)))(real(*a, **k)))
    code, found, _ = goes(p)
    one = found[hex(p.symbols["f"])]
    assert code == cli.DIFFERS and one["state"] == "differs" and one["checks"]["text"]["differ"] and "check-read --verbose" in one["next"][0]
    assert f"{p.symbols['f']:#x} differs" in capsys.readouterr().out
    status.main([str(p.directory / "out")])
    assert re.search(r" differs: \d+ runs.*, \d+ differ\b", capsys.readouterr().out)


def test_a_step_that_fails_leaves_what_the_others_found(program, monkeypatch, capsys):
    p = program(function("f", HASHED))

    def fails(*_, **__):
        raise KeyError("x")

    monkeypatch.setattr(likely, "check", fails)
    code, found, out = goes(p)
    one, said = found[hex(p.symbols["f"])], capsys.readouterr()
    assert code == cli.INTERNAL and one["state"] == "incomplete" and "points failed, by a mistake in deobf: KeyError: 'x'" in one["why"] and (out / one["text"]).exists()
    assert said.err.count("Traceback") == 1 and " points: failed: KeyError: 'x'" in said.out


def test_what_cannot_be_written_is_said(program, monkeypatch, capsys):
    """With a full disk it was complete, and the file of an earlier step was there."""
    p, save = program(function("f", HASHED)), JumpsFile.save

    def full(file, path):
        if file.presumed:
            raise OSError(28, "No space left on device", str(path))
        save(file, path)

    monkeypatch.setattr(JumpsFile, "save", full)
    code, found, out = goes(p)
    one, there = found[hex(p.symbols["f"])], JumpsFile.load(out / f"{p.symbols['f']:#x}.json", p.image)
    assert code == cli.INCOMPLETE and one["state"] == "incomplete" and one["why"] == [f"points failed: OSError: [Errno 28] No space left on device: '{out}/{one['jumps']}'"]
    assert not there.presumed and not one["rests_on"] and one["blocks"] == len(there.ways(p.symbols["f"])) == 3 and "Traceback" not in capsys.readouterr().err


def test_a_text_that_fails_after_ctrl_c(program, monkeypatch, capfd):
    """It said that reading takes longer, and named the text of an earlier call as if it were of what is known now."""
    p = program(function("f", HASHED))
    f = hex(p.symbols["f"])

    def fails(*_, **__):
        raise KeyError("x")

    for earlier in "", f": {f}.c is from an earlier call":
        with monkeypatch.context() as patched:
            signalled(points, "presume", patched)
            patched.setattr(read, "written", fails)
            code, found, out = goes(p)
        said, one = capfd.readouterr(), found[f]
        assert code == cli.INTERNAL and said.err.count("Traceback") == 1 and one["blocks"] == 3 and one["text"] is None and "\n  text " not in said.out
        assert one["why"] == ["read failed, by a mistake in deobf: KeyError: 'x'", "Ctrl-C ended it", f"there is no text of what is known now{earlier}"]
        assert all(f"\n  {why}\n" in said.out for why in one["why"])
        (out / f"{f}.c").write_text("// before", encoding="utf-8")
    monkeypatch.setattr(read, "written", fails)
    code, found, _ = goes(p)  # nor is there anything that check-read could check
    assert code == cli.INTERNAL and capfd.readouterr().err.count("Traceback") == 1
    assert found[f]["why"] == ["read failed, by a mistake in deobf: KeyError: 'x'", f"there is no text of what is known now: {f}.c is from an earlier call"] and not found[f]["checks"]["text"]


@pytest.mark.parametrize("module, name", [(resolve, "resolve"), (feedback, "go_on"), (points, "presume"), (likely, "check"), (read, "written"), (check_read, "check")])
def test_ctrl_c_in_each_step(program, monkeypatch, capfd, module, name):
    """What there is is written, with a text, and the same command goes on from there."""
    closed = module is not feedback  # which has nothing to do where no jump is open
    p = program(function("f", HASHED if closed else OPEN))
    with monkeypatch.context() as patched:
        signalled(module, name, patched)
        code, found, out = goes(p)
    one = found[hex(p.symbols["f"])]
    assert code == 128 + signal.SIGINT and one["state"] == "incomplete" and "Ctrl-C ended it" in " ".join(one["why"])
    assert "the same command goes on from here" in one["next"][0] and (out / one["text"]).exists(), one
    code, found, _ = goes(p)
    assert (code, found[hex(p.symbols["f"])]["state"]) == ((cli.DONE, "complete") if closed else (cli.INCOMPLETE, "incomplete"))
    assert found[hex(p.symbols["f"])]["rests_on"] == ({"presumed": 1} if closed else {}) and "Ctrl-C" not in str(found)


def test_the_budget_ends_it_with_a_text(program, monkeypatch, clock):
    p, real = program(function("f", HASHED)), points.presume
    monkeypatch.setattr(store, "WORTH", 1000)  # on a busy machine, the checks took long enough to be kept, and did not run again

    def slow(*arguments, **options):
        clock.until_asked()
        return real(*arguments, **options)

    monkeypatch.setattr(points, "presume", slow)
    code, found, out = goes(p)
    one = found[hex(p.symbols["f"])]
    assert code == cli.INCOMPLETE and one["state"] == "incomplete" and "the budget is used up" in " ".join(one["why"]) and (out / one["text"]).exists()
    assert one["checks"]["text"]["compared"]  # there is time left for that
    assert "--jobs" in one["next"][0]
    # Where it ends the checks, too, after some runs, that is said once.
    start, starts = trace.start, []

    def late(rng):
        starts.append(rng)
        if len(starts) == 5:
            clock.until_asked()
        return start(rng)

    monkeypatch.setattr(trace, "start", late)
    one = goes(p)[1][hex(p.symbols["f"])]
    assert one["checks"]["text"]["runs"] == 5 and one["why"] == ["the budget is used up"], one
    monkeypatch.setattr(points, "presume", real)
    starts.clear()
    code, found, _ = goes(p)  # and if it only ends these
    assert code == cli.INCOMPLETE and found[hex(p.symbols["f"])]["why"] == ["the budget is used up"]


@pytest.mark.parametrize("ends", [False, True], ids=["in time", "after the budget"])
def test_a_round_of_feedback_is_gone_through(program, monkeypatch, clock, ends):
    """It reads the whole function. Of a large one, that took longer than a step had, each time, and nothing was left of it. Only the budget ends it."""
    p, real = program(function("f", HIDDEN_CALL) + ".data\nthere: .quad 0\n"), read.read

    def slow(*arguments, looking=False, **options):
        if looking:
            clock.now += 10**6 if ends else 350
            stopping.heed()
        return real(*arguments, looking=looking, **options)

    monkeypatch.setattr(read, "read", slow)
    monkeypatch.setattr(vary, "vary", lambda *arguments: vary.Found(({}, {}), 0, [], True))  # which would find it before
    _, found, out = goes(p)
    f, there = found[hex(p.symbols["f"])], JumpsFile.load(out / f"{p.symbols['f']:#x}.json")
    assert (p.symbols["back"] in there.blocks) != ends and "the budget is used up" in " ".join(f["why"]) and (out / f["text"]).exists()


def test_the_searches_of_a_round_get_more_time_until_none_is_left(program, monkeypatch):
    """They are short at first, as most show nothing that is not seen without them. What they had no time for is not taken for all that there is."""
    p, real, given = program(function("f", OPEN)), feedback.go_on, []

    def without_time(*arguments, **options):
        went = real(*arguments, **options)
        given.extend([options["patience"]] * options.get("read", False))
        return went if options.get("patience") is None else went._replace(stopped="there was no time for 1 hashes")

    monkeypatch.setattr(feedback, "go_on", without_time)
    goes(p, "--jobs", "2")
    assert given == [*(2 * seconds for seconds in go.SEARCHES), None] and given[0] < given[1] < given[2]


def test_a_jump_to_code_that_is_known_counts(program):
    """The step that found where it goes had no new block to show for it, and go went on without that."""
    p = program(function("f", "test ecx, ecx\n je one\n test edx, edx\n je two\n mov rax, [rcx]\n add rax, [rdx]\nsite: jmp rax\none: mov eax, 1\n ret\ntwo: mov eax, 2\n ret"))
    f, site, one, two = (p.symbols[name] for name in ("f", "site", "one", "two"))
    files = [resolve.resolve(p.image, [f]).file]
    for targets in [one], [one, two]:
        files.append(feedback.add(p.image, files[-1], {site: targets}, basis={site: "read"})[0])
    assert len({frozenset(file.blocks) for file in files}) == 1 and go.knows(files[0], f) < go.knows(files[1], f) < go.knows(files[2], f)


def test_what_points_found_counts_if_a_jump_is_behind_it(program, capsys):
    """That jump is not reached any more, so jumps seemed to go to fewer places, and go went on, and read, without what points had found."""
    p = program(function("f", HASHED.replace("1: mov eax, 2", "1: lea rax, [rip + 2f]\n jmp rax\n2: mov eax, 2")))
    file = resolve.resolve(p.image, [f := p.symbols["f"]]).file
    presumed = points.presume(p.image, file).file
    assert not go.open_jumps(file, f) and len(presumed.ways(f)) < len(file.ways(f)) and go.knows(file, f) < go.knows(presumed, f)
    goes(p)
    assert JumpsFile.load(p.directory / "out" / f"{f:#x}.json", p.image).presumed, capsys.readouterr().out


def test_a_text_that_cannot_be_checked(program, capsys):
    """That none of the runs could be compared read as if none differed. And as the budget is not used up, another call would end the same way."""
    p, why = program(function("f", "vmmcall\n mov eax, 1\n ret")), "it uses vmmcall"
    for _ in range(2):
        code, found, out = goes(p)
        one, said = found[hex(p.symbols["f"])], capsys.readouterr().out
        assert code == cli.INCOMPLETE and one["why"] == [f"the text could not be checked: {why}"] and one["next"] == ["no step finds more: this is all that deobf can do"], one
        assert f" check-read: it could not be checked: {why} (10:00 left)\n" in said and f"  checks   none: {why}\n" in said and "differ" not in said
        assert one["checks"]["text"] == {"runs": 100, "compared": 0, "differ": 0, "blocks": 0, "ran": 0, "unchecked": why}
    assert entry.main(["status", str(out)]) == cli.DONE and f"  none: {why}  " in capsys.readouterr().out


def test_a_call_that_found_no_more_says_so(program, monkeypatch, clock):
    """It said that the same command goes on, however often that did not find more."""
    p, f = program(function("f", HASHED)), None

    def slow(*arguments, **options):
        clock.until_asked()
        stopping.heed()

    monkeypatch.setattr(points, "presume", slow)
    for number in range(2):
        _, found, _ = goes(p)
        before, f = f, found[hex(p.symbols["f"])]
        assert f["state"] == "incomplete" and ("goes on from here" in f["next"][0], "a longer --budget" in f["next"][0]) == ((True, False), (False, True))[number], f
    assert (before["why"], before["blocks"]) == (f["why"], f["blocks"]) and len(f["why"]) == len({*f["why"]}) and all(len(why) < 100 for why in f["why"])


PIECE = '.section .prot,"xr"\npiece: push r9\n lea rcx, [rcx + rcx*2]\n pop r9\n ret\n'


def test_there_is_a_text_before_all_pieces_are_there(program, monkeypatch, clock):
    """These took all of the time that was left for it."""
    p, real = program(function("f", "sub rsp, 0x28\n call piece\n lea rax, [rcx + 1]\n add rsp, 0x28\n ret") + PIECE), resolve.resolve

    def slow(image, entries, *arguments, **options):
        if entries == [p.symbols["piece"]]:
            clock.until_asked()
            stopping.heed()
        return real(image, entries, *arguments, **options)

    with monkeypatch.context() as patched:
        patched.setattr(resolve, "resolve", slow)
        code, found, out = goes(p)
    one, piece = found[hex(p.symbols["f"])], f"// deobf: warning[pieces]: sub_{p.symbols['piece']:x} (at"
    assert code == cli.INCOMPLETE and one["why"] == ["there was no time to look at all that it calls: some pieces of the protector show as calls"], one
    assert "the same command goes on from here" in one["next"][0] and piece in (out / one["text"]).read_text(encoding="utf-8")
    code, found, _ = goes(p)
    assert code == cli.DONE and piece not in (out / one["text"]).read_text(encoding="utf-8")


def test_what_was_checked_is_not_checked_again(program, monkeypatch):
    """It took as long each time, and one with less time made a function incomplete that was complete."""
    p, real, runs = program(function("f", "sub rsp, 0x28\n call piece\n lea rax, [rcx + 1]\n add rsp, 0x28\n ret") + PIECE), check_read.check, []
    monkeypatch.setattr(check_read, "check", lambda *a, **k: runs.append(k) or real(*a, **k))
    monkeypatch.setattr(store, "WORTH", 0)
    done = [goes(p)[:2] for _ in range(2)]
    assert [code for code, _ in done] == [cli.DONE] * 2 and len(runs) == 1 and len({str(found[hex(p.symbols["f"])]["checks"]) for _, found in done}) == 1
    monkeypatch.setattr(read, "written", lambda *a, _=read.written, **k: (lambda found: found._replace(text=found.text + "\n"))(_(*a, **k)))
    assert goes(p)[0] == cli.DONE and len(runs) == 2


def test_state_of_another_program_is_not_used(program, monkeypatch, capsys, tmp_path):
    """Nor is it lost: another file of that name gets a directory of its own."""
    p = program(function("f", CLOSED))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(folder, "OUT", tmp_path / "deobf-out")
    f = hex(p.symbols["f"])
    assert entry.main(["go", str(p.path), f]) == cli.DONE and (folder.OUT / "program.dll" / f"{f}.c").exists()
    other = type(p)(tmp_path, function("f", "mov eax, 5\n ret"))
    f = hex(other.symbols["f"])
    assert entry.main(["go", str(other.path), f]) == cli.DONE and "return 5" in (folder.OUT / "program.dll-2" / f"{f}.c").read_text(encoding="utf-8")
    said = capsys.readouterr().out
    assert "goes on" not in said and said.count(f"{folder.OUT}/program.dll is of another program of that name, or of this one before it changed: this goes to {folder.OUT}/program.dll-2\n") == 1
    assert entry.main(["go", "--out", str(folder.OUT / "program.dll"), str(other.path), f]) == cli.BAD_INPUT and "is for another program.dll" in capsys.readouterr().err
    # A file of jumps from elsewhere, or of another function.
    out, g = folder.OUT / "program.dll-2", hex(other.symbols["f"] + 5)  # its ret
    assert entry.main(["resolve", "-o", str(out / f"{f}.json"), str(other.path), g]) == cli.DONE and capsys.readouterr()
    assert entry.main(["go", str(other.path), f]) == cli.DONE and f"starts anew, as {out}/{f}.json" in capsys.readouterr().out
    (folder.OUT / "program.dll-2" / f"{f}.json").write_bytes((folder.OUT / "program.dll" / f"{f}.json").read_bytes())
    assert entry.main(["go", str(other.path), f]) == cli.DONE
    assert "starts anew, as " in (said := capsys.readouterr().out) and "is of another program" in said
    assert entry.main(["status"]) == cli.DONE
    assert [line.split()[0] for line in capsys.readouterr().out.splitlines() if "program.dll" in line] == [f"{folder.OUT}/program.dll,", f"{folder.OUT}/program.dll-2,"]


def test_places(program, capsys):
    """As KEVLAR writes them."""
    code = function("f", "jmp g") + function("g", CLOSED) + function("h", "jmp qword ptr [rip + slot]") + function("add", "mov eax, 5\n ret")
    p = program(code + SLOTS + ".globl value\n", flags=("/dll", "/noentry", "/export:f", "/export:g", "/export:add", "/export:value,DATA"))
    (p.directory / "program.dll.pointers.tsv").write_text(f"{p.symbols['slot']:#x}\tNTDLL.DLL!NtClose\n")
    image, g = type(p.image)(str(p.path)), p.symbols["g"]
    assert image.exports == {name: p.symbols[name] for name in ("f", "g", "add", "value")}
    for text in f"{g:#x}", f"drv+{g:#x}", f"PROGRAM.dll+{g:#X}", "g", "program.dll!g", "drv!g", "drv+g":
        assert image.place(text) == g, text
    assert image.place("g+0x2") == image.place("drv!g+0x2") == g + 2 and image.place("add") == p.symbols["add"]
    assert go.start_of(image, "f") == g and f"f only jumps to {g:#x}, which is taken instead" in capsys.readouterr().out
    for text, why in [("other.sys+0x1000", "is a place in other.sys"), ("other.sys!g", "is a place in other.sys"), ("1000", ": 0x1000 is the place with that number"), ("nothing", "exports no nothing"),
                      ("g+2", "is no place"), ("0x10 00", "is no place"), ("value", "there is no code at value"), ("0x10", "there is no code at 0x10"),
                      (hex(p.symbols["h"]), "only jumps to NTDLL.DLL!NtClose")]:
        with pytest.raises(ValueError, match=re.escape(why)):
            go.start_of(image, text)


def test_a_place_in_the_middle_of_a_function(program, capsys):
    """That gave an empty function, which was complete. What a protector moved is no function of the file: there it is only said."""
    split = "f:\n.seh_proc f\n.seh_endprologue\n mov eax, 1\ninside: ret\n.seh_endproc\n"
    p = program(split + function("g", "lea rax, [rip + g]\nmoved: jmp rax"))
    f, inside, moved = (p.symbols[name] for name in ("f", "inside", "moved"))
    assert entry.main(["go", "--out", str(p.directory / "out"), str(p.path), hex(f), hex(inside)]) == cli.BAD_INPUT
    assert f"{inside:#x} is in the middle of the function at {f:#x}: that is what to give\n" in capsys.readouterr().err
    assert go.start_of(p.image, hex(moved)) == moved and "but code of a protector can start anywhere: it is taken as it is\n" in capsys.readouterr().out
    assert go.start_of(p.image, hex(f)) == f and not capsys.readouterr().out


@pytest.mark.parametrize("text, seconds", [("90", 90), ("90s", 90), ("10m", 600), ("1h30m", 5400), ("0", None), ("x", ValueError), ("", ValueError), ("-5", ValueError), ("5 m", ValueError)])
def test_a_budget(text, seconds):
    if seconds is ValueError:
        with pytest.raises(ValueError):
            go.duration(text)
    else:
        assert go.duration(text) == seconds


def test_status_says_what_there_is(program, capsys):
    p = program(function("f", CLOSED))
    _, _, out = goes(p)
    path = out / folder.SUMMARY
    data = json.loads(path.read_text(encoding="utf-8"))
    one, = data["functions"].values()
    data["functions"] |= {"0x5": {**one, "ended_at": one["ended_at"] - 2 * 3600 * 10**9, "open": {"0x7": "why"}, "rests_on": {"read": 3}}, "0x6": {"state": "running", "asked": "0x6", "process": 1 << 22, "why": ["before"]},
                          "0x7": {"state": "running", "asked": "0x7", "process": os.getpid()}, "0x8": {**one, "state": "incomplete", "why": ["one is missing", "so is another"], "next": ["more time", "a run"]}}
    path.write_text(json.dumps(data), encoding="utf-8")
    capsys.readouterr()
    assert entry.main(["status", str(out)]) == cli.DONE
    lines = [re.split(r"  +", line) for line in capsys.readouterr().out.splitlines()]
    assert lines[1] == list(status.TITLES) and lines[2][:2] == [hex(p.symbols["f"]), "complete"]
    assert lines[3] == ["0x5", "complete", "3", "1", "3 read", "100 runs, 0 differ", "2 h"] and lines[4][:2] == ["0x6", "killed"] and lines[5][:2] == ["0x7", "running"]
    assert [" ".join(line) for line in lines[7:]] == ["", "0x6 killed: its process is no more", " next: the same command goes on from here",
                                                      "0x8 incomplete: one is missing; so is another", " next: more time; a run"]
    assert entry.main(["status", str(p.directory)]) == cli.BAD_INPUT and folder.SUMMARY in capsys.readouterr().err


def test_a_summary_that_is_not_whole(program, monkeypatch, capsys):
    """That gave a traceback. A device ended only when there was no memory left."""
    p = program(function("f", CLOSED))
    monkeypatch.chdir(p.directory)
    assert entry.main(["go", "program.dll", hex(p.symbols["f"])]) == cli.DONE
    path, other = folder.OUT / "program.dll" / folder.SUMMARY, folder.OUT / "other"
    other.mkdir()
    whole = path.read_text(encoding="utf-8")
    (other / folder.SUMMARY).write_text(whole, encoding="utf-8")
    rva, one = next(iter(json.loads(whole)["functions"].items()))
    without = lambda key: json.dumps({**json.loads(whole), "functions": {rva: {k: v for k, v in one.items() if k != key}}})
    for text in "", "[]", whole[:-40], without("state"), without("open"), re.sub(r'"compared": \d+', '"compared": null', whole), whole.replace(f'"{rva}": ', '"g": '), whole.replace('"sha256"', '"sha"'), None:
        path.unlink()
        path.write_text(text, encoding="utf-8") if text is not None else path.symlink_to("/dev/zero")
        for command in ["status"], ["survey", "program.dll"], ["go", "program.dll", rva]:
            capsys.readouterr()
            assert entry.main(command) == cli.BAD_INPUT, (command, text)
            said = capsys.readouterr()
            assert str(path) in said.err and ("is no regular file" if text is None else "Delete it, or let --out name another directory") in said.err and "Traceback" not in said.err
            assert command != ["status"] or f"{other}, of program.dll\n" in said.out  # the others are printed
    path.unlink()
    assert entry.main(["go", "program.dll", rva]) == cli.DONE and "goes on from there" in capsys.readouterr().out


def test_what_is_no_program_is_named(program, monkeypatch, tmp_path, capsys):
    """'DOS Header magic not found.' did not say of what."""
    p, path = program(function("f", CLOSED)), tmp_path / "some.txt"
    for data, why in (b"some text", "is no driver, program or DLL for Windows: "), (p.path.read_bytes().replace(b"PE\0\0\x64\x86", b"PE\0\0\x4c\x01"), "is not for x64"), (None, "is no regular file"):
        path.unlink(missing_ok=True)
        path.write_bytes(data) if data else path.symlink_to("/dev/zero")
        for command in ["go", str(path), "0x1000"], ["survey", str(path)], ["resolve", str(path), "0x1000"]:
            assert entry.main(command) == cli.BAD_INPUT and f"{path} {why}" in capsys.readouterr().err, command
    link = tmp_path / "jumps.json"
    link.symlink_to("/dev/zero")
    assert entry.main(["points", str(p.path), str(link)]) == cli.BAD_INPUT and f"{link} is no regular file" in capsys.readouterr().err


def test_several_functions_at_a_time(program, capsys):
    p = program("".join(function(name, f"mov eax, {n}\n ret") for n, name in enumerate("fgh")))
    code, found, out = goes(p, "--jobs", "3", names="fgh")
    assert code == cli.DONE and len(found) == 3 and all(one["state"] == "complete" for one in found.values())
    ends = re.findall(r"^(0x\w+) is complete$", capsys.readouterr().out, re.M)
    assert ends == [hex(p.symbols[name]) for name in "fgh"]


def test_a_process_that_is_killed_loses_one_function(program, monkeypatch, capsys):
    """It ended none of them in time, and said that all had failed."""
    p, real, here = program("".join(function(name, f"mov eax, {n}\n ret") for n, name in enumerate("fgh"))), points.presume, os.getpid()

    def killed(image, file, **options):
        if p.symbols["f"] in file.blocks:
            assert os.getpid() != here
            os.kill(os.getpid(), signal.SIGKILL)
        return real(image, file, **options)

    monkeypatch.setattr(points, "presume", killed)
    code, found, out = goes(p, "--jobs", "2", names="fgh")
    said, f = capsys.readouterr(), found[hex(p.symbols["f"])]
    assert code == cli.INCOMPLETE and [one["state"] for one in found.values()] == ["failed", "complete", "complete"]
    assert f["why"] == [workers.KILLED] and f["blocks"] == 1 and "incomplete: 1 of 3 functions\n" in said.err and said.err.count(workers.KILLED) == 1
    assert f"\n{p.symbols['f']:#x} failed\n  {workers.KILLED}\n" in said.out and f"\n{p.symbols['h']:#x} is complete\n" in said.out


def test_two_calls_at_a_time_do_not_mix_their_files(program, monkeypatch, capsys):
    """Each wrote a file of jumps, a text and a line of summary.json that did not belong together. The other functions are done."""
    p, real, met = program(function("f", CLOSED) + function("g", CLOSED)), points.presume, []
    f, g = (hex(p.symbols[name]) for name in "fg")

    def meets(image, file, **options):
        if not met:  # another call, while this one is at f
            met.append(json.loads((p.directory / "out" / folder.SUMMARY).read_text(encoding="utf-8"))["functions"][f])
            met.append(subprocess.run([sys.executable, "-m", "deobf", "go", "--out", str(p.directory / "out"), str(p.path), f, g], env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}, capture_output=True, text=True))
        return real(image, file, **options)

    monkeypatch.setattr(points, "presume", meets)
    code, found, out = goes(p)
    at_work, other = met
    assert at_work["state"] == folder.RUNNING and at_work["process"] == os.getpid()  # which status needs, to say of a killed one that it was
    assert other.returncode == cli.INCOMPLETE and f"\n{f} is left out\n  process {os.getpid()} works on it, and writes the same files\n" in other.stdout, (other.stdout, other.stderr)
    assert f"\n{g} is complete\n" in other.stdout and f"{f} resolve" not in other.stdout and "incomplete: 1 of 2 functions" in other.stderr
    assert code == cli.DONE and {rva: one["state"] for rva, one in found.items()} == {f: "complete", g: "complete"} and goes(p)[0] == cli.DONE


def test_a_place_that_is_given_twice(program, capsys):
    p = program(function("f", CLOSED))
    code, found, _ = goes(p, "--jobs", "2", names=["f", "f"])
    assert code == cli.DONE and len(found) == 1 and capsys.readouterr().out.count(" is complete\n") == 1


def test_two_functions_that_end_at_a_time_are_both_kept(program):
    """Each reads summary.json, and writes all of it."""
    p, fork = program(function("f", CLOSED)), multiprocessing.get_context("fork")
    where, begun = folder.Folder(p.image, [], p.directory / "out"), fork.Event()

    def other():
        begun.wait()
        with where.functions() as functions:
            functions["0x2"] = {"state": "complete"}

    process = fork.Process(target=other)
    process.start()  # not below, where it would get the lock with the file
    with where.functions() as functions:
        begun.set()
        process.join(0.5)  # it would have written by then, if it did not wait
        functions["0x1"] = {"state": "complete"}
    process.join()
    assert folder.summary_of(where.path)["functions"].keys() == {"0x1", "0x2"} and not process.exitcode


def test_kevlar_is_no_longer_asked_for_what_is_known(program):
    p = program(function("f", CLOSED))
    where = folder.Folder(p.image, [], p.directory / "out")
    for still_open in {"0x5": "why"}, {}:
        where.ask_for({"0x1": {"open": still_open}, "0x2": {}}, "program.dll")
        assert (where.path / folder.RECORD).exists() == bool(still_open)


def test_it_needs_its_tools_before_it_begins(program, monkeypatch, capsys):
    p = program(function("f", CLOSED))
    monkeypatch.setattr(plugin, "tool", lambda name: (_ for _ in ()).throw(cli.Unusable(f"{name} is not there")))
    code, found, out = goes(p)
    assert code == cli.BAD_INPUT and not found and "is not there" in capsys.readouterr().err


def test_a_function_that_leaves_for_a_lookup(program, capsys):
    """It is complete, though nothing is known of the lookup but what the file of names says."""
    p = program(function("f", "mov edx, 5\n lea rax, [rip + find - 0x40]\n add rax, 0x40\n jmp rax") + ".text\nfind: mov rax, [rcx]\n jmp rax\n")
    names = p.directory / "names.tsv"
    names.write_text(f"{p.symbols['find']:#x}\tfind\t-> ?\n", encoding="utf-8")
    assert go.main(["--names", str(names), "--out", str(p.directory / "out"), str(p.path), f"{p.symbols['f']:#x}"]) == cli.DONE
    text = (p.directory / "out" / f"{p.symbols['f']:#x}.c").read_text(encoding="utf-8")
    assert "find(rcx, 5, r8, r9);" in text and " is complete" in capsys.readouterr().out
