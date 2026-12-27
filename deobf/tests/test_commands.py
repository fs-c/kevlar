"""What the commands say of how they ended: their exit codes, and what they did not do."""

import argparse
import importlib
import itertools
import json
import os
import pickle
import re
import shutil
import signal
import subprocess
import sys
import time
import zlib
from concurrent.futures import ThreadPoolExecutor

import pytest
from support import function
from test_feedback import HIDDEN
from test_imports import SLOTS
from test_likely import presume
from test_points import HASHED

from deobf import __main__ as entry
from deobf.base import cli, plugin, store, workers
from deobf.checking import check_frame, check_jumps, check_read, frame_claims
from deobf.lifting import lift, origins
from deobf.program.jumps import JumpsFile
from deobf.reading import feedback, read_command
from deobf.resolving import conditions, points, resolve, resolver
from deobf.running import check_lift, trace
from deobf.steps import likely

OPEN = "mov rax, [rcx]\n add rax, [rdx]\n jmp rax"
CLOSED = "lea rax, [rip + one]\n jmp rax\none: mov eax, 1\n ret"
COMMANDS = [*(name for name in entry.COMMANDS if name not in ("survey", "status", "check-jumps", "cache")), "check-jumps compare"]  # those that look at a function


@pytest.mark.parametrize("error, code, said", [
    (ValueError("no Expr"), cli.INTERNAL, "Traceback"),
    (KeyError("x"), cli.INTERNAL, "Traceback"),
    (cli.Unusable("opt is missing"), cli.BAD_INPUT, "opt is missing\n"),
    (OSError(28, "No space left on device", "out.json"), cli.BAD_INPUT, "[Errno 28] No space left on device: 'out.json'\n"),
    (ModuleNotFoundError("", name="triton"), cli.BAD_INPUT, "the Python package triton is missing"),
    (ModuleNotFoundError("", name="deobf.nothing"), cli.INTERNAL, "Traceback"),
    (BrokenPipeError(), cli.INCOMPLETE, ""),
], ids=lambda value: type(value).__name__ if isinstance(value, Exception) else "")
def test_a_command_that_fails(monkeypatch, tmp_path, error, code, said):
    """A mistake of deobf exited with 1, as a check does that finds a difference."""
    def failing(arguments):
        raise error

    monkeypatch.setattr(resolve, "main", failing)
    with open(tmp_path / "out", "w+", encoding="utf-8") as out, open(tmp_path / "err", "w+", encoding="utf-8") as err:
        monkeypatch.setattr("sys.stdout", out)
        monkeypatch.setattr("sys.stderr", err)
        assert entry.main(["resolve"]) == code
        err.seek(0)
        assert err.read().startswith(said)


def test_the_codes_are_in_every_help(capsys):
    assert entry.main(["--help"]) == cli.DONE and cli.EXIT_CODES in capsys.readouterr().out
    assert entry.main([]) == entry.main(["nothing"]) == cli.BAD_INPUT and cli.EXIT_CODES in capsys.readouterr().err
    for command in [*COMMANDS, "survey", "status", "cache"]:
        with pytest.raises(SystemExit) as ended:
            entry.main([*command.split(), "--help"])
        assert ended.value.code == 0 and cli.EXIT_CODES in capsys.readouterr().out


@pytest.mark.parametrize("command", COMMANDS)
def test_a_file_that_cannot_be_read(program, capsys, command):
    p = program(function("f", CLOSED))
    p.resolve("f")
    broken, out = p.directory / "broken", ["-o", str(p.directory / "out")] if command in ("feedback", "trace") else []
    broken.write_text("{", encoding="utf-8")
    rva = [] if command in ("points", "likely", "check-jumps compare") else [hex(p.symbols["f"])]
    if command == "check-jumps compare":
        inputs = [[str(broken), str(p.path)], [str(p.jumps), str(broken)], [str(p.jumps), str(p.directory / "missing")]]
    elif command == "resolve":
        inputs = [[str(broken)], [str(p.directory / "missing")], ["--from", str(broken), str(p.path)]]
        inputs = [[*given, *(rva if "--from" not in given else [])] for given in inputs]
    else:
        inputs = [[str(broken), str(p.jumps), *rva], [str(p.path), str(broken), *rva], [str(p.path), str(p.directory / "missing"), *rva]]
    for given in inputs:
        assert entry.main([*command.split(), *out, *given]) == cli.BAD_INPUT, given
        said = capsys.readouterr()
        assert len(said.err.splitlines()) == 1 and "Traceback" not in said.err, said


@pytest.mark.parametrize("code, ends", [(OPEN, cli.INCOMPLETE), (CLOSED, cli.DONE)], ids=["open", "closed"])
def test_a_jump_that_is_left_open(program, capsys, code, ends):
    """read and lift exited with 0, whatever was missing in what they wrote. All say in their last line what is."""
    p = program(function("f", code))
    jumps, rva = p.directory / "jumps.json", hex(p.symbols["f"])
    last = lambda: (capsys.readouterr().err.splitlines() or [""])[-1]
    assert resolve.main(["--json", str(jumps), str(p.path), rva]) == ends and last() == ("incomplete: 1 jumps and calls are left open" if ends else "")
    assert lift.main([str(p.path), str(jumps), rva]) == ends
    assert last() == "incomplete: 1 jumps are left open" if ends else "0 jumps are left open" in last()
    assert read_command.main([str(p.path), str(jumps), rva]) == ends and last().startswith("incomplete: 1 jumps are not resolved") == bool(ends)
    # Without rounds it said the same for both.
    assert feedback.main(["--rounds", "0", "-o", str(p.directory / "out.json"), str(p.path), str(jumps), rva]) == ends and last() == ("incomplete: 1 jumps are left open" if ends else "")


def test_a_jump_to_an_import_is_not_open(program, capsys):
    """feedback listed it as open, and never exited with 0 for a function that ends so."""
    p = program(function("f", "jmp qword ptr [rip + slot]") + SLOTS)
    p.resolve("f")
    for more in [], ["--rounds", "0"]:
        assert feedback.main([*more, "-o", str(p.directory / "out.json"), str(p.path), str(p.jumps), hex(p.symbols["f"])]) == cli.DONE
        assert "open: 0x" not in capsys.readouterr().out


def test_resolve_names_the_callees_that_it_gave_up(program, capsys):
    """It did with --presume only."""
    p = program(function("f", "push rbx\n sub rsp, 0x20\n call g\n lea rbx, [rip + there]\n add rsp, 0x20\n jmp rbx\nthere: pop rbx\n ret")
                + function("g", "\n".join(f"imul rax, rcx\n cmp eax, {i}\n je .Lg{i}\n inc ecx\n.Lg{i}:" for i in range(60)) + "\n ret"))
    resolve.main(["--callee-patience", "0.001", str(p.path), hex(p.symbols["f"])])
    assert f"1 callees took too long to look at, and are taken to follow the calling convention: {p.symbols['g']:#x}\n" in capsys.readouterr().out


def test_feedback_says_when_its_time_ran_out(program, capsys):
    """The last line was "left open: none", as for a file with all that there is. --stop-after was for each time that resolve went on; 0 is no limit."""
    p = program(function("f", HIDDEN.replace("add rax, 3", "test ecx, 1\n je 1f\n inc eax\n1: add rax, 3")) + ".data\nthere: .quad 0\n")
    p.resolve("f")
    for more, said_so, why in ([], False, ""), (["--stop-after", "0", "--stop-each-after", "0"], False, ""), (["--stop-after", "1e-9"], False, "incomplete: the time ran out; 1 jumps are left open\n"), \
            (["--stop-each-after", "1e-9"], True, "incomplete: resolve did not come to its end\n"):
        assert feedback.main(["--read", *more, "-o", str(p.directory / "out.json"), str(p.path), str(p.jumps), hex(p.symbols["f"])]) == (cli.INCOMPLETE if why else cli.DONE)
        said, last = capsys.readouterr()
        assert ("the time ran out: 0 jumps and calls and 2 known blocks were not looked at" in said) == said_so and last.endswith(why) and ("incomplete" in last) == bool(why)


@pytest.mark.parametrize("more", [[], ["--calls"]], ids=["one", "several"])
def test_a_limit_that_was_reached(program, capsys, more):
    """Nothing is open in the one block that it looked at, and the exit code was 0."""
    p = program(function("f", "test ecx, ecx\n je 1f\n mov eax, 1\n ret\n1: xor eax, eax\n ret"))
    jumps, common = p.directory / "jumps.json", ["--quiet", *more, str(p.path), hex(p.symbols["f"])]
    assert resolve.main(["--limit", "1", "--json", str(jumps), *common]) == cli.INCOMPLETE
    assert "stopped at --limit 1" in capsys.readouterr().out and len(json.loads(jumps.read_text(encoding="utf-8"))["leaders"]) == 1
    assert resolve.main(["--limit", "100", *common]) == cli.DONE and "--limit" not in capsys.readouterr().out


FAULTS = "mov rax, 0x800000000000\n mov rax, [rax]\n ret"  # no address of x64


def test_a_check_of_read_that_compared_nothing(program, capsys):
    """That all runs faulted, or that the function was declined, looked like a success."""
    p = program(function("f", FAULTS) + function("g", "vmcall\n mov eax, 1\n ret") + function("h", "mov eax, 1\n ret"))
    for name, why in ("f", "5 of 5 runs faulted"), ("g", "it uses vmcall"):
        p.resolve(name)
        assert check_read.main(["--runs", "5", str(p.path), str(p.jumps)]) == cli.NOTHING
        said = capsys.readouterr()
        assert said.out.splitlines() == [f"{p.symbols[name]:#x}: could not be checked: {why}", f"nothing could be checked: {why}"] and f"nothing was compared of {p.symbols[name]:#x}" in said.err, said
    jumps, both = p.directory / "both.json", [hex(p.symbols[name]) for name in ("f", "h")]
    resolve.main(["--json", str(jumps), str(p.path), *both])
    capsys.readouterr()
    assert check_read.main(["--runs", "5", str(p.path), str(jumps)]) == cli.INCOMPLETE
    said = capsys.readouterr()
    assert "5 runs compared, 0 differ, 5 faulted" in said.out and said.err == f"incomplete: nothing was compared of {both[0]}\n"


def test_the_last_line_of_a_check_of_read(program, capsys):
    """Where the function goes on past a jump that is open, what comes then was not compared."""
    p = program(function("f", "mov rax, 0x123456789\n cmp rcx, rax\n jne 1f\n mov rdx, r8\n1: " + OPEN))
    p.resolve("f")
    assert check_read.main(["--runs", "4", str(p.path), str(p.jumps)]) == cli.INCOMPLETE
    last = capsys.readouterr().out.splitlines()[-1]
    assert re.fullmatch(r"nothing could be checked: (\d of 4 runs faulted, )?[1-4] of 4 runs came to what is left open(, \d of 4 runs faulted)?; \d of \d blocks were entered by no run", last), last


def test_a_comparison_with_a_run_that_has_none_of_the_jumps(program, capsys):
    p = program(function("f", OPEN) + function("g", CLOSED))
    p.resolve("g")
    run, site = p.directory / "run", next(iter(json.loads(p.jumps.read_text(encoding="utf-8"))["jumps"]))
    run.mkdir()
    (run / "kevlar.log").write_text(f"Mapped 'DriverImage' at {p.image.base:#x} (size {len(p.image.data):#x})\n", encoding="utf-8")
    events = lambda *lines: (run / "events.jsonl").write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    compare = lambda: check_jumps.main(["compare", str(p.jumps), str(run)])
    events({"kind": "call"})
    assert compare() == cli.NOTHING and "neither probes" in capsys.readouterr().err
    probe = {"kind": "probe", "rva": site, "instruction": "jmp rax", "registers": {"rax": hex(p.image.base + p.symbols["one"])}}
    events(probe)
    assert compare() == cli.DONE and not capsys.readouterr().err
    probe["registers"]["rax"] = hex(p.image.base)
    events(probe)
    assert compare() == cli.DIFFERS
    p.resolve("one")
    assert check_jumps.main(["probes", str(p.jumps)]) == cli.NOTHING and "no jumps to probe" in capsys.readouterr().err


@pytest.mark.parametrize("code, why", [(FAULTS, "always faulted"), ("call g\n ret", "no block of the function is a unit")], ids=["faults", "no unit"])
def test_a_check_of_a_lift_that_compared_nothing(program, code, why):
    p = program(function("f", code) + function("g", "imul eax, ecx\n test ecx, ecx\n je 1f\n inc eax\n1: ret"))
    p.resolve("f")
    code, said = p.check_units("f")
    assert code == cli.NOTHING and why in said, said


@pytest.mark.parametrize("code, why", [("push rbx\n " + FAULTS.replace("ret", "pop rbx\n ret"), "no trial ran to its end"), ("mov eax, 1\n ret", "its own")], ids=["faults", "no frame"])
def test_a_check_of_a_frame_that_compared_nothing(program, capsys, code, why):
    p = program(function("f", code))
    p.resolve("f")
    for command in (check_frame, frame_claims) if "rax" in code else (check_frame,):
        assert command.main(["--trials", "2", str(p.path), str(p.jumps), hex(p.symbols["f"])]) == cli.NOTHING
    assert why in capsys.readouterr().err


def test_presumptions_that_are_not_tried(program, capsys):
    """One whose block does not run to its end looked like one that holds."""
    p = program(function("f", "mov rax, 0x800000000000\n mov rax, [rax]\n cmp ecx, 5\nsite: je 1f\n mov eax, 1\n ret\n1: mov eax, 2\n ret"))
    p.resolve("f")
    assert likely.main([str(p.path), str(p.jumps)]) == cli.NOTHING and "has no presumptions" in capsys.readouterr().err
    path = presume(p, "f", ["rcx"], 0x99999999999, None)
    assert likely.main([str(p.path), str(path)]) == cli.NOTHING
    assert f"to the jump: {p.symbols['site']:#x} (in {p.symbols['f']:#x})\nnothing was checked\n" in capsys.readouterr().err


def killed_in_a_worker(function):
    """The function, but that a process other than this one is killed there, as by Linux when memory runs out."""
    here = os.getpid()

    def killed(*arguments, **options):
        if os.getpid() != here:
            os.kill(os.getpid(), signal.SIGKILL)
        return function(*arguments, **options)

    return killed


CHOICE = "test ecx, 1\n lea rax, [rip + one]\n lea rdx, [rip + two]\n cmove rax, rdx\n jmp rax\none: mov eax, 1\n ret\ntwo: mov eax, 2\n ret"
TWO_WAY = function("f", "push rbx\n mov rbx, rcx\n test ecx, 1\n je 1f\n inc rbx\n1: test ecx, 2\n je 2f\n inc rbx\n2: test ecx, 4\n je 3f\n inc rbx\n3: mov rax, rbx\n pop rbx\n ret")


def test_a_process_that_is_killed_loses_what_it_was_at(capsys):
    """And no more: all that was not done by then was given up, and what the others were at."""
    assert list(workers.each(killed_at_5, range(40), 2, "numbers")) == [workers.Killed if n == 5 else n for n in range(40)]
    assert capsys.readouterr().err == f"{workers.KILLED}: 1 of 40 numbers were not looked at. Fewer --jobs need less memory.\n"
    assert list(workers.each(abs, range(-9, 0), 3, "numbers")) == [*range(9, 0, -1)] and not list(workers.each(abs, [], 3, "numbers"))


def test_what_a_process_raises_is_raised():
    """With where that was, and once the results before it are there. What cannot be sent is a mistake, too."""
    for function, error, where in (lambda n: 6 // (3 - n), ZeroDivisionError, "6 // (3 - n)"), (lambda n: n if n < 3 else lambda: n, Exception, "connection.send(found)"):
        done = workers.each(function, range(9), 2, "numbers")
        assert len([next(done) for _ in range(3)]) == 3
        with pytest.raises(error) as raised:
            next(done)
        assert where in str(raised.value.__cause__)


def killed_at_5(number):
    if number == 5:
        os.kill(os.getpid(), signal.SIGKILL)
    time.sleep(0.01)
    return number


@pytest.mark.parametrize("command, module, name", [
    ("resolve --exact", resolver.Resolver, "exact_sides"), ("resolve --conditions", conditions, "condition"), ("resolve --calls", resolver, "Clock"),
    ("points", points, "examine"), ("likely", likely, "choices"),
    ("check-lift", check_lift, "random_state"), ("check-read", check_read, "check"), ("trace", trace, "trace"),
])
def test_a_process_that_is_killed(program, monkeypatch, capsys, command, module, name):
    """The command waited for it for ever, or ended with a traceback and without what it had found."""
    p = program(TWO_WAY + function("g", CHOICE))
    jumps, out, rvas = p.directory / "jumps.json", p.directory / "out.json", [hex(p.symbols[label]) for label in ("f", "g")]
    resolve.main(["--json", str(jumps), str(p.path), *rvas])
    if command == "likely":
        file = JumpsFile.load(jumps)
        file.presumed = {leader: {"kind": "branch", "never": 0, "keep": block.next[0], "inputs": ["rcx"], "target": "0x5"} for leader, block in file.blocks.items() if block.kind == "branch"}
        file.save(jumps)
    capsys.readouterr()
    monkeypatch.setattr(module, name, killed_in_a_worker(getattr(module, name)))
    if command.startswith("resolve"):
        given = ["--json", str(out), str(p.path), *(rvas if command.endswith("--calls") else [rvas[command.endswith("--conditions")]])]
    else:
        given = [*(() if command.startswith("check") else ("-o", str(out))), str(p.path), str(jumps), *([rvas[0]] if command == "check-lift" else [])]
    assert entry.main([*command.split(), "--jobs", "2", *given]) == cli.INCOMPLETE
    assert "a process was killed" in capsys.readouterr().err
    if not command.startswith("check"):
        found = json.loads(out.read_text(encoding="utf-8"))
        assert command in ("trace", "resolve --calls") or len(found["leaders"]) >= 3


@pytest.mark.parametrize("command, cut", [
    ("resolve", 3), ("resolve", 12), ("resolve", 40), ("resolve --callee-patience 100", 12), ("points --bits 16 --stop-after 100", 1), ("points --bits 16 --stop-after 100", 9),
    ("resolve --exact --jobs 2", (resolver.Resolver, "exact_sides")), ("resolve --conditions --jobs 2", (conditions, "condition")), ("points --bits 16 --jobs 2", (points, "examine")),
], ids=str)
def test_what_was_cut_off_is_not_kept(program, monkeypatch, command, cut):
    """What is kept is what a run to the end keeps, and the next one finds as much as one without the cache. cut: how often the clock is asked before the time is up, or where a process is killed."""
    never = f"mov eax, ecx\n {HASHED}\n mov r11, 0x123456789ABCDEF\n cmp rax, r11\n je 4f\n"  # which points presumes
    p = program(TWO_WAY.replace("mov rax, rbx", never + " call h\n lea rdx, [rip + 4f]\n jmp rdx\n4: call h\n mov rax, rbx") + function("g", CHOICE) + function("h", "test ecx, ecx\n je 1f\n mov eax, 1\n1: ret"))
    jumps, out, rva = p.directory / "jumps.json", p.directory / "out.json", hex(p.symbols["g" if "conditions" in command else "f"])
    resolve.main(["--json", str(jumps), str(p.path), rva])
    store.main(["clear"])
    monkeypatch.setattr(store, "WORTH", 0)

    def run(*options):
        code = entry.main([*command.split(), *options, "-o", str(out), str(p.path), rva if command.startswith("resolve") else str(jumps)])
        return code, json.loads(out.read_text(encoding="utf-8"))

    def kept():
        out = {}
        for stage, key, value in store.database().execute("SELECT stage, key, value FROM entries WHERE stage != 'code'"):
            value = pickle.loads(zlib.decompress(value))
            out |= {(key, at): found for at, found in value.items()} if stage == "paths" else {(stage, key): value}
        return out

    whole = run("--no-cache")
    with monkeypatch.context() as patched:
        if isinstance(cut, int):
            asked = itertools.count()
            patched.setattr(resolver.Clock, "ran_out", lambda self: next(asked) >= cut)
        else:
            patched.setattr(*cut, killed_in_a_worker(getattr(*cut)))
        code, part = run()
        assert code == cli.INCOMPLETE and part != whole[1]
    before = kept()
    assert run() == whole == run()
    store.main(["clear"])
    points.SEARCHED.clear()  # as in another process
    run()
    after = kept()
    assert not {at: found for at, found in before.items() if at in after and after[at] != found} and (before.keys() & after.keys() or command.startswith("points"))


@pytest.fixture
def llvm(tmp_path, monkeypatch):
    """Has only the tools in PATH that it is called with, each of a version: ones that say it and do no more."""
    def install(**versions):
        forget()
        shutil.rmtree(tmp_path / "bin", ignore_errors=True)
        (tmp_path / "bin").mkdir()
        for name, version in versions.items():
            path = tmp_path / "bin" / {"clangxx": "clang++", "lld": "ld.lld", "nm": "llvm-nm", "config": "llvm-config"}.get(name, name)
            path.write_text(f"#!/bin/sh\necho 'LLVM version {version}'\n", encoding="utf-8")
            path.chmod(0o755)
        monkeypatch.setenv("PATH", str(tmp_path / "bin"))

    def forget():
        for cached in plugin.tool, plugin.others, plugin.version, plugin.library:
            cached.cache_clear()

    yield install
    forget()


@pytest.mark.parametrize("command, missing", [("points", "clang"), ("read", "opt"), ("lift --opt", "opt"), ("feedback", "opt"), ("origins", "opt"),
                                              ("check-read", "ld.lld"), ("check-lift", "ld.lld"), ("check-frame", "ld.lld"), ("frame-claims", "ld.lld"), ("resolve --presume", "clang")])
def test_a_tool_that_is_missing_is_named(program, llvm, capsys, command, missing):
    """It was "No such file or directory: 'clang'", from points after all that comes before it uses that."""
    p = program(TWO_WAY)
    p.resolve("f")
    llvm(**{name: "23.1.5" for name in ("opt", "clang", "nm") if name != missing})
    given = [str(p.path)] + [str(p.jumps)] * (command != "resolve --presume") + [hex(p.symbols["f"])] * (command != "points")
    assert entry.main([*command.split(), *(["-o", str(p.directory / "out.json")] if command == "feedback" else []), *given]) == cli.BAD_INPUT
    assert capsys.readouterr().err.endswith(f"{missing} is not in PATH: this needs the tools of LLVM 23\n") and not (p.directory / "out.json").exists()


def test_another_version_of_llvm_is_told_once(llvm, capsys):
    llvm(opt="21.1.8", clang="21.1.8", lld="24.0.0", nm="23.1.5")
    plugin.need("opt", "clang", "ld.lld", "llvm-nm", "opt")
    old, new = capsys.readouterr().err.splitlines()
    assert "LLVM 21.1.8 is installed" in old and "passes need 22" in old and "LLVM 24.0.0 is installed" in new and "passes" not in new


@pytest.fixture
def built(tmp_path, monkeypatch):
    """A copy of native/ and of what was built of it, where the commands look for it."""
    shutil.copytree(plugin.ROOT / "native", tmp_path / "native")
    (tmp_path / ".build").mkdir()
    for library in (plugin.ROOT / ".build").glob("*.so"):
        shutil.copy(library, tmp_path / ".build")
    monkeypatch.setattr(plugin, "ROOT", tmp_path)
    plugin.library.cache_clear()
    yield tmp_path
    plugin.library.cache_clear()


@pytest.mark.parametrize("command, source", [("lift --opt", "Sinks.cpp"), ("check-frame", "Sinks.cpp"), ("frame-claims", "Sinks.cpp"), ("origins", "Origins.cpp")])
def test_a_pass_that_is_not_built(program, built, monkeypatch, capsys, command, source):
    """The commands that need it say so before they do anything."""
    p = program(TWO_WAY)
    p.resolve("f")
    (library := (built / ".build" / source).with_suffix(".so")).unlink()
    run = lambda *options: entry.main([*command.split(), *options, str(p.path), str(p.jumps), hex(p.symbols["f"])])
    with monkeypatch.context() as patched:
        patched.setattr(lift.Function, "__init__", lambda *_: pytest.fail("it began"))
        assert run() == cli.BAD_INPUT
    assert capsys.readouterr().err == f"{library} is missing: `mise run build` in {built} makes it, or says what that needs\n"
    assert command != "lift --opt" or run("--no-outline") == cli.DONE


def test_a_library_that_does_not_fit(built, llvm):
    version = plugin.tool("opt")[1]
    assert plugin.library(plugin.SINKS) == built / ".build" / "Sinks.so"
    llvm(opt="24.1.0")
    assert plugin.library("termination.c")  # which is for any
    with pytest.raises(cli.Unusable, match=rf"^\S+Sinks.so was built for LLVM {version}, and opt is of 24.1.0: `mise run build` in \S+ makes one for that, or says what it needs$"):
        plugin.library(plugin.SINKS)
    llvm(opt=version)
    with (built / "native" / "Sinks.cpp").open("a", encoding="utf-8") as file:
        file.write("// changed\n")
    with pytest.raises(cli.Unusable, match=r"^\S+Sinks.so was built from another version of Sinks.cpp: `mise run build` in \S+ makes it anew$"):
        plugin.library(plugin.SINKS)
    (built / ".build" / "Origins.so").write_bytes(b"")  # that is being written
    with pytest.raises(cli.Unusable, match="another version of Origins.cpp"):
        plugin.library(plugin.ORIGINS)


@pytest.mark.skipif(shutil.which("cmake") is None, reason="cmake is not in PATH")
def test_the_build(built, tmp_path):
    """What it writes is of the source that is there, and of nothing else. Without an LLVM for the passes, there is the rest."""
    shutil.rmtree(built / ".build")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "opt").write_text("#!/bin/sh\necho 'LLVM version 21.1.8'\n", encoding="utf-8")
    (tmp_path / "bin" / "opt").chmod(0o755)
    environment = {**os.environ, "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}"}

    def build():
        plugin.library.cache_clear()
        run = lambda *command: subprocess.run(["cmake", *command], cwd=built, env=environment, capture_output=True, text=True, check=True)
        said = run("-S", "native", "-B", ".build").stderr
        run("--build", ".build")
        return " ".join(said.split())

    said = build()
    assert "opt is of LLVM 21.1.8, and they need 22 or newer. `lift --opt`, `check-frame`, `frame-claims` and `origins` will not work" in said
    first = plugin.library("termination.c").stat()
    assert [path.name for path in (built / ".build").glob("*.so")] == ["termination.so"]
    build()
    assert plugin.library("termination.c").stat() == first
    old = (built / "native" / "termination.c").stat()
    with (built / "native" / "termination.c").open("a", encoding="utf-8") as file:
        file.write("/* changed */\n")
    os.utime(built / "native" / "termination.c", (old.st_atime, old.st_mtime))  # as that of a copy
    build()
    assert plugin.library("termination.c").stat() != first


def python(code, **environment):
    """What another process says of it: (exit code, stdout, stderr)."""
    done = subprocess.run([sys.executable, "-c", code], cwd=cli.ROOT, env={**os.environ, "PYTHONPATH": str(cli.ROOT), **environment}, capture_output=True, text=True)
    return done.returncode, done.stdout, done.stderr


def test_no_command_builds_anything(program, built):
    """Not when it is imported either, and several at once only load what is there. A compiler that is started fails."""
    p = program(TWO_WAY)
    (built / "bin").mkdir()
    for name in "clang", "clang++", "cc", "c++", "gcc", "g++", "cmake", "make", "ninja", "llvm-config":
        (built / "bin" / name).write_text(f"#!/bin/sh\necho > {built}/started\nexit 1\n", encoding="utf-8")
        (built / "bin" / name).chmod(0o755)
    (built / "bin" / "opt").symlink_to(plugin.tool("opt")[0])
    run = lambda command: python(f"import pathlib, sys\nfrom deobf import __main__\nfrom deobf.base import plugin\nplugin.ROOT = pathlib.Path({str(built)!r})\nsys.exit(__main__.main({command!r}.split()))", PATH=str(built / "bin"))
    files = lambda: {path: path.stat().st_mtime_ns for path in (built / ".build").iterdir()}
    before, given = files(), f"{p.path} {p.directory}/f.json {p.symbols['f']:x}"
    with ThreadPoolExecutor(4) as several:
        assert [code for code, *_ in several.map(run, [f"resolve -o {p.directory}/{name}.json {p.path} {p.symbols['f']:x}" for name in "fghi"])] == [cli.DONE] * 4
        assert [code for code, *_ in several.map(run, [f"{command} {given}" for command in ("lift --opt", "origins", "read")])] == [cli.DONE] * 3
    (built / ".build" / "termination.so").unlink()
    assert run("resolve --help")[::2] == (cli.BAD_INPUT, f"{built}/.build/termination.so is missing: `mise run build` in {built} makes it, or says what that needs\n")
    assert [run(command)[0] for command in ("--help", "check-jumps --help", "cache")] == [cli.DONE] * 3
    assert files() == {path: at for path, at in before.items() if path.name != "termination.so"} and not (built / "started").exists()


def test_triton_is_only_taken_from_the_solver():
    """Who imports it before would have it ask Bitwuzla without a limit."""
    code, _, said = python("import triton\nimport deobf.resolving.resolver")
    assert code and "import deobf.base.solver before triton" in said
    of = [path.name for path in (plugin.ROOT / "deobf").rglob("*.py") if re.search(r"^\s*(import|from) triton", path.read_text(encoding="utf-8"), re.M)]
    assert of == ["solver.py"]


def test_the_launcher_works_from_any_directory(tmp_path):
    """python -m deobf needs deobf/ as the current directory, with files relative to that, and takes modules from it."""
    (tmp_path / "json.py").write_text("raise SystemExit('not this one')\n", encoding="utf-8")
    root = tmp_path / "root"  # the code may be a copy ($DEOBF_CODE), which has no .venv
    (root / "bin").mkdir(parents=True)
    shutil.copy(plugin.ROOT / "bin" / "deobf", root / "bin")
    (root / "deobf").symlink_to(plugin.ROOT / "deobf")
    (root / ".venv").symlink_to(sys.prefix)
    (tmp_path / "deobf").symlink_to(root / "bin" / "deobf")
    ran = lambda *arguments: subprocess.run([tmp_path / "deobf", *arguments], cwd=tmp_path, capture_output=True, text=True)
    assert ran("resolve", "--help").returncode == 0 and "exit codes" in ran("--help").stdout
    done = ran("resolve", "no.sys", "0x1000")
    assert done.returncode == cli.BAD_INPUT and "no.sys" in done.stderr


def arguments_of(name, monkeypatch):
    """[(command, argument)] of all that a command takes."""
    parsers, parse = [], argparse.ArgumentParser.parse_args
    with monkeypatch.context() as patched, pytest.raises(SystemExit):
        patched.setattr(argparse.ArgumentParser, "parse_args", lambda parser, *given: parsers.append(parser) or parse(parser, ["--help"]))
        importlib.import_module(f"deobf.{entry.COMMANDS[name]}").main([])
    for parser in parsers:
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                parsers += action.choices.values()
            else:
                yield parser.prog, action


@pytest.mark.parametrize("name", entry.COMMANDS)
def test_help_says_what_each_argument_is(name, monkeypatch, capsys):
    """24 of them had none. What several commands take has the same name in all."""
    for command, action in arguments_of(name, monkeypatch):
        assert action.help, (command, action.option_strings or action.dest)
        assert "--output" in action.option_strings or "-o" not in action.option_strings


def test_the_same_argument_is_read_the_same(program, capsys):
    """origins took an RVA without 0x for a decimal number, or for none."""
    p = program(TWO_WAY)
    rva, out = f"{p.symbols['f']:x}", p.directory / "jumps.json"
    for option in "-o", "--output", "--json":
        out.unlink(missing_ok=True)
        assert resolve.main([option, str(out), str(p.path), rva]) == cli.DONE and out.exists()
    assert origins.main([str(p.path), str(out), rva]) == cli.DONE
    capsys.readouterr()
    for wrong, said in (["-o", str(p.directory / "no" / "out.json")], "there is no directory"), (["-o", str(p.directory)], "is a directory"), (["--jobs", "0"], "0 is less than 1"):
        with pytest.raises(SystemExit) as ended:
            points.main([*wrong, str(p.path), str(out)])
        assert ended.value.code == cli.BAD_INPUT and said in capsys.readouterr().err
    for command, runs in (check_read, "0"), (check_read, "-3"), (trace, "0"):  # trace ended with 0 then
        with pytest.raises(SystemExit) as ended:
            command.main(["--runs", runs, str(p.path), str(out), rva])
        assert ended.value.code == cli.BAD_INPUT and f"{runs} is less than 1" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["resolve", "points", "likely", "feedback", "trace", "frame-claims", "check-jumps", "lift", "read", "lift --trusted", "read --assumed"])
def test_an_output_is_written_as_a_whole_or_not_at_all(program, monkeypatch, capsys, command):
    """Some wrote in place, so that a disk that was full left half a file where one was. That a directory cannot be written was said after the work."""
    p = program(TWO_WAY)
    p.resolve("f")
    f, out, (command, *option) = hex(p.symbols["f"]), p.directory / "there" / "out", command.split()
    out.parent.mkdir()
    out.write_text("before", encoding="utf-8")
    given = {"resolve": [p.path, f], "points": ["--bits", "10", p.path, p.jumps], "likely": [p.path, p.jumps], "check-jumps": [p.jumps], "trace": ["--runs", "2", p.path, p.jumps]}
    call = [command, *["probes"] * (command == "check-jumps"), *(option or ["-o"]), str(out), *map(str, given.get(command, [p.path, p.jumps, f]))]
    writes, real = [], type(out).write_text

    def full(self, text, **options):
        if self.parent != out.parent:  # what is for the tools of LLVM
            return real(self, text, **options)
        writes.append(self.name)
        self.write_bytes(text.encode()[:3])
        raise OSError("no space left")

    with monkeypatch.context() as patched:
        patched.setattr(type(out), "write_text", full)
        assert entry.main(call) != cli.DONE and "no space left" in capsys.readouterr().err
    assert writes and out.read_text(encoding="utf-8") == "before" and list(out.parent.iterdir()) == [out]
    for path, mode in (out, 0o400), (out.parent, 0o500):
        before = path.stat().st_mode
        path.chmod(mode)
        with pytest.raises(SystemExit) as ended:
            entry.main(call)
        assert ended.value.code == cli.BAD_INPUT and "cannot be written" in capsys.readouterr().err
        path.chmod(before)
    assert entry.main(call) in (cli.DONE, cli.INCOMPLETE, cli.NOTHING) and out.read_text(encoding="utf-8") != "before"
