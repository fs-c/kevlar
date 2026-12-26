"""What the commands say of how they ended: their exit codes, and what they did not do."""

import json

import pytest
from support import function
from test_imports import SLOTS

from deobf import __main__ as entry
from deobf import cli, feedback, lift, read, resolve

OPEN = "mov rax, [rcx]\n add rax, [rdx]\n jmp rax"
CLOSED = "lea rax, [rip + one]\n jmp rax\none: mov eax, 1\n ret"
COMMANDS = [*(name for name in entry.COMMANDS if name != "check-jumps"), "check-jumps compare"]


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
    for command in COMMANDS:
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
    """read and lift exited with 0, whatever was missing in what they wrote."""
    p = program(function("f", code))
    jumps, rva = p.directory / "jumps.json", hex(p.symbols["f"])
    assert resolve.main(["--json", str(jumps), str(p.path), rva]) == ends
    capsys.readouterr()
    assert lift.main([str(p.path), str(jumps), rva]) == ends
    assert f"{int(ends != cli.DONE)} jumps are left open" in capsys.readouterr().err
    assert read.main([str(p.path), str(jumps), rva]) == ends
    assert ("1 jumps are not resolved" in capsys.readouterr().err) == (ends != cli.DONE)
    # Without rounds it said the same for both.
    assert feedback.main(["--rounds", "0", "-o", str(p.directory / "out.json"), str(p.path), str(jumps), rva]) == ends


def test_a_jump_to_an_import_is_not_open(program, capsys):
    """feedback listed it as open, and never exited with 0 for a function that ends so."""
    p = program(function("f", "jmp qword ptr [rip + slot]") + SLOTS)
    p.resolve("f")
    for more in [], ["--rounds", "0"]:
        assert feedback.main([*more, "-o", str(p.directory / "out.json"), str(p.path), str(p.jumps), hex(p.symbols["f"])]) == cli.DONE
        assert "open: 0x" not in capsys.readouterr().out


@pytest.mark.parametrize("more", [[], ["--calls"]], ids=["one", "several"])
def test_a_limit_that_was_reached(program, capsys, more):
    """Nothing is open in the one block that it looked at, and the exit code was 0."""
    p = program(function("f", "test ecx, ecx\n je 1f\n mov eax, 1\n ret\n1: xor eax, eax\n ret"))
    jumps, common = p.directory / "jumps.json", ["--quiet", *more, str(p.path), hex(p.symbols["f"])]
    assert resolve.main(["--limit", "1", "--json", str(jumps), *common]) == cli.INCOMPLETE
    assert "stopped at --limit 1" in capsys.readouterr().out and len(json.loads(jumps.read_text(encoding="utf-8"))["leaders"]) == 1
    assert resolve.main(["--limit", "100", *common]) == cli.DONE and "--limit" not in capsys.readouterr().out
