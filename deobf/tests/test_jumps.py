"""What files of jumps say of where they come from, and what is done with those that do not fit."""

import json

import pytest
from support import function

from deobf.base import cli
from deobf.checking import check_frame, check_jumps, check_read
from deobf.lifting import lift
from deobf.program import jumps
from deobf.program.jumps import Jump, JumpsFile
from deobf.reading import feedback, read_command
from deobf.resolving import analysis, points, resolve
from deobf.running import check_lift, trace
from deobf.steps import likely

SOME = "test ecx, ecx\n je 1f\n lea rax, [rip + 2f]\n jmp rax\n1: mov eax, 1\n ret\n2: mov eax, 2\n ret"
COMMANDS = {
    "lift": lambda p, path, at: lift.main([p, path, at]), "read": lambda p, path, at: read_command.main([p, path, at]), "trace": lambda p, path, at: trace.main([p, path, at, "-o", "/dev/null"]),
    "check-lift": lambda p, path, at: check_lift.main([p, path, at]), "check-read": lambda p, path, at: check_read.main([p, path, at]), "check-frame": lambda p, path, at: check_frame.main([p, path, at]),
    "feedback": lambda p, path, at: feedback.main(["-o", "/dev/null", p, path, at]),
}
OTHERS = {"points": lambda p, path, at: points.main([p, path]), "likely": lambda p, path, at: likely.main([p, path]), "resolve": lambda p, path, at: resolve.main(["--from", path, p])}


def resolved(p, *options, name="f"):
    """The file that `resolve` writes for a function."""
    path = p.directory / "resolved.json"
    resolve.main([str(p.path), hex(p.symbols[name]), "--quiet", "--json", str(path), *options])
    return path


def from_before(path):
    """Makes a file one from before files said what they were made from, and what in them is stale."""
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["made"], data["analysis"]["stale"]
    path.write_text(json.dumps(data), encoding="utf-8")
    jumps.WARNED.clear()
    return path


@pytest.mark.parametrize("command", [*COMMANDS, *OTHERS])
def test_a_file_of_another_program_is_refused(program, capsys, command):
    path = resolved(program(function("f", SOME)))
    other = program(function("f", SOME.replace("eax, 2", "eax, 3")))
    assert (COMMANDS | OTHERS)[command](str(other.path), str(path), hex(other.symbols["f"])) == 2
    assert "is of another program" in capsys.readouterr().err
    # One from before files said so is of another one if that has other code where its blocks end.
    path = from_before(resolved(program(function("f", SOME))))
    other = program(function("f", SOME.replace("mov eax, 1", "nop\n mov eax, 1")))
    assert (COMMANDS | OTHERS)[command](str(other.path), str(path), hex(other.symbols["f"])) == 2
    assert "which has other code at the end of 2 of its 4 blocks" in capsys.readouterr().err


@pytest.mark.parametrize("command", [*COMMANDS, *OTHERS])
def test_a_directory_is_no_program(program, tmp_path, capsys, command):
    p = program(function("f", SOME))
    assert (COMMANDS | OTHERS)[command](str(tmp_path), str(resolved(p)), hex(p.symbols["f"])) == 2
    assert "Is a directory" in capsys.readouterr().err
    assert (COMMANDS | OTHERS)[command](str(tmp_path / "nothing"), str(resolved(p)), hex(p.symbols["f"])) == 2
    assert "No such file" in capsys.readouterr().err


@pytest.mark.parametrize("command", COMMANDS)
def test_code_that_is_not_in_the_file_is_refused(program, capsys, command):
    """It was taken for a function with nothing but an open end."""
    p = program(function("f", SOME) + function("g", SOME))
    assert COMMANDS[command](str(p.path), str(resolved(p)), hex(p.symbols["g"])) == 2
    said = capsys.readouterr().err
    assert f"no code at {p.symbols['g']:#x}" in said and hex(p.symbols["f"]) in said


def test_a_file_says_what_it_was_made_from(program):
    p = program(function("f", SOME))
    path, out = resolved(p, "--conditions", "--timeout", "400"), p.directory / "points.json"
    assert points.main(["--bits", "12", "-o", str(out), str(p.path), str(path)]) == 0
    first, second = JumpsFile.load(path), JumpsFile.load(out)
    assert first.made["program"] == {"name": p.path.name, "sha256": jumps.sha256(p.path), "identity": p.image.identity, "import slots": 0, "with a name": 0}
    assert (first.made["command"], first.made["options"], first.made["stopped"], first.made["from"]) == ("resolve", {"conditions": True, "timeout": 400}, {}, [])
    assert (second.made["command"], second.made["options"]) == ("points", {"bits": 12}) and [m["command"] for m in second.made["from"]] == ["resolve"]
    assert not second.lacks() and not second.of_unknown_origin()


def test_a_file_from_before_is_used_with_one_warning(program, capsys):
    p = program(function("f", SOME))
    path, at = from_before(resolved(p)), hex(p.symbols["f"])
    capsys.readouterr()
    for _ in range(2):
        assert read_command.main([str(p.path), str(path), at]) == 0
    said = capsys.readouterr()
    assert len(said.err.splitlines()) == 1 and "resolve --from" in said.err
    assert "does not say what it was made from" in said.out and "? 1 : 2;" in said.out
    # What is made from it does not know either.
    assert points.main(["--bits", "12", "-o", str(path), str(p.path), str(path)]) == 0
    assert JumpsFile.load(path).of_unknown_origin()


def test_proofs_of_a_file_from_before_are_looked_at_again(program, capsys):
    """Files did not say what was proven with facts that changed since, so a jump could stay proven to go to one of two places."""
    p = program(function("f", SOME))
    path = resolved(p)
    file = JumpsFile.load(path)
    point, = file.results
    file.results[point] = Jump([p.symbols["f"]], "proven")
    file.save(path)
    assert resolve.main(["--from", str(from_before(path)), "--quiet", "--json", str(path), str(p.path)]) == 0
    capsys.readouterr()
    file = JumpsFile.load(path)
    assert len(file.results[point].targets) == 2 and file.stale == set() and not capsys.readouterr().err


@pytest.mark.parametrize("options, why", [(["--limit", "1"], "1 blocks at most"), (["--stop-after", "0.000001"], "the time ran out")])
def test_a_file_says_that_it_is_not_complete(program, capsys, options, why):
    p = program(function("f", SOME))
    path = resolved(p, *options)
    file = JumpsFile.load(path)
    assert why in file.made["stopped"]["resolve"] and file.not_looked_at()[1] and why in "".join(file.lacks())
    if p.symbols["f"] in file.blocks:
        capsys.readouterr()
        assert read_command.main([str(p.path), str(path), hex(p.symbols["f"])]) == cli.INCOMPLETE
        assert "code can be missing" in capsys.readouterr().out
    assert resolve.main(["--from", str(path), "--quiet", "--json", str(path), str(p.path)]) == 0
    assert not JumpsFile.load(path).lacks()


def test_read_is_incomplete_where_its_jumps_are(program, capsys):
    """Its heading said that code can be missing, and its exit code that all was there."""
    p = program(function("f", SOME))
    path, call = resolved(p), [str(p.path), str(p.directory / "resolved.json"), hex(p.symbols["f"])]
    assert read_command.main(call) == cli.DONE and "code can be missing" not in capsys.readouterr().out
    file = JumpsFile.load(path)
    file.stops("points", "the time ran out")
    file.save(path)
    assert read_command.main(call) == cli.INCOMPLETE
    said = capsys.readouterr()
    assert "// deobf: warning[incomplete]: code can be missing: points was stopped\n" in said.out and "incomplete: code can be missing, as the jumps are not complete: points stopped: the time ran out\n" in said.err


def test_a_file_that_is_not_written_to_the_end_is_not_there(program, monkeypatch):
    p = program(function("f", SOME))
    path = resolved(p)
    before = path.read_bytes()
    file = JumpsFile.load(path)

    def full(self, text, **options):
        self.write_bytes(text.encode()[:100])
        raise OSError("no space left")

    monkeypatch.setattr(type(path), "write_text", full)
    with pytest.raises(OSError):
        file.save(path)
    assert path.read_bytes() == before and not list(p.directory.glob(".*"))


@pytest.mark.parametrize("damage", [lambda made: {}, lambda made: [1], lambda made: "x", lambda made: {**made, "program": {"name": "x"}}, lambda made: {**made, "stopped": ["x"]},
                                    lambda made: {key: made[key] for key in made if key != "from"}, lambda made: {**made, "from": [{"command": "resolve"}]}],
                         ids=["nothing", "a list", "a text", "no hash", "stopped", "no from", "from"])
def test_a_file_whose_origin_is_damaged(program, tmp_path, capsys, damage):
    """That ended commands with a traceback, or, for {}, kept them from looking which program it is of. One that deobf keeps is made again."""
    p = program(function("f", SOME))
    path = resolved(p)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["made"] = damage(data["made"])
    path.write_text(json.dumps(data), encoding="utf-8")
    for command in "lift", "read", "feedback":
        assert COMMANDS[command](str(p.path), str(path), hex(p.symbols["f"])) == 2
        assert "is no whole file of jumps" in capsys.readouterr().err
    files = analysis.Files(tmp_path, p.image)
    made = files.get(path.name, "resolve", {}, lambda **options: resolve.resolve(p.image, [p.symbols["f"]], **options).file)
    assert made.made["command"] == "resolve" and JumpsFile.load(path, p.image).blocks == made.blocks


def test_a_file_that_is_none_of_jumps(program, capsys):
    p = program(function("f", SOME))
    path = resolved(p)
    whole = path.read_text(encoding="utf-8")
    for text, why in (whole[:100], "is no file of jumps"), ("[]", "not from this version"), (whole.replace('"facts"', '"fact"'), "is no whole file of jumps"):
        path.write_text(text, encoding="utf-8")
        assert lift.main([str(p.path), str(path), hex(p.symbols["f"])]) == 2
        assert why in capsys.readouterr().err


def test_a_run_that_differs_from_a_call_that_feedback_found():
    """Of a jump that is a call of a function outside, there are no targets: any was reported as wrong."""
    def compared(status, targets, *seen):
        data = {"version": jumps.VERSION, "entries": [1], "calls": [], "failed": {}, "settled": {}, "jumps": {}, "analysis": {
            "blocks": [(1, "jump", 5, ())], "points": [((1, 1), (5, "jmp"))], "results": [((1, 1), (targets, status))], "sides": [], "conditions": [], "facts": [], "exactly": [], "havocked": {}, "tailcalls": []}}
        return check_jumps.compare(JumpsFile(data), {5: dict.fromkeys(seen, 1)}, {}).wrong_targets

    assert not compared("call", [], "outside the driver: 0x7ff0") and not compared("call", [7], 7)
    assert compared("call", [], 7) and compared("call", [7], 9)


def test_a_run_of_trace_that_never_returns(program, tmp_path, capsys):
    p = program(function("f", SOME) + function("ever", "1: jmp 1b"))
    out, ever = str(tmp_path / "run.json"), hex(p.symbols["ever"])
    resolve.main([str(p.path), hex(p.symbols["f"]), ever, "--quiet", "--json", str(path := tmp_path / "both.json")])
    capsys.readouterr()
    assert trace.main(["--runs", "2", "-o", out, str(p.path), str(path)]) == 0 and f"no run returned of 1 functions: {ever}" in capsys.readouterr().err
    assert trace.main(["--runs", "2", "-o", out, str(p.path), str(path), ever]) == 3 and "incomplete: none of the 2 runs returned" in capsys.readouterr().err
