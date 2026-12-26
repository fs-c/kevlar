"""What resolve, points and feedback give to code that calls them, instead of what they print."""

import json

from support import function

from deobf import analysis, cli, feedback, points, read, resolve
from deobf.jumps import JumpsFile

HASHED = "mov rax, 0x9E3779B97F4A7C15\n imul rcx, rax\n mov rax, 0x123456789ABCDEF\n cmp rcx, rax\n je 1f\n mov eax, 1\n ret\n1: mov eax, 2\n ret"


def test_a_function_is_resolved_without_a_word(program, capsys):
    p = program(function("f", "test ecx, ecx\n je 1f\n lea rax, [rip + 2f]\n jmp rax\n1: mov eax, 1\n ret\n2: mov eax, 2\n ret"))
    path, said = p.directory / "jumps.json", []
    file, found = resolve.resolve(p.image, [p.symbols["f"]], timeout=400, tell=said.append)
    assert not file.lacks() and file.made["options"] == {"timeout": 400} and found.blocks.keys() == file.blocks.keys()
    assert not said and capsys.readouterr() == ("", "")
    assert resolve.main(["--timeout", "400", "-o", str(path), str(p.path), hex(p.symbols["f"])]) == cli.DONE
    assert JumpsFile.load(path).data() == file.copy().data()
    # From one that is not complete, which stays as it is.
    first = resolve.resolve(p.image, [p.symbols["f"]], limit=1).file
    before = first.text()
    assert "1 blocks at most" in first.stopped["resolve"] and first.lacks()
    more = resolve.resolve(p.image, start=first).file
    assert first.text() == before and more.blocks == file.blocks and more.jumps() == file.jumps() and [made["options"] for made in more.made["from"]] == [{"limit": 1}]


def test_several_entries_say_how_far_they_are(program, capsys):
    p = program(function("f", "mov eax, 1\n ret") + function("g", "mov eax, 2\n ret"))
    said = []
    file = resolve.resolve(p.image, [p.symbols["f"], p.symbols["g"]], jobs=2, tell=said.append).file
    assert len(file.blocks) == 2 and len(said) == 2 and "2 of 2 entries, 2 blocks" in said[-1] and capsys.readouterr() == ("", "")


def test_conditions_are_presumed_in_another_file(program, capsys):
    p = program(function("f", HASHED))
    file = resolve.resolve(p.image, [p.symbols["f"]]).file
    before = file.text()
    found = points.presume(p.image, file, bits=12)
    assert file.text() == before and list(found.file.presumed) == [p.symbols["f"]] and found.unfinished is None
    assert found.counts["presumed one-way"] == found.searched == found.looked_at == 1 and "never goes to" in found.lines[p.symbols["f"]]
    assert found.file.made["command"] == "points" and found.file.made["options"] == {"bits": 12} and found.file.made["from"][0]["command"] == "resolve"
    late = points.presume(p.image, file, bits=12, stop_after=1e-9)
    assert not late.file.presumed and late.unfinished in late.file.stopped["points"] and capsys.readouterr() == ("", "")


HIDDEN_CALL = """sub rsp, 0x28
 lea rax, [rip + back]
 push rax
 mov rax, [rip + there]
 jmp rax
back: add rax, 3
 add rsp, 0x28
 ret"""


def test_feedback_says_why_it_ended(program, capsys):
    p = program(function("f", HIDDEN_CALL) + ".data\nthere: .quad 0\n")
    f, said, kept = p.symbols["f"], [], []
    file = resolve.resolve(p.image, [f]).file
    before = file.text()
    all_ = feedback.go_on(p.image, file, f, read=True, tell=said.append, save=kept.append)
    assert file.text() == before and p.symbols["back"] in all_.file.blocks and not (all_.open or all_.hidden or all_.partial or all_.failed or all_.why)
    assert any("calls a function outside" in line for line in said) and [p.symbols["back"] in one.blocks for one in kept] == [False, True, True, True]
    for options, why in ({"rounds": 1}, "still finding targets after 1 rounds"), ({"in_all": 0}, "the time ran out"):
        went = feedback.go_on(p.image, file, f, read=True, **options)
        assert why in went.why and why in went.file.stopped["feedback"] and went.file.made["options"] == {"read": True, **options}
    # That time is for resolve, too.
    assert feedback.go_on(p.image, file, f, read=True, stop_after=1e-9).why == "resolve did not come to its end"
    assert capsys.readouterr() == ("", "")


def test_a_run_of_feedback_that_is_interrupted(program, monkeypatch, capsys):
    p = program(function("f", HIDDEN_CALL) + ".data\nthere: .quad 0\n")
    p.resolve("f")
    out, rounds, look = p.directory / "out.json", [], feedback.look_reading

    def interrupted(*given):
        rounds.append(1)
        if len(rounds) == 2:
            raise KeyboardInterrupt
        return look(*given)

    monkeypatch.setattr(feedback, "look_reading", interrupted)
    assert feedback.main(["--read", "-o", str(out), str(p.path), str(p.jumps), hex(p.symbols["f"])]) == cli.INCOMPLETE
    file = JumpsFile.load(out)
    assert p.symbols["back"] in file.blocks and file.stopped == {"feedback": "it was interrupted"} and "stopped: " in capsys.readouterr().err


def test_a_piece_is_closed_by_what_feedback_says(program, tmp_path, monkeypatch, capsys):
    """What it printed was searched for "left open: none", which said nothing of why it ended."""
    p = program(function("f", "sub rsp, 0x28\n call piece\n add rsp, 0x28\n ret") + '.section .prot,"xr"\npiece: push r9\n sub rsp, 0x20\n' + HIDDEN_CALL.replace("sub rsp, 0x28\n", "").replace("add rsp, 0x28\n", "add rsp, 0x20\n pop r9\n") + "\n.data\nthere: .quad 0\n")
    p.resolve("f")
    piece = p.symbols["piece"]
    files = read.fetch(p.image, analysis.load(p.image, p.jumps), tmp_path / "closed")
    assert [file.name for file in files] == [f"piece-{piece:x}.points.json"]
    file = JumpsFile.load(files[0])
    commands, made = [], file.made
    while made:
        commands.append(made["command"])
        made = (made["from"] or [None])[0]
    assert commands == ["points", "feedback", "resolve"] and p.symbols["back"] in file.blocks and not file.lacks()
    monkeypatch.setattr(read, "PIECE_ROUNDS", 1)  # which finds where it goes, and ends before it looks at that
    assert read.fetch(p.image, analysis.load(p.image, p.jumps), tmp_path / "open") == []
    kept = json.loads((tmp_path / "open" / f"piece-{piece:x}.closed.json").read_text())
    assert kept["none"] == "some of its jumps stay open" and kept["made"]["options"]["rounds"] == 1 and capsys.readouterr().out == ""
    monkeypatch.setattr(feedback, "go_on", None)  # that is known then
    assert read.fetch(p.image, analysis.load(p.image, p.jumps), tmp_path / "open") == []
