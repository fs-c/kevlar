"""What resolve, points and feedback give to code that calls them, instead of what they print."""

import itertools
import json
import signal
import time

import pytest
from support import function
from test_likely import BOTH, presume
from test_read import HASH

from deobf import __main__ as entry
from deobf.base import cli, stopping, workers
from deobf.program.jumps import JumpsFile
from deobf.reading import feedback, guesses, pieces, read, read_command, searched
from deobf.resolving import analysis, points, resolve
from deobf.running import trace
from deobf.steps import likely

HASHED = "mov rax, 0x9E3779B97F4A7C15\n imul rcx, rax\n mov rax, 0x123456789ABCDEF\n cmp rcx, rax\n je 1f\n mov eax, 1\n ret\n1: mov eax, 2\n ret"


def test_a_function_is_resolved_without_a_word(program, capsys):
    p = program(function("f", "test ecx, ecx\n je 1f\n lea rax, [rip + 2f]\n jmp rax\n1: mov eax, 1\n ret\n2: mov eax, 2\n ret"))
    path, said = p.directory / "jumps.json", []
    file, found = resolve.resolve(p.image, [p.symbols["f"]], timeout=400, options={"timeout": 400}, tell=said.append)
    assert not file.lacks() and file.made["options"] == {"timeout": 400} and found.blocks.keys() == file.blocks.keys()
    assert not said and capsys.readouterr() == ("", "")
    assert resolve.main(["--timeout", "400", "-o", str(path), str(p.path), hex(p.symbols["f"])]) == cli.DONE
    assert JumpsFile.load(path).data() == file.copy().data()
    # From one that is not complete, which stays as it is.
    first = resolve.resolve(p.image, [p.symbols["f"]], limit=1, options={"limit": 1}).file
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
    found = points.presume(p.image, file, bits=12, options={"bits": 12})
    assert file.text() == before and list(found.file.presumed) == [p.symbols["f"]] and not found.incomplete
    assert found.counts["presumed one-way"] == found.searched == found.looked_at == 1 and "never goes to" in found.lines[p.symbols["f"]]
    assert found.file.made["command"] == "points" and found.file.made["options"] == {"bits": 12} and found.file.made["from"][0]["command"] == "resolve"
    late = points.presume(p.image, file, bits=12, stop_after=1e-9)
    assert not late.file.presumed and late.incomplete and late.why in late.file.stopped["points"] and capsys.readouterr() == ("", "")


STOPPED = """sub rsp, 0x28
 test ecx, ecx
 je 1f
 lea rax, [rip + 2f]
 jmp rax
1: call g
 xor eax, eax
 test eax, eax
 jne 3f
 lea rax, [rip + 2f]
 lea rcx, [rip + 4f]
 test edx, edx
 cmove rax, rcx
 jmp rax
2: mov ecx, 5
 call g
 add rsp, 0x28
 ret
3: mov eax, 9
4: add rsp, 0x28
 ret"""


def test_a_resolve_that_was_stopped_goes_on_to_the_same(program, monkeypatch):
    """Wherever that was: of a branch at which the time ran out, it never asked again which sides it can take, so points did not look at it."""
    p = program(function("f", STOPPED) + function("g", "mov eax, 1\n test ecx, ecx\n je 1f\n inc eax\n1: ret"))
    f = p.symbols["f"]
    known = lambda file: {**json.loads(file.text())["analysis"], "sides": {leader: sorted(sides) for leader, sides in file.sides.items()}, "calls": file.calls}
    whole = known(resolve.resolve(p.image, [f]).file)
    for number in itertools.count():
        with monkeypatch.context() as patched:
            patched.setattr(stopping, "asked", lambda asked=itertools.count(): next(asked) >= number and signal.SIGINT)
            found = resolve.resolve(p.image, [f]).file
        assert known(resolve.resolve(p.image, start=found).file) == whole, number
        if not found.lacks():
            break
    assert number > 20 and len(whole["blocks"]) == 6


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
    for options, why in ({"rounds": 1}, "still finding targets after 1 rounds"), ({"stop_after": 0}, "the time ran out"):
        went = feedback.go_on(p.image, file, f, read=True, options=options, **options)
        assert why in went.why and why in went.file.stopped["feedback"] and went.file.made["options"] == options
    assert feedback.go_on(p.image, file, f, read=True, stop_each_after=1e-9).stopped == "resolve did not come to its end"
    assert capsys.readouterr() == ("", "")


def test_a_round_that_began_is_gone_through(program, monkeypatch):
    """Reading a large function takes longer than go gives a step, and what it had shown was not followed any more."""
    p, look = program(function("f", HIDDEN_CALL.replace("back: ", "back: test rax, rax\n jne far\n ret\nfar: ")) + ".data\nthere: .quad 0\n"), feedback.look_reading
    f, file = p.symbols["f"], resolve.resolve(p.image, [p.symbols["f"]]).file

    def slow(*arguments):
        began = time.process_time()
        while time.process_time() - began < 0.5:
            pass
        looked.append(began)
        return look(*arguments)

    monkeypatch.setattr(feedback, "look_reading", slow)
    for through in (False, True):
        looked = []
        went = feedback.go_on(p.image, file, f, read=True, through=through, stop_after=0.4)
        assert (p.symbols["far"] in went.file.blocks) == through and went.stopped == "the time ran out" and len(looked) == 1  # and no other one begins
        # Following what was known before can take all of the time, each time. Then no round began, and go did not get any further.
        looked = []
        went = feedback.go_on(p.image, file, f, read=True, through=through, stop_after=0, stop_each_after=100)
        assert (p.symbols["far"] in went.file.blocks) == through and went.stopped == "the time ran out" and len(looked) == through


def test_what_a_round_had_no_time_to_search_is_no_end(program, monkeypatch):
    """What hides behind it could be missed for good, if nothing said that there is more to do."""
    monkeypatch.setattr(points, "SEARCHED", {})
    hashed = "mov rax, rcx\n rol rax, 32\n imul rax, rcx\n mov r10, 0x9E3779B97F4A7C15\n imul rax, r10\n mov r10, 0xFEDCBA987654323\n cmp rax, r10\n je .L\n lea rax, [rcx + 2]\n ret\n.L: mov eax, 1\n ret"
    p = program(function("f", hashed))
    f, file = p.symbols["f"], resolve.resolve(p.image, [p.symbols["f"]]).file
    few, all_ = (feedback.go_on(p.image, file, f, read=True, through=True, patience=patience) for patience in (0, None))
    assert few.stopped == "there was no time for 1 hashes: their tests are left, and code that they never lead to" and all_.stopped is None


def test_a_piece_is_closed_by_what_feedback_says(program, tmp_path, monkeypatch, capsys):
    """What it printed was searched for "left open: none", which said nothing of why it ended."""
    p = program(function("f", "sub rsp, 0x28\n call piece\n add rsp, 0x28\n ret") + '.section .prot,"xr"\npiece: push r9\n sub rsp, 0x20\n' + HIDDEN_CALL.replace("sub rsp, 0x28\n", "").replace("add rsp, 0x28\n", "add rsp, 0x20\n pop r9\n") + "\n.data\nthere: .quad 0\n")
    p.resolve("f")
    piece = p.symbols["piece"]
    files = pieces.fetch(p.image, analysis.load(p.image, p.jumps), tmp_path / "closed").files
    assert [file.name for file in files] == [f"piece-{piece:x}.points.json"]
    file = JumpsFile.load(files[0])
    commands, made = [], file.made
    while made:
        commands.append(made["command"])
        made = (made["from"] or [None])[0]
    assert commands == ["points", "feedback", "resolve"] and p.symbols["back"] in file.blocks and not file.lacks()
    monkeypatch.setattr(pieces, "PIECE_ROUNDS", 1)  # which finds where it goes, and ends before it looks at that
    assert pieces.fetch(p.image, analysis.load(p.image, p.jumps), tmp_path / "open").files == []
    kept = json.loads((tmp_path / "open" / f"piece-{piece:x}.closed.json").read_text())
    assert kept["none"] == "some of its jumps stay open" and kept["made"]["options"]["rounds"] == 1 and capsys.readouterr().out == ""
    monkeypatch.setattr(feedback, "go_on", None)  # that is known then
    assert pieces.fetch(p.image, analysis.load(p.image, p.jumps), tmp_path / "open").files == []


def test_the_c_of_a_function_comes_with_its_heading_and_what_it_rests_on(program, capsys):
    p = program(function("f", "sub rsp, 0x28\n call g\n add rsp, 0x28\n ret") + function("g", "mov eax, [rcx]\n test eax, eax\n je 1f\n inc dword ptr [rcx]\n1: ret") + function("open", "mov rax, [rcx]\n add rax, [rdx]\n jmp rax"))
    f, g = p.symbols["f"], p.symbols["g"]
    file, names = resolve.resolve(p.image, [f]).file, {g: "made_up"}
    text, unused, found = done = read.written(p.image, file, f, names=names, guessed=guesses.load("*\tmade_up\tbetter\t\tof no use here\n"))
    assert not done.incomplete and done.why is None and capsys.readouterr() == ("", "")
    assert text.startswith("// Generated by") and f"// deobf: function: {f:#x}, " in text and "better(" in text and not unused and found.reader.entry == f
    file.save(path := p.directory / "jumps.json")
    (p.directory / "names").write_text(f"{g:#x}\tmade_up\n", encoding="utf-8")
    (p.directory / "guesses").write_text("*\tmade_up\tbetter\t\tof no use here\n", encoding="utf-8")
    assert read_command.main(["--names", str(p.directory / "names"), "--guesses", str(p.directory / "guesses"), str(p.path), str(path), hex(f)]) == cli.DONE and capsys.readouterr().out == text
    done = read.written(p.image, resolve.resolve(p.image, [p.symbols["open"]]).file, p.symbols["open"])
    assert done.incomplete and done.why.startswith("1 jumps are not resolved") and "// deobf: warning[unresolved]: 1 jumps are not resolved\n" in done.text


def test_presumptions_are_tried_without_a_word(program, capsys):
    p = program(function("f", BOTH))
    file = JumpsFile.load(presume(p, "f", ["rcx"], 0x99999999999, None))
    capsys.readouterr()
    found = likely.check(p.image, file)
    assert [(site, inputs) for site, _, inputs in found.failing] == [(p.symbols["site"], {"rcx": 0xC0000004})] and found.checked == 1 and not found.incomplete
    assert file.presumed and not found.file.presumed and found.file.made["command"] == "likely" and capsys.readouterr() == ("", "")


SEARCHED = f"mov rax, rbx\n rol rax, 32\n imul rax, rbx\n {HASH.format('rax')} movabs r10, 0x1234567890ABCDEF\n cmp rax, r10\n je 1f\n lea rax, [rbx + 2]\n jmp 9f\n1: mov eax, 1"


@pytest.mark.parametrize("jobs", [1, 3])
@pytest.mark.parametrize("command", ["read --pieces", "read", "check-read --pieces", "check-read", "feedback --read", "resolve --presume", "resolve --calls --presume", "points", "likely", "trace"])
def test_no_more_works_at_a_time_than_was_asked_for(program, monkeypatch, command, jobs):
    """read and resolve --presume took all processors for their searches, unasked. check-read and feedback took one, though they were given more."""
    piece = "\n.section .prot,\"xr\"\npiece: push r9\n lea rcx, [rcx + rcx * 2]\n pop r9\n ret\n"
    p = program(function("f", "push rbx\n sub rsp, 0x20\n mov rbx, rcx\n call piece\n " + SEARCHED + "\n9: add rsp, 0x20\n pop rbx\n ret") + piece)
    entry.main(["resolve", "-o", str(path := p.directory / "jumps.json"), str(p.path), f := hex(p.symbols["f"])])
    used, search, pool = [], points.search, workers.pool
    monkeypatch.setattr(points, "search", lambda conjuncts, threads, clock=None: used.append(threads) or search(conjuncts, threads, clock))
    monkeypatch.setattr(workers, "pool", lambda jobs, **options: used.append(jobs) or pool(jobs, **options))
    monkeypatch.setattr(searched, "BITS", 16)
    name, *options = command.split()
    more = ["--pieces", str(p.directory / "pieces")] if "--pieces" in options else options + ["-o", str(p.directory / "out")] * (name != "check-read")
    more += {"check-read": ["--runs", "2"], "trace": ["--runs", "2"], "points": ["--bits", "16"]}.get(name, [])
    assert entry.main([name, *more, *["--jobs", str(jobs)] * (jobs > 1), str(p.path), *([f] if name == "resolve" else [str(path)] + [f] * (name in ("read", "check-read", "trace", "feedback")))]) in (cli.DONE, cli.NOTHING, cli.INCOMPLETE)
    assert all(number <= jobs for number in used) and (name not in ("read", "check-read", "feedback", "points") or jobs in used), used


def test_functions_that_are_checked_at_a_time_share_the_threads(program, monkeypatch):
    p, each, used = program(function("f", "mov eax, 1\n ret") + function("g", "mov eax, 2\n ret")), workers.each, []
    entry.main(["resolve", "-o", str(path := p.directory / "jumps.json"), str(p.path), hex(p.symbols["f"]), hex(p.symbols["g"])])
    monkeypatch.setattr(workers, "each", lambda function, items, jobs, what, *shared: used.append((jobs, shared[-1])) or each(function, items, jobs, what, *shared))
    for jobs in "1", "2", "5":
        assert entry.main(["check-read", "--runs", "2", "--jobs", jobs, str(p.path), str(path)]) == cli.DONE
    assert used == [(1, 1), (2, 1), (2, 2)]


def test_a_limit_is_of_the_whole_call_or_of_each_part(program):
    """--stop-after was for each entry in resolve, for the whole in points, and for each time that resolve goes on in feedback."""
    p = program(function("f", "test ecx, ecx\n je 1f\n nop\n1: ret") + function("g", "xor eax, eax\n ret"))
    entries = [p.symbols["f"], p.symbols["g"]]
    for limit, why in ({"stop_after": 0}, "the time ran out: of 2 entries, 2 were not looked at, and 0 not to their end"), ({"stop_each_after": 0}, "the time ran out: of 2 entries, 0 were not looked at, and 2 not to their end"):
        for jobs in 1, 2:
            found = resolve.resolve(p.image, entries, apart=True, jobs=jobs, **limit)
            assert found.incomplete and why in found.why and found.file.stopped == {"resolve": why}
        assert resolve.resolve(p.image, entries, **limit).why.startswith("the time ran out")
    assert not resolve.resolve(p.image, entries, apart=True, stop_after=100, stop_each_after=100).incomplete


@pytest.mark.parametrize("command", ["resolve --stop-after", "resolve --stop-each-after", "resolve --patience", "resolve --callee-patience", "resolve --limit", "resolve --timeout",
                                     "points --stop-after", "points --callee-patience", "feedback --stop-after", "feedback --stop-each-after", "feedback --callee-patience", "trace --seconds"])
def test_0_is_no_limit_on_the_command_line(program, capsys, command):
    """As for KEVLAR's --timeout. It ended the work at once."""
    p = program(function("f", "test ecx, ecx\n je 1f\n call g\n1: ret") + function("g", "xor eax, eax\n ret"))
    p.resolve("f")
    (command, option), out = command.split(), str(p.directory / "out.json")
    where = [str(p.path), hex(p.symbols["f"])] if command == "resolve" else [str(p.path), str(p.jumps), *[hex(p.symbols["f"])] * (command != "points")]
    main, more = {"resolve": resolve, "points": points, "feedback": feedback, "trace": trace}[command].main, {"trace": ["--runs", "3"], "points": ["--bits", "10"]}.get(command, [])
    assert main([*more, option, "0", "-o", out, *where]) == cli.DONE
    if command != "trace":
        assert JumpsFile.load(out).made["options"].get(option[2:].replace("-", "_")) is None
    for wrong in "-1", "nan", "inf", "x":
        with pytest.raises(SystemExit) as error:
            main([*more, option, wrong, "-o", out, *where])
        assert error.value.code == cli.BAD_INPUT and option in capsys.readouterr().err
