"""Code that several functions have: what is found for one of them does not hold for the others."""

import itertools
import json
import random
import re

import pytest
from support import Program, function

from deobf.base import cli
from deobf.checking import check_read
from deobf.lifting import lift
from deobf.program.jumps import DONE, JumpsFile
from deobf.reading import feedback, read_command
from deobf.resolving import analysis
from deobf.resolving.resolver import Resolver

# Both go on in the same block, f to a place that it knows, g to one that it is given.
KNOWN, GIVEN = (f"{how}\n test ecx, ecx\n je shared\n nop\n jmp shared" for how in ("lea r8, [rip + one]", "mov r8, rdx"))
SHARED = "shared: jmp r8\none: mov eax, 1\n ret\ntwo: mov eax, 2\n ret"
PAIR = function("f", KNOWN) + function("g", f"{GIVEN}\n{SHARED}")


def explored(p, *names, apart=False):
    """The path of the file of some functions, that were looked at together, or each on its own, as resolve does with --all."""
    resolver, path = Resolver(p.image, 500), p.directory / "both.json"
    for some in [[name] for name in names] if apart else [names]:
        one = Resolver(p.image, 500)
        one.explore([p.symbols[name] for name in some])
        resolver.merge(one.found())
    file = analysis.found_by(resolver)
    file.made = analysis.made(p.image, "resolve", {})
    file.save(path)
    return path


def saved(p, file):
    file.save(p.directory / "saved.json")
    return p.directory / "saved.json"


def lift_of(p, path, name):
    file = JumpsFile.load(path)
    return lift.Function(p.image, analysis.resolver_of(p.image, file), file, p.symbols[name]).lift()


@pytest.mark.parametrize("how", ["lift", "read"])
def test_what_feedback_shows_is_of_one_function(program, capsys, how):
    """The jump of g was lifted, and read, as if it could only go where that of f does."""
    p = program(PAIR)
    path, out = explored(p, "f", "g"), p.directory / "out.json"
    f, g, shared = (p.symbols[name] for name in ("f", "g", "shared"))
    assert feedback.main([*["--read"] * (how == "read"), "-o", str(out), str(p.path), str(path), hex(f)]) == cli.DONE
    file = JumpsFile.load(out)
    assert file.of(f).own(shared).status == "settled" and file.of(g).own(shared).status == "partial" and file.of(None).own(shared).status == "partial"
    assert feedback.still_open(p.image, file, f, partial=True) == [] and feedback.still_open(p.image, file, g, partial=True) == [shared]
    assert ("@jump_unresolved(" in lift_of(p, out, "f")) == (how == "read") and lift_of(p, out, "g").count("call void @jump_unresolved(") == 2
    capsys.readouterr()
    for rva, code in (f, cli.DONE), (g, cli.INCOMPLETE):
        assert read_command.main([str(p.path), str(out), hex(rva)]) == code
        said = capsys.readouterr()
        assert ("jumps go only where they do" in said.out) == (rva == f and how == "read")
        assert ("goes_elsewhere_too(" in said.out) == ("that code is missing" in said.out) == ("that code is missing" in said.err) == (rva == g)
        assert check_read.main(["--runs", "4", str(p.path), str(out), hex(rva)]) == code and (rva == f or "4 of 4 runs came to what is left open" in capsys.readouterr().out)
    assert feedback.main([*["--read"] * (how == "read"), "-o", str(out), str(p.path), str(out), hex(g)]) == cli.INCOMPLETE
    assert JumpsFile.load(out).of(f).own(shared).status == "settled"  # still


def test_what_feedback_shows_is_of_the_ways_that_were_known(program):
    """Another way to a block showed itself, as where points settles the jump that takes it: that jump could go where it goes from there."""
    opened = "mov rax, [rdx]\n test r9d, r9d\n je 1f\nopen: jmp rax\n1: "
    p = program(function("f", opened + KNOWN) + function("g", f"{GIVEN}\nway: mov r8, [rdx + 8]\n test ecx, ecx\n je shared\n nop\n{SHARED}"))
    f, shared, way = (p.symbols[name] for name in ("f", "shared", "way"))
    file = JumpsFile.load(explored(p, "f", "g"))
    leaders = [leader for leader in file.at[shared] if leader in file.ways(f)]
    assert shared in leaders and p.symbols["open"] in file.ways(f)
    file.show(f, dict.fromkeys(leaders, "lifted"))
    assert {file.of(f).own(leader).status for leader in leaders} <= {"settled", "proven"} and file.of(f).own(shared).status == "settled"
    grown = feedback.add(p.image, file, {p.symbols["open"]: [way]})[0]
    assert way in grown.ways(f) and grown.of(f).own(shared).status == "partial" and "@jump_unresolved(" in lift_of(p, saved(p, grown), "f")
    # One that is presumed to go one way takes a way out, and what was shown still holds.
    file.presumed[f] = {"keep": file.blocks[f].next[0]}
    assert file.of(f).own(shared).status == "settled"


def test_what_a_file_from_before_calls_settled(program, capsys):
    """It does not say of which function, so that it counts for none of two."""
    p = program(PAIR)
    path, shared = explored(p, "f", "g"), p.symbols["shared"]
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["settled"]
    data["jumps"][hex(shared)].update(status="proven", lifted=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    file = JumpsFile.load(path)
    assert not file.shown and file.jumps()[shared] == ([p.symbols["one"]], "partial")
    assert "of which function feedback settled 1 jumps" in capsys.readouterr().err


@pytest.mark.parametrize("how", ["lift", "read"])
def test_what_an_earlier_run_showed_is_looked_at_again(program, how):
    """It could go by less than is known now, or by another version."""
    p = program(PAIR)
    file, g = JumpsFile.load(explored(p, "f", "g")), p.symbols["g"]
    file.show(g, {leader: how if how == "read" else "lifted" for leader in file.at[p.symbols["shared"]] if leader in file.ways(g)})
    assert not feedback.still_open(p.image, file, g, partial=True)
    went = feedback.go_on(p.image, file, g, read=how == "read")
    assert went.open == [p.symbols["shared"]] and not went.file.shown


def test_what_a_run_contradicts_is_not_shown_any_more(program):
    p = program(PAIR)
    file, f, shared = JumpsFile.load(explored(p, "f")), p.symbols["f"], p.symbols["shared"]
    leaders = file.at[shared]
    for leader in leaders:  # as if the solver had given them up
        file.results[file.ends[leader]] = file.results[file.ends[leader]]._replace(status="partial")
    file.show(f, dict.fromkeys(leaders, "lifted"))
    assert file.jumps()[shared].status == "settled"
    for place, status in ("one", {"lifted"}), ("two", set()):
        assert {by for shown in feedback.add(p.image, file, {}, runs=[({shared: [p.symbols[place]]}, {})])[0].shown.values() for by in shown.jumps.values()} == status


def test_read_says_of_which_function_it_took_a_jump_to_be_a_call(program, capsys):
    """That jump could go on in the other one that has it."""
    called = "sub rsp, 0x28\n lea rax, [rip + back]\n push rax\n mov rax, [rip + there]\n test ecx, ecx\n je site\n nop\n nop"
    p = program(function("f", called) + function("g", f"{called}\nsite: jmp rax\nback: add rax, 3\n add rsp, 0x28\n ret") + ".data\nthere: .quad 0\n")
    path, out = explored(p, "f", "g"), p.directory / "out.json"
    names = p.directory / "names.tsv"
    names.write_text(f"{p.symbols['there']:#x}\tReport\n", encoding="utf-8")
    feedback.main(["--read", "--names", str(names), "-o", str(out), str(p.path), str(path), hex(p.symbols["f"])])
    capsys.readouterr()
    for name, says in ("f", "of what was known of the function"), ("g", "of another function that has the same code"):
        read_command.main(["--names", str(names), str(p.path), str(out), hex(p.symbols[name])])
        said = capsys.readouterr().out
        assert "jumps are calls" in said and says in said and "Report(" in said


def test_nothing_is_shown_of_what_follows_a_block_that_is_not_lifted(program):
    """The jump there was not in what LLVM left, as if it had shown that it cannot go elsewhere."""
    p = program(PAIR.replace("shared: ", "shared: crc32 eax, ecx\n "))
    file, f, shared = JumpsFile.load(explored(p, "f", "g")), p.symbols["f"], p.symbols["shared"]
    went = feedback.go_on(p.image, file, f)
    assert shared in [leader for leader, _ in went.failed] and went.file.of(f).own(shared).status == "partial"


def test_a_jump_does_not_go_where_another_block_is_presumed_to(program):
    """That is about the other block that ends with it, and lift checks it there only."""
    p = program(PAIR)
    file, shared, one, two = JumpsFile.load(explored(p, "f", "g")), *(p.symbols[name] for name in ("shared", "one", "two"))
    other = next(leader for leader in file.at[shared] if leader != shared)
    file.presumed[other] = {"keep": two}
    ends = file.of(p.symbols["g"])
    assert ends.end(other) == ([two], "settled") and ends.end(shared) == ([one], "partial")


def test_what_rounds_of_reading_close_adds_up(program):
    """What read shows in one is closed in the next, which so sees none of it."""
    p = program(PAIR)
    file, f = JumpsFile.load(explored(p, "f", "g")), p.symbols["f"]
    first, second = file.at[p.symbols["shared"]][:2]
    file.show(f, {first: "read"})
    file.show(f, {second: "tried"})
    assert file.shown[f].jumps == {first: "read", second: "tried"}


def shared_code(rng, number):
    """Two functions that go on in the same blocks, in layers, so that they end. r8 and r9 say where to: each of the functions
    sets them to places that it knows, by a condition or not, or has them from its arguments."""
    ends, middle, tops = ([f"{what}{number}_{i}" for i in range(count)] for what, count in (("end", 3), ("mid", 3), ("top", 2)))
    out = []
    for name in (f"f{number}", f"g{number}"):
        lines = ["xor eax, eax"]
        for register, places, given in ("r8", ends, "r10"), ("r9", middle, "r11"):
            how = rng.choice(("known", "known", "one of two", "given"))
            lines += [f"lea {register}, [rip + {rng.choice(places)}]"] if how != "given" else [f"mov {register}, {given}"]
            if how == "one of two":
                lines += [f"lea rdx, [rip + {rng.choice(places)}]", f"test ecx, {1 << rng.randrange(4)}", f"cmove {register}, rdx"]
        out.append(function(name, "\n ".join([*lines, f"jmp {rng.choice(tops)}"])))
    for at in tops + middle:
        lines = [f"add eax, {rng.randrange(1, 1000)}"]
        if rng.random() < 0.6:
            lines += [f"test ecx, {1 << rng.randrange(4)}", f"je {rng.choice(ends if at in middle else [*middle, *ends])}"]
        if at in middle and rng.random() < 0.3:
            lines += [f"lea r8, [rip + {rng.choice(ends)}]"]
        lines += [f"jmp {'r8' if at in middle else 'r9'}"]
        out.append(f"{at}:\n " + "\n ".join(lines) + "\n")
    return "".join(out) + "".join(f"{at}: imul eax, eax, {2 * i + 3}\n ret\n" for i, at in enumerate(ends)), ends, middle


@pytest.mark.parametrize("seed", range(3))
def test_the_lift_of_functions_that_share_code(tmp_path, seed):
    """Whatever feedback found of one of them, the lift of each does what the function does, or stops where the jump could go elsewhere."""
    rng, texts, closed, stopped = random.Random(seed), [], 0, 0
    codes = [shared_code(rng, number) for number in range(6)]
    p = Program(tmp_path, "".join(code for code, _, _ in codes))
    for number, (_, ends, middle) in enumerate(codes):
        names = [f"f{number}", f"g{number}"]
        file = JumpsFile.load(explored(p, *rng.sample(names, 2), apart=rng.random() < 0.5))
        for name in rng.sample(names, rng.choice((1, 2))):
            file = feedback.go_on(p.image, file, p.symbols[name]).file
            for either in names:
                file.save(p.directory / f"{either}.json")
                arguments = lambda rng: {"r10": p.image.base + p.symbols[rng.choice(ends)], "r11": p.image.base + p.symbols[rng.choice(middle)]}
                differs, ran = p.runs_as_lifted(either, trials=8, arguments=arguments, seed=number)
                assert ran == 8 and all(re.search(" in (jump_unresolved|tail_call)$", text) for text in differs), (either, differs)
                has = "call void @jump_unresolved(" in lift_of(p, p.directory / f"{either}.json", either)
                closed, stopped = closed + (not has), stopped + bool(differs)
    assert closed and stopped


def some_of(rng):
    """What a Resolver could have found of blocks that all of them have, and of some that not all have."""
    out = {name: [] for name in ("blocks", "points", "results", "sides", "calls", "entries", "conditions", "facts", "exactly", "tailcalls", "basis", "given_up", "stale")} | {"havocked": {}, "stopped": {}, "by_convention": {}, "unsolved": set()}
    for leader in range(1, 25):
        if leader > 18 and rng.random() < 0.5:
            continue
        kind, targets = ("jump", "ret", "branch", "call")[leader % 4], sorted(rng.sample((100, 200, 300), rng.randrange(3)))
        out["blocks"].append((leader, {"call": "jump"}.get(kind, kind), leader, (100, 200) if kind == "branch" else ()))
        if kind == "branch":
            out["sides"] += [(leader, targets)] if targets else []
        elif kind != "ret" or rng.random() < 0.7:
            status = rng.choice(["proven", "partial", "out of time"]) if targets else rng.choice(["proven", "import", "pointer", "out of time", "solver gave up"])
            out["points"].append(((leader, 1), (leader, "call" if kind == "call" else "jmp")))
            out["results"].append(((leader, 1), (targets, status)))
            if kind == "jump" and len(targets) == 1 and status == "proven" and rng.random() < 0.5:
                out["tailcalls"].append((leader, [targets[0], rng.choice((400, 500))]))
            if status == "partial":
                out["basis"].append((leader, rng.choice(("read", "ran"))))
            if len(targets) == 2 and status == "proven":
                out["conditions"].append((leader, rng.choice((None, {"value": 1}, {"value": 2}))))
    return out


def test_the_order_of_functions_does_not_matter():
    """The status of a jump that is proven for one function, and leaves another, was that of the last one."""
    rng = random.Random(1)
    for _ in range(60):
        parts, seen = [some_of(rng) for _ in range(3)], []
        for order in itertools.permutations(parts):
            resolver = Resolver(None, 500)
            for part in order:
                resolver.merge(part)
            seen.append({name: resolver.found()[name] for name in ("results", "sides", "tailcalls", "conditions", "basis")})
        for one, what in ((one, what) for one in seen for what in one):
            assert one[what] == seen[0][what]
        for leader, (targets, status) in ((point[0], found) for point, found in seen[0]["results"]):
            each = [dict((point[0], found) for point, found in part["results"]).get(leader) for part in parts if leader in {block[0] for block in part["blocks"]}]
            if status in DONE and leader % 4 != 3:
                assert None not in each and all(set(of) <= set(targets) and (one == status or one == "proven" and not of) or {one, status} == {"import", "pointer"} for of, one in each), (each, targets, status)
