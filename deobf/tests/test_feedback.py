"""What `feedback --read` finds: jumps that are calls, by the address that is on top of the stack."""

import hashlib
import json
import os
import re
import struct
from pathlib import Path

import pytest
from support import function

from deobf.base import cli, store
from deobf.checking import check_jumps
from deobf.lifting import lift
from deobf.machine.semantics import Machine
from deobf.program import recorded
from deobf.program.jumps import Block, Jump, JumpsFile
from deobf.reading import feedback, linear, read
from deobf.resolving import analysis, remembered, resolve, resolver
from deobf.resolving.resolver import MAX_CHAIN, MAX_ROUNDS, PATIENT_TIMEOUT, Clock, Resolver, parallel_map
from deobf.running import trace

HIDDEN = """sub rsp, 0x28
 lea rax, [rip + back]
 push rax
 mov rax, [rip + there]
site: jmp rax
back:
 add rax, 3
 add rsp, 0x28
 ret"""


def written_before(path, change):
    """Changes a file, to one from when files had what is presumed, or shown by the lift, at the address of the jump only."""
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["settled"]
    data.pop("shown", None)
    change(data)
    path.write_text(json.dumps(data), encoding="utf-8")


def to_add(path, *runs):
    file = JumpsFile.load(path)
    return feedback.to_add(file.jumps(), file.blocks.values(), runs)


def add(p, path, found, called=None, basis=None):
    """Writes the file with more that feedback found."""
    feedback.add(p.image, JumpsFile.load(path), found, called, basis)[0].save(path)


def looked(p, name, names):
    return feedback.look_reading(p.image, p.file(name), p.symbols[name], {p.symbols[at]: text for at, text in names.items()})[:5]


def test_a_jump_that_is_a_call(program):
    p = program(function("f", HIDDEN) + ".data\nthere: .quad 0\n")
    p.resolve("f")
    left, _, failed, called, _ = looked(p, "f", {"there": "Report"})
    assert not failed and called == {p.symbols["site"]: (None, p.symbols["back"])}
    add(p, p.directory / "f.json", {}, called)
    resolver = analysis.load(p.image, p.directory / "f.json")
    assert p.symbols["back"] in resolver.blocks
    text = p.shown("f", {"there": "Report"})
    assert "Report(rcx, rdx, r8, r9);" in text and "return result + 3;" in text


GIVEN = HIDDEN.replace("lea rax, [rip + back]\n push rax\n mov rax, [rip + there]", """call find
 {}
 lea rcx, [rip + back]
 push rcx""")
FIND = function("find", ".rept 30\n add rdx, rcx\n .endr\n mov rax, [rdx]\n ret")


@pytest.mark.parametrize("decode", ["", "mov rcx, 0x2955d78e38dd028a\n sub rax, rcx\n rol rax, 54\n xor rax, rcx"], ids=["as it is", "decoded"])
def test_a_jump_to_what_a_call_gave_is_a_call(program, decode):
    """Of a function that gets pointers to functions of Windows from a function that finds them by name."""
    p = program(function("f", GIVEN.format(decode)) + FIND)
    p.resolve("f")
    left, _, failed, called, _ = looked(p, "f", {})
    assert not failed and called == {p.symbols["site"]: (None, p.symbols["back"])} and left == {p.symbols["site"]: set()}
    add(p, p.directory / "f.json", {}, called)
    assert "+ 3;" in p.shown("f")


def test_a_jump_to_what_a_call_gave_that_returns_elsewhere_is_none(program):
    p = program(function("f", "sub rsp, 0x28\n call find\n add rsp, 0x28\nsite: jmp rax") + FIND)
    p.resolve("f")
    assert looked(p, "f", {})[3] == {}


def test_a_jump_through_a_table_is_no_call(program):
    """It leads into the image, also where it is not known to which places, and an address was pushed before."""
    p = program(function("f", """sub rsp, 0x28
 mov eax, ecx
 lea rcx, [rip + back]
 push rcx
 lea rcx, [rip + table]
 movsxd rax, dword ptr [rcx + rax * 4]
 add rax, rcx
site: jmp rax
back: add rsp, 0x28
 ret""") + ".data\ntable: .long 0, 0\n")
    p.resolve("f")
    assert looked(p, "f", {})[3] == {}


def test_a_jump_into_the_function_is_no_call(program):
    """The protector's `call piece; jmp rax` leaves an address of the function on the stack, too."""
    p = program(function("f", """sub rsp, 0x28
 mov r10, rcx
 mov rax, r10
 dec rax
 imul rax, r10
 and eax, 1
 lea rcx, [rip + back]
 push rcx
 lea rcx, [rip + there]
 add rax, rcx
site: jmp rax
 .balign 16
there: pop rcx
 mov eax, 2
back: add rsp, 0x28
 ret"""))
    p.resolve("f")
    assert looked(p, "f", {})[3] == {}


def test_a_jump_that_leaves_is_no_call_that_returns_here(program):
    p = program(function("f", "mov rax, [rip + there]\nsite: jmp rax") + ".data\nthere: .quad 0\n")
    p.resolve("f")
    assert looked(p, "f", {"there": "Report"})[3] == {}


def test_what_was_found_is_kept_in_the_file(program):
    p = program(function("f", HIDDEN) + ".data\nthere: .quad 0\n")
    p.resolve("f")
    path = p.directory / "f.json"
    add(p, path, {}, {p.symbols["site"]: (None, p.symbols["back"])})
    assert [None, p.symbols["back"]] in [call for _, call in json.loads(path.read_text(encoding="utf-8"))["analysis"]["tailcalls"]]


def test_all_that_a_value_comes_to():  # x < 2 ? 5000 + x * (x - 1) * y : 6000
    lines = """  %x = load i64, ptr %p
  %y = load i64, ptr %q
  %less = add i64 %x, -1
  %a = mul i64 %x, %less
  %b = mul i64 %a, %y
  %one = add i64 %b, 5000
  %low = icmp ult i64 %x, 2
  %where = select i1 %low, i64 %one, i64 6000
  %always = add i64 %b, 1""".splitlines()
    expressions, fine = linear.Expressions(lines, lambda v: True), lambda v: v % 1000 == 0
    assert linear.outcomes(expressions, "%where", fine, {}) == {5000, 6000}
    assert linear.outcomes(expressions, "%always", fine, {}) is None


def test_all_that_a_value_comes_to_where_it_is_small():
    """Of an index that a branch keeps below 10."""
    lines = """entry:
  %x = load i32, ptr %p
  %big = icmp ugt i32 %x, 9
  br i1 %big, label %out, label %in
in:
  %a = lshr i32 %x, 4
  %where = add i32 %a, 5000
  br label %out
out:
  ret void""".splitlines()
    expressions = linear.Expressions(lines, lambda v: True)
    assert linear.outcomes(expressions, "%where", lambda v: v == 5000, {}) is None
    expressions.bounds, expressions.at = linear.bounded(lines), "in"
    assert linear.outcomes(expressions, "%where", lambda v: v == 5000, {}) == {5000}


def test_all_that_a_value_comes_to_by_the_ways_into_its_block():
    lines = """  %x = phi i64 [ 2, %first ], [ 3, %second ]
  %y = phi i64 [ 500, %first ], [ 1000, %second ]
  %where = mul i64 %x, %y""".splitlines()
    expressions = linear.Expressions(lines, lambda v: True)
    assert linear.outcomes(expressions, "%where", lambda v: v % 1000 == 0, {"%x": "b", "%y": "b"}) == {1000, 3000}
    assert not expressions.taken


def test_a_value_of_a_loop_does_not_come_to_a_few():
    lines = """  %x = phi i64 [ 1000, %first ], [ %next, %b ]
  %next = add i64 %x, 1000
  %where = mul i64 %x, 3""".splitlines()
    assert linear.outcomes(linear.Expressions(lines, lambda v: True), "%where", lambda v: v % 1000 == 0, {"%x": "b"}) is None


def test_an_open_jump_that_nothing_leads_to_is_told(program, capsys):
    """It said that no jump is open, where LLVM shows that the way to it is never taken, and resolve does not."""
    p = program(function("f", "xor eax, eax\n2:\n add eax, 2\n dec ecx\n jne 2b\n test al, 1\n je 2f\n mov rax, [rdx]\n jmp rax\n2:\n ret"))
    p.resolve("f")
    path = p.directory / "f.json"
    assert "depends on unknown values" in path.read_text()
    assert feedback.main(["--read", "-o", str(p.directory / "out.json"), str(p.path), str(path), hex(p.symbols["f"])]) == cli.INCOMPLETE
    out = capsys.readouterr().out
    assert "left open: none" in out and "also open, but" in out


def recording(p, run, steps, enters=(), base=0xFFFFF80100000000, process=4, thread=4, sha256=None, flags=0, header=True):
    """Writes what KEVLAR records of a thread that runs the code at each step, a label, up to a jump or
    ret, or one of the calls that it enters, and comes back from the kernel at a step ("kernel", label), or (the name of a function there, label)."""
    sha256 = bytes.fromhex(sha256) if sha256 else hashlib.sha256(Path(p.path).read_bytes()).digest()
    size = len(p.image.data) + 0xFFF & ~0xFFF
    out = recorded.HEADER.pack(recorded.MAGIC, 1, recorded.HEADER.size, flags, 0, thread, process, base, size, sha256, b"t.sys") if header else b""
    state = lambda kind, rip, name="": b"S" + struct.pack("<BQ", kind, rip) + bytes(16 * 8 + 8 + 16 * 16) + struct.pack("<H", len(name)) + name.encode()
    out += state(0, base + p.symbols[steps[0]])
    for step in steps:
        if isinstance(step, tuple):
            out += state(1, 0xFFFFF80000001000, step[0] if "!" in step[0] else "ntoskrnl.exe+0x1000") + b"R" + struct.pack("<QBQ", 0x1234, 8, 5) + state(2, base + p.symbols[step[1]])
            step = step[1]
        rva = p.symbols[step]
        while True:
            insn = p.image.insn(rva)
            code = bytes(p.image.data[rva : rva + insn.size])
            out += b"C" + struct.pack("<QB", base + rva, len(code)) + code + b"I" + struct.pack("<Q", base + rva)
            rva += insn.size
            if insn.mnemonic == "ret" or insn.mnemonic.startswith("j") or insn.rva in {p.symbols[label] for label in enters}:
                break
    run.mkdir(exist_ok=True)
    (run / f"record-{thread}.bin").write_bytes(out + b"I\x01")  # the run was stopped while it wrote


READ = "f:\n mov rax, [rcx]\n add rax, [rdx]\n jmp rax\none:\n mov eax, 1\n ret\n .balign 16\ntwo:\n mov eax, 2\n ret"


def test_a_run_is_followed_from_where_resolve_stopped(program, capsys):
    """From the first block on, before the solver is asked much: for a large function, resolve alone would not come to what ran."""
    p = program(function("f", "test ecx, ecx\n je out\nmore: " + READ.removeprefix("f:\n ") + "\nout: ret"))
    path, out, f = p.directory / "f.json", p.directory / "out.json", hex(p.symbols["f"])
    resolve.main(["--limit", "1", "-o", str(path), str(p.path), f])
    assert JumpsFile.load(path).blocks.keys() == {p.symbols["f"]}
    recording(p, p.directory / "run", ["f", "more", "two"])
    with_run = ["--rounds", "0", "--ran", str(p.directory / "run"), "-o", str(out), str(p.path)]
    assert feedback.main([*with_run, str(path), f]) == cli.INCOMPLETE  # the jump can go elsewhere, too
    file = JumpsFile.load(out)
    assert {p.symbols["out"], p.symbols["two"]} < file.blocks.keys() and not file.stopped
    capsys.readouterr()
    feedback.main([*with_run, str(out), f])
    assert "new blocks" not in capsys.readouterr().out  # there is nothing left to follow


def test_targets_that_a_run_showed(program, capsys):
    p = program(function("f", READ.removeprefix("f:\n ")))
    p.resolve("f")
    path, out = p.directory / "f.json", p.directory / "out.json"
    recording(p, p.directory / "run", ["f", "two"])
    common = [str(p.path), str(path), hex(p.symbols["f"])]
    assert feedback.main(["--ran", str(p.directory / "run"), "-o", str(out), *common]) == cli.INCOMPLETE  # it can still go elsewhere
    data = json.loads(out.read_text())
    (site, jump), = [(site, jump) for site, jump in data["jumps"].items()]
    assert jump == {"targets": [p.symbols["two"]], "status": "partial", "basis": "ran"} and p.symbols["two"] in data["leaders"]
    assert "the runs show targets of 1 jumps" in capsys.readouterr().out
    # The same run rules out a proof that the jump goes to the other place.
    file = JumpsFile.load(path)
    file.settled[p.symbols["f"]] = [p.symbols["one"]]
    file.save(path)
    assert check_jumps.main(["compare", str(path), str(p.directory / "run")]) == 1
    assert to_add(path, feedback.seen_in(p.directory / "run"))[2] == {int(site, 16): {p.symbols["two"]}}


def test_a_proof_holds_for_the_ways_in_that_were_known(program, capsys):
    """The run came to a proven jump by a way that was not known, and left it for another place."""
    code = "xor r8d, r8d\n mov rax, [rcx]\n add rax, [rdx]\n test r9d, r9d\n je 1f\nopen: jmp rax\n1: lea r8, [rip + one]\nlast: jmp r8\nway: mov r8, [rdx + 8]\nways: jmp last"
    p = program(function("f", code + READ.partition("jmp rax")[2]))
    p.resolve("f")
    path, out, last = p.directory / "f.json", p.directory / "out.json", hex(p.symbols["last"])
    one, two = p.symbols["one"], p.symbols["two"]
    assert json.loads(path.read_text())["jumps"][last] == {"targets": [one], "status": "proven"}
    ran = {hex(p.symbols["open"]): {hex(p.symbols["way"]): 1}, last: {hex(one): 1, hex(two): 1}}
    run = p.directory / "run.json"
    run.write_text(json.dumps({"kind": "deobf trace", "targets": ran, "returned": {}, "functions": {}, "sides": {}}))
    feedback.main(["--ran", str(run), "--rounds", "0", "-o", str(out), str(p.path), str(path), hex(p.symbols["f"])])
    assert json.loads(out.read_text())["jumps"][last] == {"targets": [one, two], "status": "partial", "basis": "ran"}
    assert "is proven not to" not in capsys.readouterr().out


def open_jump(p):
    """(resolves f, whose jump stays open) the file, and the jump's site."""
    p.resolve("f")
    path = p.directory / "f.json"
    return path, next(int(site, 16) for site, jump in json.loads(path.read_text())["jumps"].items() if not jump["targets"])


def summary(run, *drivers):
    """What summary.json of a run has about drivers: [(path, base, size, sha256)]"""
    run.mkdir(exist_ok=True)
    (run / "summary.json").write_text(json.dumps({"drivers": [{"path": path, "base": hex(base), "size": hex(size), "sha256": sha256} for path, base, size, sha256 in drivers]}))


def ran(p, targets):
    """A file of trace that says where jumps went: {label: labels}."""
    path = p.directory / "ran.json"
    went = {hex(p.symbols[site]): {hex(p.symbols[to]): 1 for to in tos} for site, tos in targets.items()}
    path.write_text(json.dumps({"kind": "deobf trace", "targets": went, "returned": {}, "functions": {}, "sides": {}}))
    return path


def test_a_run_is_followed_before_facts_are_found(program, monkeypatch):
    """Finding what is known in each block takes minutes for thousands of blocks, so not after each jump that a run shows."""
    steps = 6
    p = program(function("f", "\n".join(f"s{n}: mov rax, [rcx + {8 * n}]\n add rax, [rdx]\nj{n}: jmp rax" for n in range(steps)) + f"\ns{steps}: xor eax, eax\n lea r8, [rip + one]\nlast: jmp r8\none: ret"))
    p.resolve("f")
    path, out, times, whole = p.directory / "f.json", p.directory / "out.json", [], Resolver.find_facts
    monkeypatch.setattr(Resolver, "find_facts", lambda self: (times.append(len(self.blocks)), whole(self))[1])
    run = ran(p, {f"j{n}": [f"s{n + 1}"] for n in range(steps)})
    feedback.main(["--ran", str(run), "--rounds", "0", "-o", str(out), str(p.path), str(path), hex(p.symbols["f"])])
    data = json.loads(out.read_text())
    assert [data["jumps"][hex(p.symbols[f"j{n}"])] for n in range(steps)] == [{"targets": [p.symbols[f"s{n + 1}"]], "status": "partial", "basis": "ran"} for n in range(steps)]
    assert data["jumps"][hex(p.symbols["last"])] == {"targets": [p.symbols["one"]], "status": "proven"}
    assert times and min(times) > steps, times


def test_facts_are_kept_as_long_as_they_show_new_code(program, monkeypatch):
    """Each step has a jump that only the Facts show the target of, and behind it is the next: that is more often than the rounds
    after which it is taken that the Facts do not settle."""
    steps = MAX_ROUNDS + 4
    away = lambda n: "".join(f"b{n}_{k}: test r9d, r9d\n je b{n}_{k + 1}\n inc r10\n" for k in range(MAX_CHAIN + 1)) + f"b{n}_{MAX_CHAIN + 1}: "
    code = "".join(f"s{n}: lea r11, [rip + s{n + 1}]\n{away(n)}\nlast{n}: jmp r11\n" for n in range(steps))
    p = program(function("f", "mov rax, [rcx]\n add rax, [rdx]\nsite: jmp rax\none: jmp s0\n" + code + f"s{steps}: ret"))
    p.resolve("f")
    path, out, forgot = p.directory / "f.json", p.directory / "out.json", []
    monkeypatch.setattr(Resolver, "forget_facts", lambda self, pending: forgot.append(len(self.blocks)))
    feedback.main(["--ran", str(ran(p, {"site": ["one"]})), "--rounds", "0", "-o", str(out), str(p.path), str(path), hex(p.symbols["f"])])
    data = json.loads(out.read_text())
    assert [data["jumps"].get(hex(p.symbols[f"last{n}"])) for n in range(steps)] == [{"targets": [p.symbols[f"s{n + 1}"]], "status": "proven"} for n in range(steps)]
    assert not forgot


@pytest.mark.parametrize("jobs, went, wanted", [(1, "one", "proven"), (2, "one", "proven"), (1, "three", "partial")])
def test_the_side_that_no_run_took_is_found(program, monkeypatch, jobs, went, wanted):
    """The solver needs longer for the jump at site than it gets while the runs are followed. Not where the run went elsewhere than it says."""
    targets = Machine.targets

    def slow(machine, node):
        found, status = targets(machine, node)
        return (found, "solver gave up") if status == "proven" and len(found) == 2 and machine.timeout <= PATIENT_TIMEOUT else (found, status)

    monkeypatch.setattr(Machine, "targets", slow)
    monkeypatch.setattr(Machine, "few_targets", lambda machine, node: None)
    p = program(function("f", "mov rax, [rcx]\n add rax, [rdx]\nopen: jmp rax\nstart: lea rax, [rip + one]\n lea rdx, [rip + two]\n test r9, r9\n cmovne rax, rdx\nsite: jmp rax\n"
                         "one: mov eax, 1\n ret\ntwo: mov rbx, [rcx + 8]\n mov eax, 2\n ret\nthree: mov eax, 3\n ret"))
    p.resolve("f")
    path, out = p.directory / "f.json", p.directory / "out.json"
    feedback.main(["--ran", str(ran(p, {"open": ["start"], "site": [went]})), "--rounds", "0", "--jobs", str(jobs), "-o", str(out), str(p.path), str(path), hex(p.symbols["f"])])
    data = json.loads(out.read_text())
    assert data["jumps"][hex(p.symbols["site"])] == {"targets": sorted(p.symbols[t] for t in (["one", "two"] if wanted == "proven" else [went])), "status": wanted, **({} if wanted == "proven" else {"basis": "ran"})}
    assert any(block[0] == p.symbols["two"] for block in data["analysis"]["blocks"]) == (wanted == "proven")


def test_what_was_found_until_the_time_ran_out_is_kept(program, monkeypatch, capsys):
    """Of the jumps that no path of BRIEF blocks proves, the first is looked at in time."""
    whole, targets, tries = Resolver.in_full, Machine.targets, []

    def slow(machine, node):
        found, status = targets(machine, node)
        return (found, "solver gave up") if status == "proven" and len(found) == 2 and machine.timeout <= PATIENT_TIMEOUT else (found, status)

    def in_full(resolver, point):
        tries.append(point)
        if len(tries) == 3:  # open is the first
            resolver.clock = Clock(1e-9)
        return whole(resolver, point)

    monkeypatch.setattr(Machine, "targets", slow)
    monkeypatch.setattr(Machine, "few_targets", lambda machine, node: None)
    monkeypatch.setattr(Resolver, "in_full", in_full)
    step = "s{0}: lea rax, [rip + s{1}]\n lea rdx, [rip + other{0}]\n test r1{0}, r1{0}\n cmovne rax, rdx\nj{0}: jmp rax\nother{0}: mov eax, {0}\n ret\n"
    p = program(function("f", "mov rax, [rcx]\n add rax, [rdx]\nopen: jmp rax\n" + step.format(1, 2) + step.format(2, 3) + "s3: ret"))
    p.resolve("f")
    path, out = p.directory / "f.json", p.directory / "out.json"
    feedback.main(["--ran", str(ran(p, {"open": ["s1"], "j1": ["s2"], "j2": ["s3"]})), "--rounds", "0", "-o", str(out), str(p.path), str(path), hex(p.symbols["f"])])
    jumps = json.loads(out.read_text())["jumps"]
    assert jumps[hex(p.symbols["j1"])] == {"targets": sorted([p.symbols["s2"], p.symbols["other1"]]), "status": "proven"}
    assert jumps[hex(p.symbols["j2"])] == {"targets": [p.symbols["s3"]], "status": "partial", "basis": "ran"}
    assert "1 jumps went to one place in all runs, and were not looked at for others" in capsys.readouterr().out


@pytest.mark.parametrize("followed", [False, True])
@pytest.mark.parametrize("holds", [False, True], ids=["one of an older file", "one that holds"])
def test_a_proof_that_a_run_contradicts_is_looked_at_again(program, capsys, holds, followed):
    """A file of a resolve that was stopped can have a proof that nothing shows any more. One that
    holds stays: the run was of another function that uses the same code."""
    p = program(function("f", ("lea rax, [rip + one]\n" if holds else "mov rax, [rcx]\n add rax, [rdx]\n") + "site: " + READ.partition("add rax, [rdx]\n")[2]))
    p.resolve("f")
    path, out, site, one, two = p.directory / "f.json", p.directory / "out.json", hex(p.symbols["site"]), p.symbols["one"], p.symbols["two"]
    if followed:  # so that the run shows nothing else that is new
        feedback.main(["--ran", str(ran(p, {"site": ["one"]})), "--rounds", "0", "-o", str(path), str(p.path), str(path), hex(p.symbols["f"])])
        capsys.readouterr()
    data = json.loads(path.read_text())
    data["jumps"][site] = {"targets": [one], "status": "proven"}
    data["analysis"]["results"] = [[point, [[one], "proven"]] for point, _ in data["analysis"]["results"]]
    path.write_text(json.dumps(data))
    feedback.main(["--ran", str(ran(p, {"site": ["one", "two"]})), "--rounds", "0", "-o", str(out), str(p.path), str(path), hex(p.symbols["f"])])
    printed = capsys.readouterr().out
    assert json.loads(out.read_text())["jumps"][site] == ({"targets": [one], "status": "proven"} if holds else {"targets": [one, two], "status": "partial", "basis": "ran"})
    assert ("is proven not to" in printed) == holds and ("not by what is known now" in printed) != holds


def test_a_run_of_a_program_shows_targets(program, capsys):
    """In a run with a driver, they are of that unless something says which file is meant."""
    p = program(function("f", READ.removeprefix("f:\n ")))
    (path, site), run = open_jump(p), p.directory / "run"
    recording(p, run, ["f", "two"], base=0x140000000, process=4096, thread=4100)
    assert feedback.seen_in(run)[0][site] == {p.symbols["two"]: 1}
    summary(run, ("a.sys", 0xFFFFF80100000000, 0x9000, "ab" * 32))
    with pytest.raises(ValueError, match="no record-.* of the driver"):
        feedback.seen_in(run)
    assert check_jumps.main(["compare", str(path), str(run)]) == cli.BAD_INPUT
    assert "neither recordings of a.sys nor" in capsys.readouterr().err
    assert feedback.seen_in(run, p.path)[0][site] == {p.symbols["two"]: 1}
    assert check_jumps.main(["compare", "--image", str(p.path), str(path), str(run)]) == cli.NOTHING
    said = capsys.readouterr()
    assert hex(p.symbols["two"]) in said.out and "the 1 jumps that ran are open" in said.err
    assert check_jumps.main(["compare", "--image", str(path), str(path), str(run)]) == cli.BAD_INPUT  # no executable


def test_recordings_of_different_images_are_not_mixed(program):
    """A process has another program where the first one has this, and a third has this one elsewhere."""
    p = program(function("f", READ.removeprefix("f:\n ")))
    (_, site), run = open_jump(p), p.directory / "run"
    recording(p, run, ["f", "two"], base=0x140000000, process=4096, thread=4100)
    recording(p, run, ["f", "one"], base=0x140000000, process=4104, thread=4108, sha256="ab" * 32)
    recording(p, run, ["f", "two"], base=0x180000000, process=4112, thread=4116)
    assert feedback.seen_in(run, p.path)[0][site] == {p.symbols["two"]: 2}
    with pytest.raises(ValueError, match="--image FILE says which"):
        feedback.seen_in(run)


def test_a_recording_is_of_the_file_or_of_one_with_its_code(program, tmp_path, capsys):
    p = program(function("f", READ.removeprefix("f:\n ")))
    (_, site), run = open_jump(p), p.directory / "run"
    recording(p, run, ["f", "two"], sha256="ab" * 32)  # of the packed file, for one
    assert feedback.seen_in(run, p.path)[0][site] == {p.symbols["two"]: 1}
    assert "is not the file that ran" in capsys.readouterr().err
    other = tmp_path / "other.sys"
    code = bytearray(Path(p.path).read_bytes())
    at = code.index(bytes(p.image.data[p.symbols["f"] :][:6]))
    code[at : at + 32] = b"\xCC" * 32
    other.write_bytes(code)
    with pytest.raises(ValueError, match="another file"):
        feedback.seen_in(run, other)


def test_recordings_of_an_older_kevlar(program, capsys):
    """They have no header: kevlar.log says where the images were, and the size which one is meant."""
    p = program(function("f", READ.removeprefix("f:\n ")))
    (_, site), run, size, base = open_jump(p), p.directory / "run", len(p.image.data), 0x140000000
    recording(p, run, ["f", "two"], base=base, header=False)
    program_at = f"[record] service.exe of process 4100 is at {base:#x} (size {size + 0xFFF & ~0xFFF:#x})\n"
    (run / "kevlar.log").write_text("[record] thread 8, from service.exe+0x1000 until service.exe+0x10 runs 1 times\n" + program_at)
    assert feedback.seen_in(run)[0][site] == {p.symbols["two"]: 1}
    assert "older KEVLAR" in capsys.readouterr().err
    (run / "kevlar.log").write_text(f"Mapped 'DriverImage' at 0xfffff80100000000 (size {size + 0x100000:#x})\n" + program_at)
    assert feedback.seen_in(run, p.path)[0][site] == {p.symbols["two"]: 1} and not feedback.seen_in(run)[0]
    (run / "kevlar.log").write_text(f"Mapped 'DriverImage' at 0xfffff80100000000 (size {size + 0x100000:#x})\n")
    with pytest.raises(ValueError, match="another file"):
        feedback.seen_in(run, p.path)


def test_what_is_no_recording_of_this_kevlar(program):
    p = program(function("f", "ret"))
    run = p.directory / "run"
    recording(p, run, ["f"])
    path = run / "record-4.bin"
    good = path.read_bytes()
    for bad, why in ((good[:8] + b"\x07" + good[9:], "version 7"), (good[:100], "ends in its header"), (b"MZ" + good, "no recording")):
        path.write_bytes(bad)
        with pytest.raises(ValueError, match=why):
            feedback.seen_in(run, p.path)
    recording(p, run, ["f"], flags=recorded.ONLY_JUMPS)
    with pytest.raises(ValueError, match="only has jumps"):
        recorded.states(recorded.find(run, p.path), p.image.base)


def test_a_call_that_a_run_showed(program):
    p = program(function("f", HIDDEN) + ".data\nthere: .quad 0\n")
    p.resolve("f")
    recording(p, p.directory / "run", ["f", ("kernel", "back")])
    found, called, wrong = to_add(p.directory / "f.json", feedback.seen_in(p.directory / "run"))
    assert (found, called, wrong) == ({}, {p.symbols["site"]: (None, p.symbols["back"])}, {})


def test_a_tail_call_that_a_run_showed_is_none(program):
    """The kernel comes back to the caller of the function, after the call of it."""
    p = program(function("f", "mov rax, [rip + there]\nsite: jmp rax") + function("g", "sub rsp, 0x28\n call f\nafter:\n add rsp, 0x28\n ret") + ".data\nthere: .quad 0\n")
    recording(p, p.directory / "run", ["g"])
    run = p.directory / "run" / "record-4.bin"
    whole = run.read_bytes()
    assert not feedback.seen_in(p.directory / "run")[1]
    recording(p, p.directory / "more", ["f", ("kernel", "after")])
    ends = whole.index(b"C", 40)  # after the call
    call = next(k for k in range(len(whole)) if whole[k : k + 9] == b"C" + struct.pack("<Q", 0xFFFFF80100000000 + p.symbols["after"] - 5))
    run.write_bytes(whole[: call + 1 + 9 + 5 + 9] + (p.directory / "more" / "record-4.bin").read_bytes()[recorded.HEADER.size :])
    seen = feedback.seen_in(p.directory / "run")
    assert seen[1] == {p.symbols["site"]: {(p.symbols["after"], p.symbols["after"] - 5)}} and ends
    p.resolve("f")
    assert to_add(p.directory / "f.json", seen) == ({}, {}, {})


def test_a_call_that_a_run_showed_in_a_piece_of_the_function(program):
    """The piece was entered with a call, so a jump to a kernel function there comes back after that."""
    p = program(function("f", "push r14\n sub rsp, 0x20\n lea r14, [rip + back]\nenter: call piece\nafter: jmp r14\n int3\nback: add rsp, 0x20\n pop r14\n ret")
                + function("piece", "mov rax, [rip + there]\n add rax, [rip + there]\nsite: jmp rax") + ".data\nthere: .quad 0\n")
    p.resolve("f")
    path, out = p.directory / "f.json", p.directory / "out.json"
    recording(p, p.directory / "run", ["f", "piece", ("kernel", "after"), "back"], enters=["enter"])
    data = json.loads(path.read_text())
    assert p.symbols["back"] not in data["leaders"]
    assert to_add(path, feedback.seen_in(p.directory / "run")) == ({}, {p.symbols["site"]: (None, p.symbols["after"])}, {})
    feedback.main(["--ran", str(p.directory / "run"), "--rounds", "0", "-o", str(out), str(p.path), str(path), hex(p.symbols["f"])])
    data = json.loads(out.read_text())
    assert p.symbols["back"] in data["leaders"] and not feedback.still_open(p.image, JumpsFile.load(out), p.symbols["f"])


PIECE = function("f", "push rbx\n sub rsp, 0x20\n call piece\nafter: jmp r8\n int3\nlast: add rsp, 0x20\n pop rbx\n ret") + function("piece", "lea r8, [rip + last]\n mov rsp, [rip + kept]\n test ecx, ecx\n je leave\n mov eax, 1\nleave: ret") + """
g: sub rsp, 0x28
 call f
back: add rsp, 0x28
 ret
.data
kept: .quad 0
"""


def test_a_return_of_a_piece_is_to_after_its_call(program, capsys):
    """resolve does not know the stack pointer there, and what follows was missing."""
    p = program(PIECE)
    p.resolve("f")
    path, out = p.directory / "f.json", p.directory / "out.json"
    assert p.symbols["after"] not in json.loads(path.read_text())["leaders"]
    common = ["-o", str(out), str(p.path), str(path), hex(p.symbols["f"])]
    feedback.main(common)  # without --read, it only says so
    assert f"not known where these return to: {p.symbols['leave']:#x}" in capsys.readouterr().out
    feedback.main(["--read", *common])
    data = json.loads(out.read_text())
    assert p.symbols["after"] in data["leaders"]
    assert data["jumps"][hex(p.symbols["leave"])] == {"targets": [p.symbols["after"]], "status": "partial", "basis": "read"}
    assert f"{p.symbols['leave']:#x} returns to {p.symbols['after']:#x}" in capsys.readouterr().out


def test_a_return_of_a_piece_that_a_run_showed(program):
    p = program(PIECE)
    p.resolve("f")
    path, out = p.directory / "f.json", p.directory / "out.json"
    recording(p, p.directory / "run", ["f", "piece", "leave", "after", "last", "back"], enters=["after"])
    feedback.main(["--ran", str(p.directory / "run"), "--rounds", "0", "-o", str(out), str(p.path), str(path), hex(p.symbols["f"])])
    data = json.loads(out.read_text())
    assert p.symbols["after"] in data["leaders"] and p.symbols["back"] not in data["leaders"]
    assert data["jumps"][hex(p.symbols["leave"])] == {"targets": [p.symbols["after"]], "status": "partial", "basis": "ran"}


def test_what_points_settled_is_followed_where_runs_add_nothing(program):
    p = program(function("f", READ.removeprefix("f:\n ")))
    p.resolve("f")
    path, out = p.directory / "f.json", p.directory / "out.json"
    written_before(path, lambda data: next(iter(data["jumps"].values())).update(targets=[p.symbols["two"]], status="proven", presumes=True))
    recording(p, p.directory / "run", ["one"])
    feedback.main(["--ran", str(p.directory / "run"), "--rounds", "0", "-o", str(out), str(p.path), str(path), hex(p.symbols["f"])])
    assert p.symbols["two"] in json.loads(out.read_text())["leaders"]


def test_a_return_to_the_caller_is_no_target(program):
    """Also where resolve does not know that a ret is one, as where the stack pointer is not known."""
    data = {0x1010: Jump([], "depends on unknown values")}, [Block("chunk", 0x1005, (0x3000,)), Block("ret", 0x1010, ())]
    assert feedback.to_add(*data, [({0x1010: {0x2005}}, {})]) == ({}, {}, {})
    assert feedback.to_add(*data, [({0x1010: {0x100A, 0x2005}}, {})])[0] == {0x1010: [0x100A]}


def lifted(p, path):
    file = JumpsFile.load(path)
    return lift.Function(p.image, analysis.resolver_of(p.image, file), file, p.symbols["f"]).lift()


CALLED = function("f", """sub rsp, 0x28
 push r9
site: jmp r8
back: add rax, 3
 add rsp, 0x28
 ret
other: mov eax, 5
 add rsp, 0x28
 ret""") + function("g", "lea rax, [rcx + 1]\n ret") + function("h", "mov eax, 9\n ret")


@pytest.mark.parametrize("basis", ["ran", "read"])
def test_a_call_that_is_not_proven_is_checked(program, basis):
    """It was lifted as if it was proven that the jump always calls this function, and that this returns there."""
    p = program(CALLED)
    p.resolve("f")
    path, site = p.directory / "f.json", p.symbols["site"]
    add(p, path, {}, {site: (p.symbols["g"], p.symbols["back"])}, basis={site: basis})
    assert json.loads(path.read_text())["jumps"][hex(site)] == {"targets": [p.symbols["g"]], "status": "call", "basis": basis}
    goes = lambda callee, back: p.runs_as_lifted("f", arguments=lambda rng: {"r8": p.image.base + p.symbols[callee], "r9": p.image.base + p.symbols[back]})
    assert goes("g", "back") == ([], 6)
    for other in ("h", "back"), ("g", "other"):
        differs, ran = goes(*other)
        assert ran == 6 and len(differs) == 12 and all(text.endswith("in assumption_failed") for text in differs), differs
    reader, ir, presumed = read.read(p.image, JumpsFile.load(path), p.symbols["f"], {})
    assert "assume[jump-is-call] x1" in read.heading(p.symbols["f"], reader, ir, presumed)


def test_a_call_of_a_function_outside_is_checked(program):
    p = program(CALLED)
    p.resolve("f")
    path, site = p.directory / "f.json", p.symbols["site"]
    add(p, path, {}, {site: (None, p.symbols["back"])}, basis={site: "ran"})
    for r8, end in (p.symbols["g"], "assumption_failed"), (len(p.image.data), "call_indirect"):
        differs, _ = p.runs_as_lifted("f", arguments=lambda rng: {"r8": p.image.base + r8, "r9": p.image.base + p.symbols["back"]})
        assert all(text.endswith(f"in {end}") for text in differs), differs


def test_a_jump_that_only_read_closed_is_compared_with_its_targets(program):
    """It was lifted as a switch without a way to another place."""
    p = program(function("f", "test ecx, ecx\n je 1f\n lea r8, [rip + there]\n jmp site\n1: mov r8, rdx\nsite: jmp r8\nthere: mov eax, 1\n ret"))
    p.resolve("f")
    path, leader = p.directory / "f.json", p.symbols["site"]
    for basis, checked in ("lifted", False), ("presumed", False), ("read", True), ("tried", True):
        file = JumpsFile.load(path)
        leaders = file.at[p.symbols["site"]]
        file.settled = {leader: [p.symbols["there"]] for leader in leaders} if basis == "presumed" else {}
        file.show(p.symbols["f"], {} if basis == "presumed" else dict.fromkeys(leaders, basis))
        file.save(path)
        assert json.loads(path.read_text())["jumps"][hex(leader)] == {"targets": [p.symbols["there"]], "status": "settled", "basis": basis}
        assert ("@jump_unresolved(" in lifted(p, path)) == checked
    file.settled, file.shown = {}, {}
    file.save(path)
    written_before(path, lambda data: data["jumps"][hex(leader)].update(status="proven", lifted=True))  # which does not say by what
    assert {JumpsFile.load(path).of(p.symbols["f"]).own(leader).status for leader in leaders} <= {"settled", "proven"}
    assert "@jump_unresolved(" in lifted(p, path)


def test_a_call_of_a_file_from_before_is_checked(program):
    """It says of all calls by a jump that they are proven, also of those that feedback took from a run."""
    p = program(CALLED)
    p.resolve("f")
    path, site = p.directory / "f.json", p.symbols["site"]
    add(p, path, {}, {site: (None, p.symbols["back"])}, basis={site: "ran"})

    def change(data):
        data["analysis"]["results"] = [[point, [targets, "proven" if status == "call" else status]] for point, (targets, status) in data["analysis"]["results"]]
        del data["analysis"]["basis"]

    written_before(path, change)
    assert JumpsFile.load(path).jumps()[site] == ([], "call") and f"@assumption_failed(i64 {site})" in lifted(p, path)


def test_a_jump_that_leaves_the_function_is_not_open(program, capsys):
    """One through a pointer that is behind a branch that is presumed to go the other way was counted as open."""
    p = program(function("f", "test ecx, ecx\n je 1f\n mov eax, 1\n ret\n1: jmp [rip + there]") + ".data\nthere: .quad 0\n")
    p.resolve("f")
    path = p.directory / "f.json"
    file = JumpsFile.load(path)
    leader, = (leader for leader in file.blocks if file.blocks[leader].kind == "jump")
    ends = file.of(p.symbols["f"])
    assert ends.end(leader) == ([], "pointer") and not ends.is_open(leader)
    assert feedback.still_open(p.image, JumpsFile.load(path), p.symbols["f"]) == []


def test_all_blocks_that_end_with_a_jump_get_its_targets(program):
    """Only one of them went on to where feedback found that they go, so facts there were proven without the ways from the others."""
    p = program(function("f", "test r9d, r9d\n je 1f\n mov r8d, 1\n mov rax, [rcx]\n add rax, [rdx]\n jmp site\n1: mov r8d, 2\n mov rax, [rdx]\n add rax, [rcx]\nsite: jmp rax\none: mov eax, r8d\n ret"))
    p.resolve("f")
    path = p.directory / "f.json"
    add(p, path, {p.symbols["site"]: [p.symbols["one"]]})
    file = JumpsFile.load(path)
    assert [file.results[file.ends[leader]] for leader in file.at[p.symbols["site"]]] == [Jump([p.symbols["one"]], "partial")] * 2


def test_only_jumps_of_the_function_that_was_looked_at_are_closed(program):
    """What is not in the lift of a function was taken for what the lift shows to never happen."""
    some = "test ecx, ecx\n je 1f\n lea r8, [rip + {0}]\n jmp at_{0}\n1: mov r8, rdx\nat_{0}: jmp r8\n{0}: mov eax, 1\n ret"
    p = program(function("f", "mov eax, 1\n ret") + function("g", some.format("there")))
    found, path = resolver.Resolver(p.image, 500), p.directory / "f.json"
    found.explore([p.symbols["f"], p.symbols["g"]])
    analysis.found_by(found).save(path)
    assert feedback.main(["--rounds", "1", "-o", str(path), str(p.path), str(path), hex(p.symbols["f"])]) == 0
    assert JumpsFile.load(path).jumps()[p.symbols["at_there"]] == Jump([p.symbols["there"]], "partial")


def test_a_run_of_trace_shows_targets(program):
    """Where a jump goes depends on what a global has, and resolve does not know that."""
    p = program(function("f", "mov rax, [rip + where]\n add rax, [rip + by]\n jmp rax\none:\n mov eax, 1\n ret") + ".data\nwhere: .quad one\nby: .quad 0\n")
    p.resolve("f")
    path, run, out = p.directory / "f.json", p.directory / "run.json", p.directory / "out.json"
    assert trace.main(["--runs", "3", "-o", str(run), str(p.path), str(path)]) == cli.INCOMPLETE  # none returns
    feedback.main(["--ran", str(run), "-o", str(out), str(p.path), str(path), hex(p.symbols["f"])])
    assert p.symbols["one"] in json.loads(out.read_text())["leaders"]


def test_what_an_earlier_run_closed_is_looked_at_again(program):
    """It may have known less, or taken for granted what is not so: here, that the jump goes to one place only."""
    p = program(function("f", """mov eax, ecx
 and eax, 1
 shl eax, 4
 lea rcx, [rip + one]
 add rax, rcx
site: jmp rax
 .balign 16
one: mov eax, 2
 ret
 .balign 16
two: mov eax, 3
 ret"""))
    p.resolve("f")
    path, out = p.directory / "f.json", p.directory / "out.json"
    written_before(path, lambda data: data["jumps"].update({hex(p.symbols["site"]): {"targets": [p.symbols["one"]], "status": "proven", "lifted": True}}))
    feedback.main(["--read", "-o", str(out), str(p.path), str(path), hex(p.symbols["f"])])
    assert set(json.loads(out.read_text(encoding="utf-8"))["jumps"][hex(p.symbols["site"])]["targets"]) == {p.symbols["one"], p.symbols["two"]}


COUNTED = function("f", """sub rsp, 0x28
 call piece
site: jmp rax
one: mov eax, 5
 add rsp, 0x28
 ret
two: lea rax, [rdx + 7]
 add rsp, 0x28
 ret""") + """
.section .prot,"xr"
piece: push rcx
 push rdx
 push r8
 movzx eax, cx
 lea r8, [rax + 1]
 imul rax, r8
 inc r8
 imul rax, r8
 xor edx, edx
 mov r8d, 3
 div r8
 shl rdx, 12
 lea rax, [rip + one]
 lea r8, [rip + two]
 test rcx, rcx
 cmove rax, r8
 add rax, rdx
 {}
 pop r8
 pop rdx
 pop rcx
 ret
"""


@pytest.mark.parametrize("more, found", [("nop", True), ("add rax, r10", False), ("mov rax, [r10]", False)], ids=["a choice", "anything", "from memory"])
def test_an_open_jump_is_tried(program, monkeypatch, capsys, more, found):
    """Whether rcx is 0 decides, and x * (x + 1) * (x + 2) % 3, which is always 0, and which the solver does not find out in time."""
    monkeypatch.setattr(resolver, "PATIENT_TIMEOUT", 50)
    p = program(COUNTED.format(more))
    p.resolve("f", timeout=50)
    path, out = p.directory / "f.json", p.directory / "out.json"
    site, common = p.symbols["site"], ["--rounds", "0", "-o", str(out), str(p.path), str(path), hex(p.symbols["f"])]
    assert feedback.still_open(p.image, JumpsFile.load(path), p.symbols["f"]) == [site]
    assert feedback.main(["--try", "40", "--stop-after", "2", *common]) == cli.INCOMPLETE
    data = json.loads(out.read_text())
    if not found:
        assert feedback.still_open(p.image, JumpsFile.load(out), p.symbols["f"]) == [site] and "tried" not in capsys.readouterr().out
        return
    assert data["jumps"][hex(site)] == {"targets": sorted([p.symbols["one"], p.symbols["two"]]), "status": "partial", "basis": "tried"}  # it can still go elsewhere
    assert {p.symbols["one"], p.symbols["two"]} <= {int(leader, 16) if isinstance(leader, str) else leader for leader in data["leaders"]}


def test_what_blocks_and_paths_do_is_kept_for_the_next_round(program, monkeypatch):
    """Also what the solver gave up: with the same time, which is not that of the clock on the wall, it would again."""
    p = program(function("f", "xor eax, eax\n test rcx, rcx\n je 1f\n mov eax, 1\n1:\n lea rdx, [rip + 2f]\n jmp rdx\n2:\n ret"))
    p.resolve("f")
    path = next(f for f in p.directory.glob("*.json") if "analysis" in f.read_text(encoding="utf-8"))
    monkeypatch.setattr(store, "WORTH", 0)
    monkeypatch.setattr(Machine, "targets", lambda machine, node, whole=Machine.targets: (whole(machine, node)[0], "solver gave up"))

    def looked_at(timeout=500):
        resolver, asked = analysis.load(p.image, path), []
        resolver.timeout = timeout
        found, afresh = remembered.by(resolver), resolver.run_afresh
        resolver.run_afresh = lambda *a, **k: asked.append(a) or afresh(*a, **k)
        resolver.facts, resolver.stale = {}, {*resolver.results, *resolver.sides}
        resolver.explore(resolver.entries)
        for key in resolver.results:
            resolver.run([key[0]])
        found.save()
        return len(asked)

    assert looked_at() and not looked_at() and looked_at(1000)


def test_resolving_again_says_the_same(program, monkeypatch):
    """Also how many instructions were not understood, on paths that are looked up."""
    p = program(function("f", "vmcall\n test ecx, ecx\n je 1f\n mov eax, 1\n1:\n aesenc xmm0, xmm1\n lea rdx, [rip + 2f]\n jmp rdx\n2:\n ret"))
    monkeypatch.setattr(store, "WORTH", 0)
    out, afresh, asked = [], Resolver.run_afresh, []
    monkeypatch.setattr(Resolver, "run_afresh", lambda self, *a, **k: asked.append(1) or afresh(self, *a, **k))
    for _ in range(2):
        asked.clear()
        assert resolve.main(["--json", str(p.directory / "out.json"), str(p.path), f"{p.symbols['f']:x}"]) == 0
        out.append((p.directory / "out.json").read_bytes())
        assert bool(asked) == (len(out) == 1)
    assert out[0] == out[1] and json.loads(out[0])["analysis"]["havocked"]


def test_what_forks_find_of_paths_is_kept(program, monkeypatch):
    """By the process that they work for, also where a run ends before it is done."""
    p = program(function("f", "xor eax, eax\n test rcx, rcx\n je 1f\n mov eax, 1\n1:\n lea rdx, [rip + 2f]\n jmp rdx\n2:\n aesenc xmm0, xmm1\n lea rdx, [rip + 3f]\n jmp rdx\n3:\n ret"))
    p.resolve("f")
    path = next(f for f in p.directory.glob("*.json") if "analysis" in f.read_text(encoding="utf-8"))
    monkeypatch.setattr(store, "WORTH", 0)
    monkeypatch.setattr(remembered, "SAVE_EVERY", 0)

    def look():
        """(the process, what it found), and whether it was looked up."""
        resolver, went = analysis.load(p.image, path), lambda resolver, leader: (os.getpid(), leader, resolver.run([leader]))
        remembered.by(resolver)
        return parallel_map(went, resolver, sorted(resolver.blocks), 2), resolver

    leaders = len(analysis.load(p.image, path).blocks)
    first, resolver = look()
    assert len(resolver.ran) == leaders and os.getpid() not in {process for process, *_ in first}
    asked = []
    monkeypatch.setattr(Resolver, "run_afresh", lambda *_: asked.append(1))
    again, resolver = look()
    assert [found for _, *found in again] == [found for _, *found in first]
    before = resolver.havocked["aesenc"]
    for leader in resolver.blocks:
        resolver.run([leader])
        resolver.run([leader])
    assert not asked and len(resolver.ran) == leaders and resolver.havocked["aesenc"] > before


def test_what_was_found_of_all_functions_is_used_with_their_file(program, monkeypatch):
    """What was kept of paths was looked for by the entries, which are one for each function that --all looks at, and all of them in its file."""
    p = program(function("f", "lea rdx, [rip + 1f]\n test ecx, ecx\n je 1f\n jmp rdx\n1: ret") + function("g", "lea rdx, [rip + 1f]\n test edx, edx\n je 1f\n jmp rdx\n1: ret"))
    monkeypatch.setattr(store, "WORTH", 0)
    out = p.directory / "all.json"
    assert resolve.main(["--all", "--quiet", "-o", str(out), str(p.path)]) == cli.DONE
    again = analysis.load(p.image, out)
    remembered.by(again)
    assert again.entries == {p.symbols["f"], p.symbols["g"]}
    monkeypatch.setattr(Resolver, "run_afresh", None)
    for leader in [*again.sides, *again.jump_results()]:
        again.run([leader])
    assert again.ran


ALWAYS_0 = "movzx eax, cx\n lea r9, [rax + 1]\n imul rax, r9\n inc r9\n imul rax, r9\n xor edx, edx\n mov r9d, 3\n div r9\n"  # rdx, but the solver does not find out


@pytest.mark.parametrize("code, what, entry", [
    ("lea rax, [rip + one]\n add rax, rdx\n jmp rax\none: ret", "open", "f"),
    ("lea rax, [rip + one]\n lea r9, [rip + two]\n test r8, r8\n cmovne rax, r9\n lea r9, [rip + three]\n test rdx, rdx\n cmovne rax, r9\n jmp rax\none: ret\ntwo: nop\n ret\nthree: nop\n ret", "fewer", "f"),
    ("test rdx, rdx\n je 1f\n mov eax, 1\n1: ret", "fewer", "f"),
    ("lea rax, [rip + one]\n add rax, rdx\n push rax\n test r8, r8\n je there\n nop\nthere: ret\none: ret", "facts", "f"),
    ("add rcx, rdx\n add r10, rdx\n dec r8\n jne f\n ret", "loop", "f"),
    ("lea rax, [rip + one]\n add rax, rdx\n jmp rax\none: ret", "callee", "g"),
], ids=["a jump", "a target", "a side", "facts", "a loop", "a callee"])
def test_what_the_solver_gave_up_shows(program, monkeypatch, capsys, code, what, entry):
    """In the file, and in what the command prints, also where it is kept from before. Nothing said that more could be known."""
    for limit in "PATIENT_TIMEOUT", "EXACT_TIMEOUT":
        monkeypatch.setattr(resolver, limit, 30)
    monkeypatch.setattr(store, "WORTH", 0)
    p = program(function("f", ALWAYS_0 + code) + function("g", "sub rsp, 0x28\n call f\n add rsp, 0x28\n ret"))
    f, out, stage, seen = p.symbols["f"], p.directory / "out.json", "callees" if what == "callee" else "paths", []
    for _ in range(2):  # the second one takes what was kept
        store.begin()
        assert resolve.main(["--timeout", "30", "--exact", "--quiet", "-o", str(out), str(p.path), hex(p.symbols[entry])]) == (cli.DONE if what in ("fewer", "loop", "callee") else cli.INCOMPLETE)
        seen.append((out.read_text(encoding="utf-8"), file := JumpsFile.load(out)))
        assert file.what_is_unsolved()[hex(f)] == [what] and f"1 {what}" in capsys.readouterr().out
        assert re.search(rf"{stage}: [^;]*the solver gave up \d", store.summary())
    assert seen[0][0] == seen[1][0] and " kept" in store.summary() and "solved in" not in store.summary()
    again, merged = analysis.load(p.image, out), Resolver(p.image, 30)
    merged.merge(again.found())
    assert analysis.found_by(again).what_is_unsolved() == analysis.found_by(merged).what_is_unsolved() == file.what_is_unsolved()
    if what == "open":
        file.settled[f] = [p.symbols["one"]]  # as points and feedback may find
        assert not file.what_is_unsolved()


def test_a_callee_that_is_given_up_changes_only_the_paths_that_call_it(program, monkeypatch):
    """What was found of the others is still used, also where a run ends before it is done."""
    p = program(function("f", "sub rsp, 0x28\n lea rdx, [rip + 1f]\n jmp rdx\n1:\n test ecx, ecx\n je 2f\n call g\n2:\n lea rdx, [rip + 3f]\n jmp rdx\n3:\n add rsp, 0x28\n ret") + function("g", "test ecx, ecx\n je 1f\n mov eax, 1\n1: ret"))
    p.resolve("f")
    path = next(f for f in p.directory.glob("*.json") if "analysis" in f.read_text(encoding="utf-8"))
    monkeypatch.setattr(store, "WORTH", 0)
    monkeypatch.setattr(remembered, "SAVE_EVERY", 0)

    def looked_at(given_up=()):
        resolver, asked = analysis.load(p.image, path), []
        resolver.given_up.update(given_up)
        remembered.by(resolver)  # and not saved in the end
        afresh = resolver.run_afresh
        resolver.run_afresh = lambda way, *a, **k: asked.append(tuple(way)) or afresh(way, *a, **k)
        for leader, _ in resolver.results:
            resolver.run([leader])
        return asked

    first = looked_at()
    calls = [way for way in first if any(insn.mnemonic == "call" for leader in way for insn in analysis.load(p.image, path).block(leader).insns)]
    assert len(calls) == 1 < len(first) and not looked_at()
    assert looked_at({p.symbols["g"]}) == calls
