"""What `feedback --read` finds: jumps that are calls, by the address that is on top of the stack."""

import json
import struct

from support import function

from deobf import analysis, check_jumps, feedback, linear, trace

HIDDEN = """sub rsp, 0x28
 lea rax, [rip + back]
 push rax
 mov rax, [rip + there]
site: jmp rax
back:
 add rax, 3
 add rsp, 0x28
 ret"""


def looked(p, name, names):
    return feedback.look_reading(p.image, p.directory / f"{name}.json", p.symbols[name], {p.symbols[at]: text for at, text in names.items()})


def test_a_jump_that_is_a_call(program):
    p = program(function("f", HIDDEN) + ".data\nthere: .quad 0\n")
    p.resolve("f")
    left, _, failed, called, _ = looked(p, "f", {"there": "Report"})
    assert not failed and called == {p.symbols["site"]: (None, p.symbols["back"])}
    feedback.go_on(p.image, p.directory / "f.json", {}, p.directory / "f.json", 1, called)
    resolver = analysis.load(p.image, p.directory / "f.json")
    assert p.symbols["back"] in resolver.blocks
    text = p.shown("f", {"there": "Report"})
    assert "Report(rcx, rdx, r8, r9);" in text and "return result + 3;" in text


def test_a_jump_that_leaves_is_no_call_that_returns_here(program):
    p = program(function("f", "mov rax, [rip + there]\nsite: jmp rax") + ".data\nthere: .quad 0\n")
    p.resolve("f")
    assert looked(p, "f", {"there": "Report"})[3] == {}


def test_what_was_found_is_kept_in_the_file(program):
    p = program(function("f", HIDDEN) + ".data\nthere: .quad 0\n")
    p.resolve("f")
    path = p.directory / "f.json"
    feedback.go_on(p.image, path, {}, path, 1, {p.symbols["site"]: (None, p.symbols["back"])})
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
    """From 0x16dd: of an index that a branch keeps below 10."""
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
    assert feedback.main(["--read", "-o", str(p.directory / "out.json"), str(p.path), str(path), hex(p.symbols["f"])]) == 1
    out = capsys.readouterr().out
    assert "left open: none" in out and "also open, but" in out


def recording(p, run, steps, enters=()):
    """Writes what KEVLAR records of a thread that runs the code at each step, a label, up to a jump or
    ret, or one of the calls that it enters, and comes back from the kernel at a step ("kernel", label)."""
    base, out, state = p.image.base, b"", lambda kind, rip: b"S" + struct.pack("<BQ", kind, rip) + bytes(16 * 8 + 8 + 16 * 16) + struct.pack("<H", 3) + b"ntk"
    for step in steps:
        if isinstance(step, tuple):
            out += state(1, 0xFFFFF80000001000) + b"R" + struct.pack("<QBQ", 0x1234, 8, 5) + state(2, base + p.symbols[step[1]])
            step = step[1]
        rva = p.symbols[step]
        while True:
            insn = p.image.insn(rva)
            code = bytes(p.image.data[rva : rva + insn.size])
            out += b"C" + struct.pack("<QB", base + rva, len(code)) + code + b"I" + struct.pack("<Q", base + rva)
            rva += insn.size
            if insn.mnemonic == "ret" or insn.mnemonic.startswith("j") or insn.rva in {p.symbols[label] for label in enters}:
                break
    run.mkdir()
    (run / "record-4.bin").write_bytes(out + b"I\x01")  # the run was stopped while it wrote
    (run / "kevlar.log").write_text(f"Mapped 'DriverImage' at {base:#x} (size {len(p.image.data):#x})\n")


READ = "f:\n mov rax, [rcx]\n add rax, [rdx]\n jmp rax\none:\n mov eax, 1\n ret\n .balign 16\ntwo:\n mov eax, 2\n ret"


def test_targets_that_a_run_showed(program, capsys):
    p = program(function("f", READ.removeprefix("f:\n ")))
    p.resolve("f")
    path, out = p.directory / "f.json", p.directory / "out.json"
    recording(p, p.directory / "run", ["f", "two"])
    common = [str(p.path), str(path), hex(p.symbols["f"])]
    assert feedback.main(["--ran", str(p.directory / "run"), "-o", str(out), *common]) == 1  # it can still go elsewhere
    data = json.loads(out.read_text())
    (site, jump), = [(site, jump) for site, jump in data["jumps"].items()]
    assert jump == {"targets": [p.symbols["two"]], "status": "partial"} and p.symbols["two"] in data["leaders"]
    assert "the runs show targets of 1 jumps" in capsys.readouterr().out
    # The same run rules out a proof that the jump goes to the other place.
    data["jumps"][site] = {"targets": [p.symbols["one"]], "status": "proven"}
    path.write_text(json.dumps(data))
    assert check_jumps.main(["compare", str(path), str(p.directory / "run")]) == 1
    assert feedback.to_add(data, [feedback.seen_in(p.directory / "run")])[2] == {int(site, 16): {p.symbols["two"]}}


def test_a_call_that_a_run_showed(program):
    p = program(function("f", HIDDEN) + ".data\nthere: .quad 0\n")
    p.resolve("f")
    recording(p, p.directory / "run", ["f", ("kernel", "back")])
    data = json.loads((p.directory / "f.json").read_text())
    found, called, wrong = feedback.to_add(data, [feedback.seen_in(p.directory / "run")])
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
    call = next(k for k in range(len(whole)) if whole[k : k + 9] == b"C" + struct.pack("<Q", p.image.base + p.symbols["after"] - 5))
    run.write_bytes(whole[: call + 1 + 9 + 5 + 9] + (p.directory / "more" / "record-4.bin").read_bytes())
    seen = feedback.seen_in(p.directory / "run")
    assert seen[1] == {p.symbols["site"]: {(p.symbols["after"], p.symbols["after"] - 5)}} and ends
    p.resolve("f")
    assert feedback.to_add(json.loads((p.directory / "f.json").read_text()), [seen]) == ({}, {}, {})


def test_a_call_that_a_run_showed_in_a_piece_of_the_function(program):
    """The piece was entered with a call, so a jump to a kernel function there comes back after that."""
    p = program(function("f", "push r14\n sub rsp, 0x20\n lea r14, [rip + back]\nenter: call piece\nafter: jmp r14\n int3\nback: add rsp, 0x20\n pop r14\n ret")
                + function("piece", "mov rax, [rip + there]\n add rax, [rip + there]\nsite: jmp rax") + ".data\nthere: .quad 0\n")
    p.resolve("f")
    path, out = p.directory / "f.json", p.directory / "out.json"
    recording(p, p.directory / "run", ["f", "piece", ("kernel", "after"), "back"], enters=["enter"])
    data = json.loads(path.read_text())
    assert p.symbols["back"] not in data["leaders"]
    assert feedback.to_add(data, [feedback.seen_in(p.directory / "run")]) == ({}, {p.symbols["site"]: (None, p.symbols["after"])}, {})
    feedback.main(["--ran", str(p.directory / "run"), "--rounds", "0", "-o", str(out), str(p.path), str(path), hex(p.symbols["f"])])
    data = json.loads(out.read_text())
    assert p.symbols["back"] in data["leaders"] and not feedback.still_open(p.image, out, p.symbols["f"])


def test_a_run_of_trace_shows_targets(program):
    """Where a jump goes depends on what a global has, and resolve does not know that."""
    p = program(function("f", "mov rax, [rip + where]\n add rax, [rip + by]\n jmp rax\none:\n mov eax, 1\n ret") + ".data\nwhere: .quad one\nby: .quad 0\n")
    p.resolve("f")
    path, run, out = p.directory / "f.json", p.directory / "run.json", p.directory / "out.json"
    assert trace.main(["--runs", "3", "-o", str(run), str(p.path), str(path)]) == 0
    feedback.main(["--ran", str(run), "-o", str(out), str(p.path), str(path), hex(p.symbols["f"])])
    assert p.symbols["one"] in json.loads(out.read_text())["leaders"]
