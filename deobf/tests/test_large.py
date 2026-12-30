"""Large pieces of the protector that `read` leaves as calls, and the results that it keeps."""

import collections
import re

import pytest
from support import function

from deobf.base import plugin, store
from deobf.lifting import lift
from deobf.checking import check_read
from deobf.program import recorded
from deobf.reading import large, passes, read, reader, show


LARGE = function("f", """push r14
 sub rsp, 0x30
 mov dword ptr [rsp + 0x20], 5
 mov r8, rcx
 mov r9, 0x77
 call piece
site: jmp r14
 int3
one: mov eax, [rsp + 0x20]
 add rsp, 0x30
 pop r14
 ret
two: lea rax, [rdx + 1]
 add rsp, 0x30
 pop r14
 ret""") + """
.section .prot,"xr"
piece: push r10
 push rbx
 push rcx
 lea rsp, [rsp - 0x20]
 movdqu [rsp + 0x10], xmm1
 mov rbx, r9
 mov [rsp + 8], r9
 lea r14, [rip + one]
 lea rcx, [rip + two]
 lea rdx, [r8 + r8 * 2]
 cmp r8, 5
 cmove r14, rcx
 je .Lout
 movq xmm1, rdx
 lea r10, [rsp + r9 + 0x60]
 sub r10, rbx
 mov dword ptr [r10], edx
 mov r9, [rsp + 8]
.Lout: movdqu xmm1, [rsp + 0x10]
 lea rsp, [rsp + 0x20]
 pop rcx
 pop rbx
 pop r10
 ret
"""


def test_a_large_piece_is_left_as_a_call(program, tmp_path):
    p = program(LARGE)
    jumps = p.file("f")
    entry, piece, sub = p.symbols["f"], p.symbols["piece"], f"sub_{p.symbols['piece']:x}"
    assert set(jumps.jumps()[p.symbols["site"]].targets) == {p.symbols["one"], p.symbols["two"]}
    reader, ir, presumed = read.read(p.image, jumps, entry, {}, largest=2)
    found = reader.large[piece]
    assert (len(found.blocks), found.changes, found.touches, found.unsure) == (3, ["rdx", "r14"], [(0x28, 4)], 0)
    assert set(found.reads) == {"r8", "r9"}  # what it saves and puts back is not read
    text = show.Printer(ir, f"sub_{entry:x}", p.image, {}, {}, None).show()
    assert len(re.findall(rf"\b{sub}\(rcx, 0x77, local_\w+\)", text)) == 1 and f"{sub}_rdx(" in text, text
    assert "assume[large-piece] x1" in read.heading(entry, reader, ir, presumed)
    ends, bad, *_ = check_read.check(p.image, jumps, entry, 12, 1, tmp_path, largest=2)
    assert ends == {"same": 12}, (ends, bad)


def test_a_large_piece_may_go_on_by_a_push_and_a_ret(program, tmp_path):
    p = program(LARGE.replace(" movq xmm1, rdx\n", " lea r10, [rip + further]\n push r10\n ret\nfurther: mov rbx, r9\n movq xmm1, rdx\n"))
    jumps = p.file("f")
    found = read.read(p.image, jumps, p.symbols["f"], {}, largest=2)[0].large[p.symbols["piece"]]
    assert p.symbols["further"] in found.blocks and (found.changes, found.touches) == (["rdx", "r14"], [(0x28, 4)])
    ends, bad, *_ = check_read.check(p.image, jumps, p.symbols["f"], 12, 1, tmp_path, largest=2)
    assert ends == {"same": 12}, (ends, bad)


@pytest.mark.parametrize("change, why", [
    ("mov r14, r8", "goes to where it is not known"),
    ("mov qword ptr [rsp + 0x38], r8", "changes where it returns to"),
    (" ".join(f"mov [rsp + {0x40 + 16 * n}], r8d\n" for n in range(9)), "touches many locals"),
])
def test_a_piece_that_is_a_part_of_the_body_is_not(program, change, why):
    p = program(LARGE.replace(" mov rbx, r9\n", f" {change}\n mov rbx, r9\n") if "r14" not in change else LARGE.replace(" cmove r14, rcx\n", " cmove r14, rcx\n mov [rsp + 0x38], rcx\n"))
    jumps = p.file("f")
    reader, ir, _ = read.read(p.image, jumps, p.symbols["f"], {}, largest=2)
    assert not reader.large and "@sub_" not in ir.replace(f"@sub_{p.symbols['f']:x}", ""), why
    assert read.read(p.image, jumps, p.symbols["f"], {}, largest=3)[0].large == {}


def test_what_took_long_is_kept_for_the_same_only(program, tmp_path, monkeypatch):
    p = program(LARGE)
    p.shown("f")
    jumps = p.file("f")
    ask = lambda entry="f", names=None, **options: read.read(p.image, jumps, p.symbols[entry], names or {}, largest=2, **options)
    stages = lambda: {stage for stage, in store.database().execute("SELECT stage FROM entries")} & {"large", "read"}
    ask()
    assert not stages()  # which was quick
    monkeypatch.setattr(store, "WORTH", 0)
    reader, ir, presumed = ask()
    assert stages() == {"large", "read"}
    finds, steps = [], []
    find, simplify = large.find, passes.simplify
    monkeypatch.setattr(large, "find", lambda *given: finds.append(1) or find(*given))
    monkeypatch.setattr(passes, "simplify", lambda *given: steps.append(1) or simplify(*given))
    again = ask()
    assert not finds and not steps and again[1:] == (ir, presumed) and again[0].large == reader.large
    state = lambda r: (r.pointers, r.tails, r.constant, r.names, r.returns)
    assert state(again[0]) == state(reader)
    jumps.given_up = {p.symbols["piece"]}
    ask()
    assert finds and steps
    steps.clear()
    ask()
    store.database().execute("UPDATE entries SET value = x'00'")
    assert not steps and ask()[1] and steps  # one that is broken is made again


def test_another_name_costs_only_the_printing(program, monkeypatch):
    """But for one that says what a function does, or that of a pointer."""
    p = program(function("f", "sub rsp, 0x28\n call g\n mov ecx, eax\n call qword ptr [rip + pointer]\n add rsp, 0x28\n ret") + function("g", "mov eax, [rcx]\n test eax, eax\n je 1f\n xor eax, 5\n1: ret")
                + ".data\n.globl pointer\npointer: .quad 0\n.text\n")
    jumps, g, pointer, steps, simplify = p.file("f"), p.symbols["g"], p.symbols["pointer"], [], passes.simplify
    monkeypatch.setattr(store, "WORTH", 0)
    monkeypatch.setattr(passes, "simplify", lambda *given: steps.append(1) or simplify(*given))

    def ask(**names):
        """Whether the IR was made, and it."""
        steps.clear()
        ir = read.read(p.image, jumps, p.symbols["f"], {p.symbols[at]: name for at, name in names.items()})[1]
        again = bool(steps)
        store.use(False)
        try:
            assert read.read(p.image, jumps, p.symbols["f"], {p.symbols[at]: name for at, name in names.items()})[1] == ir
        finally:
            store.use(True)
        return again, ir

    first, ir = ask()
    assert first and f"@sub_{g:x}(" in ir
    assert ask(g="Opens") == (False, ir.replace(f"@sub_{g:x}(", "@Opens("))
    assert ask(g="Gate::opens it") == (False, ir.replace(f"@sub_{g:x}(", '@"Gate::opens it"('))
    assert ask(g="ObfDereferenceObject")[0] and ask(g="Opens", pointer="nt!ZwClose")[0]
    assert not ask(pointer="nt!ZwClose")[0] and ask()[0]


def test_a_recording_says_what_large_pieces_leave(program, tmp_path):
    """Two calls of a piece give the same result, and something else in another register: who reads the code cannot
    tell these apart, so that the first one says it for both."""
    loop = LARGE.replace("sub rsp, 0x30\n mov dword", "push rbx\n sub rsp, 0x30\n xor ebx, ebx\nagain: mov dword", 1).replace("add rsp, 0x30\n", "add rsp, 0x30\n pop rbx\n")
    loop = loop.replace("one: mov eax", "one: mov rcx, rdx\n call g\n mov rcx, rax\n inc ebx\n cmp ebx, 2\n jb again\n mov eax", 1)
    p = program(loop + function("g", "lea rax, [rcx + 1]\n jmp h\nh: ret"))
    jumps, entry, results = p.file("f"), p.symbols["f"], []
    state = lambda rdx: recorded.State({**dict.fromkeys(recorded.REGISTERS, 0), "r14": p.image.base + p.symbols["one"], "rdx": rdx, "rsp": 0x7FF800001000}, {})
    replay = check_read.Replay(p.image, entry, {entry: [state(1)], p.symbols["site"]: [state(5), state(41)]})
    differences = check_read.differences
    check_read.differences = lambda image, names, want, *rest: results.extend(call[2][0] for call in want.calls if call[1] == image.base + p.symbols["g"]) or differences(image, names, want, *rest)
    try:
        ends, bad, *_ = check_read.check(p.image, jumps, entry, 1, 1, tmp_path, only=check_read.IR, largest=2, replays=[replay])
    finally:
        check_read.differences = differences
    assert ends == {"same": 1} and not bad and results == [5, 5], (ends, bad, results)


def test_a_run_that_begins_again_goes_the_same_way(program, tmp_path, monkeypatch):
    """It did not: the target of a jump was chosen by the address that the run before had chosen, which hardly
    left a choice: these are even, or all the same but for a multiple of 16."""
    p = program(LARGE.replace("one: mov", "one: wbinvd\n mov", 1).replace("two: lea", "two: wbinvd\n lea", 1))
    jumps, went, real = p.file("f"), {}, check_read.together

    def together(want, got, entry):
        out = real(want, got, entry)
        went.setdefault(want.world, []).append(dict(want.world.results))
        return out

    monkeypatch.setattr(check_read, "together", together)
    check_read.check(p.image, jumps, p.symbols["f"], 12, 1, tmp_path, largest=2)
    assert any(len(ways) > 1 and ways[0] for ways in went.values())
    assert all(way.items() <= ways[-1].items() for ways in went.values() for way in ways)


# The call of what `slot` points to shows only after a first pass. The piece has such a call, too, and both have blocks without one.
PASSES = function("f", """sub rsp, 0x28
 mov [rsp + 0x20], rdx
 call piece
 test eax, eax
 je none
 add rax, 7
 test edx, edx
 je none
 add rax, 9
none: mov ecx, eax
 mov rax, [rip + slot]
 add rax, r9
 sub rax, r9
 call rax
 add eax, [rsp + 0x20]
 add rsp, 0x28
 ret""") + """
.section .prot,"xr"
piece: push r9
 sub rsp, 0x20
 cmp ecx, 5
 je .Lfive
 add ecx, 3
 cmp edx, 1
 je .Lfive
 add ecx, 4
.Lfive: call [rip + other]
 add rsp, 0x20
 pop r9
 ret
.data
slot: .quad 0
other: .quad 0
"""


def test_blocks_without_a_call_are_written_once(program, monkeypatch):
    """What a pass finds out of the calls changes nothing in the others, and a second one took as long as the first."""
    p, written, times = program(PASSES), collections.Counter(), []
    p.resolve("piece")
    jumps, f, piece = p.file("f"), p.symbols["f"], p.symbols["piece"]
    block, simplify = lift.Function.block, passes.simplify
    monkeypatch.setattr(lift.Function, "block", lambda self, leader: written.update([(self.entry, leader)]) or block(self, leader))
    monkeypatch.setattr(passes, "simplify", lambda *given: times.append(1) or simplify(*given))
    ask = lambda: read.written(p.image, jumps, f, names={p.symbols["slot"]: "Slot", p.symbols["other"]: "Other"}, pieces=[p.directory / "piece.json"])
    found = ask()
    assert len(times) == 2 and "Slot(" in found.text and "Other(" in found.text, found.text
    of = lambda name: written[f, p.symbols[name]]
    assert of("none") == 2 and sorted(written.values()) == [1] * 3 + [2] * 5, written  # one goes on into the next
    monkeypatch.setattr(reader.Reader, "begins", lambda self, leader: self.same.clear())  # so that all are written each time
    written.clear()
    assert ask().text == found.text and set(written.values()) == {2}


def test_the_lift_is_kept_apart_from_what_the_steps_make_of_it(program, monkeypatch):
    """A change of a step took as long as all of the function."""
    p, made = program(PASSES), []
    jumps, f = p.file("f"), p.symbols["f"]
    monkeypatch.setattr(store, "WORTH", 0)
    monkeypatch.setattr(reader.Reader, "write", lambda self, write=reader.Reader.write: made.append(1) or write(self))

    def ask(name="Slot"):
        """The text, and how often the function was lifted."""
        made.clear()
        store.database().execute("DELETE FROM entries WHERE stage = 'read'")
        return read.written(p.image, jumps, f, names={p.symbols["slot"]: name}).text, len(made)

    text, times = ask()
    assert times == 2 and ask() == (text, 0)
    assert ask("ExFreePool")[1] == 1  # what the pointer is called says what it takes
    jumps.given_up = {p.symbols["piece"]}
    assert ask()[1] == 2


def test_the_first_run_of_llvm_is_kept_with_the_lift(program, monkeypatch):
    """It is the largest, and took more than a fifth of what a change of a step costs. Another LLVM makes another start."""
    p, large_runs, opt = program(PASSES), [], plugin.opt
    jumps, f = p.file("f"), p.symbols["f"]
    monkeypatch.setattr(store, "WORTH", 0)

    def seen(passes, ir):
        large_runs.extend([1] * ("%slot.rsp = alloca" in ir))
        return opt(passes, ir)

    monkeypatch.setattr(plugin, "opt", seen)

    def ask():
        """The text, and how often LLVM ran over all that was written."""
        large_runs.clear()
        store.database().execute("DELETE FROM entries WHERE stage = 'read'")
        return read.written(p.image, jumps, f, names={p.symbols["slot"]: "Slot"}).text, len(large_runs)

    text, runs = ask()
    assert runs >= 2 and ask() == (text, 0)
    monkeypatch.setattr(plugin, "version", lambda: "another")
    assert ask() == (text, runs)


def test_what_is_kept_does_not_depend_on_what_comes_after_it():
    """Else a change of that makes it anew: of a step the lift, and of the text also what all steps made."""
    of = lambda stage: {name.rpartition(".")[2] for name in store.modules(store.STAGES[stage].module)}
    text, steps = {"read", "show", "typed", "kinds", "shared", "guesses"}, {"passes", "locals", "linear", "junk", "sets"}
    assert steps <= of("read") and not text & of("read")
    assert "lift" in of("lifted") and not (text | steps) & of("lifted")


def test_a_pass_that_went_on_from_a_long_one_is_kept(program, monkeypatch):
    """It is quick, but only as the one before was made by the same process."""
    p, clock, write = program(PASSES), [0], reader.Reader.write

    def slow_at_first(self):
        clock[0] += 0 if self.same else store.WORTH
        return write(self)

    monkeypatch.setattr(store, "worked", lambda: clock[0])
    monkeypatch.setattr(reader.Reader, "write", slow_at_first)
    read.read(p.image, p.file("f"), p.symbols["f"], {p.symbols["slot"]: "Slot"})
    assert store.database().execute("SELECT count(*) FROM entries WHERE stage = 'lifted'").fetchone() == (2,)
