"""One small function for each thing that deobf has to get right. Mark one that it
gets wrong with wrong(WHY): that is strict, so that fixing it says so here."""

import collections
import json
import os
import subprocess
import sys
import time

import pefile
import pytest
from obfuscate import obfuscate
from support import Program, function
from test_read import SIMPLE

from deobf.base import cli, solver
from deobf.base.solver import SOLVER_STATE, MemoryAccess
from deobf.lifting import lift
from deobf.machine.semantics import FLAGS, GENERAL, STACK, XMM, Machine
from deobf.program.image import Image
from deobf.reading import read
from deobf.resolving import analysis, resolve
from deobf.resolving.resolver import PATIENT_TIMEOUT, Clock, OutOfTime, Resolver


def wrong(why):
    return pytest.mark.xfail(strict=True, reason=why)


def agrees(p, name, **options):
    differ, ran = p.runs_as_lifted(name, **options)
    assert ran and not differ, differ


# Computed jumps.


def test_constant_target(program):
    p = program(function("f", "lea rax, [rip + there]\n add rax, 0x1234\n xor rax, 0x55\n xor rax, 0x55\n sub rax, 0x1234\nsite: jmp rax\n int3\nthere: mov eax, 7\n ret"))
    assert p.targets(p.resolve("f"), "site") == ({"there"}, "proven")
    agrees(p, "f")


TWO_WAY = "imul rcx, rcx, 0x2f0b4c47\n mov rdx, rcx\n shr rdx, 29\n xor rcx, rdx\n cmp rcx, 0x1234\n sete al\n movzx eax, al\n lea r8, [rip + no]\n lea r9, [rip + yes]\n sub r9, r8\n neg rax\n and r9, rax\n add r8, r9\nsite: jmp r8\nyes: mov eax, 1\n ret\nno: mov eax, 2\n ret"


def test_two_targets_and_their_condition(program):
    p = program(function("f", TWO_WAY))
    found = p.resolve("f", conditions=True)
    assert p.targets(found, "site") == ({"yes", "no"}, "proven")
    condition, = found["conditions"].values()
    assert {p.label(condition["then"]), p.label(condition["else"])} == {"yes", "no"}
    agrees(p, "f")
    code, text = p.check_units("f")
    assert code == 0, text


def test_unknown_target_stays_open(program):
    p = program(function("f", "mov rcx, qword ptr [rcx]\nsite: jmp rcx"))
    assert p.targets(p.resolve("f"), "site") == (set(), "depends on unknown values")
    assert analysis.load(p.image, p.jumps).prove_paths([p.symbols["f"]], 6) is None  # no longer way leads there


def test_opaque_branch_goes_one_way(program):  # x * (x + 1) is even
    p = program(function("f", "lea eax, [ecx + 1]\n and eax, 1\n mov edx, ecx\n and edx, 1\n test eax, edx\nsite: jnz never\n mov eax, 1\n ret\nnever: ud2"))
    assert p.resolve("f")["one_way"] == {hex(p.symbols["site"]): p.symbols["never"] - 6}
    agrees(p, "f")


def test_target_from_an_earlier_block(program):
    p = program(function("f", "lea r8, [rip + there]\n test ecx, ecx\n je .La\n inc edx\n.La: xor r8, 0x77\n xor r8, 0x77\nsite: jmp r8\nthere: mov eax, edx\n ret"))
    assert p.targets(p.resolve("f"), "site") == ({"there"}, "proven")
    agrees(p, "f")


def test_target_kept_on_the_stack(program):
    p = program(function("f", "lea r8, [rip + there]\n push r8\n test ecx, ecx\n je .La\n inc edx\n.La: pop r9\nsite: jmp r9\nthere: mov eax, edx\n ret"))
    assert p.targets(p.resolve("f"), "site") == ({"there"}, "proven")
    agrees(p, "f")


# Loops: the protector's addition, which carries until nothing is left, and a mask that doubles.

CARRY = "lea r8, [rip + there]\n mov r9, 0x1111\n sub r8, r9\nloop: mov r10, r8\n xor r10, r9\n and r9, r8\n add r9, r9\n mov r8, r10\n test r9, r9\n jne loop\nsite: jmp r8\nthere: mov eax, 3\n ret"
MASK = "lea r8, [rip + there]\n mov r9d, 1\n xor eax, eax\nloop: mov r10, rcx\n and r10, r9\n or rax, r10\n shl r9, 1\n jne loop\nsite: jmp r8\nthere: ret"


@pytest.mark.parametrize("body", [CARRY, MASK], ids=["carry", "mask"])
def test_loops(program, body):
    p = program(function("f", body))
    assert p.targets(p.resolve("f"), "site") == ({"there"}, "proven")
    agrees(p, "f")


def test_loop_of_64_passes_that_the_solver_decides(program):  # the lowest bit is set, so it leaves with 0 after 64
    p = program(function("f", "lea r8, [rip + there]\n mov r9, rcx\n or r9, 1\nloop: add r9, r9\n jne loop\nafter: add r8, r9\nsite: jmp r8\nthere: ret"))
    resolver = Resolver(p.image, 5000)
    passes, run_path = [], resolver.run_path
    resolver.run_path = lambda machine, path, *rest, **options: (passes.append(path), run_path(machine, path, *rest, **options))[1]
    resolver.enter_loop = None  # the summary is not needed
    machine, _ = resolver.run_once([p.symbols[n] for n in ("f", "loop", "after")], "none")
    assert not resolver.long_loops and passes.count([p.symbols["loop"]]) == 64
    assert len(machine.path) == 64  # with what each pass was proved to do, which helps to solve what follows
    assert p.targets(p.resolve("f"), "site") == ({"there"}, "proven")
    agrees(p, "f")


def test_long_copy_is_not_unrolled(program):  # it goes round 0x1000 times at least, and the solver can tell for each
    p = program(function("f", "lea r11, [rip + there]\n cmp r8, 0x100000\n jb there\nloop: mov rax, [rdx]\n mov [rcx], rax\n add rcx, 0x100\n add rdx, 0x100\n sub r8, 0x100\n cmp r8, 0x100\n jae loop\nafter: xor r11, r8\n xor r11, r8\nsite: jmp r11\nthere: ret"))
    resolver = Resolver(p.image, 500)
    path = [p.symbols[n] for n in ("f", "loop", "after")]
    for _ in range(2):
        assert resolver.run_afresh(path) == ([p.symbols["there"]], "proven")
    assert resolver.long_loops == {p.symbols["loop"]}
    assert p.targets(p.resolve("f"), "site") == ({"there"}, "proven")


def test_carry_of_an_unknown_value(program):  # the target is rcx + there - rcx, added in loops
    adds = "{0}: mov r10, r8\n xor r10, r9\n and r9, r8\n add r9, r9\n mov r8, r10\n test r9, r9\n jne {0}\n"
    p = program(function("f", "lea r8, [rip + there]\n sub r8, rcx\n mov r9, rcx\n" + adds.format("one") + "site: jmp r8\nthere: mov eax, 3\n ret"))
    assert p.targets(p.resolve("f"), "site") == ({"there"}, "proven")
    agrees(p, "f")


TOGETHER = "lea r8, [rip + there]\n mov r9, rdx\n xor r8, r9\nloop: xor r8, rcx\n xor r9, rcx\n sub rcx, 3\n cmp rcx, 3\n jae loop\nafter: xor r8, r9\nsite: jmp r8\nthere: mov eax, 3\n ret"


def test_a_loop_that_only_unrolling_shows_the_end_of(program):
    """It goes round more often than a path can. r10 stays 0 as rcx and r11 stay the same, of which induction, that looks at the target alone, knows nothing."""
    p = program(function("f", """sub rsp, 0x58
 lea r8, [rip + there]
 xor r10d, r10d
 mov r11, rcx
 mov r9, rdx
 and r9, 1
 or r9, 6
loop: pop rax
 xor r10, rcx
 xor r10, r11
 add rcx, 3
 add r11, 3
 sub r9, 1
 jne loop
 add r8, r10
site: jmp r8
there: ud2"""))
    assert p.targets(p.resolve("f"), "site") == ({"there"}, "proven")


def test_what_the_solver_gives_up_after_a_loop_shows(program, monkeypatch):
    """Induction proves where the jump goes, and unrolling would, too, for loops that it is tried for."""
    def hard(resolver, *given, step_keeps=Resolver.step_keeps):
        with monkeypatch.context() as patch:
            patch.setattr(solver, "ask", lambda *_: ({}, solver.SOLVER_STATE.UNKNOWN))
            assert resolver.unroll([f], loop, after) is None and resolver.unsolved == {of_jump}
            resolver.unsolved.clear()
            return step_keeps(resolver, *given)

    p = program(function("f", TOGETHER))
    f, loop, after = (p.symbols[name] for name in ("f", "loop", "after"))
    of_jump = after, 1, "open"
    assert p.targets(p.resolve("f"), "site") == ({"there"}, "proven") and not p.file("f").what_is_unsolved()
    monkeypatch.setattr(Resolver, "step_keeps", hard)
    assert p.targets(p.resolve("f"), "site")[1] == "partial" and p.file("f").unsolved == {of_jump}


def test_what_the_solver_gives_up_in_a_loop_shows(program, monkeypatch):
    """What is known after it is what each pass keeps then, though it always leaves after the second one."""
    p = program(function("f", "mov r8, rcx\n and r8, 1\n or r8, 2\nloop: sub r8, 1\n cmp r8, 1\n ja loop\nafter: ret"))
    resolver = Resolver(p.image, 500)
    resolver.explore([p.symbols["f"]])
    loop, after = p.symbols["loop"], p.symbols["after"]
    assert resolver.loop_summary(loop) and not resolver.unsolved
    monkeypatch.setattr(solver, "ask", lambda *_: ({}, solver.SOLVER_STATE.UNKNOWN))
    resolver.afters.clear()
    resolver.facts_left(loop, resolver.facts[loop], after)
    assert resolver.unsolved == {(loop, None, "loop")}


def test_what_the_solver_finds_the_next_time_was_not_given_up(program):
    """Nor does what is found then carry what it gave up of other blocks."""
    p = program(function("f", "lea r8, [rip + one]\n lea r9, [rip + two]\n test ecx, ecx\n cmovne r8, r9\nsite: jmp r8\none: test edx, edx\n je two\n nop\ntwo: ret"))
    resolver = Resolver(p.image, 500)
    resolver.explore([p.symbols["f"]])
    (point,), leader, two = resolver.results, p.symbols["one"], p.symbols["two"]
    gave_up = {(*point, "fewer"), (leader, 1, "fewer"), (leader, None, "facts"), (two, None, "facts")}
    resolver.unsolved = set(gave_up)
    for found in resolver.ran, resolver.afters:
        found.clear()
    resolver.settle(point, set())
    resolver.branch(leader, resolver.block(leader))
    resolver.facts_after(leader)
    assert resolver.unsolved == {(two, None, "facts")} and resolver.ran and not resolver.unsolved_in


@pytest.mark.parametrize("last, status", [("lea rax, [rip + to0]", "proven"), ("mov rax, rdx", "partial")])
def test_many_ways_show_where_a_jump_goes(program, last, status):
    """All of them, or all but one."""
    names = [f"to{number}" for number in range(8)]
    p = program(function("f", "".join(f"lea rax, [rip + {name}]\n dec ecx\n je site\n " for name in names) + f"{last}\n dec ecx\n je site\n ret\nsite: jmp rax\n" + "".join(f"{name}: mov eax, {number}\n ret\n" for number, name in enumerate(names))))
    assert p.targets(p.resolve("f"), "site") == (set(names), status)


def test_what_exact_products_say_counts(program, monkeypatch):
    """It is asked last, with the most time."""
    p = program(function("f", "test ecx, ecx\n je 1f\n mov eax, 1\n1: ret"))
    resolver = Resolver(p.image, 500)
    resolver.explore([p.symbols["f"]])
    for gave_up in True, False, True:
        monkeypatch.setattr(Resolver, "exact_sides", lambda resolver, leader: (resolver.sides[leader], gave_up))
        resolver.settle_exactly()
        assert bool(resolver.what_is_unsolved()) == gave_up


def test_what_a_loop_changes_together(program):
    """Nothing is known of r8 or r9 after the loop, only that leaving it one iteration later goes to the same place."""
    p = program(function("f", TOGETHER))
    assert p.targets(p.resolve("f"), "site") == ({"there"}, "proven")
    agrees(p, "f", arguments=lambda rng: {"rcx": rng.randrange(40)})


# Chunks and thunks.


def test_chunk(program):
    p = program(
        function("f", "push r14\n sub rsp, 0x20\nenter: call chunk\nsite: jmp r14\n int3\nback: add rsp, 0x20\n pop r14\n ret")
        + function("chunk", "lea r14, [rip + back]\n lea eax, [rcx + 2*rcx]\nleaves: ret"))
    found = p.resolve("f")
    assert p.targets(found, "leaves") == ({"site"}, "proven")
    assert p.targets(found, "site") == ({"back"}, "proven")
    agrees(p, "f")


def test_return_of_a_function_with_chunks(program):
    p = program(
        function("f", "sub rsp, 0x20\n call chunk\n jmp r8\n int3\nback: add rsp, 0x20\nend: ret")
        + function("chunk", "lea r8, [rip + back]\n lea eax, [rcx + 2*rcx]\n ret"))
    assert p.targets(p.resolve("f"), "end") is None


def test_facts_settle_with_an_open_call_before_a_return(program):
    """What is found again in each round must not count as a change: after MAX_ROUNDS, the facts are dropped."""
    p = program(function("f", "push rbx\n sub rsp, 0x20\n test ecx, ecx\n je .La\n inc ecx\n.La: call qword ptr [r9]\n add rsp, 0x20\n pop rbx\n ret"))
    resolver = Resolver(p.image, 500)
    rounds, refine = [], resolver.refine
    resolver.refine = lambda pending: rounds.append(refine(pending)) or rounds[-1]
    resolver.explore([p.symbols["f"]])
    assert rounds[-1] is False and len(rounds) < 4


def test_return_to_a_pushed_address(program):
    p = program(function("f", "push rbx\n lea rbx, [rip + back]\n push rbx\n jmp shared\nback: add eax, 1\n pop rbx\n ret\nshared: lea eax, [rcx + 2*rcx]\nsite: ret"))
    assert p.targets(p.resolve("f"), "site") == ({"back"}, "proven")
    agrees(p, "f")


def test_callee_that_returns_to_a_pushed_address(program):
    """It gives rsp back, which the call needs no check for."""
    p = program(function("f", "sub rsp, 0x28\n call g\n add rsp, 0x28\n ret")
                + function("g", "lea r10, [rip + back]\n push r10\n jmp shared\nback: add eax, 1\n ret\nshared: lea eax, [rcx + 2*rcx]\n ret"))
    p.resolve("f")
    agrees(p, "f")
    assert p.lifted("f").count("@assumption_failed(") == 2  # declared, and for DF at the entry


THUNK = (function("f", "push r12\n sub rsp, 0x20\nenter: call thunk\nsite: jmp r12\n int3\nback: add eax, 5\n add rsp, 0x20\n pop r12\n ret")
         + function("thunk", "lea r12, [rip + back]\n lea rax, [rip + callee]\ntail: jmp rax")
         + function("callee", "push rbx\n mov rbx, rcx\n lea eax, [rbx + 1]\n pop rbx\n ret"))


def test_thunk_is_a_call_of_what_it_jumps_to(program):
    p = program(THUNK)
    found = p.resolve("f")
    assert p.targets(found, "tail") == ({"callee"}, "proven")
    assert p.targets(found, "site") == ({"back"}, "proven")
    assert f"call void @sub_{p.symbols['callee']:x}(" in p.lifted("f")
    agrees(p, "f")


def test_tail_call_to_what_a_call_returned(program):
    find = function("find", "test rcx, rcx\n je found\n mov rax, qword ptr [rcx]\nfound: ret")  # not one to inline
    p = program(function("f", "sub rsp, 0x38\n call find\n test ecx, ecx\n jne other\n nop\nother: add rsp, 0x38\nsite: jmp rax") + find)
    assert p.targets(p.resolve("f"), "site") == (set(), "pointer")
    # Without a frame, or with it still there, it may go on in the function.
    p = program(function("f", "call find\n nop\nsite: jmp rax") + find)
    assert p.targets(p.resolve("f"), "site")[1] != "pointer"
    p = program(function("f", "sub rsp, 0x38\n call find\n nop\nsite: jmp rax") + find)
    assert p.targets(p.resolve("f"), "site")[1] != "pointer"


def test_shared_piece_goes_where_a_register_says(program):
    piece = "push rax\n push rdi\n sub rsp, 0x20\n test ecx, ecx\n jne other\n xor edi, edi\nother: add rsp, 0x20\n{0} pop rax\nsite: jmp rdi"
    p = program(function("f", piece.format(" pop rdi\n")))
    assert p.targets(p.resolve("f"), "site") == (set(), "pointer")
    # With its frame still there, it may go on in the function, and what it changed is not what it was given.
    p = program(function("f", piece.format("")))
    assert p.targets(p.resolve("f"), "site")[1] != "pointer"
    p = program(function("f", piece.format(" pop rdi\n add rdi, 8\n")))
    assert p.targets(p.resolve("f"), "site")[1] != "pointer"


def test_tail_call_through_a_pointer(program):
    p = program(function("f", "sub rsp, 0x28\n inc ecx\n add rsp, 0x28\nsite: jmp qword ptr [rip + pointer]") + ".data\npointer: .quad 0\n")
    assert p.targets(p.resolve("f"), "site") == (set(), "pointer")


@pytest.mark.parametrize("body, status", [
    ("mov rax, qword ptr [rcx]\n add rsp, 0x28\n pop rbx\nsite: jmp qword ptr [rax + 0x18]", "pointer"),  # a virtual function
    ("mov rax, qword ptr [rcx]\n mov rax, qword ptr [rax + 8]\n add rsp, 0x28\n pop rbx\nsite: jmp rax", "pointer"),
    ("add rsp, 0x28\n pop rbx\nsite: jmp qword ptr [rsp + 0x28]", "pointer"),  # the fifth argument
    ("add rsp, 0x28\n pop rbx\nsite: jmp qword ptr [rsp + 8]", None),  # where the function may store
    ("add rsp, 0x28\n pop rbx\nsite: jmp qword ptr [rsp - 0x10]", None),
    ("add rsp, 0x28\nsite: jmp qword ptr [rcx + 0x18]", None),  # its frame is still there
    ("add rsp, 0x30\nsite: jmp qword ptr [rcx + 0x18]", None),  # rbx is not given back
    ("add rsp, 0x28\n pop rbx\nsite: jmp qword ptr [rcx + 8*rdx]", None),  # can be a table
    ("lea rax, [rip + table]\n add rax, rcx\n add rsp, 0x28\n pop rbx\nsite: jmp qword ptr [rax]", None),
    ("mov rax, qword ptr [rcx]\n add rax, 8\n add rsp, 0x28\n pop rbx\nsite: jmp rax", None),  # not what was read
], ids=["virtual", "loaded", "argument", "home", "below", "frame", "register", "array", "table", "changed"])
def test_tail_call_to_what_was_read(program, body, status):
    p = program(function("f", f"push rbx\n sub rsp, 0x28\n mov rbx, rdx\n {body}") + '.section .rdata,"dr"\ntable: .quad 0, 0\n')
    found = p.targets(p.resolve("f"), "site")
    assert found == (set(), "pointer") if status else found[1] not in ("pointer", "proven", "import")


SWITCH = "{0}\nother: mov eax, 9\n ret\nc0: mov eax, 1\n ret\nc1: mov eax, 2\n ret\nc2: mov eax, 3\n ret"
TABLES = """.section .rdata,"dr"
.p2align 3
small: .long c0@IMGREL, c1@IMGREL, c2@IMGREL
.p2align 3
far: .quad c0, c1, c2
which: .byte 2, 0, 0, 1, 2
"""
BASE = "lea rdx, [rip + __ImageBase]"


@pytest.mark.parametrize("body, wanted", [
    (f"cmp ecx, 2\n ja other\n mov eax, ecx\n {BASE}\n mov eax, dword ptr [rdx + 4*rax + small@IMGREL]\n add rax, rdx\nsite: jmp rax", {"c0", "c1", "c2"}),
    ("cmp ecx, 1\n ja other\n mov eax, ecx\n lea rdx, [rip + far]\nsite: jmp qword ptr [rdx + 8*rax]", {"c0", "c1"}),
    (f"cmp ecx, 3\n ja other\n mov eax, ecx\n {BASE}\n movzx eax, byte ptr [rdx + rax + which@IMGREL]\n mov eax, dword ptr [rdx + 4*rax + small@IMGREL]\n add rax, rdx\nsite: jmp rax", {"c0", "c1", "c2"}),
    (f"cmp ecx, 2\n ja other\n mov eax, ecx\n {BASE}\n movzx eax, byte ptr [rdx + rax + which@IMGREL]\n mov eax, dword ptr [rdx + 4*rax + small@IMGREL]\n add rax, rdx\nsite: jmp rax", {"c0", "c2"}),
    (f"{BASE}\nagain: add r9, 8\n add r10, 8\n sub rcx, 3\n cmp rcx, 3\n jae again\n mov eax, dword ptr [rdx + 4*rcx + small@IMGREL]\n add rax, rdx\nsite: jmp rax", {"c0", "c1", "c2"}),
    (f"mov eax, ecx\n {BASE}\n mov eax, dword ptr [rdx + 4*rax + small@IMGREL]\n add rax, rdx\nsite: jmp rax", None),  # no bound
    ("cmp ecx, 40\n ja other\n mov eax, ecx\n lea rdx, [rip + far]\nsite: jmp qword ptr [rdx + 8*rax]", None),  # past the table
], ids=["small", "far", "two", "part", "loop", "unbounded", "past"])
def test_jump_table(program, body, wanted):
    p = program(function("f", SWITCH.format(body)) + TABLES)
    found = p.targets(p.resolve("f"), "site")
    if wanted is None:
        assert found[1] not in ("pointer", "proven", "import")
        return
    assert found == (wanted, "proven")
    code, text = p.check_units("f")
    assert code == 0, text


@pytest.mark.parametrize("enough", [True, False])
def test_solver_gets_longer_to_show_that_there_are_no_more_targets(program, monkeypatch, enough):
    """Here it needs no longer, so what it gives in the time that it has at first is made worse."""
    targets = Machine.targets

    def slow(machine, node):
        found, status = targets(machine, node)
        needs = PATIENT_TIMEOUT if enough else PATIENT_TIMEOUT + 1
        return (found, "solver gave up") if status == "proven" and len(found) == 2 and machine.timeout < needs else (found, status)

    monkeypatch.setattr(Machine, "targets", slow)
    monkeypatch.setattr(Machine, "few_targets", lambda machine, node: None)
    p = program(function("f", "lea rax, [rip + one]\n lea rdx, [rip + two]\n test rcx, rcx\n cmovne rax, rdx\nsite: jmp rax\none: mov eax, 1\n ret\ntwo: mov eax, 2\n ret"))
    resolver = Resolver(p.image, 500)
    resolver.explore([p.symbols["f"]])
    (targets, status), = resolver.jump_results().values()
    if enough:
        assert (targets, status) == ([p.symbols["one"], p.symbols["two"]], "proven")
    else:
        assert status == "solver gave up"


def test_trying_values_changes_nothing(program):
    """Triton writes values of variables to registers and memory, over constants that are known."""
    p = program(function("f", "ret"))
    machine = Machine(p.image, 500, "none")
    ctx, r = machine.ctx, machine.ctx.registers
    at = lambda offset, size=1: MemoryAccess(STACK + offset, size)
    machine.prepare_read(STACK, 24, False)
    for offset, size in ((0, 8), (16, 8)):
        ctx.setConcreteMemoryValue(at(offset, size), 5)
        ctx.concretizeMemory(at(offset, size))
    # The variable that was made for rcx is still there, as rsi has it, where rcx is known.
    ctx.assignSymbolicExpressionToRegister(ctx.newSymbolicExpression(ctx.getAstContext().bvadd(ctx.getRegisterAst(r.rdx), ctx.getRegisterAst(r.rcx))), r.rsi)
    ctx.setConcreteRegisterValue(r.rcx, 7)
    ctx.concretizeRegister(r.rcx)
    ctx.assignSymbolicExpressionToMemory(ctx.newSymbolicExpression(ctx.getRegisterAst(r.rdx)), at(8, 8))
    names = [*GENERAL, *XMM, *FLAGS, "rsp"]

    def state():
        registers = [(str(ctx.getRegisterAst(getattr(r, n))), ctx.getRegisterAst(getattr(r, n)).evaluate(), ctx.getConcreteRegisterValue(getattr(r, n))) for n in names]
        return registers, [(str(ctx.getMemoryAst(at(o))), ctx.getMemoryAst(at(o)).evaluate(), ctx.getConcreteMemoryValue(STACK + o), ctx.isMemorySymbolized(STACK + o)) for o in range(24)]

    before = state()
    with machine.trying_values():
        for variable in ctx.getSymbolicVariables().values():
            ctx.setConcreteVariableValue(variable, 1)
        assert state() != before
    assert state() == before


def test_constants_stay_over_a_loop(program):
    """A loop that ends on a value that is not known, with constants in what was unknown at first."""
    p = program(function("f", "sub rsp, 0x18\n lea rdx, [rip + there]\n mov qword ptr [rsp + 8], rdx\n mov r9, rcx\nagain: sub rcx, 3\n cmp rcx, 3\n jae again\n"
                         " mov rax, qword ptr [rsp + 8]\nsite: jmp rax\n int3\nthere: xor eax, eax\n cmp rdx, rax\nbranch: je there\n add rsp, 0x18\n ret"))
    found = p.resolve("f")
    assert p.targets(found, "site") == ({"there"}, "proven")
    resolver = analysis.load(p.image, str(p.jumps))
    after = next(l for l, b in resolver.blocks.items() if b.site == p.symbols["site"])
    before = next(l for l in resolver.edges[after] if l in resolver.successors(l))
    machine, _ = resolver.run_once([before, after], "none")
    for name in GENERAL:
        register = getattr(machine.ctx.registers, name)
        assert machine.ctx.getConcreteRegisterValue(register) == machine.ctx.getRegisterAst(register).evaluate(), name


# Callees.


def test_callee_gives_registers_back(program):
    p = program(function("f", "sub rsp, 0x28\n lea r11, [rip + there]\n call g\nsite: jmp r11\nthere: add rsp, 0x28\n ret")
                + function("g", "test ecx, ecx\n je .Lb\n inc ecx\n.Lb: mov eax, ecx\n ret"))
    assert p.targets(p.resolve("f"), "site") == ({"there"}, "proven")
    agrees(p, "f")


def test_callee_returns_what_it_also_keeps(program):
    p = program(function("f", "sub rsp, 0x28\n lea r9, [rcx + 2*rcx]\n call g\n add rsp, 0x28\n ret") + function("g", "test ecx, ecx\n js .Lb\n mov rax, r9\n ret\n.Lb: xor eax, eax\n ret"))
    p.resolve("f")
    agrees(p, "f")


def test_callee_of_a_callee_returns_what_it_also_keeps(program):
    p = program(function("f", "sub rsp, 0x28\n lea r9, [rcx + 2*rcx]\n lea r10, [rcx + 7]\n call g\n add rsp, 0x28\n ret")
                + function("g", "sub rsp, 0x28\n test ecx, ecx\n js .Lc\n inc ecx\n.Lc: call h\n inc rax\n add rsp, 0x28\n ret")
                + function("h", "test ecx, ecx\n js .Lb\n mov rax, r9\n ret\n.Lb: xor eax, eax\n ret"))
    p.resolve("f")
    agrees(p, "f")
    passed = p.lifted("f").split("call void @sub_")[0].split("start:")[1]
    offset = lambda name: f"getelementptr i8, ptr %state, i64 {lift.REGISTERS.index(name) * lift.STATE_SLOT}\n"
    assert offset("r9") in passed and offset("r10") not in passed


def test_callee_that_changes_the_register(program):
    p = program(function("f", "sub rsp, 0x28\n lea r11, [rip + there]\n call g\nsite: jmp r11\nthere: add rsp, 0x28\n ret")
                + function("g", "test ecx, ecx\n je .Lb\n add r11, rcx\n.Lb: mov eax, ecx\n ret"))
    assert p.targets(p.resolve("f"), "site")[1] != "proven"


def test_callee_that_writes_the_callers_stack(program):
    p = program(function("f", "sub rsp, 0x28\n mov dword ptr [rsp + 0x20], 1\n lea rcx, [rsp + 0x20]\n call g\n cmp dword ptr [rsp + 0x20], 1\nsite: je same\n add rsp, 0x28\n ret\nsame: add rsp, 0x28\n mov eax, 9\n ret")
                + function("g", "test edx, edx\n je .Lb\n mov dword ptr [rcx], edx\n.Lb: ret"))
    assert not p.resolve("f")["one_way"]
    agrees(p, "f")


def test_callee_overwrites_the_stack_below(program):
    p = program(function("f", "mov qword ptr [rsp - 0x10], 0\n call g\n cmp qword ptr [rsp - 0x10], 0\nsite: jne other\n mov eax, 1\n ret\nother: mov eax, 2\n ret")
                + function("g", "push rbx\n mov rbx, rcx\n test rcx, rcx\n je .Lb\n nop\n.Lb: pop rbx\n ret"))
    assert not p.resolve("f")["one_way"]


# The function's own frame.


def test_hidden_stack_address(program):
    """An address of the frame that is negated and taken from 0 again in another block."""
    p = program(function("f", "sub rsp, 0x48\n mov qword ptr [rsp + 0x20], rdx\n lea rax, [rsp + 0x20]\n neg rax\n test ecx, ecx\n je .La\n inc r8d\n"
                         ".La: xor r9d, r9d\n sub r9, rax\n mov qword ptr [r9], rcx\n mov rax, qword ptr [rsp + 0x20]\n add rsp, 0x48\n ret"))
    p.resolve("f")
    assert "%frame = alloca" in p.lifted("f", own_frame=True)
    agrees(p, "f", own_frame=True)


def test_an_address_of_the_frame_that_one_way_has_only(program):
    """That of rsp at the entry, 0 from there, ended the lift with a KeyError; 1 from there was taken for that of the other way, too."""
    p = program(function("f", "mov [rsp + 8], rcx\n lea r8, [rsp]\n sub rsp, 0x28\n test ecx, ecx\n je 1f\n mov [rsp + 0x18], rcx\n jmp 2f\n1: mov [rsp + 0x20], r8\n2: mov eax, [rsp + 0x30]\n add rsp, 0x28\n ret"))
    assert "%frame = alloca" in p.lifted("f", own_frame=True)
    agrees(p, "f", own_frame=True)
    assert lift.Frame.meet({"rax": 1, "rcx": 8, "rdx": 8}, {"rcx": 8, "rbx": 0, "rdx": 16}) == {"rax": None, "rbx": None, "rcx": 8, "rdx": None}


# What resolve must not take to be known.

AFTER = "mov eax, 5\n {0}\n lea rcx, [rip + one]\n lea rdx, [rip + two]\n cmp eax, 5\n cmovne rcx, rdx\nsite: jmp rcx\none: mov eax, 1\n ret\ntwo: mov eax, 2\n ret"


@pytest.mark.parametrize("instruction", ["cpuid", "rdtsc", "rdmsr", "call qword ptr [r9]"])
def test_result_is_unknown(program, instruction):
    p = program(function("f", "push rbx\n" + AFTER.format(instruction)))
    assert p.targets(p.resolve("f"), "site") == ({"one", "two"}, "proven")


@pytest.mark.parametrize("instruction", ["syscall", "vmcall", "vmmcall", "int 0x2e"])
def test_system_call_result_is_unknown(program, instruction):
    p = program(function("f", AFTER.format(instruction)))
    assert p.targets(p.resolve("f"), "site") == ({"one", "two"}, "proven")


def test_system_call_in_a_stub(program):
    """As in ntdll: its result, and what it may write, are not known, but rbx is taken to be kept, which lift checks."""
    p = program(function("f", "push rbx\n sub rsp, 0x30\n mov dword ptr [rsp + 0x20], 1\n lea rcx, [rsp + 0x20]\n lea rbx, [rip + there]\n mov eax, 5\n call stub\n cmp eax, 5\nfirst: je same\n nop\n"
                         "same: cmp dword ptr [rsp + 0x20], 1\nsecond: je go\n nop\ngo: jmp rbx\nthere: add rsp, 0x30\n pop rbx\n ret")
                + function("stub", "mov r10, rcx\n mov eax, 0x55\n syscall\n ret"))
    found = p.resolve("f")
    assert not found["one_way"]
    assert p.targets(found, "go") == ({"there"}, "proven")
    assert "@x86_syscall(" in p.lifted("stub") and "@assumption_failed(" in p.lifted("f")


def test_control_register_is_unknown(program):
    p = program(function("f", "mov rax, cr4\n test eax, eax\nsite: jz zero\n mov eax, 1\n ret\nzero: mov eax, 2\n ret"))
    assert not p.resolve("f")["one_way"]


def test_writable_data_is_unknown(program):
    p = program(function("f", "mov eax, dword ptr [rip + value]\n test eax, eax\nsite: jz zero\n mov eax, 1\n ret\nzero: mov eax, 2\n ret") + ".data\nvalue: .long 0\n")
    assert not p.resolve("f")["one_way"]
    agrees(p, "f")


def test_read_only_data_is_known(program):
    p = program(function("f", "mov eax, dword ptr [rip + value]\n test eax, eax\nsite: jz zero\n mov eax, 1\n ret\nzero: mov eax, 2\n ret") + ".section .rdata,\"dr\"\nvalue: .long 4\n")
    assert p.resolve("f")["one_way"] == {hex(p.symbols["site"]): p.symbols["site"] + 2}
    agrees(p, "f")


def test_ymm_from_another_block_is_unknown(program):
    p = program(function("f", "vpxor ymm0, ymm0, ymm0\n vmovdqu ymm0, ymmword ptr [rcx]\n test r8, r8\n je .La\n inc r8\n.La: vextracti128 xmm1, ymm0, 1\n movq rax, xmm1\n test eax, eax\nsite: jz zero\n mov eax, 1\n ret\nzero: mov eax, 2\n ret"))
    assert not p.resolve("f")["one_way"]


def test_data_that_is_not_in_the_file_is_unknown(program, tmp_path):
    p = program(function("f", "mov eax, dword ptr [rip + value]\n test eax, eax\nsite: jz zero\n mov eax, 1\n ret\nzero: mov eax, 2\n ret") + ".section .later,\"dr\"\nvalue: .long 4\n")
    pe = pefile.PE(str(p.path))
    section = next(s for s in pe.sections if s.Name.startswith(b".later"))
    section.SizeOfRawData = section.PointerToRawData = 0
    pe.write(str(tmp_path / "packed.dll"))
    p.image = Image(str(tmp_path / "packed.dll"))
    assert not p.resolve("f")["one_way"]


# What lift must do right or refuse.


def test_fs(program):
    p = program(function("f", "mov rax, qword ptr fs:[0x28]\n ret"))
    p.resolve("f")
    agrees(p, "f")


@pytest.mark.parametrize("instruction", ["mov cr3, rcx", "mov dr7, rcx", "mov ds, cx", "clts"])
def test_change_of_a_system_register_is_lifted(program, instruction):
    p = program(function("f", f"{instruction}\n mov eax, 1\n ret"))
    p.resolve("f")
    name = "clts" if instruction == "clts" else "write_" + instruction.split()[1].strip(",")
    assert f"call void @x86_{name}(" in p.lifted("f")


def test_gs(program):
    p = program(function("f", "mov rax, qword ptr gs:[0x28]\n ret"))
    p.resolve("f")
    agrees(p, "f")


def test_avx_move_is_lifted_or_refused(program):
    p = program(function("f", "vmovdqu ymm0, ymmword ptr [rcx]\n vmovdqu ymmword ptr [rdx], ymm0\n ret"))
    p.resolve("f")
    jumps = p.file("f")
    function_ = lift.Function(p.image, analysis.load(p.image, p.jumps), jumps, p.symbols["f"])
    ir = function_.lift()
    assert function_.failed or "x86_vmovdqu" not in ir


def test_ymm_across_blocks_is_refused(program):
    p = program(function("f", "vpxor ymm0, ymm0, ymmword ptr [rcx]\n test r8, r8\n je .La\n inc r8\n.La: vextracti128 xmm1, ymm0, 1\n movq rax, xmm1\n ret"))
    p.resolve("f")
    function_ = lift.Function(p.image, analysis.load(p.image, p.jumps), p.file("f"), p.symbols["f"])
    function_.lift()
    assert function_.failed


def test_block_copy(program):
    p = program(function("f", "push rsi\n push rdi\n mov rsi, rcx\n mov rdi, rdx\n mov ecx, 0x20\n rep movsb\n pop rdi\n pop rsi\n ret"))
    p.resolve("f")
    agrees(p, "f", trials=10)


def test_ud2_is_lifted(program):
    p = program(function("f", "test ecx, ecx\n js never\n mov eax, 1\n ret\nnever: ud2"))
    p.resolve("f")
    p.lifted("f")


# Files and exit codes.


def test_32_bit_file_is_refused(tmp_path):
    import subprocess

    (tmp_path / "f.s").write_text(".globl _f\n_f: ret\n", encoding="utf-8")
    subprocess.run(["clang", "--target=i686-pc-windows-msvc", "-c", tmp_path / "f.s", "-o", tmp_path / "f.obj"], check=True)
    subprocess.run(["lld-link", "/nologo", "/dll", "/noentry", "/safeseh:no", f"/out:{tmp_path / 'f.dll'}", tmp_path / "f.obj"], check=True)
    with pytest.raises(ValueError, match="f.dll is not for x64"):
        Image(str(tmp_path / "f.dll"))


def test_long_chain_of_jumps(program):
    p = program(function("f", "\n".join(f".L{n}: jmp .L{n + 1}" for n in range(3100)) + "\n.L3100: mov eax, 1\n ret"))
    p.resolve("f")
    assert [b[1] for b in json.loads(p.jumps.read_text(encoding="utf-8"))["analysis"]["blocks"]] == ["ret"]


def test_bad_code_is_not_success(program):
    p = program(function("f", "mov eax, 1\n .byte 0x06"))
    assert resolve.main(["--quiet", str(p.path), hex(p.symbols["f"])]) == cli.INCOMPLETE


def test_part_of_a_function_is_no_function(program):  # its registers were saved before it starts
    p = program("""
f: .seh_proc f
 push rdi
 .seh_pushreg rdi
 .seh_endprologue
 test ecx, ecx
 je .Lend
part:
 .seh_splitchained
 push rsi
 .seh_pushreg rsi
 .seh_endprologue
 mov esi, ecx
 pop rsi
.Lend:
 pop rdi
 ret
 .seh_endproc
""")
    functions = p.image.functions()
    assert list(functions) == [p.symbols["f"]] and functions[p.symbols["f"]] >= p.symbols["part"] - p.symbols["f"] + 4


def test_target_selected_by_the_sign_of_a_hash(program):
    """((h - K) | -(h - K)) >> 63 tells whether the hash is K. The target is computed with that and
    with products that cancel, (a | b) * M - (a + b - (a & b)) * M."""
    p = program(function("f", """mov rax, rcx
 imul rax, rax, 0x5bd1e995
 mov r8, rax
 rol r8, 29
 xor rax, r8
 imul rax, r8
 sub rax, 0x1234567
 mov r8, rax
 neg r8
 or rax, r8
 shr rax, 63
 imul rax, rax, 5
 lea r8, [rip + one]
 add rax, r8
 mov r9, rcx
 or r9, rdx
 imul r9, r9, 0x7b39a26b
 lea r10, [rcx + rdx]
 mov r11, rcx
 and r11, rdx
 sub r10, r11
 imul r10, r10, 0x7b39a26b
 add rax, r9
 sub rax, r10
site: jmp rax
one: mov eax, 1
two: mov eax, 2
 ret"""))
    assert p.targets(p.resolve("f"), "site") == ({"one", "two"}, "proven")
    agrees(p, "f")


def test_condition_that_says_nothing_of_the_target(program):
    """The way to the jump compares a hash of rcx, which the solver cannot invert, but it goes to rdx."""
    p = program(function("f", """mov rax, rcx
 imul rax, rax, 0x5bd1e995
 mov r8, rax
 rol r8, 29
 xor rax, r8
 imul rax, r8
 cmp rax, 0x1234567
 je site
 ret
site: jmp rdx"""))
    r = Resolver(Image(str(p.path)), 500)
    r.explore([p.symbols["f"]])
    machine, target = r.run_once([p.symbols["f"], p.symbols["site"]], "none")
    assert machine.path and not machine.related(target)
    assert machine.targets(target) == ([], "depends on unknown values")


@pytest.mark.parametrize("checks", [0, 1, 7, 20, 40])
def test_a_search_that_is_stopped_can_go_on(tmp_path, monkeypatch, checks):
    """resolve wrote nothing when it was stopped, and for some functions it takes hours."""
    p = Program(tmp_path, obfuscate(1, SIMPLE)[0])
    whole = Resolver(p.image, 500)
    whole.explore([p.symbols["choose"]])
    left = [checks]

    def check(clock):
        left[0] -= 1
        if left[0] == -1:
            raise OutOfTime

    monkeypatch.setattr(Clock, "check", check)
    first = Resolver(p.image, 500)
    first.explore([p.symbols["choose"]])
    assert first.out_of_time
    analysis.found_by(first).save(tmp_path / "part.json")
    second = analysis.load(p.image, tmp_path / "part.json")
    second.go_on({})
    assert second.blocks.keys() == whole.blocks.keys()
    assert second.sites("jmp") == whole.sites("jmp") and second.one_way() == whole.one_way()


def test_a_proof_is_looked_at_again_after_a_stop(program, monkeypatch):
    """A new way in changed what is known at a proven jump, and the time ran out before resolve looked at
    that again: the file had what is known now and the old proof, which nothing looked at from then on."""
    p = program(function("f", """
 mov rax, [rcx]
 test r9d, r9d
 je 1f
open: jmp rax
1:
 lea r8, [rip + one]
 test r10d, r10d
 je last
 nop
last: jmp r8
way:
 mov r8, [rdx]
 test r8d, r8d
 je last
 jmp last
one:
 xor eax, eax
 jns 2f
 inc eax
2:
 ret"""))
    p.resolve("f")
    path, place, checks, stopped, kept = p.directory / "f.json", p.symbols["last"], [0], 0, 0
    leader = next(leader for leader, block in analysis.load(p.image, path).blocks.items() if block.site == p.symbols["open"])
    result = lambda resolver: resolver.results[place, 0]
    assert result(analysis.load(p.image, path)) == ([p.symbols["one"]], "proven")

    def check(clock):
        checks[0] -= 1
        if checks[0] == -1:
            raise OutOfTime

    monkeypatch.setattr(Clock, "check", check)
    for after in range(0, 400, 9):  # of 185 places where it can stop, 44 in a row had the old proof
        checks[0] = after
        first = analysis.load(p.image, path)
        first.go_on({leader: [p.symbols["way"]]})
        stopped += first.out_of_time
        checks[0] = -2
        analysis.found_by(first).save(p.directory / "part.json")
        analysis.found_by(analysis.load(p.image, p.directory / "part.json")).save(p.directory / "part.json")
        second = analysis.load(p.image, p.directory / "part.json")
        second.go_on({})
        kept += result(second)[1] == "proven"
        if not first.out_of_time:
            break
    assert stopped > 5 and not first.out_of_time and not kept, (stopped, kept)


def test_the_command_stops_and_goes_on(tmp_path, monkeypatch, capsys):
    p = Program(tmp_path, obfuscate(1, SIMPLE)[0])
    part, entry = str(tmp_path / "part.json"), hex(p.symbols["choose"])
    assert resolve.main(["--quiet", "--stop-after", "1e-9", "--json", part, str(p.path), entry]) == cli.INCOMPLETE
    assert "stopped before the end" in capsys.readouterr().out
    assert resolve.main(["--quiet", "--from", part, "--json", part, str(p.path)]) == 0
    assert "stopped" not in capsys.readouterr().out


@pytest.mark.parametrize("jobs", [1, 2])
def test_what_follows_a_search_stops_too(tmp_path, jobs):
    p = Program(tmp_path, obfuscate(1, SIMPLE)[0])
    resolver = Resolver(p.image, 500)
    resolver.explore([p.symbols["choose"]])
    resolver.clock = Clock(1e-9)
    resolver.finish(exact=True, conditions=True, jobs=jobs)  # with several processes it waited for ever
    assert resolver.out_of_time


def test_a_target_that_is_no_code(program):
    """The solver can leave a jump a target too many, which need not be code."""
    p = program(function("f", """
 push rbx
 sub rsp, 0x20
 and ecx, 1
 lea rax, [rip + there]
 lea rdx, [rip + data]
 test ecx, ecx
 cmovne rax, rdx
 jmp rax
there: mov eax, 5
 add rsp, 0x20
 pop rbx
 ret
data: .byte 0x06, 0x06, 0x06, 0x06"""))
    found = p.resolve("f")
    assert found["jumps"], found
    assert "@unexpected_end(" in p.lifted("f")
    read.read(p.image, p.file("f"), p.symbols["f"], {})
    assert p.runs_as_lifted("f", arguments=lambda rng: {"rcx": 2}) == ([], 6)


def test_a_clock_counts_processor_time(monkeypatch):
    from deobf.resolving import resolver

    now = {"work": 5.0, "process": 1}
    monkeypatch.setattr(resolver, "worked", lambda: now["work"])
    monkeypatch.setattr(resolver.os, "getpid", lambda: now["process"])
    clock, short = Clock(10), Clock(2)
    inner = Clock(10, outer=short)  # as of a callee, with resolve --stop-after
    now.update(work=8.0)
    assert (clock.left(), short.ran_out(), inner.ran_out()) == (7.0, True, True)
    now.update(process=2, work=6.0)  # in a fork, that starts at 0, after 3 seconds before it
    assert clock.left() == 1.0
    now.update(work=7.5)
    assert clock.ran_out() and not Clock().ran_out()
    clock = Clock()
    clock.stop()
    assert clock.ran_out()


def test_the_solver_gets_its_time_on_a_busy_machine():
    """Its limit is of processor time: while others have the processor, it runs on."""
    others = [subprocess.Popen(["taskset", "-c", str(min(os.sched_getaffinity(0))), sys.executable, "-c", "while True: pass"]) for _ in range(3)]
    mine = os.sched_getaffinity(0)
    try:
        os.sched_setaffinity(0, {min(mine)})
        ctx = solver.context()
        ast = ctx.getAstContext()
        x, y = (ast.variable(ctx.newSymbolicVariable(64)) for _ in range(2))
        small = lambda v: ast.land([ast.bvugt(v, ast.bv(3, 64)), ast.bvult(v, ast.bv(1 << 33, 64))])
        began, clock = time.thread_time(), time.monotonic()
        _, state = solver.ask(ctx, ast.land([ast.equal(ast.bvmul(x, y), ast.bv(0x3FFFFFFA8000001B, 64)), small(x), small(y)]), 300)
        took, waited = time.thread_time() - began, time.monotonic() - clock
    finally:
        os.sched_setaffinity(0, mine)
        for other in others:
            other.kill()
            other.wait()
    assert state not in (SOLVER_STATE.SAT, SOLVER_STATE.UNSAT) and 0.29 < took < 0.6 and waited > took * 1.5


def test_work_counts_that_of_processes_it_waited_for():
    from deobf.resolving.resolver import worked

    before = worked()
    subprocess.run([sys.executable, "-c", "import time\nwhile time.process_time() < 0.3: pass"], check=True)
    assert worked() - before >= 0.25


def test_a_block_is_looked_at_once_the_ways_into_it_are(program, monkeypatch):
    """Otherwise each block behind a long and a short way is looked at for both, and what follows, too."""
    steps = 8
    code = "\n".join(f"test ecx, {1 << n}\n je m{n}\n mov r{8 + n % 3}d, {n}\n test edx, {1 << n}\n je m{n}\n mov r{8 + n % 3}d, {n + 9}\nm{n}: mov eax, {n}" for n in range(steps))
    p, looks = program(function("f", code + "\nhead: dec rcx\n jne head\n ret")), collections.Counter()
    whole = Resolver.facts_after
    resolver = Resolver(p.image, 500)
    resolver.explore([p.symbols["f"]])
    monkeypatch.setattr(Resolver, "facts_after", lambda self, leader: (looks.update([leader]), whole(self, leader))[1])
    resolver.find_facts()
    head = p.symbols["head"]
    assert set(looks) == set(resolver.blocks) and max(n for leader, n in looks.items() if leader != head) == 1, looks
    order = resolver.in_order(resolver.reached)
    assert all(order[a] < order[b] for a in resolver.blocks for b in resolver.successors(a) if a != b)
