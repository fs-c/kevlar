"""What `trace` sees of functions that run, and what `check-jumps` says of it: of the obfuscated ones, see test_obfuscated.py."""

import json

import baseline
import pytest
from support import function

from deobf.checking import check_jumps
from deobf.program import recorded
from deobf.program.jumps import Jump
from deobf.running import trace


def runs(p, name, count=60, **changed):
    """(what trace saw of a function, what check-jumps says of it). changed: of what resolve found."""
    jumps = p.file(name)
    for what, found in changed.items():
        setattr(jumps, what, found if what == "indirect_calls" else lambda found=found: found)
    seen = trace.trace(p.image, jumps, p.symbols[name], count, 20)
    path = p.directory / "run.json"
    path.write_text(json.dumps(trace.merge([seen])), encoding="utf-8")
    return seen, check_jumps.compare(jumps, *recorded.read_trace(path))


def wrong(result):
    return result.wrong_targets + result.wrong_one_way


COMPUTED = """test rcx, rcx
 lea rax, [rip + a]
 lea rdx, [rip + b]
 cmove rax, rdx
jump:
 jmp rax
a:
 mov eax, 1
 ret
b:
 mov eax, 2
 ret"""


def test_both_targets_are_seen_and_a_missing_one_is_a_mistake(program):
    p = program(function("f", COMPUTED))
    site = p.symbols["jump"]
    seen, result = runs(p, "f")
    assert set(seen["targets"][p.symbols["jump"]]) == {p.symbols["a"], p.symbols["b"]} and not wrong(result)
    less = {site: Jump([p.symbols["a"]], "proven")}
    seen, result = runs(p, "f", jumps=less)
    assert [w["site"] for w in result.wrong_targets] == [hex(site)]
    assert seen["ends"]["went where resolve does not know of"]  # and it is not followed from there
    # Where resolve does not say that these are all, it is news, and no mistake.
    _, result = runs(p, "f", jumps={site: Jump([p.symbols["a"]], "partial")})
    assert not wrong(result) and result.unresolved_seen[0]["seen"].keys() == {hex(p.symbols["a"]), hex(p.symbols["b"])}


def test_no_run_starts_once_the_time_is_over(program):
    p = program(function("f", COMPUTED))
    assert trace.trace(p.image, p.file("f"), p.symbols["f"], 5, seconds=-1)["ends"] == {}


@pytest.mark.parametrize("side, mistake", [("next", False), ("off", True)])
def test_one_way_jumps(program, side, mistake):
    p = program(function("f", "mov eax, ecx\n or eax, 1\nsite:\n je off\nnext:\n ret\noff:\n mov eax, 5\n ret"))
    _, result = runs(p, "f", one_way={p.symbols["site"]: p.symbols[side]})
    assert bool(result.wrong_one_way) == mistake


def test_calls_that_leave_the_image_return(program):
    text = "push rbx\n sub rsp, 0x20\n mov rbx, rcx\n call [rip + slot]\nbehind:\n cmp rbx, 5\nsite:\n je five\n add rsp, 0x20\n pop rbx\n ret\nfive:\n mov eax, 5\n add rsp, 0x20\n pop rbx\n ret"
    p = program(function("f", text) + ".data\nslot: .quad 0x7ff812345678\n")
    seen, result = runs(p, "f")
    assert seen["ends"] == {"returned": 60} and p.symbols["site"] in seen["sides"] and not wrong(result)


def test_callees_run_but_their_jumps_do_not_count(program):
    callee = function("g", "push rbx\n lea rbx, [rip + in_g]\nof_g:\n jmp rbx\nin_g:\n mov rax, rcx\n pop rbx\n ret")
    p = program(function("f", "sub rsp, 0x28\n mov ecx, 7\n call g\n cmp eax, 7\nsite:\n jne never\n add rsp, 0x28\n ret\nnever:\n ud2") + callee)
    seen, _ = runs(p, "f")
    assert seen["ends"] == {"returned": 60} and len(seen["sides"][p.symbols["site"]]) == 1
    assert p.symbols["of_g"] not in seen["targets"]


def test_a_callee_that_keeps_no_registers_ends_the_run(program):
    """resolve takes a call to an unknown place to keep rbx: after one that does not, it says nothing."""
    p = program(function("f", "push rbx\n sub rsp, 0x20\n mov ebx, 1\n lea rax, [rip + g]\n mov [rip + slot], rax\n call [rip + slot]\nbehind:\n test ebx, ebx\nsite:\n je never\n add rsp, 0x20\n pop rbx\n ret\nnever:\n ud2")
                + function("g", "xor ebx, ebx\n ret") + ".data\nslot: .quad 0\n")
    call = next(iter(p.file("f").indirect_calls))
    seen, result = runs(p, "f", indirect_calls={call: Jump([], "depends on unknown values")})
    assert set(seen["ends"]) == {"a callee did not keep the registers of the calling convention"}
    assert not seen["sides"] and not wrong(result)


def test_a_return_to_another_place_than_the_caller(program):
    p = program(function("f", "lea rax, [rip + other]\n push rax\nsite:\n ret\nother:\n ret"))
    _, result = runs(p, "f", jumps={})
    assert [w["site"] for w in result.wrong_targets] == [hex(p.symbols["site"])]


def test_a_jump_to_a_register_leaves_also_where_it_is_zero(program):
    p = program(function("f", "site:\n jmp rcx"))
    seen, result = runs(p, "f", count=300)
    assert set(seen["targets"][p.symbols["site"]]) == {"outside"} and not wrong(result)


@pytest.mark.parametrize("first", ["add r8, 0x1000\n mov rax, [r8 - 0x100000]", "mov rax, [r8 - 0x100000]\n add r8, 0x1000", "mov rax, [r8 - 0x100000]\n push [r8 - 0x500000]\n pop [r8 - 0x700004]\n smsw eax\n add r8, 0x1000"], ids=["later", "first", "many"])
def test_loops_with_missing_pages_are_seen_whole(program, first):
    """Unicorn begins a block again in the middle where a page was missing: that is no jump."""
    p = program(function("f", "mov ecx, 3\n lea r8, [rsp - 0x9000]\nloop:\n " + first + "\n mov [r8 - 0x300000], rax\n dec ecx\nsite:\n jne loop\nout:\n ret"))
    seen, result = runs(p, "f", count=5)
    assert seen["ends"] == {"returned": 5} and not wrong(result)
    assert seen["sides"][p.symbols["site"]] == {p.symbols["loop"]: 10, p.symbols["out"]: 5}


def test_machine_status_word_is_that_of_windows(program):
    p = program(function("f", "smsw eax\n test eax, 0x80000000\nsite:\n je never\n xor eax, eax\n ret\nnever:\n ud2"))
    seen, _ = runs(p, "f", count=5)
    assert seen["ends"] == {"returned": 5} and len(seen["sides"][p.symbols["site"]]) == 1


def test_the_baseline_takes_open_jumps_that_ran_as_a_result(program):
    """check-jumps has an exit code of its own for them, and the baseline said that the function was lost. A jump that was proven and is open now is."""
    p = program(function("f", "test ecx, ecx\n je 1f\n lea rax, [rip + 2f]\nsettled: jmp rax\n1: mov rax, [rdx]\nopen: jmp rax\n2: mov eax, 1\n ret"))
    p.resolve("f")
    traced = baseline.trace(baseline.ROOT, p.path, p.jumps, hex(p.symbols["f"]), p.directory / "run.json")
    assert not traced["wrong"] and traced["ran"] and "failed" not in traced, traced
    settled = hex(p.symbols["settled"])

    def record(status, traced):
        return {"functions": {"f": baseline.merge([{"finished": True, "seconds": 1, "sites": {settled: [status, []]}, "one_way": {}, "lift": {"exit": 0, "differ": []}, "trace": traced}])}}

    before = record("proven", {"wrong": [], "ran": 2})
    assert not baseline.compare(before, record("proven", traced))
    for now in record("partial", traced), record("proven", {"wrong": [], "ran": 0, "failed": ["why"]}):
        assert [what for what, *_ in baseline.compare(before, now)] == ["lost"]


def test_the_baseline_tells_which_texts_changed(program, tmp_path):
    """Only what read makes of a function is looked at, and compare takes that next to a baseline that has more."""
    p = program(function("f", "lea rax, [rcx + rdx]\n ret"))
    look = lambda: baseline.look_at(baseline.ROOT, p.path, hex(p.symbols["f"]), 60, 1, True, tmp_path)
    found, text = look(), tmp_path / f"{p.path.stem}-{p.symbols['f']:#x}.c"
    assert found["text"] == "new" and found["read"] == {"same": 20, "differ": 0} and "return rdx + rcx;" in text.read_text()
    assert look()["text"] == "same"
    text.write_text("what was there")
    assert look()["text"] == "changed" and text.with_suffix(".before.c").read_text() == "what was there" != text.read_text()
    whole = {**found, "lift": {"exit": 0, "differ": []}, "trace": {"wrong": [], "ran": 0}}
    of = lambda one: {"functions": {"f": baseline.merge([one])}}
    assert not baseline.compare(of(whole), of(found))
    assert [what for what, *_ in baseline.compare(of(whole), of({**found, "read": {"same": 19, "differ": 1}}))] == ["conflict"]
