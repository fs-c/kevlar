"""Where the chunks of a function return to, the targets that only some ways into a jump prove,
and what follows for the callers of a function that may go to a place that is not known."""

import re

import pytest
from support import function

from deobf.base import store
from deobf.lifting import lift
from deobf.machine import abi
from deobf.machine.semantics import CALLEE_SAVED
from deobf.program.image import Image
from deobf.program.jumps import JumpsFile
from deobf.reading import feedback, read, refuted, sets
from deobf.resolving import analysis, points
from deobf.resolving.remembered import Remembered
from deobf.resolving.resolver import Clock, Resolver
from deobf.resolving.summaries import Summaries

# How a chunk starts here: on one way it puts another address over its return address. So where it
# returns to is not proven.
OPEN_RETURN = "test {0}, {0}\n je 1f\n mov qword ptr [rsp], {1}\n1: "


def summaries(p, name):
    return Summaries(p.image, 500), p.symbols[name]


def nothing_proved(p, name, site):
    """What it gives back is only taken to be what the calling convention says, and it is said why."""
    known, rva = summaries(p, name)
    kept, why = known.preserved(rva)
    assert kept == frozenset(CALLEE_SAVED) and rva in known.assumed and known.by_convention == {rva: why} and f"{p.symbols[site]:#x} not resolved" in why, why
    assert not known.preserves(rva)[0]
    assert not known.writes_only_own_frame(rva)[0]
    assert known.reads(rva) is None


def test_each_chunk_returns_to_its_own_call(program):
    p = program(
        function("f", "push r14\n sub rsp, 0x20\n call one\nfirst: jmp r14\n int3\nnext: call two\nsecond: jmp r14\n int3\nback: add rsp, 0x20\n pop r14\n ret")
        + function("one", OPEN_RETURN.format("rcx", "rdx") + "lea r14, [rip + next]\nend_one: ret")
        + function("two", OPEN_RETURN.format("r8", "r9") + "lea r14, [rip + back]\nend_two: ret"))
    found = p.resolve("f")
    assert p.targets(found, "end_one") == ({"first"}, "returns")
    assert p.targets(found, "end_two") == ({"second"}, "returns")
    assert p.targets(found, "first") == ({"next"}, "proven")
    assert p.targets(found, "second") == ({"back"}, "proven")


def test_the_ret_of_the_function_is_not_that_of_a_chunk(program):
    p = program(
        function("f", "push r14\n sub rsp, 0x20\n call one\nfirst: jmp r14\n int3\nback: add rsp, 0x20\n pop r14\nend: ret")
        + function("one", OPEN_RETURN.format("rcx", "rdx") + "lea r14, [rip + back]\nend_one: ret"))
    found = p.resolve("f")
    assert p.targets(found, "end_one") == ({"first"}, "returns")
    assert (p.targets(found, "end") or (set(), None))[0] == set()


def test_a_chunk_that_returns_with_a_jump_ends_there(program):
    p = program(
        function("f", "push r14\n sub rsp, 0x20\n call one\nfirst: jmp r14\n int3\nback: add rsp, 0x20\n pop r14\nend: ret")
        + function("one", "lea r14, [rip + back]\n pop r8\nend_one: jmp r8"))
    assert p.targets(p.resolve("f"), "end_one") == ({"first"}, "proven")
    resolver = analysis.load(p.image, p.directory / "f.json")
    leader = next(leader for leader, block in resolver.blocks.items() if block.site == p.symbols["end"])
    assert resolver.returns_of(leader) == []


def test_the_way_that_proves_a_target_is_kept(program):
    p = program(function("f", "test ecx, ecx\n je .Lother\n lea r8, [rip + there]\n jmp site\n.Lother: mov r8, rdx\nsite: jmp r8\nthere: mov eax, 1\n ret"))
    assert p.targets(p.resolve("f"), "site") == ({"there"}, "partial")
    ir = p.lifted("f")
    assert "@jump_unresolved(" in ir and f"label %b_{p.symbols['there']:x}" in ir


def test_the_heading_says_what_was_only_tried(program, monkeypatch):
    """It said nothing of conditions that were written shorter as that is the same for all values tried, where the solver does not find out."""
    monkeypatch.setattr(refuted, "counterexample", lambda *a, **k: refuted.UNKNOWN)
    monkeypatch.setattr(sets, "SHAPES", {})
    p = program(function("f", "lea rax, [rcx - 4]\n test rax, -5\n je 1f\n mov eax, 1\n ret\n1: mov eax, 2\n ret"))
    monkeypatch.setattr(store, "WORTH", 0)
    for _ in range(2):  # the second one takes what was kept
        reader, ir, presumed = read.read(p.image, p.file("f"), p.symbols["f"], {})
        found = {one.kind: [case.short for case in one.cases] for one in read.assumptions(p.symbols["f"], reader, ir, presumed)}
        assert found["short-condition"] == [f"{p.symbols['f']:#x}: == 4 or 8 in place of 3 operations"], found


def test_read_goes_on_where_a_jump_is_known_to_go(program):
    """And says so, there and in the heading. What feedback finds is the same, but it also has to see where else the jump could go."""
    p = program(function("f", "test ecx, ecx\n je .Lother\n lea r8, [rip + there]\n jmp site\n.Lother: mov r8, rdx\nsite: jmp r8\nthere: mov eax, 77\n ret"))
    jumps, f = p.file("f"), p.symbols["f"]
    found, says = read.written(p.image, jumps, f), f"1 jumps can go elsewhere, too, and that code is missing ({p.symbols['site']:#x})"
    assert "jump_unresolved(" not in found.text and found.text.index(f"goes_elsewhere_too({p.symbols['site']:#x});  //") < found.text.rindex("return 0x4d;")
    assert found.why == says and f"// deobf: warning[missing]: {says}\n" in found.text
    assert "@jump_unresolved(" in read.read(p.image, jumps, f, {}, looking=True)[1]


def test_each_jump_that_may_go_elsewhere_is_named(program):
    """LLVM made one call of what the text says at two jumps to the same place, with a number that depended on the way there: that ended `read`."""
    p = program(function("f", "test ecx, ecx\n je other\none: jmp r8\nother: jmp r9\nthere: mov eax, 77\n ret"))
    f, sites = p.symbols["f"], [p.symbols["one"], p.symbols["other"]]
    file = feedback.add(p.image, p.file("f"), {site: [p.symbols["there"]] for site in sites}, basis=dict.fromkeys(sites, "ran"))[0]
    found = read.written(p.image, file, f)
    assert found.why == f"2 jumps can go elsewhere, too, and that code is missing ({', '.join(map(hex, sites))})"
    assert all(f"goes_elsewhere_too({site:#x});" in found.text for site in sites)


def test_nothing_is_proved_past_a_jump_that_is_not_known(program):
    nothing_proved(program(function("f", "test ecx, ecx\n je .Lend\nsite: jmp rdx\n.Lend: ret")), "f", "site")


def test_a_callee_with_an_open_jump_keeps_no_more_than_its_known_ways_do(program):
    """What the convention says is only taken of the ways that are not known."""
    p = program(function("f", "test ecx, ecx\n je .Lend\n jmp rdx\n.Lend: xor ebx, ebx\n ret"))
    known, rva = summaries(p, "f")
    assert known.preserved(rva)[0] == frozenset(CALLEE_SAVED) - {"rbx"}


def test_a_target_behind_a_callee_with_an_open_jump_is_found(program):
    """The callee was taken to change all registers, so that the jump stayed open. The file and lift say, and check, what this rests on."""
    p = program(function("f", "push rbx\n sub rsp, 0x20\n lea rbx, [rip + there]\n call g\n nop\nsite: jmp rbx\nthere: mov eax, 5\n add rsp, 0x20\n pop rbx\n ret")
                + function("g", "test ecx, ecx\n je .Lend\nopen: jmp rdx\n.Lend: ret"))
    path, g = p.resolve("f"), p.symbols["g"]
    assert p.targets(path, "site") == ({"there"}, "proven")
    data = JumpsFile.load(p.jumps)
    assert list(data.by_convention) == [g] and f"{p.symbols['open']:#x}" in data.by_convention[g] and analysis.load(p.image, p.jumps).by_convention == data.by_convention
    assert "@assumption_failed(" in p.lifted("f").split("define", 1)[1]
    assert points.presume(p.image, data, bits=8).file.by_convention == data.by_convention
    text = read.written(p.image, p.file("f"), p.symbols["f"]).text
    assert "assume[callee-partial] x1" in text and re.search(rf"sub_{g:x}\(.*\);  // deobf: assume\[callee-partial\]: sub_{g:x}: jump at {p.symbols['open']:#x} not resolved$", text, re.M), text


def test_a_callee_that_is_too_large_follows_the_convention(program, monkeypatch):
    p = program(function("f", "test ecx, ecx\n je 1f\n nop\n1: ret"))
    monkeypatch.setattr("deobf.resolving.summaries.LIMIT", 2)
    known, rva = summaries(p, "f")
    assert known.preserved(rva)[0] == frozenset(CALLEE_SAVED) and "not followed to its end" in known.by_convention[rva]
    again = Remembered(p.image)
    again.preserved(rva)
    monkeypatch.setattr(Summaries, "explore", None)  # what was kept says it, too
    kept = Remembered(p.image)
    assert kept.preserved(rva) == again.preserved(rva) and kept.by_convention == again.by_convention != {}


def test_nothing_is_proved_past_a_chunk_that_may_return_anywhere(program):
    nothing_proved(program(
        function("f", "push rbx\n sub rsp, 0x20\n call chunk\n jmp r8\n int3\nback: add rsp, 0x20\n pop rbx\n ret")
        + function("chunk", "lea r8, [rip + back]\n mov qword ptr [rsp], rcx\nend: ret")), "f", "end")


def test_a_chunk_that_returns_where_it_was_called_is_no_obstacle(program):
    p = program(
        function("f", "push rbx\n sub rsp, 0x20\n call chunk\n jmp r8\n int3\nback: add rsp, 0x20\n pop rbx\n ret")
        + function("chunk", "lea r8, [rip + back]\n ret"))
    known, rva = summaries(p, "f")
    assert {"rbx", "rsi", "r12", "xmm6"} <= known.preserved(rva)[0]


SAVES = ".text\n.globl {0}\n.def {0}; .scl 2; .type 32; .endef\n.seh_proc {0}\n{0}:\n {1}\n .seh_endprologue\n {2}\n ret\n.seh_endproc\n"


def test_evidence_for_the_calling_convention(program):
    p = program(
        SAVES.format("compiled", "push rbx\n .seh_pushreg rbx\n sub rsp, 0x20\n .seh_stackalloc 0x20", "add rsp, 0x20\n pop rbx")
        + SAVES.format("volatile", "push r10\n .seh_pushreg r10\n sub rsp, 0x20\n .seh_stackalloc 0x20", "add rsp, 0x20\n pop r10")
        + SAVES.format("moves_rsp", "push rbx\n .seh_pushreg rbx\n lea rsp, [rsp - 0x20]\n .seh_stackalloc 0x20", "add rsp, 0x20\n pop rbx")
        + SAVES.format("saves_nothing", "sub rsp, 0x20\n .seh_stackalloc 0x20", "add rsp, 0x20"))
    assert [name for name in ("compiled", "volatile", "moves_rsp", "saves_nothing") if abi.function(p.image, p.symbols[name])] == ["compiled"]


def test_answers_are_kept(program, monkeypatch):
    p = program(function("f", "push rbx\n mov rbx, rcx\n call g\n mov rax, rbx\n pop rbx\n ret") + "ret\ng: lea rax, [rcx + rdx]\n ret\nh: xor ebx, ebx\n ret\n")
    asked = [(question, p.symbols[name]) for question in ("preserves", "preserved", "reads", "writes_only_own_frame") for name in "fgh"]
    plain, first = Summaries(p.image), Remembered(p.image)
    known = [getattr(plain, question)(rva) for question, rva in asked]
    assert [getattr(first, question)(rva) for question, rva in asked] == known and first.assumed == plain.assumed
    second = Remembered(p.image)
    monkeypatch.setattr(Summaries, "explore", None)  # nothing is looked at again
    assert [getattr(second, question)(rva) for question, rva in asked] == known and second.assumed == plain.assumed
    for other in (Remembered(p.image, 61), Remembered(p.image, presume={"bits": 8})):
        with pytest.raises(TypeError):
            other.preserves(p.symbols["f"])


def test_what_is_known_of_the_paths_of_a_callee_is_kept(program, monkeypatch):
    """The solver tried a jump that stays open again for each question, and for each callee that has it: most of the time went there."""
    p = program("".join(function(name, "test ecx, ecx\n je common\n ret") for name in "fg") + "common: jmp qword ptr [rdx]\n")
    f, g, tried, afresh = p.symbols["f"], p.symbols["g"], [], Resolver.run_afresh
    monkeypatch.setattr(store, "WORTH", 0)
    monkeypatch.setattr(Resolver, "run_afresh", lambda self, path, *a, **k: tried.append(tuple(path)) or afresh(self, path, *a, **k))

    def paths(question, rva):
        """Those that it tries for an answer, in another process."""
        tried.clear()
        getattr(Remembered(p.image), question)(rva)
        return set(tried)

    common = (p.symbols["common"],)
    assert common in paths("preserves", f)
    assert not paths("writes_only_own_frame", f) and common not in paths("preserves", g)
    for question in ("preserves", "writes_only_own_frame", "preserved"):
        for rva in (f, g):
            assert getattr(Remembered(p.image), question)(rva) == getattr(Summaries(p.image), question)(rva)


def looked_at(summaries, monkeypatch, *asked):
    """The callees that it looks at to answer questions, which are not kept."""
    seen, explore = set(), Summaries.explore
    with monkeypatch.context() as patched:
        patched.setattr(Summaries, "explore", lambda self, rva: seen.add(rva) or explore(self, rva))
        for question, rva in asked:
            getattr(summaries, question)(rva)
    return seen


def test_answers_are_of_a_program_with_its_imports(program, monkeypatch):
    """What FILE.pointers.tsv says of a slot changes what a call through it is."""
    p = program(function("f", "sub rsp, 0x28\n call [rip + slot]\n add rsp, 0x28\n ret") + "slot: .quad 0")
    f = p.symbols["f"]
    assert looked_at(Remembered(p.image), monkeypatch, ("preserved", f)) and not looked_at(Remembered(Image(str(p.path))), monkeypatch, ("preserved", f))
    (p.path.parent / f"{p.path.name}.pointers.tsv").write_text(f"{p.symbols['slot']:#x}\tntoskrnl.exe!KeBugCheck\n")
    assert looked_at(Remembered(Image(str(p.path))), monkeypatch, ("preserved", f))


# f and h call g, and the two of a loop call each other.
CALLS = function("f", "push rbx\n sub rsp, 0x20\n call g\n add rsp, 0x20\n pop rbx\n ret") + function("g", "test ecx, ecx\n je 1f\n mov eax, 1\n1: ret") + function(
    "h", "sub rsp, 0x28\n call g\n add rsp, 0x28\n ret") + function("one", "sub rsp, 0x28\n dec ecx\n je 1f\n call two\n1: add rsp, 0x28\n ret") + function("two", "sub rsp, 0x28\n call one\n add rsp, 0x28\n ret")


def test_what_a_callee_calls_is_kept_too(program, monkeypatch):
    """Unless what is known of it depends on where one began, as for functions that call each other."""
    p = program(CALLS)
    f, g, h, one, two = (p.symbols[name] for name in ("f", "g", "h", "one", "two"))
    assert looked_at(Remembered(p.image), monkeypatch, ("preserves", f)) == {f, g}
    assert looked_at(Remembered(p.image), monkeypatch, ("preserves", h), ("preserves", g)) == {h}
    assert looked_at(Remembered(p.image), monkeypatch, ("preserves", one)) == {one, two}
    known = Summaries(p.image).preserved(two)
    both = Remembered(p.image)
    both.preserved(one)  # which asks for two, but one is not known then
    assert both.preserved(two) == known == Remembered(p.image).preserved(two)


def test_what_a_callee_reads_is_kept_for_those_that_call_it(program):
    """It was found, but not where that of a function that calls it is made up from it, which ended with a KeyError."""
    p = program(CALLS)
    g, h = p.symbols["g"], p.symbols["h"]
    assert "rcx" in Remembered(p.image).reads(g)[0]
    assert Remembered(p.image).reads(h) == Summaries(p.image).reads(h) != None  # noqa: E711


def test_an_answer_is_used_where_the_same_callees_are_given_up(program, monkeypatch):
    p = program(CALLS)
    f, g = p.symbols["f"], p.symbols["g"]
    whole, without = Remembered(p.image), Remembered(p.image, given_up={g})
    assert looked_at(whole, monkeypatch, ("preserved", f)) == {f, g} and f not in whole.assumed
    assert looked_at(without, monkeypatch, ("preserved", f)) == {f} and f in without.assumed
    again = Remembered(p.image, given_up={g})
    assert not looked_at(again, monkeypatch, ("preserved", f)) and again.assumed == without.assumed
    assert looked_at(Remembered(p.image), monkeypatch, ("preserved", f)) == {f}  # g is known, and what f does with it is found again


@pytest.mark.parametrize("question", ["preserved", "reads"])
def test_an_answer_that_rests_on_a_failure_is_not_kept(program, monkeypatch, capsys, question):
    p = program(CALLS)
    f, g, known = p.symbols["f"], p.symbols["g"], getattr(Summaries(p.image), question)(p.symbols["f"])
    of = Resolver.follow if question == "preserved" else Summaries.block_pieces

    def full(self, *arguments):
        if g in (arguments[0] if question == "preserved" else arguments[0].entries):
            raise MemoryError
        return of(self, *arguments)

    monkeypatch.setattr(Resolver if question == "preserved" else Summaries, of.__name__, full)
    assert getattr(Remembered(p.image), question)(f) != known
    assert f"{g:#x} failed" in capsys.readouterr().err
    monkeypatch.undo()
    assert store.directory().is_relative_to(p.directory)  # and not that of the user
    assert getattr(Remembered(p.image), question)(f) == known


def test_a_callee_that_takes_too_long_is_taken_as_unknown(program, monkeypatch):
    """A callee that calls much protected code kept resolve busy for hours, and nothing said so."""
    slow = function("g", "push rbx\n sub rsp, 0x20\n call h\n add rsp, 0x20\n pop rbx\n ret") + function("h", "test ecx, ecx\n je 1f\n mov eax, 1\n1: ret")
    p = program(function("f", "push rbx\n sub rsp, 0x20\n lea rbx, [rip + there]\n call g\n nop\nsite: jmp rbx\nthere:\n add rsp, 0x20\n pop rbx\n ret") + slow)
    whole = Resolver(p.image, 500)
    whole.explore([p.symbols["f"]])
    assert whole.jump_results() and not whole.given_up
    explore = Summaries.explore

    def forever(self, rva):
        if rva == p.symbols["h"]:
            while True:
                self.clock.check()
        return explore(self, rva)

    monkeypatch.setattr(Summaries, "explore", forever)
    resolver = Resolver(p.image, 500)
    resolver.callee_patience = 0.05
    resolver.explore([p.symbols["f"]])
    assert resolver.given_up == {p.symbols["g"]} and not resolver.out_of_time
    assert resolver.sites("jmp") == {p.symbols["site"]: ([p.symbols["there"]], "proven")}  # rbx is taken to be kept
    # Lift and read take the callee for the same, and lift checks after the call what that rests on.
    file = p.directory / "f.json"
    analysis.found_by(resolver).save(file)
    data, loaded = JumpsFile.load(file), analysis.load(p.image, file)
    assert data.given_up == {p.symbols["g"]} and loaded.given_up == resolver.given_up
    written = lift.Function(p.image, loaded, data, p.symbols["f"])
    assert written.summaries.preserved(p.symbols["g"]) == resolver.summaries.preserved(p.symbols["g"])
    assert p.symbols["g"] in written.summaries.assumed and written.summaries.reads(p.symbols["g"]) is None
    assert not written.summaries.preserves(p.symbols["g"])[0] and not written.summaries.writes_only_own_frame(p.symbols["g"])[0]


def test_reading_takes_no_longer_for_a_callee_than_it_may(program, monkeypatch):
    """`feedback --read --callee-patience 10` took two minutes for each of them."""
    p = program(function("f", "push rcx\n sub rsp, 0x20\n call g\n add rsp, 0x20\n pop rcx\n mov rax, [rcx]\n jmp rax") + function("g", "ret"))
    p.resolve("f")
    explore, seen, f = Summaries.explore, set(), p.symbols["f"]
    monkeypatch.setattr(Summaries, "explore", lambda self, *given, **options: seen.add(self.patience) or explore(self, *given, **options))
    monkeypatch.setattr(store, "load", lambda *_, **options: None)
    read.written(p.image, p.file("f"), f, callee_patience=7)
    assert seen == {7}
    seen.clear()
    feedback.go_on(p.image, p.file("f"), f, read=True, callee_patience=8, rounds=1)
    assert seen == {8}
    seen.clear()
    read.written(p.image, p.file("f"), f)
    assert seen == {read.CALLEE_PATIENCE}


def test_that_a_callee_takes_too_long_is_kept(program, monkeypatch):
    p = program(function("f", "push rbx\n sub rsp, 0x20\n call g\n add rsp, 0x20\n pop rbx\n ret") + function("g", "ret"))

    def forever(self, rva):
        while True:
            self.clock.check()

    monkeypatch.setattr(Summaries, "explore", forever)
    g = p.symbols["g"]
    first = Remembered(p.image, patience=0.05)
    assert first.preserved(g)[0] == frozenset(CALLEE_SAVED) and first.given_up == {g}

    def answers(self, rva):
        raise AssertionError

    monkeypatch.setattr(Summaries, "prove_preserved", answers)
    for patience in (0.05, 0.01):
        second = Remembered(p.image, patience=patience)
        assert second.preserved(g) == first.preserved(g) and second.given_up == {g} == second.assumed
    for patience in (1, None):  # it has more time then
        with pytest.raises(AssertionError):
            Remembered(p.image, patience=patience).preserved(g)


def test_the_whole_search_can_stop_in_a_callee(program, monkeypatch):
    p = program(function("f", "sub rsp, 0x28\n lea rbx, [rip + there]\n call g\n add rsp, 0x28\n jmp rbx\nthere: ret") + function("g", "test ecx, ecx\n je 1f\n mov eax, 1\n1: ret"))

    def forever(self, rva):
        while True:
            self.clock.check()

    monkeypatch.setattr(Summaries, "explore", forever)
    resolver = Resolver(p.image, 500)
    resolver.callee_patience, resolver.clock = 1000, Clock(0.05)
    resolver.explore([p.symbols["f"]])
    assert resolver.out_of_time and not resolver.given_up
    assert not any(key[1] == p.symbols["g"] for key in resolver.summaries.known)  # nothing half known stays


def test_a_long_block_is_no_bad_code(program, monkeypatch):
    """0x9e6c has a block of 5,000 instructions; that counted as bytes that are no code, so what leads there as impossible."""
    p = program(function("f", "test ecx, ecx\n je 1f\n mov eax, 2\n ret\n1: " + "\n".join(["add eax, 1"] * 30) + "\n ret"))
    resolver = Resolver(p.image, 500)
    resolver.explore([p.symbols["f"]])
    assert "ret" in {block.kind for block in resolver.blocks.values()} and "too long" not in {block.kind for block in resolver.blocks.values()}
    monkeypatch.setattr("deobf.resolving.resolver.MAX_BLOCK", 20)
    resolver = Resolver(p.image, 500)
    resolver.explore([p.symbols["f"]])
    long = next(leader for leader, block in resolver.blocks.items() if block.kind == "too long")
    written = lift.Function(p.image, resolver, analysis.found_by(resolver), p.symbols["f"])
    with pytest.raises(lift.LiftError):
        written.block(long)


def test_a_ret_that_two_blocks_end_with(program):
    """One goes on within the function there, the other returns to the caller. What was proven for the one
    was taken for the other, as the file has it by the address of the ret."""
    p = program(function("f", "push rbx\n mov rbx, rcx\n test ecx, ecx\n je a\n lea rax, [rip + there]\n push rax\n jmp b\na:\n mov eax, 5\n pop rbx\nb: ret\nthere:\n lea rax, [rbx + 7]\n pop rbx\n ret"))
    found = p.resolve("f")
    assert found["jumps"][hex(p.symbols["b"])] == {"targets": [p.symbols["there"]], "status": "returns"}
    arguments = lambda rng: {"rcx": rng.choice([0, 9])}
    assert p.runs_as_lifted("f", arguments=arguments) == ([], 6)
    assert p.runs_as_read("f", arguments=arguments, trials=12) == ([], 12)


# f calls g twice with a push and a jump: the first address has a sum added that is always 0, and the code that g
# returns to computes r10 anew before it jumps there.
PUSHED = function("g", "push rbx\n mov rbx, rcx\n test ecx, ecx\n je zero\n lea rax, [rbx + 7]\n pop rbx\n ret\nzero:\n xor eax, eax\n pop rbx\n ret") + function("f", """
 push rsi
 sub rsp, 0x20
 mov rsi, rdx
 lea r10, [rip + first]
 lea r11, [rdx - 1]
 imul r11, rdx
 and r11, 1
 add r10, r11
 push r10
 lea r10, [rip + g]
 xor r10, rsi
 xor r10, rsi
 jmp r10
first:
 add rsi, rax
 mov rcx, rsi
 lea r10, [rip + second]
 push r10
 lea r10, [rip + g]
 jmp r10
second:
 lea r10, [rip + last]
 jmp r10
last:
 add rax, rsi
 add rsp, 0x20
 pop rsi
 ret""")


def test_a_push_and_a_jump_are_a_call(program):
    p = program(PUSHED)
    found = p.resolve("f")
    at = p.symbols
    assert {to for _, (to, _) in found["analysis"]["tailcalls"]} == {at["g"]}
    assert sorted(back for _, (_, back) in found["analysis"]["tailcalls"]) == [at["first"], at["second"]]
    assert all(jump["status"] == "proven" for jump in found["jumps"].values()), found["jumps"]
    assert not any(at["g"] <= leader < at["f"] for leader, *_ in found["analysis"]["blocks"])  # it was followed at first
    assert Summaries(p.image).writes_only_own_frame(at["f"]) == (True, None)  # what calls f asks that of g, too
    arguments = lambda rng: {"rcx": rng.choice([0, 9]), "rdx": rng.choice([0, 5, 2**64 - 5])}
    assert p.runs_as_lifted("f", arguments=arguments) == ([], 6)
    assert p.runs_as_read("f", arguments=arguments, trials=12) == ([], 12)


def test_what_was_found_is_written_whenever_the_time_runs_out(program):
    """What a ret does was still looked at while the results were gone through, and that ended resolve with a
    traceback and no file, after all the time that it was given."""
    p = program(function("f", "push r14\n sub rsp, 0x20\n call one\nfirst: jmp r14\n int3\nback: add rsp, 0x20\n pop r14\nend: ret")
                + function("one", OPEN_RETURN.format("rcx", "rdx") + "lea r14, [rip + back]\nend_one: ret"))

    class Counts(Clock):
        def __init__(self, left):
            super().__init__()
            self.left = left

        def ran_out(self):
            self.left -= 1
            return self.left < 0

    file, late = p.directory / "late.json", set()
    for checks in range(0, 130, 3):
        resolver = Resolver(p.image, 500)
        resolver.clock = Counts(checks)
        resolver.explore([p.symbols["f"]])
        late.add(resolver.out_of_time)
        resolver.found(), resolver.sites("jmp"), resolver.sites("ret"), resolver.one_way()
        analysis.found_by(resolver).save(file)
        analysis.load(p.image, file)
    assert late == {True, False}


PROBE = """sub rsp, 0x10
 mov [rsp], r10
 mov [rsp + 8], r11
 xor r11, r11
 lea r10, [rsp + 0x18]
 sub r10, rax
 cmovb r10, r11
 mov r11, gs:[0x10]
 cmp r10, r11
 jae 2f
 and r10w, 0xf000
1: lea r11, [r11 - 0x1000]
 mov byte ptr [r11], 0
 cmp r10, r11
 jne 1b
2: mov r10, [rsp]
 mov r11, [rsp + 8]
 add rsp, 0x10
 ret"""


@pytest.mark.parametrize("body, known", [(PROBE, True), (PROBE.replace("mov r11, [rsp + 8]", "mov rax, [rsp + 8]"), False)], ids=["the same", "another"])
def test_the_probe_of_a_large_frame_changes_nothing(program, body, known):
    """What it does to rax is not proven, as its loop ends where Windows says that the stack does. Where it is not
    known, rsp is not after `sub rsp, rax`, nor where the function returns to."""
    large = "push rbx\n mov eax, 0x8e20\n call probe\n sub rsp, rax\n lea rbx, [rip + there]\n mov [rsp + 0x20], rcx\n jmp rbx\nthere:\n mov rax, [rsp + 0x20]\n lea rax, [rax + 5]\n add rsp, 0x8e20\n pop rbx\nend: ret"
    p = program(function("f", large) + function("probe", body))
    assert p.image.is_stack_probe(p.symbols["probe"]) == known and not p.image.is_stack_probe(p.symbols["f"])
    if not known:
        return
    resolver = Resolver(p.image, 500)
    resolver.given_up = {p.symbols["probe"]}  # as a file from before says
    resolver.explore([p.symbols["f"]])
    assert resolver.facts[p.symbols["there"]].rsp == -0x8e28
    text = p.shown("f")
    assert "return rcx + 5;" in text and "probe" not in text and "sub_" not in text.split("{", 1)[1], text


@pytest.mark.parametrize("body", ["fld1\n ret", "mov gs, ax\n ret"])
def test_what_code_reads_that_lift_cannot_run_is_not_known(program, body):
    known, rva = summaries(program(function("g", body)), "g")
    assert known.reads(rva) is None


def test_a_call_through_a_register_whose_target_is_known(program):
    """What the callee keeps is asked of where the call goes, as for a direct one."""
    many = "\n".join(" add r8, rcx\n rol r8, 7" for _ in range(20))
    p = program(function("f", "sub rsp, 0x28\n lea rax, [rip + g]\n call rax\n add rsp, 0x28\n ret") + function("g", f"mov r8, rcx\n{many}\n mov rax, r8\n ret"))
    known = Summaries(p.image)
    assert known.writes_only_own_frame(p.symbols["f"]) == (True, None) and not known.failed
