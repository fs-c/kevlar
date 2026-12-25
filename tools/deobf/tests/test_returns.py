"""Where the chunks of a function return to, the targets that only some ways into a jump prove,
and what follows for the callers of a function that may go to a place that is not known."""

from support import function

from deobf import abi, analysis
from deobf.remembered import Remembered
from deobf.summaries import Summaries

# How a chunk starts here: on one way it puts another address over its return address. So where it
# returns to is not proven.
OPEN_RETURN = "test {0}, {0}\n je 1f\n mov qword ptr [rsp], {1}\n1: "


def summaries(p, name):
    return Summaries(p.image, 500), p.symbols[name]


def nothing_proved(p, name):
    known, rva = summaries(p, name)
    assert not known.preserved(rva)[0]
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


def test_nothing_is_proved_past_a_jump_that_is_not_known(program):
    nothing_proved(program(function("f", "test ecx, ecx\n je .Lend\n jmp rdx\n.Lend: ret")), "f")


def test_nothing_is_proved_past_a_chunk_that_may_return_anywhere(program):
    nothing_proved(program(
        function("f", "push rbx\n sub rsp, 0x20\n call chunk\n jmp r8\n int3\nback: add rsp, 0x20\n pop rbx\n ret")
        + function("chunk", "lea r8, [rip + back]\n mov qword ptr [rsp], rcx\n ret")), "f")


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


def test_answers_are_kept(program, tmp_path, monkeypatch):
    p = program(function("f", "push rbx\n mov rbx, rcx\n call g\n mov rax, rbx\n pop rbx\n ret") + "ret\ng: lea rax, [rcx + rdx]\n ret\nh: xor ebx, ebx\n ret\n")
    asked = [(question, p.symbols[name]) for question in ("preserves", "preserved", "reads", "writes_only_own_frame") for name in "fgh"]
    plain, first = Summaries(p.image), Remembered(p.image, directory=tmp_path)
    known = [getattr(plain, question)(rva) for question, rva in asked]
    assert [getattr(first, question)(rva) for question, rva in asked] == known and first.assumed == plain.assumed
    second = Remembered(p.image, directory=tmp_path)
    monkeypatch.setattr(second, "explore", None)  # nothing is looked at again
    assert [getattr(second, question)(rva) for question, rva in asked] == known and second.assumed == plain.assumed
    assert Remembered(p.image, 61, directory=tmp_path).answers == {}
