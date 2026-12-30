"""The search of points: it finds the values that a conjunct is satisfied by, wherever they are."""

import contextlib
import io
import json
import math
import random
import re
import types

import pytest

from support import function

from deobf.base import cli, plugin, stopping
from deobf.lifting import lift
from deobf.machine import predicates
from deobf.program.jumps import JumpsFile
from deobf.reading import feedback, read, read_command
from deobf.resolving import analysis, points, resolve, resolver
from deobf.resolving.resolver import Clock

MASK = predicates.mask(64)
ODD = 0x366FE42BDAD84CA7


def conjunct(widths, planted, bits):
    """One that holds for the planted values only: a product with an odd number is one-to-one."""
    expr = predicates.Expr()
    inputs = [expr.make("var", w, number) for number, w in enumerate(widths)]
    root = None
    for k, i in enumerate(inputs):
        wide = i if widths[k] == 64 else expr.make("zx", 64, 64 - widths[k], i) if widths[k] < 64 else expr.make("extract", 64, 63, 0, i)
        part = expr.make("mul", 64, wide, expr.const(ODD, 64))
        part = expr.make("xor", 64, part, expr.const((planted[k] & predicates.mask(widths[k])) * ODD & MASK, 64))
        root = part if root is None else expr.make("or", 64, root, part)
    c = predicates.to_c(expr, root, "F", inputs)
    samples = [(xs, expr.evaluate(root, dict(zip(inputs, xs)))) for xs in ([1] * len(widths), [0] * len(widths))]
    return {"c": c, "target": 0, "widths": widths, "result_width": 64, "samples": samples, "domain": points.domains(widths, bits)}


@pytest.mark.parametrize("widths, planted, bits, found", [
    ([64], [0x222004], 24, True),
    ([64], [-5], 24, True),
    ([64], [0], 24, True),
    ([64], [(1 << 24) - 1], 24, True),
    ([64], [-(1 << 24)], 24, True),
    ([64], [1 << 24], 24, False),
    ([32], [0xC0000010], 32, True),
    ([64], [0x3FFF], 24, True),
    ([64], [0x4000], 24, True),
    ([128], [0x1234], 24, True),
    ([8], [0xFF], 24, True),
    ([1, 64], [1, 0x7777], 24, True),
    ([64, 64], [-9, 0x3FF], 23, True),
    ([64, 64, 64], [3, -4, 100], 23, True),
    ([64, 64], [-9, 1 << 40], 23, False),
])
def test_finds_the_planted_values(tmp_path, widths, planted, bits, found):
    c = conjunct(widths, planted, bits)
    want = [tuple(p & predicates.mask(w) if w <= 64 else p for p, w in zip(planted, widths))] if found else []
    assert points.searched_afresh([c], 3, tmp_path) == [want]


@pytest.mark.parametrize("widths, bits, searched", [([8] * 8, 24, False), ([8] * 4, 24, False), ([8] * 3, 24, True), ([1] * 8 + [64], 24, True), ([8, 8, 8, 64], 24, False)])
def test_no_search_has_more_values_than_asked_for(widths, bits, searched):
    """Eight bytes that are compared with 0 have 2^64: that search never ended, and all others waited for it."""
    domain = points.domains(widths, bits)
    assert (domain is not None) == searched
    assert domain is None or math.prod(count for _, count in domain) <= 2 ** (bits + 1)


def test_goes_through_several(tmp_path):
    cs = [conjunct([64], [x], 20) for x in (7, 1 << 50, -7)]
    assert points.searched_afresh(cs, 2, tmp_path) == [[(7,)], [], [(-7 & MASK,)]]


def test_notices_a_loop_that_misses_inputs(tmp_path, monkeypatch):
    c = {
        "c": "static inline uint64_t F(const u128 *v) {\n  return (uint64_t)v[0] * 0x366FE42BDAD84CA7ull;\n}\n",
        "target": 5, "widths": [64], "result_width": 64, "domain": points.domains([64], 20),
        "samples": [([3], 3 * 0x366FE42BDAD84CA7 % 2**64)],
    }
    points.searched_afresh([c], 2, tmp_path)
    monkeypatch.setattr(points, "SCAN", points.SCAN.replace("(int64_t)(first + i)", "(int64_t)(first + i | 1)"))
    with pytest.raises(points.BuildError, match="miss inputs"):
        points.searched_afresh([c], 2, tmp_path)


@pytest.mark.parametrize("low, width, value, both", [(32, 32, 6, False), (56, 8, 0xBC, False), (16, 16, 0x5A4D, True), (4, 28, 0x123, False), (0, 64, 7, False)])
def test_a_field_in_the_upper_half_of_a_word(tmp_path, low, width, value, both):
    """`*(u32 *)(p + 4) == 6` compares bits of an 8-byte word that a small number in the word has not."""
    expr = predicates.Expr()
    word = expr.make("var", 64, ("memory", 0))
    expr.variables[word] = "memory", 0
    read = expr.make("lshr", 64, word, expr.const(low, 64)) if low else word
    if low + width < 64:
        read = expr.make("zx", 64, 64 - width, expr.make("extract", width, width - 1, 0, read))
    root = expr.make("mul", 64, read, expr.const(ODD, 64))
    if both:  # another part of the word, in the same conjunct
        root = expr.make("add", 64, root, expr.make("zx", 64, 56, expr.make("extract", 8, 7, 0, word)))
    parts = predicates.by_parts(expr, root)
    inputs = sorted(expr.inputs(parts), key=expr.width)
    widths = [expr.width(i) for i in inputs]
    assert widths == ([8, width] if both else [width]) and expr.variables[inputs[-1]] == (("memory", 0, low) if low else ("memory", 0))
    rng = random.Random(1)
    for _ in range(50):  # the same for each word that has the parts there
        x = rng.getrandbits(64)
        assert expr.evaluate(root, {word: x}) == expr.evaluate(parts, {i: x >> (v[2] if len(v := expr.variables[i]) > 2 else 0) & predicates.mask(expr.width(i)) for i in inputs})
    c = {"c": predicates.to_c(expr, parts, "F", inputs), "target": value * ODD & MASK, "widths": widths, "result_width": 64, "samples": [], "domain": points.domains(widths, 24)}
    assert tuple([0] * both + [value]) in points.searched_afresh([c], 3, tmp_path)[0]


def test_a_search_that_ends_early_says_what_it_did_not_finish(tmp_path):
    """No value found and not looked for are different things: only the first makes a branch one way."""
    class Soon:
        """A second of all threads together, once the search is built, which takes some."""
        def left(self):
            return 1 if (tmp_path / "points").exists() else 60

        ran_out = Clock().ran_out

    quick, long = conjunct([64], [7], 16), conjunct([64], [1 << 60], 44)
    assert points.searched_afresh([quick, long, quick], 2, tmp_path, Soon()) == [[(7,)], None, None]
    clock = Clock()
    clock.stop()
    assert points.searched_afresh([quick], 2, tmp_path, clock) == [None]


def test_a_compiler_that_the_limit_ends_leaves_nothing_behind(tmp_path, monkeypatch, capfd):
    """clang takes that for a crash of its own: it printed pages, and wrote a report and what it had to the directory for temporary files."""
    clang, ran_out = tmp_path / "clang", iter((False, True))
    clang.write_text('#!/bin/sh\necho "PLEASE submit a bug report" >&2\n: > "$TMPDIR/points-1.o"\nkill -XCPU $$\n')
    clang.chmod(0o755)
    (tmp_path / "temporary").mkdir()
    (tmp_path / "search").mkdir()
    monkeypatch.setenv("TMPDIR", str(tmp_path / "temporary"))
    monkeypatch.setattr(plugin, "tool", lambda name: (str(clang), "23.0.0"))
    clock = types.SimpleNamespace(left=lambda: 60, ran_out=lambda: next(ran_out))
    assert points.searched_afresh([conjunct([64], [7], 16)], 2, tmp_path / "search", clock) == [None]
    assert capfd.readouterr() == ("", "") and not list((tmp_path / "temporary").iterdir())


def test_only_what_was_searched_to_the_end_is_kept(monkeypatch):
    quick, clock = conjunct([64], [7], 16), Clock(6)
    clock.stop()
    assert points.search([quick], 2, clock) == [None]
    assert points.search([quick, quick], 2) == [[(7,)]] * 2
    points.SEARCHED.clear()  # as in another process
    monkeypatch.setattr(points, "searched_afresh", None)
    assert points.search([quick], 2, clock) == [[(7,)]]
    with pytest.raises(TypeError):
        points.search([conjunct([64], [7], 17)], 2)


def test_a_search_that_is_ended_keeps_what_it_finished(monkeypatch):
    """With 32 bits for each, a hundred conditions take a quarter of an hour, and none was kept before all were."""
    conjuncts, real, asked = [conjunct([64], [value], 16) for value in range(501, 506)], points.searched_afresh, []

    def ended(some, *arguments):
        asked.append(len(some))
        if len(asked) == 3:
            raise stopping.OutOfTime
        return real(some, *arguments)

    monkeypatch.setattr(points, "searched_afresh", ended)
    monkeypatch.setattr(points, "VALUES", 2 << 17)
    with pytest.raises(stopping.OutOfTime):
        points.search(conjuncts, 2)
    points.SEARCHED.clear()
    assert points.search(conjuncts, 2) == [[(value,)] for value in range(501, 506)] and asked == [2, 2, 1, 1]


HASHED = "mov r11, 0x366FE42BDAD84CA7\n imul rax, r11\n mov r11, rax\n shr r11, 29\n xor rax, r11\n mov r11, 0x6A09E667F3BCC909\n imul rax, r11"


def test_what_there_was_time_for_is_presumed(program, monkeypatch):
    """Looking at the branches of a large function took all of the time, so nothing was searched, and the next call began with the same ones."""
    names = [f"f{number}" for number in range(8)]
    p, worked, examine = program("".join(function(name, f"mov rax, rcx\n {HASHED}\n mov r11, {hashed(ODD + number)}\n cmp rax, r11\n je 2f\n xor eax, eax\n ret\n2: mov eax, 1\n ret")
                                         for number, name in enumerate(names))), resolver.worked, points.examine
    file, seen = resolve.resolve(p.image, [p.symbols[name] for name in names]).file, []
    monkeypatch.setattr(resolver, "worked", lambda: worked() + 20 * len(seen))
    monkeypatch.setattr(points, "examine", lambda *given: seen.append(given) or examine(*given))
    for least in 2, 4, 6, 8:
        found = points.presume(p.image, file, bits=12, stop_after=100)
        file = found.file
        assert len(file.presumed) >= least and found.incomplete, found.why
    assert "branches and jumps were not looked at" in found.why


def hashed(x):
    x = x * ODD & MASK
    return (x ^ x >> 29) * 0x6A09E667F3BCC909 & MASK


@pytest.mark.parametrize("load, value, presumed", [
    ("mov eax, [rip + word]", 6, False),
    ("mov eax, [rip + word + 4]", 6, False),
    ("movzx eax, byte ptr [rip + word + 7]", 0xBC, False),
    ("mov rax, [rip + word]", 0x9EA0EA4650820D07, True),
    ("mov rax, [rip + word]", int.from_bytes(b"TMSetup\\", "little"), False),
], ids=["low", "high", "last byte", "random", "text"])
def test_which_branches_are_presumed(program, tmp_path, load, value, presumed):
    """What drivers ask for: the major version of Windows, which is at 4 in its word, and the last byte of a signature."""
    p = program(".p2align 3\n" + function("f", f"{load}\n {HASHED}\n mov r11, {hashed(value)}\n cmp rax, r11\nsite:\n je 2f\n xor eax, eax\n ret\n2:\n mov eax, 1\n ret") + ".data\n.p2align 3\nword: .quad 0\n")
    p.resolve("f")
    out = tmp_path / "points.json"
    assert points.main(["--bits", "24", "-o", str(out), str(p.path), str(p.jumps)]) == 0
    assert bool(json.loads(out.read_text(encoding="utf-8"))["presumed_blocks"]) == presumed


RELATIONS = {
    "with a constant": ("mov bx, 0x44f1\n xor bx, dx\n cmp word ptr [rcx], bx", False),
    "a sum": ("mov ebx, 0x7a3c91d5\n add ebx, edx\n cmp dword ptr [rcx], ebx", False),
    "of 64 bits": ("mov rbx, 0x1d3c5b7a99e8d7c6\n xor rbx, rdx\n sub rbx, [rcx]", False),
    "hashes": (f"mov rax, [rcx]\n {HASHED}\n mov rbx, rax\n mov rax, rdx\n {HASHED}\n mov r11, 0x6b43a9b5f1e2d3c7\n xor rax, r11\n or rax, rbx", True),
}


@pytest.mark.parametrize("compared, presumed", RELATIONS.values(), ids=RELATIONS)
def test_a_comparison_of_two_values_is_not_presumed(program, tmp_path, compared, presumed):
    """0x384c compares a number that it read with one that a register has, xored with a constant: no small
    numbers are such a pair, but each number has one that fits."""
    p = program(function("f", f"push rbx\n {compared}\nsite:\n je 2f\n xor eax, eax\n pop rbx\n ret\n2:\n mov eax, 1\n pop rbx\n ret"))
    p.resolve("f")
    out = tmp_path / "points.json"
    assert points.main(["--multi", "--bits", "20", "--multi-bits", "20", "-o", str(out), str(p.path), str(p.jumps)]) == 0
    assert bool(json.loads(out.read_text(encoding="utf-8"))["presumed_blocks"]) == presumed


def test_points_says_what_it_did_not_search(program, tmp_path, capsys):
    """A branch without a line in the output looked as if points had found nothing wrong with it."""
    p = program(function("f", "cmp rcx, rdx\n je 2f\n xor eax, eax\n ret\n2: movsxd rax, dword ptr [rip + number]\n lea rdx, [rip + f]\n add rax, rdx\n jmp rax") + ".data\nnumber: .long 0\n")
    p.resolve("f")
    assert points.main(["--multi-bits", "4", str(p.path), str(p.jumps)]) == cli.DONE
    assert "not searched: 1 parts of conditions, with too many inputs for --multi-bits, 1 computed jumps, as they are open\n" in capsys.readouterr().err


def test_what_there_is_no_time_for_stays_two_way(program, tmp_path, capsys):
    p = program(function("f", f"mov rax, rcx\n {HASHED}\n mov r11, {hashed(0x9EA0EA4650820D07)}\n cmp rax, r11\nsite:\n je 2f\n xor eax, eax\n ret\n2:\n mov eax, 1\n ret"))
    p.resolve("f")
    out = tmp_path / "points.json"
    for seconds, presumed in ("0.0001", False), ("60", True):
        assert points.main(["--bits", "20", "--stop-after", seconds, "-o", str(out), str(p.path), str(p.jumps)]) == (cli.DONE if presumed else cli.INCOMPLETE)
        assert bool(json.loads(out.read_text(encoding="utf-8"))["presumed_blocks"]) == presumed
        assert ("incomplete: the time ran out: 1 branches and jumps were not looked at" in capsys.readouterr().err) != presumed


@pytest.mark.parametrize("jobs", ["1", "2"])
def test_points_gives_up_callees_that_take_too_long(program, tmp_path, capsys, jobs):
    """And says so in its file, for lift to check that they follow the calling convention."""
    p = program(function("f", f"push rbx\n sub rsp, 0x20\n mov rbx, rcx\n call g\n mov rax, rbx\n {HASHED}\n mov r11, {hashed(0x9EA0EA4650820D07)}\n cmp rax, r11\nsite:\n je 2f\n xor eax, eax\n2: add rsp, 0x20\n pop rbx\n ret")
                + function("g", "\n".join(f"imul rax, rcx\n cmp eax, {i}\n je .Lg{i}\n inc ecx\n.Lg{i}:" for i in range(6)) + "\n ret"))
    p.resolve("f")
    out = tmp_path / "points.json"
    for patience, given_up in ("0.001", [p.symbols["g"]]), ("100", []):
        assert points.main(["--bits", "20", "--callee-patience", patience, "--jobs", jobs, "-o", str(out), str(p.path), str(p.jumps)]) == 0
        assert ("1 callees took too long to look at" in capsys.readouterr().err) == bool(given_up)
        data = json.loads(out.read_text(encoding="utf-8"))
        assert data.get("given_up", []) == given_up and data["presumed_blocks"]


NEVER = hashed(0x9EA0EA4650820D07)  # a number of code that is presumed to never fit


def presumed(p, name="f"):
    """The file that points writes of a function."""
    p.resolve(name)
    out = p.directory / "points.json"
    assert points.main(["--bits", "20", "-o", str(out), str(p.path), str(p.jumps)]) == 0
    return out


def went(p, path, **sites):
    """What feedback makes of a file and a run that went from labels to others."""
    run, out = p.directory / "run.json", p.directory / "went.json"
    run.write_text(json.dumps({"kind": "deobf trace", "targets": {hex(p.symbols[at]): {hex(p.symbols[to]): 1} for at, to in sites.items()}, "returned": {}, "functions": {}, "sides": {}}))
    feedback.main(["--ran", str(run), "--rounds", "0", "-o", str(out), str(p.path), str(path), hex(p.symbols["f"])])
    return out


def as_before(path, site, keep):
    """The file as it was written before results were kept by block: what is presumed of one is the jump's."""
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["settled"]
    data["presumed"] = {site: {"leaders": [leader], **how, "never": 0} for leader, how in data["presumed"].items()}
    if site in data["jumps"]:
        data["jumps"][site]["targets"] = [keep]
    else:
        data["one_way"][site] = keep
    path.write_text(json.dumps(data), encoding="utf-8")


def ends(p, path, *labels):
    """{label: the last lines of the block that begins there} in the checked lift of f."""
    file = JumpsFile.load(path)
    ir = lift.Function(p.image, analysis.resolver_of(p.image, file), file, p.symbols["f"]).lift()
    return {label: re.search(rf"^b_{p.symbols[label]:x}:$(.*?)(?=^\w|^}})", ir, re.M | re.S)[1] for label in labels}


BRANCH = "site: je 2f\n xor eax, eax\n ret\n2: mov eax, 1\n ret"
COMPUTED = "lea rax, [rip + 1f]\n lea r10, [rip + 2f]\n cmove rax, r10\nsite: jmp rax\n1: xor eax, eax\n ret\n2: mov eax, 1\n ret"


@pytest.mark.parametrize("end", [BRANCH, COMPUTED], ids=["branch", "computed"])
@pytest.mark.parametrize("before", [False, True], ids=["now", "before"])
def test_a_presumption_is_of_one_block(program, capsys, end, before):
    """A block can end with the same branch as one that points presumed to go one way. feedback found such a block
    later, and it was lifted as if this was proven of it."""
    p = program(function("f", f"test r9d, r9d\n je 1f\n mov rax, [rcx]\n add rax, [rdx]\nopen: jmp rax\n1:\nfirst: mov rax, r8\n {HASHED}\n mov r11, {NEVER}\nmid: cmp rax, r11\n {end}"))
    path = went(p, presumed(p), open="mid")
    if before:
        as_before(path, hex(p.symbols["site"]), JumpsFile.load(path).presumed[p.symbols["first"]]["keep"])
    file = JumpsFile.load(path)
    assert file.presumed.keys() == {p.symbols["first"]} and p.symbols["mid"] in file.blocks
    assert p.symbols["site"] not in file.one_way() and len(file.jumps().get(p.symbols["site"], ([1, 2],))[0]) == 2
    lifted = ends(p, path, "first", "mid")
    assert "presumed_" in lifted["first"] and lifted["mid"].count("label %b_") == 2 and "presumed_" not in lifted["mid"]
    assert read.read(p.image, file, p.symbols["f"], {})[1].count("ret i64") == 1


def test_a_block_that_goes_the_way_that_another_is_presumed_not_to(program):
    """It was lifted to go where the other one does."""
    p = program(function("f", f"mov r11, {NEVER}\n mov rax, r11\n test r9d, r9d\n je mid\nfirst: mov rax, r8\n {HASHED}\n mov r11, {NEVER}\nmid: cmp rax, r11\n {BRANCH}"))
    path = presumed(p)
    assert JumpsFile.load(path).presumed.keys() == {p.symbols["first"]}
    p.file = lambda name: JumpsFile.load(path)
    differs, ran = p.runs_as_lifted("f", arguments=lambda rng: {"r9": 0})
    assert ran and not differs


def presumed_of(p, how, name="f"):
    """The path of the file of f with a presumption of its first branch, as an earlier run of points would have it."""
    p.resolve(name)
    file, at = JumpsFile.load(p.jumps), p.symbols[name]
    never, keep = file.blocks[at].next
    file.presumed[at] = {"kind": "branch", "never": never, "keep": keep, "inputs": ["ecx"], "target": "0x0", "searched": "|v| < 2^32", **({"facts": file.hash_of_facts(at)} | how)}
    file.save(p.jumps)
    return p.jumps


def read_of(p, path, name="f"):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        read_command.main([str(p.path), str(path), hex(p.symbols[name])])
    return out.getvalue()


def test_points_drops_what_it_refutes(program, capsys):
    """The way that a value of ecx takes was left out by read: an earlier run had presumed that there is none."""
    p = program(function("f", "cmp ecx, 5\n je 1f\n mov eax, 1\n ret\n1: mov eax, 2\n ret"))
    path, out = presumed_of(p, {}), p.directory / "out.json"
    assert points.main(["--bits", "16", "-o", str(out), str(p.path), str(path)]) == 0
    assert "for: rcx: 0x5" in capsys.readouterr().out and not JumpsFile.load(out).presumed
    assert "== 5" in read_of(p, out)


@pytest.mark.parametrize("how, kept", [({}, True), ({"facts": "of others"}, False)], ids=["as then", "with other facts"])
@pytest.mark.parametrize("late", ["branch", "search"])
def test_what_points_had_no_time_for_stays_if_as_much_is_known(program, monkeypatch, how, kept, late):
    p = program(function("f", "cmp ecx, 5\n je 1f\n mov eax, 1\n ret\n1: mov eax, 2\n ret"))
    path = presumed_of(p, how)
    if late == "branch":
        monkeypatch.setattr(points, "examine_in_time", lambda resolver, leader: (points.OutOfTime, [], {}))
    else:
        monkeypatch.setattr(points, "search", lambda conjuncts, *_: [None] * len(conjuncts))
    assert bool(points.presume(p.image, JumpsFile.load(path), bits=16).file.presumed) == kept


def test_read_says_what_was_searched_before_another_way_was_known(program):
    p = program(function("f", "cmp ecx, 5\n je 1f\n mov eax, 1\n ret\n1: mov eax, 2\n ret"))
    for how, says in ({}, False), ({"facts": "of others"}, True):
        assert ("more ways to them were found since then" in read_of(p, presumed_of(p, how))) == says


AFTER = "cmp ecx, 5\n je 1f\n lea rax, [rip + there]\n test edx, edx\n je site\n nop\n jmp site\n1: mov rax, rdx\n test edx, edx\n je site\n nop\nsite: jmp rax\nthere: mov eax, 1\n ret"  # a jump that a presumption settles


def test_what_follows_from_a_presumption_goes_with_it(program):
    """It is no proof, and is found again, or not, once the presumptions are others."""
    p = program(function("f", AFTER))
    path, site, out = presumed_of(p, {}), p.symbols["site"], p.directory / "out.json"
    file = resolve.resolve(p.image, start=JumpsFile.load(path)).file
    assert file.settled == {site: [p.symbols["there"]]} and file.of(p.symbols["f"]).end(site) == ([p.symbols["there"]], "settled")
    assert file.of(p.symbols["f"]).rests_on(site) == "presumed"
    file.save(out)
    assert "only where they do" not in read_of(p, out)  # that branch is listed
    found = points.presume(p.image, file, bits=16).file
    assert not found.presumed and not found.settled and found.jumps()[site].status == "partial"


def test_a_presumption_says_with_what_it_was_searched(program):
    p = program(function("f", f"mov rax, rcx\n {HASHED}\n mov r11, {NEVER}\n cmp rax, r11\n {BRANCH}"))
    p.resolve("f")
    file = points.presume(p.image, JumpsFile.load(p.jumps), bits=16).file
    (leader, how), = file.presumed.items()
    assert how["facts"] and file.searched_as_now(leader)
    file.facts[leader] = [[["rcx", 1]], None, [], [], []]
    assert not file.searched_as_now(leader)


def test_what_is_presumed_is_not_proven_for_the_resolver(program):
    """resolve --from counted a branch that points presumes to go one way as one that always does, and what follows from that as proven."""
    p = program(function("f", AFTER))
    path = presumed_of(p, {})
    went = resolve.resolve(p.image, start=JumpsFile.load(path))
    before = analysis.resolver_of(p.image, JumpsFile.load(path))
    assert not went.resolver.one_way() and went.resolver.sites("jmp") == before.sites("jmp") and went.resolver.sides == before.sides
    assert went.file.one_way() and went.file.presumed
