"""The search of points: it finds the values that a conjunct is satisfied by, wherever they are."""

import json
import random

import pytest

from support import function

from deobf import points, predicates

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
    assert points.search([c], 3, tmp_path) == [want]


def test_goes_through_several(tmp_path):
    cs = [conjunct([64], [x], 20) for x in (7, 1 << 50, -7)]
    assert points.search(cs, 2, tmp_path) == [[(7,)], [], [(-7 & MASK,)]]


def test_notices_a_loop_that_misses_inputs(tmp_path, monkeypatch):
    c = {
        "c": "static inline uint64_t F(const u128 *v) {\n  return (uint64_t)v[0] * 0x366FE42BDAD84CA7ull;\n}\n",
        "target": 5, "widths": [64], "result_width": 64, "domain": points.domains([64], 20),
        "samples": [([3], 3 * 0x366FE42BDAD84CA7 % 2**64)],
    }
    points.search([c], 2, tmp_path)
    monkeypatch.setattr(points, "SCAN", points.SCAN.replace("(int64_t)(first + i)", "(int64_t)(first + i | 1)"))
    with pytest.raises(points.BuildError, match="miss inputs"):
        points.search([c], 2, tmp_path)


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
    assert tuple([0] * both + [value]) in points.search([c], 3, tmp_path)[0]


HASHED = "mov r11, 0x366FE42BDAD84CA7\n imul rax, r11\n mov r11, rax\n shr r11, 29\n xor rax, r11\n mov r11, 0x6A09E667F3BCC909\n imul rax, r11"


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
    """What the driver asks for in 0x2984 (the major version of Windows, which is at 4 in its word) and 0x1a9e4."""
    p = program(".p2align 3\n" + function("f", f"{load}\n {HASHED}\n mov r11, {hashed(value)}\n cmp rax, r11\nsite:\n je 2f\n xor eax, eax\n ret\n2:\n mov eax, 1\n ret") + ".data\n.p2align 3\nword: .quad 0\n")
    p.resolve("f")
    out = tmp_path / "points.json"
    assert points.main(["--bits", "24", "-o", str(out), str(p.path), str(p.jumps)]) == 0
    assert bool(json.loads(out.read_text(encoding="utf-8"))["presumed_blocks"]) == presumed
