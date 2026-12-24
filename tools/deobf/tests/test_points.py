"""The search of points: it finds the values that a conjunct is satisfied by, wherever they are."""

import pytest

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
