"""That what the solver answered is kept, for the same question only (refuted.py)."""

import pytest

from deobf.base import solver, store
from deobf.reading import linear, refuted

LINES = """\
  %a = load i64, ptr %p, align 8
  %b = load i64, ptr %q, align 8
  %x = {}
  %c = icmp ult i64 %x, {}"""


@pytest.fixture
def ask(monkeypatch):
    """Asks whether a comparison of what an instruction computes with a number is always false: the answer, and whether the solver was asked."""
    monkeypatch.setattr(refuted, "QUICK", 0)
    real, asked = solver.ask, []
    monkeypatch.setattr(solver, "ask", lambda *args: asked.append(args) or real(*args))

    def answer(computes="and i64 %a, %b", number=5, rename=str):
        expressions = linear.Expressions(rename(LINES.format(computes, number)).splitlines(), lambda v: True)
        asked.clear()
        found = refuted.counterexample(expressions, rename("%c"), lambda question: question.ast.equal(question.ast.bv(0, 1), question.ast.bv(1, 1)), linear.STACK)
        return found, bool(asked)

    return answer


def test_a_question_is_asked_once(ask):
    found, asked = ask()
    assert asked and found["%a"] & found["%b"] < 5
    assert ask() == (found, False)
    assert ask(rename=lambda text: text.replace("%a", "%first").replace("%x", "%7")) == ({"%first": found["%a"], "%b": found["%b"]}, False)


@pytest.mark.parametrize("other", [{"number": 6}, {"computes": "or i64 %a, %b"}, {"computes": "and i64 %a, 77"}, {"computes": "and i64 %a, %a"}])
def test_another_question_is_asked(ask, other):
    ask()
    assert ask(**other)[1]


def test_that_there_is_no_such_value_is_kept(ask):
    assert ask("or i64 %a, 8") == (None, True) and ask("or i64 %a, 8") == (None, False)


def test_what_was_given_up_is_asked_again_with_more_time(ask, monkeypatch):
    given = "or i64 %a, 8"
    with monkeypatch.context() as patched:
        patched.setattr(solver, "ask", lambda ctx, query, ms: ({}, solver.SOLVER_STATE.TIMEOUT))
        assert ask(given)[0] == refuted.UNKNOWN
    assert ask(given) == (refuted.UNKNOWN, False)  # with the time that it had
    with monkeypatch.context() as patched:
        patched.setattr(refuted, "TIMEOUT", refuted.TIMEOUT + 1)
        assert ask(given) == (None, True)
    assert ask(given) == (None, False)


def test_an_answer_that_is_kept_is_read_as_a_new_one(monkeypatch):
    """One that was given up was another object then, and read ended with a mistake."""
    monkeypatch.setattr(refuted, "QUICK", 0)
    monkeypatch.setattr(solver, "ask", lambda ctx, query, ms: ({}, solver.SOLVER_STATE.TIMEOUT))
    lines = "  %a = load i64, ptr %p, align 8\n  %b = load i64, ptr %q, align 8\n  %d = sub i64 %a, %b\n  %e = xor i64 %a, %b\n  %f = xor i64 %a, %d\n  %g = and i64 %e, %f\n  %x = xor i64 %g, %d"
    first, again = (linear.comparison(linear.Expressions(lines.splitlines(), lambda v: True), "%x", 64) for _ in range(2))
    assert first == again == ("slt", "%a", "%b")


def test_nothing_is_kept_without_a_cache(ask):
    store.use(False)
    try:
        assert ask()[1] and ask()[1]
    finally:
        store.use(True)
