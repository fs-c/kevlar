"""The order of the steps of go, with steps that are made up."""

import signal

import pytest

from deobf.base import cli, stopping
from deobf.steps import turns


class File(tuple):
    """What a made-up file knows: more is more."""

    def copy(self):
        return File(self)


def finds(*known, stopped=(), says="looked"):
    """A step that gives these files, one each time that it runs, and then the one that it had. stopped: the times that it did not come to its end."""
    times = iter(range(1, 100))

    def step(best, again):
        had.append(best.file)
        times_in_a_row.append(again)
        if (number := next(times)) <= len(known):
            best.take(File(known[number - 1]))
        return says, "the time ran out" if number in stopped else None

    had, times_in_a_row = step.had, step.again = [], []
    return step


def run(*steps, file=None):
    """(the file at the end, [the files written], [what was said], what failed)"""
    written, said = [], []
    best = turns.Best(tuple, written.append, file and File(file))
    failed = turns.take(best, {str(n): step for n, step in enumerate(steps)}, lambda *what: said.append(what))
    return best.file, written, said, failed


def test_each_goes_on_from_the_best_until_none_finds_more():
    first, second = finds((1, 0), (2, 0)), finds((1, 1))
    file, written, said, failed = run(first, second)
    assert file == (2, 0) and written == [(1, 0), (1, 1), (2, 0)] and not failed
    assert first.had == [None, (1, 1)] and second.had == [(1, 0), (2, 0)]  # the first one does not look at its own file again
    assert said == [("0", "looked", True, None), ("1", "looked", True, None), ("0", "looked", True, None), ("1", "looked", False, None)]


def test_nothing_new_ends_it():
    steps = finds(), finds(), lambda best, again: None
    file, written, said, _ = run(*steps, file=(3,))
    assert file == (3,) and not written and [len(step.had) for step in steps[:2]] == [1, 1]
    assert said == [("0", "looked", False, None), ("1", "looked", False, None)]  # one with nothing to do has nothing to say


def test_one_that_was_stopped_goes_on_from_its_own_file():
    """Its limit is there for the others to have their turn."""
    slow, other = finds((1,), (2,), (3,), stopped=(1, 2)), finds()
    assert run(slow, other)[0] == (3,) and slow.had == [None, (1,), (2,)] and other.had == [(1,), (2,), (3,)] and slow.again == [0, 0, 0]


def test_one_that_was_stopped_before_it_found_anything_gets_more_time():
    """The function had been given up with most of the budget left."""
    slow, other = finds((1,), (1,), (1,), (2,), stopped=(2, 3)), finds()
    assert run(slow, other, file=(1,))[0] == (1,) and slow.again == [0] and other.had == [(1,)]
    slow, other = finds((1,), (1,), (2,), stopped=(1, 2)), finds()
    assert run(slow, other, file=(1,))[0] == (2,) and slow.again == [0, 1, 2] and other.had == [(1,), (2,)]


def test_one_that_is_always_stopped_and_finds_nothing_does_not_go_on_for_ever():
    step = finds(stopped=range(1, 100))
    assert run(step, finds(), file=(1,))[0] == (1,) and step.again == [*range(turns.AGAIN + 1)]


def test_a_file_that_cannot_be_written_is_not_taken():
    """The next turn went on from it, found nothing more, and forgot that this had failed: the file on the disk was an older one."""
    written = []

    def keep(file):
        if file == (2,):
            raise OSError("the disk is full")
        written.append(file)

    first, second = finds((1,)), finds((2,))
    best = turns.Best(tuple, keep)
    failed = turns.take(best, {"first": first, "second": second}, lambda *_: None)
    assert best.file == (1,) and written == [(1,)] and best.known == (1,) and [*failed] == ["second"] and first.had == [None] and second.had == [(1,)]


def test_one_that_failed_after_it_found_something_goes_on_from_that():
    had = []

    def step(best, again):
        had.append(best.file)
        if len(had) == 1:
            best.take(File((1,)))
            raise KeyError("x")
        return "looked", None

    file, _, said, failed = run(step)
    assert file == (1,) and had == [None, (1,)] and not failed and [what for _, what, *_ in said] == ["failed: KeyError: 'x'", "looked"]


def test_a_file_in_which_less_is_known_is_not_taken():
    """As that of a step which was stopped before it had looked at all again."""
    file, written, said, _ = run(finds((5, 5), (6, 0)), finds((5, 4)))
    assert file == (5, 5) and written == [(5, 5)] and said[-1] == ("1", "looked", False, None)


def test_what_a_step_finds_on_the_way_is_kept():
    def step(best, again):
        for known in (1, 3, 2):
            best.take(File((known,)))
        return "looked", None

    file, written, *_ = run(step)
    assert file == (3,) and written == [(1,), (3,)]


def test_a_step_that_goes_on_with_its_file_does_not_change_the_best():
    class Changing(list):
        def copy(self):
            return Changing(self)

    def step(best, again):
        file = Changing([1])
        best.take(file)
        file[0] = 0
        return "looked", None

    best = turns.Best(list, lambda file: None)
    turns.take(best, {"0": step}, lambda *_: None)
    assert best.file == [1]


def test_a_step_that_fails_leaves_the_rest_to_the_others():
    broken = [KeyError("x"), None]  # it fails with the file that there is first, and not with the next one
    had = []

    def fails(best, again):
        had.append(best.file)
        if error := broken.pop(0):
            raise error
        return "looked", None

    file, _, said, failed = run(finds((1,)), fails, finds((2,)))
    assert file == (2,) and had == [(1,), (2,)] and not failed and ("1", "failed: KeyError: 'x'", False, None) in said
    broken = [KeyError("x")] * 9
    file, _, _, failed = run(finds((1,)), fails)
    assert file == (1,) and isinstance(failed["1"], KeyError) and len(broken) == 8
    with pytest.raises(cli.Unusable):
        run(lambda best, again: (_ for _ in ()).throw(cli.Unusable("opt is missing")), finds())


@pytest.mark.parametrize("raises", [False, True], ids=["with what it has", "with nothing"])
@pytest.mark.parametrize("by", ["budget", "signal"])
@pytest.mark.parametrize("at", [0, 1, 2])
def test_the_end_is_asked_for_in_each_step(at, by, raises):
    """And the next time it goes on from there, to the same."""
    def ended(number):
        def step(best, again):
            ran.append(number)
            stopping.heed()
            if number == at and first:
                if by == "signal":
                    stopping.ASKED[0] = signal.SIGINT
                else:
                    stopping.until, stopping.over = 0, "the budget is used up"
                if raises:
                    raise stopping.OutOfTime
            if best.file is None or best.file[0] < 6:
                best.take(File((best.file[0] + 1 if best.file else 1,)))
            return "looked", stopping.why() if stopping.asked() else None

        return step

    ran, first, steps = [], True, [ended(number) for number in range(3)]
    try:
        with stopping.within(3600):
            file, written, said, failed = run(*steps)
            assert ran == [*range(at + 1)] and (file or (0,)) == (at + (not raises),) and written == [(n + 1,) for n in range(at + (not raises))] and not failed
            assert said[-1] == (str(at), "" if raises else "looked", not raises, "Ctrl-C ended it" if by == "signal" else "the budget is used up")
    finally:
        stopping.ASKED[0] = 0
    first = False
    assert run(*steps, file=file)[0] == (6,)
