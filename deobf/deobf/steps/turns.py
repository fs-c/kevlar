"""The order of the steps of go: they take turns, each going on from the best file until then, until none finds more.

What the steps are, and what makes a file better, is given: nothing here looks into one.
"""

import itertools

from ..base import cli, stopping

AGAIN = 4  # times that a step gets more time, if it finds nothing in what it had


class Best:
    """The file that most is known in, of those that steps find."""

    def __init__(self, worth, keep, file=None):
        """worth(file): what is known in it, which is greater than that of a file in which less is. keep(file): writes it, so that a kill loses no more than what
        came after. file: one from before."""
        self.worth, self.keep, self.file = worth, keep, file
        self.known = None if file is None else worth(file)

    def take(self, file):
        """Takes a file if more is known in it. Steps go on with the one that they give, so this has a copy. Where it cannot be written, that raises,
        and it is not taken: what comes after would seem to rest on a file that is not there."""
        known = self.worth(file)
        if self.known is None or known > self.known:
            taken = file.copy()
            self.keep(taken)
            self.file, self.known = taken, known


def take(best, steps, tell):
    """Has steps take turns until none finds more, or the end is asked for. {name: the exception} of those that failed with the last file.

    steps: {name: function(best, again)}, in the order to begin with. Each goes on from best.file, None at first, gives what it finds to best.take(), also on
    the way there, and returns what it did as text, and why it ended before it was through, or None; or None if there was nothing for it to do.
    again: how often in a row it had ended like that without finding anything, for it to get more time. tell(name, said, more, stopped): called after each
    that did something, more: whether more is known since."""
    failed, again, through = {}, dict.fromkeys(steps, 0), {}  # through: {name: the file in which the step has nothing more to find}
    for name, step in itertools.cycle(steps.items()):
        if stopping.asked() or all(name in through and through[name] is best.file for name in steps):
            return failed
        if name in through and through[name] is best.file:
            continue
        before, did, stopped = best.file, None, None
        try:
            did = step(best, again[name])
            failed.pop(name, None)
        except stopping.OutOfTime:
            did = "", stopping.why()
        except cli.Unusable:  # what is missing is so for all
            raise
        except Exception as error:  # the others can still find more, and it can get on with that
            failed[name], did = error, (f"failed: {type(error).__name__}: {error}", None)
        more, stopped = best.file is not before, did and did[1]
        again[name] = 0 if more or not stopped else again[name] + 1
        if name in failed:
            through[name] = before
        elif not stopped or again[name] > AGAIN:
            through[name] = best.file
        if did:
            tell(name, did[0], more, stopped)
