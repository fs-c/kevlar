"""Work in several processes, which are forks of this one. Where one of them is killed, as Linux does when memory
runs out, the work ends and says so: multiprocessing.Pool waits for its result for ever. They end with this one.
"""

import multiprocessing
import sys
from concurrent.futures import Future, ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool

from . import stopping
from .stopping import OutOfTime

KILLED = "a process was killed, most likely because memory ran out"
WORK = {}  # in a process of each(): the function, and what all calls of it share


class Killed:
    """The result of what was not done, as a process was killed."""


def pool(jobs, **work):
    return ProcessPoolExecutor(jobs, multiprocessing.get_context("fork"), begin, (work,))


def begin(work):
    stopping.with_parent()
    WORK.update(work)


def submit(processes, function, item):
    """A future of a pool, for result(), also where one of its processes was killed already."""
    try:
        return processes.submit(function, item)
    except BrokenProcessPool as error:
        future = Future()
        future.set_exception(error)
        return future


def result(future):
    """What the function returned, or Killed."""
    try:
        return future.result()
    except BrokenProcessPool:
        return Killed


def tell(lost, total, what):
    print(f"{KILLED}: {lost} of {total} {what} were not looked at. Fewer --jobs need less memory.", file=sys.stderr, flush=True)


def missing(results, what):
    """Why some of the results of each() are missing, as a sentence, or None. what: the items are."""
    late = sum(one is Killed or one is OutOfTime for one in results)
    why = stopping.why() if stopping.asked() else KILLED if late else None
    return why and why + (f": {late} of {len(results)} {what} were not looked at" if late else "")


def unless_stopped(function, shared, item):
    """function(*shared, item), or OutOfTime if the user wants the end before that is done."""
    try:
        stopping.heed()
        return function(*shared, item)
    except OutOfTime:
        if not stopping.asked():
            raise
        return OutOfTime


def here(item):
    return unless_stopped(WORK["function"], WORK["shared"], item)


def each(function, items, jobs, what, *shared):
    """function(*shared, item) for each item, in their order, as it comes; or Killed; or OutOfTime for what was not done when the user
    asked for the end. With one job, in this process. what: the items are, for the message. shared: the forks have it, nothing is sent."""
    items, told = list(items), False
    if jobs <= 1 or not items:
        for item in items:
            yield unless_stopped(function, shared, item)
        return
    with pool(min(jobs, len(items)), function=function, shared=shared) as processes:
        futures = [submit(processes, here, item) for item in items]
        try:
            for future in futures:
                found = result(future)
                if found is Killed and not told:  # what was not done by then never is
                    told = True
                    tell(sum(result(other) is Killed for other in futures), len(items), what)
                yield found
        finally:
            for future in futures:
                future.cancel()
