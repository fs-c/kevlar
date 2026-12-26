"""Work in several processes, which are forks of this one. Where one of them is killed, as Linux does when memory
runs out, the work ends and says so: multiprocessing.Pool waits for its result for ever.
"""

import multiprocessing
import sys
from concurrent.futures import Future, ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool


KILLED = "a process was killed, most likely because memory ran out"


class Killed:
    """The result of what was not done, as a process was killed."""


def pool(jobs):
    return ProcessPoolExecutor(jobs, multiprocessing.get_context("fork"))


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


def each(function, items, jobs, what):
    """function(item) for each item, in their order, as it comes, or Killed. what: the items are, for the message."""
    items, told = list(items), False
    if not items:
        return
    with pool(min(jobs, len(items))) as processes:
        futures = [submit(processes, function, item) for item in items]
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
