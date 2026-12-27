"""Work in several processes, which are forks of this one, and end with it. Where one of them is killed, as Linux does when memory runs out, what
it was at is lost, which is said, and another one goes on with the rest: concurrent.futures gives up all, and then waits for the others for ever.
"""

import collections
import multiprocessing
import sys
import traceback
from multiprocessing.connection import wait

from . import stopping
from .stopping import OutOfTime

KILLED = "a process was killed, most likely because memory ran out"


class Killed:
    """The result of what was not done, as a process was killed."""


class There(Exception):
    """Where an exception comes from that a process raised: its traceback there."""

    def __str__(self):
        return f"\n{self.args[0]}"


Raised = collections.namedtuple("Raised", "error where")  # in place of a result


def result(found):
    """What the function returned, or Killed. Raises what it raised."""
    if isinstance(found, Raised):
        raise found.error from There(found.where)
    return found


class Pool:
    """Processes that do one item after the other. They begin when there is something for them to do."""

    def __init__(self, jobs, function, shared):
        """They have function and shared from the fork: only items and results are sent."""
        self.jobs, self.function, self.shared = jobs, function, shared
        self.waiting, self.busy, self.idle = collections.deque(), {}, {}  # of (key, item); {the connection to a process: (it, the key of what it does)}; {the same: it}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        """Waits for what is under way, but begins nothing more."""
        processes = [*(process for process, _ in self.busy.values()), *self.idle.values()]
        for connection in (*self.busy, *self.idle):
            connection.close()
        for process in processes:
            while process.is_alive():
                process.join(stopping.ASK_EVERY)

    def start(self, key, item):
        """Has function(*shared, item) done, now or once one of the processes is free."""
        self.waiting.append((key, item))
        self.go_on()

    def go_on(self):
        while self.waiting and (self.idle or len(self.busy) < self.jobs):
            connection, process = self.idle.popitem() if self.idle else self.another()
            try:
                connection.send(self.waiting[0][1])
            except OSError:  # it was killed while there was nothing to do
                connection.close()
                process.join()
                continue
            self.busy[connection] = process, self.waiting.popleft()[0]

    def another(self):
        fork = multiprocessing.get_context("fork")
        here, there = fork.Pipe()
        process = fork.Process(target=serve, args=(there, [here, *self.busy, *self.idle], self.function, self.shared))
        process.start()
        there.close()
        return here, process

    def done(self):
        """[(key, what result() takes)] of what was done since the last time, once there is something."""
        out, ready = [], []
        # Python looks at signals before and after it waits, but not at one that comes right before it does. So it never waits for long, or
        # the processes would go on until one of them is done.
        while self.busy and not ready:
            ready = wait(self.busy, stopping.ASK_EVERY)
        for connection in ready:
            process, key = self.busy.pop(connection)
            try:
                found = connection.recv()
            except (EOFError, OSError):
                found = Killed
                connection.close()
                process.join()
            else:
                self.idle[connection] = process
            out.append((key, found))
        self.go_on()
        return out


def pool(jobs, function, shared):
    return Pool(jobs, function, shared)


def serve(connection, others, function, shared):
    """In a process: does what it gets, until there is no more. others: connections that it only has from the fork, and that would stay open with it."""
    stopping.with_parent()
    for other in others:
        other.close()
    while True:
        try:
            item = connection.recv()
        except EOFError:
            return
        try:
            found = unless_stopped(function, shared, item)
        except BaseException as error:
            found = raised(error)
        try:
            connection.send(found)
        except OSError:  # nobody waits for it any more
            return
        except Exception as error:  # it cannot be sent
            connection.send(raised(error))


def raised(error):
    return Raised(error, traceback.format_exc())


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


def each(function, items, jobs, what, *shared):
    """function(*shared, item) for each item, in their order, as it comes; or Killed; or OutOfTime for what was not done when the user
    asked for the end. With one job, in this process. what: the items are, for the message. shared: the forks have it, nothing is sent."""
    items = list(items)
    if jobs <= 1 or not items:
        for item in items:
            yield unless_stopped(function, shared, item)
        return
    with pool(min(jobs, len(items)), function=function, shared=shared) as processes:
        for number, item in enumerate(items):
            processes.start(number, item)
        found, lost = {}, 0
        for number in range(len(items)):
            while number not in found:
                found.update(processes.done())
            one = result(found.pop(number))
            lost += one is Killed
            if lost and number == len(items) - 1:
                tell(lost, len(items), what)
            yield one
