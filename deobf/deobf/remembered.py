"""What is proved of callees and of the paths of a function, kept from one run to the next (store.py): most of the time
goes into that, and each round of feedback, points and each other function that calls the same would else prove it again.
"""

import collections
import contextlib
import math
import os
import time

from . import progress, store
from .summaries import Summaries

GIVEN_UP = "given up"  # after so many seconds of work
SAVE_EVERY = 60  # seconds, after which what was found of paths is saved


def said(presume):
    """What of Resolver.presume decides what is found: not with how many threads."""
    return sorted((name, value) for name, value in (presume or {}).items() if name != "threads")


def by(resolver, entries=()):
    """The Paths of a resolver, to be saved in the end, which goes on with a file or begins with some entries. It uses, with its limits,
    what is known of these and of callees."""
    resolver.summaries = Remembered(resolver.image, resolver.timeout, resolver.presume, resolver.given_up, resolver.callee_patience)
    resolver.remembered = Paths(resolver, {*resolver.entries, *entries})
    return resolver.remembered


class Remembered(Summaries):
    """An answer about a callee rests on those that it calls: it is only used where the same ones of them are given up. While a callee
    is looked at, what those that it calls get for an answer can depend on it, where they call it: such an answer only counts until then."""

    def __init__(self, image, timeout=500, presume=None, given_up=None, patience=None):
        super().__init__(image, timeout, presume, given_up)
        self.patience, self.of = patience, (image, timeout, said(presume))
        self.answers = {}  # {(question, callee): what was answered}
        self.looking = []  # the callees that are looked at now, the outermost first
        self.uses = collections.defaultdict(set)  # {callee: those that were asked for while it was looked at}
        self.until_then = set()  # (question, callee) of the answers that depend on what is looked at now
        self.counted = set()  # the callees that the last line of a command has

    def ask(self, question, rva, prove):
        if self.looking:
            self.uses[self.looking[-1]].add(rva)
        if rva in self.given_up:
            return prove()
        if (question, rva) in self.answers:
            return self.answers[question, rva]
        at = store.key("callees", *self.of, question, rva)
        found = store.load("callees", at)
        if found is not None and self.fits(rva, found):
            self.uses[rva] |= {*found["looked at"], *found[GIVEN_UP]}
            self.assumed.update(found["assumed"])
            self.answers[question, rva] = found["answer"]
            self.count(rva, kept=1)
            return found["answer"]
        if not self.looking and self.gives_up(rva):
            self.count(rva, kept=1)
            return prove()
        return self.look(question, rva, prove, at)

    def look(self, question, rva, prove, at):
        began = time.time()
        self.looking.append(rva)
        try:
            with progress.doing(f"looking at the callee {rva:#x}") if len(self.looking) == 1 else contextlib.nullcontext():
                answer = prove()
        finally:
            self.looking.pop()
            if not self.looking:
                for what, callee in self.until_then:
                    self.known.pop((what, callee), None)
                    if what == "reads":
                        self.read.pop(callee, None)
                self.until_then.clear()
        took = time.time() - began
        self.count(rva, made=1, seconds=took if not self.looking else 0)
        if rva in self.given_up:
            store.save("callees", self.given_up_at(rva), True, took, budget=self.patience)
            return answer
        below = self.below(rva)
        if below & set(self.looking):
            self.until_then.add((question, rva))
        else:
            self.answers[question, rva] = answer
            if not below & self.failed:
                store.save("callees", at, {"answer": answer, "assumed": sorted(below & self.assumed), GIVEN_UP: sorted(below & self.given_up), "looked at": sorted(below - self.given_up)}, took)
        return answer

    def below(self, rva):
        """A callee, and all that what is known of it rests on."""
        out, stack = set(), [rva]
        while stack:
            if (at := stack.pop()) not in out:
                out.add(at)
                stack += self.uses.get(at, ())
        return out

    def fits(self, rva, found):
        """Whether what is kept was found with the same callees given up as now, and does not rest on what is being looked at."""
        looked_at, given_up = set(found["looked at"]), set(found[GIVEN_UP])
        return not looked_at & self.given_up and not (looked_at | given_up) & set(self.looking) and all(self.gives_up(callee) for callee in sorted(given_up))

    def given_up_at(self, rva):
        return store.key("callees", *self.of, GIVEN_UP, rva)

    def gives_up(self, rva):
        """Whether a callee is given up, or was before with at least as much time."""
        if rva not in self.given_up and self.patience is not None and store.load("callees", self.given_up_at(rva), budget=self.patience):
            self.given_up.add(rva)
        return rva in self.given_up

    def count(self, rva, kept=0, made=0, seconds=0):
        new = not self.looking and rva not in self.counted
        self.counted |= {rva} if new else set()
        store.note("callees", kept * new, made * new, seconds)

    def preserves(self, rva):
        return self.ask("preserves", rva, lambda: super(Remembered, self).preserves(rva))

    def writes_only_own_frame(self, rva):
        return self.ask("own frame", rva, lambda: super(Remembered, self).writes_only_own_frame(rva))

    def preserved(self, rva):
        return self.ask("preserved", rva, lambda: super(Remembered, self).preserved(rva))

    def reads(self, rva):
        return self.ask("reads", rva, lambda: self.in_time(rva, lambda: super(Remembered, self).reads(rva), None))

    def on_stack(self, rva):
        return self.ask("on stack", rva, lambda: self.in_time(rva, lambda: super(Remembered, self).on_stack(rva), None))


class Paths:
    """What a resolver found of blocks and paths (Resolver.afters, ran and patient), from one round of feedback to the next: each
    starts from the entry again, and would ask the solver the same of nearly all of them. The keys there say all that it
    depends on but for the program and what is in the key here. That only tells functions apart by their entries. What the solver
    gave up is kept, too: with the same limit, which is of processor time, it would again."""

    def __init__(self, resolver, entries):
        self.resolver, self.process, self.saved = resolver, os.getpid(), time.time()
        self.fresh = []  # what was made since found_here() was called: (which of the three, key there)
        self.key = store.key("paths", resolver.image, resolver.timeout, said(resolver.presume), sorted(entries))
        self.known = store.load("paths", self.key) or {}  # {(which, key): (what it has, hints, what of havocked)}
        self.put(self.known)
        store.note("paths", kept=len(self.known))

    def put(self, found):
        r = self.resolver
        for (name, key), (value, hints, unknown) in found.items():
            getattr(r, name)[key] = value
            if name == "ran":
                r.hints[key] = hints
            if unknown:
                r.unknown[name, key] = unknown
                r.uncounted.add((name, key))

    def entry(self, name, key):
        r = self.resolver
        return getattr(r, name)[key], r.hints[key] if name == "ran" else None, r.unknown.get((name, key))

    def made(self, name, key):
        """That a resolver has something new. Saves what there is if the last time is long ago: a process may be killed."""
        self.fresh.append((name, key))
        if time.time() - self.saved > SAVE_EVERY:
            self.save()

    def begin_fork(self):
        """In a process that works for another one, which saves what found_here() gives it."""
        if self.process != os.getpid():
            self.process, self.fresh, self.saved = os.getpid(), [], math.inf

    def found_here(self):
        found, self.fresh = {at: self.entry(*at) for at in self.fresh}, []
        return found

    def found_there(self, found):
        self.put(found)
        if time.time() - self.saved > SAVE_EVERY:
            self.save()

    def save(self):
        """Without what failed. May be called more than once."""
        took = time.time() - self.saved
        found = {(name, key): self.entry(name, key) for name in ("afters", "ran", "patient") for key, value in getattr(self.resolver, name).items() if value is not None}
        new = len(found.keys() - self.known.keys())
        if new and took >= store.WORTH:
            self.known, self.saved = {**(store.load("paths", self.key) or {}), **found}, time.time()  # another process may have kept more
            store.save("paths", self.key, self.known, took)
            store.note("paths", made=new, seconds=took)
