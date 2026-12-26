"""Results that take long, kept in .build/ from one run to the next: under a hash of all that they depend on, so
that one is never used for something else. A new version of the code makes them anew. Files does the same for files
of jumps in a directory of the user's.
"""

import hashlib
import json
import os
import pickle
import sys
import time

from .remembered import KEPT_IN, sources

WORTH = 5  # seconds of work that something has to take to be kept


def hashed(module, *given):
    """The hash of the code of a module, with all that it imports, and of what it is given: bytes, or what repr() says all of."""
    key = hashlib.sha256()
    for path in sources(module):
        key.update(path.read_bytes())
    for part in given:
        part = part if isinstance(part, bytes | bytearray) else repr(part).encode()
        key.update(len(part).to_bytes(8, "little") + part)
    return key.hexdigest()[:16]


def load(kind, key):
    """What is kept, or None."""
    try:
        return pickle.loads((KEPT_IN / f"{kind}-{key}.pickle").read_bytes())
    except (OSError, EOFError, pickle.UnpicklingError):
        return None


def save(kind, key, found, began):
    """Keeps what took long, if it did: since time.process_time() was began."""
    if time.process_time() - began >= WORTH:
        file = KEPT_IN / f"{kind}-{key}.pickle"
        file.parent.mkdir(exist_ok=True)
        part = file.with_suffix(f".{os.getpid()}")
        part.write_bytes(pickle.dumps(found))
        part.replace(file)  # at once, for others that look


class Files:
    """The files of jumps in a directory that take long to make. Each says under "made_from" which program it is of, and
    what made it of what: one of something else is made again."""

    def __init__(self, directory, image):
        directory.mkdir(parents=True, exist_ok=True)
        self.directory, self.image, self.old, self.again = directory, image, 0, 0

    def get(self, name, module, options, make, of=None, once=False):
        """(a file, what is in it), or None if make(the path to write, options) fails. of: the file that it is made of. once: that it takes
        too long to make it here, so that one that is there is used if it is of the same program."""
        file, there = self.directory / name, None
        want = {"program": self.image.identity[:16], "code": hashed(module), "with": " ".join(options), "of": of and hashlib.sha256(of.read_bytes()).hexdigest()[:16]}
        try:
            there = json.loads(file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
        if there is not None:
            if (known := there.get("made_from")) == want:
                return file, there
            if known is None or once and known["program"] == want["program"]:
                self.old += 1
                return file, there
            self.again += 1
        if once:
            return None
        part = file.with_suffix(f".{os.getpid()}")
        try:
            if not make(part, options):
                return None
            there = {**json.loads(part.read_text(encoding="utf-8")), "made_from": want}
            part.write_text(json.dumps(there, indent=1), encoding="utf-8")
            part.replace(file)  # at once: one that is not complete would be taken for one that is
        finally:
            part.unlink(missing_ok=True)
        return file, there

    def report(self):
        if self.old:
            print(f"{self.directory}: {self.old} files are of an earlier version of deobf, or do not say what they are of, and are used as they are: delete them to have them made again", file=sys.stderr)
        if self.again:
            print(f"{self.directory}: {self.again} files were of another program or version of deobf, and are made again", file=sys.stderr)


class Found:
    """What a resolver found of blocks and paths, from one round of feedback to the next: each starts from the entry
    again, and would ask the solver the same of nearly all of them. The keys say all that it depends on but for
    the program, the callees given up, and what else is hashed here. What the solver gave up is kept too: its
    limits are of processor time, so it would again."""

    def __init__(self, resolver):
        self.resolver, self.began, self.given_up = resolver, time.process_time(), sorted(resolver.given_up)
        self.key = hashed("resolver", resolver.image.identity, resolver.timeout, resolver.presume, sorted(resolver.entries), self.given_up)
        self.before = load("found", self.key) or tuple({} for _ in self.parts())
        for part, before in zip(self.parts(), self.before):
            part.update(before)

    def parts(self):
        r = self.resolver
        return r.afters, r.ran, r.hints, r.patient

    def save(self):
        """Without what failed otherwise. May be called more than once."""
        if sorted(self.resolver.given_up) != self.given_up:
            return  # what was found of paths before and after that differs
        found = tuple({key: value for key, value in part.items() if value is not None} for part in self.parts())
        if any(new.keys() - old.keys() for new, old in zip(found, self.before)):
            others = load("found", self.key) or self.before  # another process may have kept more
            save("found", self.key, tuple({**old, **new} for old, new in zip(others, found)), self.began)


def result(kind, key, make):
    """What make() returns, or did before."""
    if (found := load(kind, key)) is None:
        began = time.process_time()
        found = make()
        save(kind, key, found, began)
    return found
