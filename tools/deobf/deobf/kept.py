"""Results that take long, kept in .build/ from one run to the next: under a hash of all that they depend on, so
that one is never used for something else. A new version of the code makes them anew.
"""

import hashlib
import os
import pickle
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


class Found:
    """What a resolver found of blocks and paths (Resolver.afters and ran), from one round of feedback to the next: each
    starts from the entry again, and would ask the solver the same of nearly all of them. The keys say all that it
    depends on but for the program, the callees given up, and what else is hashed here."""

    def __init__(self, resolver):
        self.resolver, self.began, self.given_up = resolver, time.process_time(), sorted(resolver.given_up)
        self.key = hashed("resolver", bytes(resolver.image.data), resolver.image.base, resolver.timeout, resolver.presume, sorted(resolver.entries), self.given_up)
        self.before = load("found", self.key) or ({}, {})
        self.put(self.before)

    def put(self, found):
        afters, ran = found
        self.resolver.afters.update(afters)
        for key, (result, hints) in ran.items():
            self.resolver.ran[key], self.resolver.hints[key] = result, hints

    def save(self):
        """Without what failed, or what the solver gave up: on a busy machine it does so sooner."""
        r = self.resolver
        if sorted(r.given_up) != self.given_up:
            return  # what was found of paths before and after that differs
        found = ({key: facts for key, facts in r.afters.items() if facts is not None},
                 {key: (result, r.hints[key]) for key, result in r.ran.items() if not {"gave up", "time"} & r.hints[key]})
        if any(new.keys() - old.keys() for new, old in zip(found, self.before)):
            others = load("found", self.key) or ({}, {})  # another process may have kept more
            save("found", self.key, tuple({**old, **new} for old, new in zip(others, found)), self.began)


def result(kind, key, make):
    """What make() returns, or did before."""
    if (found := load(kind, key)) is None:
        began = time.process_time()
        found = make()
        save(kind, key, found, began)
    return found
