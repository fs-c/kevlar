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


def result(kind, key, make):
    """What make() returns, or did before."""
    if (found := load(kind, key)) is None:
        began = time.process_time()
        found = make()
        save(kind, key, found, began)
    return found
