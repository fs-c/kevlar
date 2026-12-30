"""What took long, kept from one run to the next, and for all copies of deobf: in $DEOBF_CACHE, else ~/.cache/deobf.

Usage: python -m deobf cache
       python -m deobf cache clear [STAGE]

Says where that is, and how much there is of each stage: what is known of callees (callees), where the paths of a function
go (paths), what searches for the inputs of conditions found (searches), what the solver answered to read (questions), large
pieces of the protector (large), the IR that the steps of read start from (lifted), and what it makes of that (read). `clear` removes
one or all of them. When all takes more than 2 GB, lifts go first, and then what was not used for the longest time.
`deobf --no-cache COMMAND` neither uses nor keeps anything.

An entry is found by a hash of all that it depends on: the version of its stage, the program (Image.identity) and the
options. The version of a stage is a hash of the module that makes it and of all that this imports, without comments and
docstrings: nobody has to say what matters for a result, and what is done to other parts of deobf leaves it as it is.
An entry that was given up says after how much work, and is only used where there is no more time than that.

All is in one database of SQLite. There are many small entries, some large ones, and several processes at a time that add to
them. Files would do that, too, but not to find the oldest, count, or remove some without looking at each.
"""

import ast
import functools
import hashlib
import importlib.metadata
import importlib.util
import multiprocessing
import os
import pickle
import sqlite3
import sys
import time
import zlib
from collections import namedtuple
from pathlib import Path

from . import cli, stopping
from .cli import ROOT

FILE = "cache-1.sqlite"  # 1: the version of the database
LIMIT = 2 * 2**30  # bytes, after which the oldest go
WORTH = 1  # seconds that something has to take to be kept, where making it anew is little work otherwise
WORTH_SMALL = 0.02  # the same for a stage whose entries are small, as most functions are read in less than WORTH
RECENT = 24 * 3600  # seconds: an entry says that it was used if that was not said for so long

# module: where what makes an entry begins, without "deobf.", None where the key says all. does: what is said of one that is not there yet.
# small: whether an entry is, by which it is kept for less work.
Stage = namedtuple("Stage", "module does small", defaults=(None, "made", False))
STAGES = {
    "callees": Stage("resolving.remembered", "proved"),
    "paths": Stage("resolving.remembered", "solved"),
    "searches": Stage(does="done"),
    "questions": Stage(does="answered"),
    "large": Stage("reading.large"),
    "lifted": Stage("reading.reader", small=True),
    "read": Stage("reading.passes", small=True),
    "checks": Stage("checking.check_read", "done"),
    # Jumps files (analysis.made).
    "resolve": Stage("resolving.resolve"),
    "points": Stage("resolving.points"),
    "feedback": Stage("reading.feedback"),
    "likely": Stage("steps.likely"),
    "code": Stage(),  # what code() gives
}
PACKAGES = ("capstone", "pefile", "triton-library", "unicorn")

OPEN = {}  # the database of this process: its id, the directory, the connection
INHERITED = []  # those of the process that this one is a fork of: closing one would release the locks of the other
USED = {"on": True, "failed": False, "counts": None}


def directory():
    return Path(os.environ.get("DEOBF_CACHE") or Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "deobf")


def use(on):
    """Whether this process, and those that it starts as forks, use the cache."""
    USED["on"] = on


def database():
    """The connection of this process, or None where the cache is not used or cannot be."""
    where = directory()
    if not USED["on"] or USED["failed"]:
        return None
    if OPEN.get("process") != os.getpid() or OPEN["directory"] != where:
        if OPEN and OPEN["process"] != os.getpid():
            INHERITED.append(OPEN["connection"])
        try:
            where.mkdir(mode=0o700, parents=True, exist_ok=True)  # what is in it tells of the programs
            OPEN.update(process=os.getpid(), directory=where, connection=connect(where / FILE))
        except (OSError, sqlite3.Error) as error:
            fails(error)
            return None
    return OPEN["connection"]


def connect(path):
    connection = sqlite3.connect(path, timeout=60, isolation_level=None, check_same_thread=False)
    connection.execute("PRAGMA busy_timeout = 60000")
    connection.execute("PRAGMA synchronous = NORMAL")
    if not connection.execute("SELECT 1 FROM sqlite_master").fetchone():
        connection.execute("PRAGMA auto_vacuum = INCREMENTAL")
        connection.execute("PRAGMA journal_mode = WAL")  # who reads does not wait for who writes
        connection.execute("CREATE TABLE IF NOT EXISTS entries (stage TEXT, key TEXT, value BLOB, budget REAL, seconds REAL, used REAL, PRIMARY KEY (stage, key))")
    return connection


def fails(error):
    """The work goes on without the cache, but says so: it takes longer."""
    if not USED["failed"]:
        damaged = type(error) is sqlite3.DatabaseError  # the others are of classes of their own
        print(f"the cache in {directory()} {'is damaged' if damaged else 'cannot be used'}, so nothing is kept: {error}" + (" (`cache clear` starts a new one)" if damaged else ""), file=sys.stderr)
    USED["failed"] = error


# Keys.


@functools.cache
def version(name):
    """The hash of the code of a stage, of what lies beside it, and of the packages."""
    if STAGES[name].module is None:
        return ""
    files = [(path.name, hashlib.sha256(path.read_bytes()).hexdigest()) for path in sorted([*(ROOT / "deobf").rglob("*.h"), *(ROOT / "native").iterdir()]) if path.is_file()]
    packages = [importlib.metadata.version(package) for package in PACKAGES]
    return hashlib.sha256(repr((sorted(modules(STAGES[name].module).items()), files, packages)).encode()).hexdigest()[:16]


def modules(first):
    """{module: the hash of its code} of a module and all that Python loads for it."""
    out, todo = {}, [f"deobf.{first}"]
    while todo:
        if (module := todo.pop()) not in out:
            out[module], imports = code(module)
            todo += needs(module, imports)
    return out


def path_of(module):
    """Where a module is, or the __init__.py of a package. There may be none."""
    at = ROOT / module.replace(".", "/")
    return package if (package := at / "__init__.py").exists() else at.with_suffix(".py")


def needs(module, imports):
    """The modules that one needs with such imports, as code() gives them. For `from .x import y`, y is a module of the package x if there is one of
    that name, or else something that x has. Python loads the package of a module before it."""
    around = module.rpartition(".")[0]
    package, out = module if path_of(module).name == "__init__.py" else around, {around} - {""}
    for level, of, names in imports:
        base = importlib.util.resolve_name("." * level + of, package)
        out |= {base, *(one for name in names if path_of(one := f"{base}.{name}").exists())}
    return out


def code(module):
    """The hash of a module without comments and docstrings, and [(dots, module, names)] of what it imports from others of deobf, also in a function.
    Taking it is slow, so that it is kept, too: not which modules these are, as that is for the other files to say."""
    text = path_of(module).read_bytes()
    name = f"{sys.version_info[:2]} {hashlib.sha256(text).hexdigest()} with names"  # another Python may write the tree in another way
    if (found := load("code", name)) is None:
        tree = ast.parse(text)
        imports = {(node.level, node.module or "", tuple(alias.name for alias in node.names)) for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.level}
        found = hashlib.sha256(ast.dump(without_docstrings(tree)).encode()).hexdigest(), sorted(imports)
        save("code", name, found)
    return found


def without_docstrings(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef) and ast.get_docstring(node, clean=False) is not None:
            node.body = node.body[1:]
    return tree


def key(name, *given):
    """The key of an entry, from all that it depends on but for the code: a program, or what repr() says all of."""
    out = hashlib.sha256(f"{name} {version(name) if database() is not None else ''}".encode())  # the version takes a while
    for part in given:
        part = repr(getattr(part, "identity", part)).encode()
        out.update(len(part).to_bytes(8, "little") + part)
    return out.hexdigest()


# Entries.


def load(name, at, budget=None):
    """What is kept under a key, or None. budget: how much work there is time for, if that is limited: what was given up
    after less than that is tried again."""
    try:
        if (connection := database()) is None:
            return None
        row = connection.execute("SELECT value, budget, used FROM entries WHERE stage = ? AND key = ?", (name, at)).fetchone()
        if row is None or row[1] is not None and (budget is None or budget > row[1]):
            return None
        if time.time() - row[2] > RECENT:
            connection.execute("UPDATE entries SET used = ? WHERE stage = ? AND key = ?", (time.time(), name, at))
    except sqlite3.Error as error:
        fails(error)
        return None
    try:
        return pickle.loads(zlib.decompress(row[0]))
    except Exception:  # noqa: BLE001 -- one that is broken, or has a class that is gone, is made again
        return None


def save(name, at, value, seconds=0, budget=None):
    """Keeps something that took so many seconds, or so many more than what was there. budget: where it was given up, after how much work. That does not
    replace one that was not, or for which there was more time."""
    try:
        if (connection := database()) is None:
            return
        connection.execute(
            "INSERT INTO entries VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (stage, key) DO UPDATE SET value = excluded.value, budget = excluded.budget, "
            "seconds = entries.seconds + excluded.seconds, used = excluded.used WHERE excluded.budget IS NULL OR excluded.budget >= entries.budget",
            (name, at, zlib.compress(pickle.dumps(value), 1), budget, seconds, time.time()))
        trim(connection)
    except sqlite3.Error as error:
        fails(error)


def result(name, given, make, fits=lambda found: True, sure=lambda: True, before=0):
    """What make() returns, or did before for the same, if that fits. sure: whether what was made is to be kept. before: seconds of
    work that make() goes on from, and that would have to be done again without it."""
    at = key(name, *given)
    if (found := load(name, at)) is not None and fits(found):
        note(name, kept=1)
        return found
    began, worked_before = time.time(), worked()
    found = make()
    note(name, made=1, seconds=time.time() - began)
    if before + worked() - worked_before >= (min(WORTH, WORTH_SMALL) if STAGES[name].small else WORTH) and sure() and not stopping.asked():  # which can have cut it short
        save(name, at, found, time.time() - began)
    return found


def worked():
    """The seconds of processor time that this process took, with the processes that it waited for."""
    times = os.times()
    return time.process_time() + times.children_user + times.children_system


def size(connection):
    return connection.execute("PRAGMA page_count").fetchone()[0] * connection.execute("PRAGMA page_size").fetchone()[0]


def trim(connection):
    """Removes what was not used for the longest time, down to three quarters of LIMIT, where there is more than that. The lifts go
    first: each is as large as a hundred proofs, and made again in seconds, which a proof is not."""
    if (total := size(connection)) <= LIMIT:
        return
    connection.execute("BEGIN IMMEDIATE")
    over, gone = total - LIMIT * 3 // 4, []
    for row, length in connection.execute("SELECT rowid, length(value) FROM entries ORDER BY stage != 'lifted', used"):
        if over <= 0:
            break
        gone.append((row,))
        over -= length
    connection.executemany("DELETE FROM entries WHERE rowid = ?", gone)
    connection.execute("COMMIT")
    shrink(connection)


def shrink(connection):
    """Gives the space of what was removed back."""
    connection.execute("PRAGMA incremental_vacuum").fetchall()
    connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()


# What a command used, for its last line.


def begin():
    """Counts from now on, with the processes that this one starts as forks."""
    USED["counts"] = multiprocessing.get_context("fork").Array("d", 4 * len(STAGES))


def note(name, kept=0, made=0, seconds=0, unsolved=0):
    """That so many entries were there, and so many had to be made, which took so long. unsolved: of how many of both the solver gave up something."""
    if (counts := USED["counts"]) is not None and database() is not None:
        first = 4 * list(STAGES).index(name)
        with counts.get_lock():
            for number, more in enumerate((kept, made, seconds, unsolved)):
                counts[first + number] += more


def summary():
    """What was used since begin(), as `callees: 212 kept, 9 proved in 41 s, the solver gave up 3; read: kept`, or ""."""
    out = []
    for number, (name, stage) in enumerate(STAGES.items() if USED["counts"] is not None else ()):
        kept, made, seconds, unsolved = USED["counts"][4 * number : 4 * number + 4]
        gave_up = [f"the solver gave up {unsolved:.0f}"] * bool(unsolved)
        if made + kept == 1:
            out.append(f"{name}: " + ", ".join(["kept" if kept else f"{stage.does} in {seconds:.0f} s"] + gave_up))
        elif made + kept:
            out.append(f"{name}: " + ", ".join([f"{kept:.0f} kept"] * bool(kept) + [f"{made:.0f} {stage.does} in {seconds:.0f} s"] * bool(made) + gave_up))
    return "; ".join(out)


# The command.


def main(argv=None):
    parser = cli.parser("cache", __doc__)
    parser.add_argument("action", nargs="?", choices=["clear"], help="remove what is there")
    parser.add_argument("stage", nargs="?", choices=list(STAGES), help="remove only what is there of this")
    args = parser.parse_args(argv)
    try:
        if (connection := database()) is not None:
            return clear(connection, args.stage) if args.action else show(connection)
    except sqlite3.Error as error:
        fails(error)
    if args.action and not args.stage and type(USED["failed"]) is sqlite3.DatabaseError:
        if OPEN:
            OPEN["connection"].close()
            OPEN.clear()
        for path in directory().glob(f"{FILE}*"):
            path.unlink()
        print(f"{directory() / FILE} is removed", file=sys.stderr)
        return cli.DONE
    return cli.BAD_INPUT


def clear(connection, stage):
    """Not by removing the file, which others may be using."""
    connection.execute("DELETE FROM entries WHERE stage = ?1 OR ?1 IS NULL", (stage,))
    shrink(connection)
    if stage is None and (said := connection.execute("PRAGMA quick_check").fetchone()[0]) != "ok":
        raise sqlite3.DatabaseError(said)
    return cli.DONE


def show(connection):
    print(f"{directory() / FILE}: {size(connection) / 1e6:.1f} MB, at most {LIMIT / 1e6:.0f}")
    for name, entries, given_up, length, seconds in connection.execute(
            "SELECT stage, count(*), count(budget), sum(length(value)), sum(seconds) FROM entries WHERE stage != 'code' GROUP BY stage ORDER BY 4 DESC"):
        print(f"  {name:9} {entries:7} entries, {length / 1e6:7.1f} MB, took {seconds / 60:.1f} minutes" + (f", {given_up} given up" if given_up else ""))
    return cli.DONE
