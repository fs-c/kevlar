"""What took long, kept from one run to the next, and for all copies of deobf: in $DEOBF_CACHE, else ~/.cache/deobf.

Usage: python -m deobf cache
       python -m deobf cache clear [STAGE]

Says where that is, and how much there is of each stage: what is known of callees (callees), where the paths of a function
go (paths), what searches for the inputs of conditions found (searches), large pieces of the protector (large), and what read
makes of a function (read). `clear` removes one or all of them. When all takes more than 2 GB, what was not used for the
longest time goes first. `deobf --no-cache COMMAND` neither uses nor keeps anything.

An entry is found by a hash of all that it depends on: the version of its stage, the program (Image.identity) and the
options. The version of a stage is a hash of the modules that it runs, as STAGES lists them, without comments and docstrings:
most changes of the code leave it as it is. tests/test_store.py compares the lists with what the modules import.
An entry that was given up says after how much work, and is only used where there is no more time than that.

All is in one database of SQLite. There are many small entries, some large ones, and several processes at a time that add to
them. Files would do that, too, but not to find the oldest, count, or remove some without looking at each.
"""

import ast
import functools
import hashlib
import importlib.metadata
import json
import multiprocessing
import os
import pickle
import sqlite3
import sys
import time
import zlib
from collections import namedtuple
from pathlib import Path

from . import cli

HERE = Path(__file__).parent
FILE = "cache-1.sqlite"  # 1: the version of the database
LIMIT = 2 * 2**30  # bytes, after which the oldest go
WORTH = 1  # seconds that something has to take to be kept, where making it anew is little work otherwise
RECENT = 24 * 3600  # seconds: an entry says that it was used if that was not said for so long

# modules: those that decide what comes out. apart: those that they import, but not for that. files: data that they read.
# number: a version by hand, instead of or in addition to these. does: what is said of one that is not there yet.
Stage = namedtuple("Stage", "modules apart files number does", defaults=((), (), (), 0, "made"))
KEEPING = ("cli", "progress", "store", "workers")
PATHS = ("remembered", "resolver", "jumps", "semantics", "solver", "termination", "image", "predicates", "lift")  # lift: how loops are run
SOLVER = ("termination.c",)  # when it gives up
CALLEES = (*PATHS, "summaries", "abi", "points", "hashed")  # points and hashed: what is presumed in them
LARGE = (*CALLEES, "analysis", "large", "trace", "check_lift")
READ = (*LARGE, "read", "adders", "calls", "constants", "junk", "lifetimes", "linear", "locals", "loops", "merged", "mixed", "parts", "plugin", "prototypes", "proved", "refuted",
        "searched", "sets", "structs", "tables")
FEEDBACK = (*READ, "check_jumps", "conditions", "feedback", "recorded")
STAGES = {
    "callees": Stage(CALLEES, (*KEEPING, "analysis", "conditions", "linear", "locals", "plugin"), SOLVER, does="proved"),
    "paths": Stage(PATHS, (*KEEPING, "abi", "analysis", "conditions", "plugin", "points", "summaries"), SOLVER, does="solved"),  # what callees do is in the keys
    # These take long, and depend on nothing but the C and the numbers searched: points.SEARCH is their version.
    "searches": Stage(does="done"),
    "large": Stage(LARGE, (*KEEPING, "conditions", "linear", "locals", "plugin"), SOLVER),
    # What only main() and the heading need is apart: how the IR is printed, and where the files come from.
    "read": Stage(READ, (*KEEPING, "conditions", "feedback", "guesses", "resolve", "show"), (*SOLVER, "kernel.h", "../passes/Sinks.cpp")),
    # Jumps files (analysis.made).
    "resolve": Stage((*CALLEES, "analysis", "conditions", "resolve"), (*KEEPING, "linear", "locals", "plugin"), SOLVER),
    "points": Stage((*CALLEES, "analysis", "linear", "locals", "prototypes", "refuted", "structs"), (*KEEPING, "conditions", "plugin"), (*SOLVER, "kernel.h")),
    "feedback": Stage(FEEDBACK, (*KEEPING, "guesses", "resolve", "show"), (*SOLVER, "kernel.h", "../passes/Sinks.cpp")),
    "likely": Stage((*FEEDBACK, "likely"), (*KEEPING, "guesses", "resolve", "show"), (*SOLVER, "kernel.h", "../passes/Sinks.cpp")),
    "code": Stage(),  # the hashes of modules without comments
}
PACKAGES = ("capstone", "triton-library")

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
        print(f"the cache in {directory()} cannot be used, so nothing is kept: {error}", file=sys.stderr)
    USED["failed"] = True


# Keys.


@functools.cache
def version(name):
    """The hash of the code and the files of a stage."""
    stage = STAGES[name]
    packages = [importlib.metadata.version(package) for package in PACKAGES] if stage.modules else ()
    files = [hashlib.sha256((HERE / file).read_bytes()).hexdigest() for file in stage.files]
    return hashlib.sha256(repr((stage.number, packages, [code(module) for module in sorted(stage.modules)], files)).encode()).hexdigest()[:16]


def code(module):
    """The hash of a module without comments and docstrings. Taking it is slow, so that it is kept, too."""
    text = HERE.joinpath(*module.split(".")).with_suffix(".py").read_bytes()
    name = f"{sys.version_info[:2]} {hashlib.sha256(text).hexdigest()}"  # another Python may write the tree in another way
    if (found := load("code", name)) is None:
        found = hashlib.sha256(ast.dump(without_docstrings(ast.parse(text))).encode()).hexdigest()
        save("code", name, found)
    return found


def without_docstrings(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef) and ast.get_docstring(node, clean=False) is not None:
            node.body = node.body[1:]
    return tree


def key(name, *given):
    """The key of an entry, from all that it depends on but for the code: a program, or what repr() says all of."""
    out = hashlib.sha256(version(name).encode() if database() is not None else b"")  # which takes a while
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


def result(name, given, make, fits=lambda found: True, sure=lambda: True):
    """What make() returns, or did before for the same, if that fits. sure: whether what was made is to be kept."""
    at = key(name, *given)
    if (found := load(name, at)) is not None and fits(found):
        note(name, kept=1)
        return found
    began, worked_before = time.time(), worked()
    found = make()
    note(name, made=1, seconds=time.time() - began)
    if worked() - worked_before >= WORTH and sure():
        save(name, at, found, time.time() - began)
    return found


def worked():
    """The seconds of processor time that this process took, with the processes that it waited for."""
    times = os.times()
    return time.process_time() + times.children_user + times.children_system


def size(connection):
    return connection.execute("PRAGMA page_count").fetchone()[0] * connection.execute("PRAGMA page_size").fetchone()[0]


def trim(connection):
    """Removes what was not used for the longest time, down to three quarters of LIMIT, where there is more than that."""
    if (total := size(connection)) <= LIMIT:
        return
    connection.execute("BEGIN IMMEDIATE")
    over, gone = total - LIMIT * 3 // 4, []
    for row, length in connection.execute("SELECT rowid, length(value) FROM entries ORDER BY used"):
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
    USED["counts"] = multiprocessing.get_context("fork").Array("d", 3 * len(STAGES))


def note(name, kept=0, made=0, seconds=0):
    """That so many entries were there, and so many had to be made, which took so long."""
    if (counts := USED["counts"]) is not None and database() is not None:
        first = 3 * list(STAGES).index(name)
        with counts.get_lock():
            for number, more in enumerate((kept, made, seconds)):
                counts[first + number] += more


def summary():
    """What was used since begin(), as `callees: 212 kept, 9 proved in 41 s; read: kept`, or ""."""
    out = []
    for number, (name, stage) in enumerate(STAGES.items() if USED["counts"] is not None else ()):
        kept, made, seconds = USED["counts"][3 * number : 3 * number + 3]
        if made + kept == 1:
            out.append(f"{name}: " + ("kept" if kept else f"{stage.does} in {seconds:.0f} s"))
        elif made + kept:
            out.append(f"{name}: " + ", ".join([f"{kept:.0f} kept"] * bool(kept) + [f"{made:.0f} {stage.does} in {seconds:.0f} s"] * bool(made)))
    return "; ".join(out)


# Files of the user's.


class Files:
    """The files of jumps in a directory that take long to make. Each says under "made_from" which program it is of, and
    what made it of what: one of something else is made again."""

    def __init__(self, directory, image):
        directory.mkdir(parents=True, exist_ok=True)
        self.directory, self.image, self.old, self.again = directory, image, 0, 0

    def get(self, name, stage, options, make, of=None, once=False):
        """(a file, what is in it), or None if make(the path to write, options) fails. of: the file that it is made of. once: that it takes
        too long to make it here, so that one that is there is used if it is of the same program."""
        file, there = self.directory / name, None
        want = {"program": self.image.identity[:16], "code": version(stage), "with": " ".join(options), "of": of and hashlib.sha256(of.read_bytes()).hexdigest()[:16]}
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


# The command.


def main(argv=None):
    parser = cli.parser("cache", __doc__)
    parser.add_argument("action", nargs="?", choices=["clear"], help="remove what is there")
    parser.add_argument("stage", nargs="?", choices=list(STAGES), help="remove only what is there of this")
    args = parser.parse_args(argv)
    if (connection := database()) is None:
        if args.action:
            print(f"if it is broken, remove {directory() / FILE}* while no deobf runs", file=sys.stderr)
        return cli.BAD_INPUT
    if args.action:  # not by removing the file, which others may be using
        connection.execute("DELETE FROM entries WHERE stage = ?1 OR ?1 IS NULL", (args.stage,))
        shrink(connection)
        return cli.DONE
    print(f"{directory() / FILE}: {size(connection) / 1e6:.1f} MB, at most {LIMIT / 1e6:.0f}")
    for name, entries, given_up, length, seconds in connection.execute(
            "SELECT stage, count(*), count(budget), sum(length(value)), sum(seconds) FROM entries WHERE stage != 'code' GROUP BY stage ORDER BY 4 DESC"):
        print(f"  {name:9} {entries:7} entries, {length / 1e6:7.1f} MB, took {seconds / 60:.1f} minutes" + (f", {given_up} given up" if given_up else ""))
    return cli.DONE
