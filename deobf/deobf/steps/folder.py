"""The directory that go writes to: what there is of each function of a program, in summary.json.

"made" has the program, and the options of the last command that wrote it. "functions" has for each, by its RVA:

    state     "complete": nothing is open, and the runs of the text did what the code does, though these need not have come to
              all of its blocks: see "checks"; "incomplete"; "differs": they did not; "failed": there is no
              code, or the process was killed; "running": deobf is at it, or was when it was killed
    why       what is missing, as sentences
    asked     the place as it was given
    blocks    how many the function has, as far as is known
    open      {jump: why it is not known where it goes}
    rests_on  {basis: how many jumps and branches are only known by that, see jumps.py}
    checks    "text": how many "runs" there were, how many were "compared" and "differ", and how many "blocks" of the text there are and "ran", and why it could not be
              checked ("unchecked"), or null. "runs": {run of KEVLAR: how many jumps were "compared" and "differ"}
    text, jumps    the files, by their names. text: null where there is none of what is known now, though there can be an older one
    next      what can be done for more, as sentences
    ended_at, seconds    in nanoseconds since 1970, and how long it took

.0x1234.lock has the id of the process that works on a function, or that did last.
"""

import contextlib
import fcntl
import itertools
import json
import os
from pathlib import Path

from ..base import cli
from ..program.jumps import sha256, write

OUT, SUMMARY, RECORD = Path("deobf-out"), "summary.json", "record.conf"
RUNNING = "running"
MOST = 20_000_000  # instructions of a thread that KEVLAR is to record for a function

RESTS_ON = {
    "lifted": "by what LLVM finds in the lift", "presumed": "as no value was found that goes elsewhere", "read": "by what the text shows",
    "tried": "by the values that were tried", "ran": "by where runs went", "varied": "by where runs from made-up values went, which the program may never have"}


class Unfit(ValueError):
    """That a directory has something else in it."""


def summary_of(path):
    """What summary.json of a directory has, or None if there is none."""
    try:
        text = cli.regular(path / SUMMARY).read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    with contextlib.suppress(AttributeError, KeyError, TypeError, ValueError):
        found = json.loads(text)
        if all(isinstance(found["made"]["program"][key], str) for key in ("name", "sha256")) and all(int(rva, 16) >= 0 and is_whole(one) for rva, one in found["functions"].items()):
            return found
    raise Unfit(f"{path / SUMMARY} is not what deobf go writes, or not all of it. Delete it, or let --out name another directory: go goes on from the other files that are there")


def is_whole(record):
    """Whether what a summary.json has of a function has all that is made use of here, in status and in survey. Raises, too, where it has not."""
    kinds = {"state": str, "asked": str, "why": list, "next": list, "blocks": int, "open": dict, "rests_on": dict, "ended_at": int, "process": int}
    checks = record.get("checks") or {}
    counted = [(one, {"compared", "differ"}) for one in checks.get("runs", {}).values()] + [(one, {"compared", "differ", "blocks", "ran"}) for one in [checks.get("text")] if one]
    return ("state" in record and ("blocks" not in record or {"open", "rests_on"} <= record.keys()) and all(isinstance(record[key], kind) for key, kind in kinds.items() if key in record)
            and all(isinstance(one[key], int) for one, keys in counted for key in keys))


def program_of(image):
    return {"name": Path(image.path).name, "sha256": sha256(image.path)}


def place_of(image, path=None):
    """The directory for a program, which may not be there yet: the one that the user wants, path, else one of its own for each program of a name."""
    program = program_of(image)
    fits = lambda path: (there := summary_of(path)) is None or there["made"]["program"].get("sha256") == program["sha256"]
    if path is not None and not fits(path):
        raise Unfit(f"{path} is for another {summary_of(path)['made']['program'].get('name')} than {image.path}: take another directory")
    others = (OUT / f"{program['name']}-{number}" for number in itertools.count(2))
    return path or next(filter(fits, itertools.chain([OUT / program["name"]], others)))


class Folder:
    """The directory for a program."""

    def __init__(self, image, argv, path=None):
        self.made, self.path = {"program": program_of(image), "argv": list(argv)}, place_of(image, path)
        self.path.mkdir(parents=True, exist_ok=True)

    @contextlib.contextmanager
    def functions(self):
        """The "functions" of summary.json, to be changed: others can do that at the same time."""
        with open_directory(self.path) as directory:
            fcntl.flock(directory, fcntl.LOCK_EX)
            found = summary_of(self.path) or {"functions": {}}
            yield found["functions"]
            functions = dict(sorted(found["functions"].items(), key=lambda item: int(item[0], 16)))
            write(self.path / SUMMARY, json.dumps({"made": self.made, "functions": functions}, indent=1) + "\n")

    @contextlib.contextmanager
    def only_one_at(self, rva):
        """Lets nobody else work on a function: None, or which process does so already, as text. The lock ends with its process, however that ends."""
        with open(self.path / f".{rva:#x}.lock", "a+", encoding="ascii") as file:  # which stays: another one could have opened it
            try:
                fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                file.seek(0)
                yield f"process {number}" if (number := file.read()) else "another process"
                return
            file.truncate(0)
            file.write(str(os.getpid()))
            file.flush()
            yield None

    def ask_for(self, functions, name):
        """Writes what KEVLAR is to record for the jumps that are open. name: that of the program's file there."""
        wanted, path = {rva: found["open"] for rva, found in functions.items() if found.get("open")}, self.path / RECORD
        if not wanted:
            path.unlink(missing_ok=True)
            return
        lines = [f'record "{name}+{rva} {name}+0x10 limit={MOST} jumps"  # open: {" ".join(sites)}' for rva, sites in wanted.items()]
        write(path, f"""\
# What shows where the open jumps of {name} go, for a run in which its functions get there: kevlar --config FILE, and the other options of the run.
# Then `deobf go --run DIR`, with the directory of its output. --record does not see the thread that runs DriverEntry.
""" + "\n".join(lines) + "\n")


@contextlib.contextmanager
def open_directory(path):
    descriptor = os.open(path, os.O_RDONLY)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def state_of(record):
    """The state of a function, which is "killed" where what was at it is no more."""
    if record["state"] != RUNNING:
        return record["state"]
    try:
        os.kill(record["process"], 0)
    except (OSError, KeyError):
        return "killed"
    return RUNNING
