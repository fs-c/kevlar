"""Writes functions of a program as C, for reading: takes the steps below by turns until they find nothing more, and checks what comes out.

Usage: python -m deobf go [--run DIR]... [--budget 10m] [--out DIR] [--names FILE]... [--jobs N] PROGRAM PLACE...

The steps are resolve, feedback --vary, points with likely, and feedback --read, by turns (turns.py), and then read, check-read, and check-jumps against the runs.
Each has a limit of processor time, so that one that is slow leaves time for the others, and all end with what they have when the budget is used up.
What there is of each function is in a directory (folder.py), from which the same command goes on.
"""

import collections
import functools
import os
import re
import sys
import time
import traceback
from pathlib import Path

import pefile

from ..base import cli, plugin, progress, stopping, store, workers
from ..checking import check_jumps, check_read
from ..program import recorded
from ..program.image import Image, lookups_in
from ..program.jumps import BASES, JumpsFile, write
from ..reading import feedback
from ..reading import read as reading
from ..reading.pieces import fetch
from ..resolving import analysis, points, resolve
from ..running import check_lift, vary
from . import folder, likely, status, survey, turns

BUDGET = 600  # seconds
SEARCHING = 0.8  # of the budget; the rest is for reading and for the checks
SHARE = 0.25  # of what is left of that, for each step, as processor time: after that, they get their results into order
LONGEST = 600  # seconds for each step where the budget has no end
SLOW = 2  # times that, by the clock on the wall, which ends all that they do
FETCHING = 0.3  # of the time that is left for a text, for the pieces that it needs
TRYING = 0.4  # of what is left then, for what it searches
LAST = 30  # seconds for a text of what there is, after the budget or a signal
SEARCHES = 15, 120, 960  # seconds for the searches of a round of feedback, by how often in a row it found nothing and had no time for some; then without a limit
RUNNING = 0.25  # of the time of the step that varies what a function reads, for the runs; the rest is for following where they went
KEPT = 200  # runs that the next turn of that step goes on from
PATIENCE = 20  # seconds for what a callee keeps: hardly any that took longer mattered

HELP = f"""\
Goes on until the steps find nothing more, the budget is used up, or Ctrl-C ends it. The same command goes on from there. The steps
are commands of their own, for a closer look: `deobf --help` lists them.

It {cli.GENERATES}, and other tools of LLVM.
The functions themselves only run in an emulator. What took long is kept in a cache, see `deobf cache`.

In the directory of --out:
  0x1234.c      a function as C. Its heading says what is missing, and what it takes for granted
  0x1234.json   what is known of its jumps, for the other commands
  pieces/       the same of code of the protector that functions call
  summary.json  how it ended, for each function, for scripts. `deobf status` prints it
  record.conf   what KEVLAR should record to show where the jumps go that are open"""

Run = collections.namedtuple("Run", "path name seen full")
Run.__doc__ = """What a run of KEVLAR has of the program. name: that of its file there; seen: as feedback.seen_in() gives it; full: the
recordings that have more than jumps."""
Work = collections.namedtuple("Work", "image names types gives runs folder budget jobs options")
Work.__doc__ = """What is the same for all functions. gives: what lookups_in() has of the files of names; folder: a Folder; options: those of the command that what it finds depends on."""


# What is known of a function.


def open_jumps(file, rva):
    """{site: why it is not known where it goes, or whether that is all} of the open jumps of a function."""
    ends, blocks = file.of(rva), file.blocks
    found = {blocks[leader].site: ends.end(leader) for leader in sorted(file.ways(rva)) if blocks[leader].kind == "jump" and (ends.is_open(leader) or ends.end(leader).status == "partial")}
    return {site: jump.status if jump else "it was not looked at" for site, jump in found.items()}


def rests_on(file, rva):
    """{basis: of how many jumps and branches of a function what is known rests on it}, but for what is proven."""
    ends = file.of(rva)
    counts = collections.Counter(map(ends.rests_on, file.ways(rva)))
    return {basis: counts[basis] for basis in BASES[1:] if counts[basis]}


def knows(file, rva):
    """How much is known of the function in a file, so that more is greater: how many blocks, and with as many, how many jumps are not open, then to how many places
    jumps go, how many conditions are decided, how little was not looked at, and what it rests on."""
    goes_to = sum(len(file.results[point].targets) for point in file.ends.values())  # of all: what is presumed leaves fewer that are reached
    decided = sum(map(file.searched_as_now, file.presumed))
    return len(file.blocks), -len(open_jumps(file, rva)), goes_to, decided, -len(file.lacks(rva)), -sum(BASES.index(basis) * n for basis, n in rests_on(file, rva).items())


# The work.


class Function:
    """What is done of a function, and what comes out of it."""

    def __init__(self, work, asked, rva):
        """asked: the place as the user gave it."""
        self.work, self.asked, self.rva, self.began = work, asked, rva, time.monotonic()
        self.path = work.folder.path / f"{rva:#x}.json"
        self.earlier = (folder.summary_of(work.folder.path) or {"functions": {}})["functions"].get(f"{rva:#x}")  # what the call before this one found
        self.failed, self.cut = {}, None  # failed: {step: the exception}; cut: why the steps ended before they found nothing more
        self.seen, self.kept, self.turns = ({}, {}), [], 0  # where runs from made-up values went, how those began that came to something new, and how often there were some
        self.pieces, self.all_pieces = (), False  # what the function calls of the protector, as files of jumps, and whether there was time for all
        self.written, self.of = None, None  # what read gave, and the file that it is of
        self.checked, self.compared = None, {}  # what the checks gave; compared: {run: that}
        self.best = turns.Best(lambda file: knows(file, rva), self.keep, self.before())

    def before(self):
        """The file that an earlier command left, if it can be used."""
        if not self.path.exists():
            return None
        try:
            file = JumpsFile.load(self.path, self.work.image)
            file.need(self.rva)
        except ValueError as error:
            self.say("", f"starts anew, as {error}")
            return None
        known = file.text()
        file.gives.update(self.work.gives)
        file.takes_runs([run.seen[0] for run in self.work.runs])
        if file.text() != known:  # which is no reason for the steps to write another one
            file.save(self.path)
        return file

    def keep(self, file):
        file.save(self.path)
        self.note(**self.record_of(file))

    def note(self, **more):
        """Says in summary.json that this is at the function, and what is known by now."""
        with self.work.folder.functions() as functions:
            functions[f"{self.rva:#x}"] = {**functions.get(f"{self.rva:#x}", {}), "asked": self.asked, **more, "state": folder.RUNNING, "process": os.getpid()}

    def go(self):
        self.note()
        if self.best.file:
            self.say("", f"{self.known()} in {self.path}: goes on from there")
        budget = self.work.budget
        with stopping.within(budget):
            with stopping.within(budget and budget * SEARCHING):
                # points before feedback, which reads: of a large function, that takes very long with all the conditions that decide nothing.
                steps = {"resolve": functools.partial(self.turn, "resolve", self.resolve), "vary": functools.partial(self.turn, "vary", self.vary), "points": functools.partial(self.turn, "points", self.points), "feedback": self.feedback}
                if self.best.file:  # resolve goes on for long where an earlier command left it, and finds little for that
                    steps = {"vary": steps.pop("vary"), **steps}
                self.failed |= turns.take(self.best, steps, self.did)
                self.cut = stopping.why() if stopping.asked() else None
            if self.best.file:
                for name, step in ("read", self.read), ("check-read", self.check_read), ("check-jumps", self.check_jumps):
                    self.last(name, step)
        if self.best.file and self.of is not self.best.file and "read" not in self.failed:
            with stopping.once_more(LAST):
                self.last("read", self.read)
        return self.ended()

    def say(self, step, text):
        print(f"{self.rva:#x}{step and f' {step}'}: {text}", flush=True)

    def did(self, step, text, more=False, stopped=None):
        """A line on what a step did. more: whether more is known since; stopped: why it ended before it was through."""
        parts = [text, self.known() if more else "", f"stopped, as {stopped}" if stopped else ""]
        left = f" ({clock(self.began + self.work.budget - time.monotonic())} left)" if self.work.budget else ""
        self.say(step, ("; ".join(filter(None, parts)) or "nothing new") + left)

    def known(self):
        return f"{self.best.known[0]} blocks, {-self.best.known[1]} jumps open"

    def doing(self, name, step, *arguments):
        with progress.doing(f"{name} of {self.rva:#x}"):
            return step(*arguments)

    def last(self, name, step):
        """Does one of the steps after the turns, of which none is needed for the next one."""
        try:
            stopping.heed()
            if said := self.doing(name, step):
                self.did(name, said)
        except stopping.OutOfTime:
            self.cut = self.cut or stopping.why()
        except cli.Unusable:
            raise
        except Exception as error:
            self.failed[name] = error
            self.did(name, f"failed: {type(error).__name__}: {error}")

    # The steps that take turns.

    def share(self, again):
        """(the seconds that a step has, what the functions that it calls get of that). again: how often in a row that was not enough."""
        left = stopping.left()
        seconds = (LONGEST if left is None else max(left * SHARE, 1)) * 2**again
        return seconds, {"stop_after": seconds * self.work.jobs, "callee_patience": PATIENCE, "jobs": self.work.jobs, "options": self.work.options}

    def turn(self, name, step, best, again):
        """Does one of these with its share of the time."""
        seconds, share = self.share(again)
        with stopping.within(seconds * SLOW, "the time ran out"):
            return self.doing(name, step, best, share)

    def resolve(self, best, share):
        image, file, runs = self.work.image, best.file, [run.seen for run in self.work.runs]
        if file is None:
            found = resolve.resolve(image, [self.rva], gives=self.work.gives, limit=1 if runs else None, **share)
            file = found.file
            if self.rva not in file.blocks:
                raise ValueError(file.failed.get(self.rva) or found.why)
            if not runs:
                best.take(file)
                return "", found.resolver.why_stopped()
        elif not any(file.not_looked_at()) and "resolve" not in file.stopped:
            return None
        if runs or self.kept:  # where they went is there at once, and what comes after a jump that takes the solver long would not be looked at in time
            went = feedback.go_on(image, file, self.rva, runs=runs, varied=[self.seen], rounds=0, save=best.take, **share)
            best.take(went.file)
            return "", went.stopped
        found = resolve.resolve(image, start=file, **share)
        best.take(found.file)
        return "", found.resolver.why_stopped()

    def vary(self, best, share):
        """Before points: what hides behind an open jump shows at once, and through as many as there are."""
        if best.file is None or not open_jumps(best.file, self.rva):
            return None
        self.turns += 1
        found = vary.vary(self.work.image, best.file, self.rva, share["stop_after"] * RUNNING, self.work.jobs, self.turns, self.kept)
        self.kept = [*self.kept, *found.kept][-KEPT:]
        for into, seen in zip(self.seen, found.seen):
            for site, went in seen.items():
                into.setdefault(site, type(went)()).update(went)
        went = feedback.go_on(self.work.image, best.file, self.rva, runs=[run.seen for run in self.work.runs], varied=[self.seen], rounds=0, save=best.take, **share)
        best.take(went.file)
        return f"{found.runs} runs from made-up values", went.stopped

    def feedback(self, best, again):
        """Not by turn(): only the end of all steps ends a round that began. The others had their turns before, and have them again after it."""
        if best.file is None or not self.work.runs and not self.leads_on(best.file):
            return None
        _, share = self.share(again)
        patience = SEARCHES[again] * self.work.jobs if again < len(SEARCHES) else None  # what they had no time for ends the round as stopped, so that it has another turn
        with progress.doing(f"feedback of {self.rva:#x}"):
            went = feedback.go_on(self.work.image, best.file, self.rva, read=True, names=self.work.names, runs=[run.seen for run in self.work.runs], varied=[self.seen], save=best.take,
                                  through=True, patience=patience, stop_each_after=share["stop_after"], **share)
        best.take(went.file)
        return "", went.stopped

    def leads_on(self, file):
        """Whether there is anything of which feedback can find where it goes: reading a large function for nothing takes minutes."""
        return open_jumps(file, self.rva) or feedback.not_followed(file) or any(feedback.open_returns(self.work.image, file, self.rva).values())

    def points(self, best, share):
        if best.file is None:
            return None
        found = points.presume(self.work.image, best.file, **share)
        tried = likely.check(self.work.image, found.file, jobs=self.work.jobs, options=self.work.options)
        best.take(tried.file)
        return f"{len(tried.file.presumed)} of {found.looked_at} conditions hold for no value that was tried", found.why or tried.why

    # The others.

    def read(self):
        work, file, path = self.work, self.best.file, self.path.with_suffix(".c")
        if not stopping.heeded:
            left = stopping.left()
            fetched = fetch(work.image, analysis.resolver_of(work.image, file), work.folder.path / "pieces", jobs=work.jobs, patience=left and left * FETCHING)
            self.pieces, self.all_pieces = fetched.files, fetched.all
            for note in fetched.notes:
                self.say("read", note)
        left = stopping.left()  # not all for its searches, or there would be no text
        written = reading.written(work.image, file, self.rva, names=work.names, types=work.types, pieces=self.pieces, jobs=work.jobs, patience=left and left * work.jobs * TRYING, callee_patience=PATIENCE)
        write(path, written.text)
        self.written, self.of = written, file
        return f"wrote {path}, {written.text.count(chr(10))} lines"

    def check_read(self):
        work = self.work
        if self.of is not self.best.file:
            return None
        replays = [check_read.Replay(work.image, self.rva, states) for run in work.runs for states in recorded.states(run.full, work.image.base) if states]

        def check():
            self.checked = check_read.check(work.image, self.best.file, self.rva, names=work.names, pieces=self.pieces, replays=replays, read=self.written.read)
            return self.checked

        # The same text of the same code was checked before, unless a run shows how else the function can start.
        given = work.image, plugin.version(), self.rva, self.best.file.text(), [JumpsFile.load(piece, work.image).text() for piece in self.pieces], sorted(work.names.items()), self.written.read.ir, self.written.text
        self.checked = check() if replays else store.result("checks", given, check, sure=lambda: not self.checked.stopped)
        return said_of_text(self.checked)

    def check_jumps(self):
        for run in self.work.runs:
            stopping.heed()
            self.compared[str(run.path)] = check_jumps.compare(self.best.file, *check_jumps.observe(run.path, self.best.file, self.work.image.path))
        return "; ".join(f"with {path}: {said_of_jumps(found)}" for path, found in self.compared.items())

    # How it ended.

    def left(self, file):
        """The jumps that are open, as open_jumps(), but for those that leave the function in the text, and with those that are only open there."""
        gone = self.written.read.reader.tails if self.written else ()
        found = {site: how for site, how in open_jumps(file, self.rva).items() if site not in gone}
        if self.of is file:
            returns = {block.site for block in file.blocks.values() if block.kind == "ret"}
            found |= {site: "a return into the function" if site in returns else "in a piece that it calls" for site in self.written.read.unresolved() if site not in found}
        return found

    def why(self):
        """What is missing, as sentences."""
        out = [f"{name} failed{', by a mistake in deobf' * is_mistake(error)}: {type(error).__name__}: {error}" for name, error in self.failed.items()]
        if self.best.file is None:
            return out or [self.cut]
        still_open, text = self.left(self.best.file), self.written if self.of is self.best.file else None
        out += (reasons := text.read.reasons() if text else [])
        if still_open and not reasons:
            out.append(f"{len(still_open)} jumps are open" + (", but nothing in the text leads there" if text else ""))
        if text and not self.all_pieces:
            out.append("there was no time to look at all that it calls: some pieces of the protector show as calls")
        if self.cut:
            out.append(self.cut)
        if not text:
            text = self.path.with_suffix(".c")
            out.append("there is no text of what is known now" + ", as reading it takes longer" * ("read" not in self.failed) + f": {text.name} is from an earlier call" * text.exists())
        elif not self.checked:
            out.append("the text was not checked")
        elif self.checked.unchecked:
            out.append(f"the text could not be checked: {self.checked.unchecked}")
        elif self.checked.why:
            out.append(self.checked.why)
        return [*dict.fromkeys(out)]  # the budget can end the steps and the checks, too

    def next(self, record):
        """What can be done for more, of what summary.json is to have of it."""
        out, file, state = [], self.best.file, record["state"]
        if state == "differs":
            out.append(f"`deobf check-read --verbose --keep DIR {self.work.image.path} {self.path} {self.rva:#x}` for the text, and `deobf check-jumps` for the jumps, say what differs")
        if self.cut or self.written and (self.written.read.reader.untried or not self.all_pieces):
            same = self.earlier and not stopping.asked() in stopping.SIGNALS and all(self.earlier.get(key) == record.get(key) for key in ("why", "blocks", "open", "rests_on"))
            out.append("the same command found no more this time than the last time: a longer --budget can" if same else
                       "the same command goes on from here" + (", and is quicker with more --jobs" if self.work.jobs == 1 else ""))
        if file and self.left(file):
            out.append(f"KEVLAR can show where the open jumps go: `kevlar --config {self.work.folder.path / folder.RECORD}` and what else the run needs, and then this command with --run and its output directory")
        if state == "incomplete" and not out:
            out.append("no step finds more: this is all that deobf can do")
        return out

    def record_of(self, file):
        """What summary.json has of what is known in a file."""
        return {"blocks": len(file.ways(self.rva)), "open": {hex(site): how for site, how in self.left(file).items()}, "rests_on": rests_on(file, self.rva), "jumps": self.path.name}

    def ended(self):
        """What summary.json has of it: see folder.py."""
        file, checked, why = self.best.file, self.checked, self.why()
        differs = checked and checked.ends["differ"] or any(found.differs for found in self.compared.values())
        record = {"state": "failed" if file is None else "differs" if differs else "incomplete" if why else "complete", "asked": self.asked, "why": why}
        if file:
            record |= self.record_of(file) | {"text": self.path.with_suffix(".c").name if self.of is file else None, "checks": {
                "text": checked and {"runs": checked.ends.total(), "compared": checked.compared, "differ": checked.ends["differ"], "blocks": checked.blocks, "ran": checked.blocks - len(checked.missed),
                                     "unchecked": checked.unchecked},
                "runs": {path: {"compared": found.compared, "differ": found.differs} for path, found in self.compared.items()}}}
        record |= {"next": self.next(record), "ended_at": time.time_ns(), "seconds": round(time.monotonic() - self.began, 1)}
        with self.work.folder.functions() as functions:
            functions[f"{self.rva:#x}"] = record
            self.work.folder.ask_for(functions, next((run.name for run in self.work.runs), Path(self.work.image.path).name))
        return record


def clock(seconds):
    return "{}:{:02}".format(*divmod(max(int(seconds), 0), 60))


def said_of_text(found):
    if found.unchecked:
        return f"it could not be checked: {found.unchecked}"
    others = "".join(f", {n} {how}" for how, n in found.ends.items() if how not in ("same", "differ"))
    return f"compared {found.compared} runs of it with the code: {found.ends['differ']} differ{f' in the {' and the '.join(found.where)}' if found.where else ''}{others}" + (f"; {found.blocks - len(found.missed)} of its {found.blocks} blocks ran" if found.blocks else "")


def said_of_jumps(found):
    return f"compared {found.compared} jumps: {found.differs} went elsewhere" + (f", {len(found.unresolved_seen)} are open" if found.unresolved_seen else "")


def is_mistake(error):
    """Whether deobf is to blame for what made a step fail, and not what it was given, or the machine."""
    return not isinstance(error, (OSError, ValueError))


def one(work, asked):
    """(what came out of a function, whether deobf has a mistake)"""
    with work.folder.only_one_at(asked[1]) as other:
        if other:
            return {"state": "left out", "why": [f"{other} works on it, and writes the same files"], "next": []}, False
        function = Function(work, *asked)
        record = function.go()
    mistakes = list(filter(is_mistake, function.failed.values()))
    for error in mistakes:
        print("".join(traceback.format_exception(error)), file=sys.stderr, end="", flush=True)
    return record, bool(mistakes)


def not_done(work, rva, killed):
    """What came out of a function whose process was killed, or that was not begun as the end was asked for."""
    if not killed:
        return {"state": "not begun", "why": [stopping.why()], "next": []}
    with work.folder.functions() as functions:  # what there was is still there
        record = functions[f"{rva:#x}"] = {**functions.get(f"{rva:#x}", {}), "state": "failed", "why": [workers.KILLED], "next": ["the same command goes on from here"]}
    return record


# The command.


def duration(text):
    """Seconds, from 90, 90s, 10m or 1h30m. None for 0, which is no limit."""
    if not text or not (match := re.fullmatch(r"(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s?)?", text)):
        raise ValueError
    hours, minutes, seconds = (int(n or 0) for n in match.groups())
    return hours * 3600 + minutes * 60 + seconds or None


def run_in(path, image):
    """The Run in a directory, or None if it has no recordings."""
    if not (path / "summary.json").exists() and not any(path.glob("record-*.bin")):
        raise ValueError(f"{path} is no output directory of KEVLAR")
    if not (found := recorded.find(path, image.path)):
        print(f"{path} has no recordings (--record), so it does not show where jumps went", file=sys.stderr)
        return None
    return Run(path, recorded.places_of(path, image.path)[0].name, feedback.seen_in(path, image.path), [recording for recording in found if not recording.only_jumps])


def start_of(image, text):
    """Where the function starts that a place is the start of, or only jumps to."""
    first = image.place(text)
    rva = image.leads_to(first)
    if not image.is_code(rva) or (insn := image.insn(rva)) is None:
        raise ValueError(f"there is no code at {text}" if rva == first else f"{text} jumps to {rva:#x}, where there is no code")
    if insn.mnemonic == "jmp" and (name := image.import_of(insn)):
        raise ValueError(f"{text} only jumps to {name}, which is not in {Path(image.path).name}")
    if rva != first:
        print(f"{text} only jumps to {rva:#x}, which is taken instead", flush=True)
    elif (start := image.function_around(rva)) not in (rva, None):
        if survey.looks(image, image.functions())[1](start) == survey.PLAIN:
            raise ValueError(f"{text} is in the middle of the function at {start:#x}: that is what to give")
        print(f"{text} is in the middle of the function at {start:#x}, but code of a protector can start anywhere: it is taken as it is", flush=True)
    return rva


def said(rva, record, where):
    """The lines at the end of a function."""
    lines = [f"\n{rva:#x} {record['state']}" if record["state"] in ("differs", "failed") else f"\n{rva:#x} is {record['state']}"]
    lines += [f"  {why}" for why in record["why"]]
    if "blocks" in record:
        lines.append(f"  code     {record['blocks']} blocks in use, {len(record['open'])} jumps open" + "".join(f"\n           {site}: {how}" for site, how in record["open"].items()))
        lines += [f"  assumed  where {n} jumps and branches go, {folder.RESTS_ON[basis]}" for basis, n in record["rests_on"].items()]
        lines += [f"  checks   {status.checked(record)}"]
        lines += [f"  text     {where / record['text']}"] if record.get("text") else []
    return "\n".join([*lines, *(f"  next     {what}" for what in record["next"])])


def main(argv=None):
    parser = cli.parser("go", __doc__, HELP)
    parser.add_argument("program", **cli.PROGRAM)
    parser.add_argument("places", nargs="+", metavar="PLACE", help="where a function starts, as KEVLAR writes it: 0x1234, drv+0x1234, or the name of an export")
    parser.add_argument("--run", dest="runs", type=Path, action="append", default=[], metavar="DIR", help="the output directory of a KEVLAR run with --record, which shows where jumps go, and what calls give; repeatable")
    parser.add_argument("--budget", type=duration, default=BUDGET, metavar="TIME", help="how long to work on each function, such as 90s or 1h (10m; 0: no limit), with the text and the checks. If there is no text of what was found by then, that takes up to half a minute more, and what the solver is at goes on to its end: 30s can become more than a minute. By the clock on the wall, so a busy machine gets less far")
    parser.add_argument("--out", type=Path, metavar="DIR", help=f"where to write, the same directory for all functions of a program ({folder.OUT}/PROGRAM)")
    parser.add_argument("--names", type=Path, action="append", default=[], metavar="FILE", help="names of functions and globals, as for read; repeatable")
    parser.add_argument("--jobs", **{**cli.JOBS, "help": "processes at a time, each for a function, or for parts of the work on one (1)"})
    args = parser.parse_args(argv)
    try:
        image = Image(args.program)
        names, types = reading.load_names(args.names)
        gives = lookups_in(args.names)
        asked = [(text, rva) for rva, text in {start_of(image, text): text for text in args.places}.items()]
        runs = [run for path in args.runs if (run := run_in(path, image))]
        where = folder.Folder(image, sys.argv[1:] if argv is None else argv, args.out)
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return cli.BAD_INPUT
    if not args.out and where.path.name != Path(image.path).name:
        print(f"{folder.OUT / Path(image.path).name} is of another program of that name, or of this one before it changed: this goes to {where.path}", flush=True)
    plugin.need(*check_lift.TOOLS)
    options = analysis.chosen(parser, args, "program", "places", "out", "budget", "jobs")
    work, results = Work(image, names, types, gives, runs, where, args.budget, max(args.jobs // len(asked), 1), options), []
    for (_, rva), result in zip(asked, workers.each(one, asked, min(args.jobs, len(asked)), "functions", work)):
        record, mistake = result if isinstance(result, tuple) else (not_done(work, rva, killed=result is workers.Killed), False)
        results.append((record["state"], mistake))
        print(said(rva, record, where.path), flush=True)
    states = collections.Counter(state for state, _ in results)
    code = cli.finished(f"{len(results) - states['complete']} of {len(results)} functions" if states["complete"] < len(results) else None, differs=states["differs"])
    return cli.INTERNAL if any(mistake for _, mistake in results) else code
