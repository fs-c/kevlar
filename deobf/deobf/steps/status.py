"""Prints what go has written of the functions of a program, from summary.json in its directory: a table, and what those lack that are not complete.

Usage: python -m deobf status [DIR]

It does no work, and says nothing of what was not begun: survey lists the functions of a program.
"""

import sys
import time
from pathlib import Path

from ..base import cli
from . import folder

TITLES, RIGHT = ("function", "state", "blocks", "open", "taken for granted", "checks", "age"), {"blocks", "open"}  # RIGHT: columns of numbers


def age(seconds):
    for unit, least in ("d", 86400), ("h", 3600), ("min", 60):
        if seconds >= least:
            return f"{seconds // least:.0f} {unit}"
    return f"{max(seconds, 0):.0f} s"


def checked(record):
    """What the checks said, in short."""
    checks = record.get("checks") or {}
    text, runs = checks.get("text"), checks.get("runs", {}).values()
    out = [f"none: {text['unchecked']}" if text.get("unchecked") else
           f"{text['compared']} runs" + f" of {text['ran']} of {text['blocks']} blocks" * bool(text["blocks"]) + f", {text['differ']} differ"] if text else []
    if runs:
        out.append(f"{sum(run['compared'] for run in runs)} jumps, {sum(run['differ'] for run in runs)} differ")
    return "; ".join(out) or "none"


def row(rva, record, now):
    return (rva, folder.state_of(record), str(record.get("blocks", "")), str(len(record["open"])) if "open" in record else "",
            ", ".join(f"{n} {basis}" for basis, n in record.get("rests_on", {}).items()) or "-", checked(record), age(now - record["ended_at"] / 1e9) if "ended_at" in record else "")


def table(titles, rows, right=()):
    """Lines with columns as wide as they need, those with some titles to the right."""
    rows = [titles, *rows]
    widths = [max(map(len, column)) for column in zip(*rows)]
    return ["  ".join(cell.rjust(width) if title in right else cell.ljust(width) for cell, width, title in zip(cells, widths, titles)).rstrip() for cells in rows]


def lacking(rva, record):
    """The lines on a function that is not complete: what is missing, and what can be done for more."""
    state = folder.state_of(record)
    if state in ("complete", folder.RUNNING):
        return []
    # What was killed left the lines of the call before it, if any.
    why, more = (["its process is no more"], ["the same command goes on from here"]) if state == "killed" else (record.get("why", []), record.get("next", []))
    why = [checked(record)] * (state == "differs") + why
    return [f"{rva} {state}: {'; '.join(why)}", *[f"  next: {'; '.join(more)}"] * bool(more)]


def main(argv=None):
    parser = cli.parser("status", __doc__, f"The columns are those of {folder.SUMMARY}. \"taken for granted\" has how many jumps and branches are not proven, by what they rest on:\n"
                        + "\n".join(f"  {basis:9} they go where they do {what}" for basis, what in folder.RESTS_ON.items()))
    parser.add_argument("directory", nargs="?", type=Path, metavar="DIR", help=f"what go wrote to, for one program (all in {folder.OUT})")
    args = parser.parse_args(argv)
    found, failed = {}, False
    for path in [args.directory] if args.directory else sorted(folder.OUT.glob("*/")):
        try:
            if summary := folder.summary_of(path):
                found[path] = summary
        except (OSError, ValueError) as error:
            print(error, file=sys.stderr)
            failed = True
    if not found and not failed:
        print(f"there is no {folder.SUMMARY} in {args.directory or f'the directories of {folder.OUT}'}, as `deobf go` writes it", file=sys.stderr)
        return cli.BAD_INPUT
    now = time.time()
    for number, (path, summary) in enumerate(found.items()):
        print("\n" * bool(number) + f"{path}, of {summary['made']['program']['name']}")
        print("\n".join(table(TITLES, (row(rva, record, now) for rva, record in summary["functions"].items()), RIGHT)))
        if lines := [line for rva, record in summary["functions"].items() for line in lacking(rva, record)]:
            print("", *lines, sep="\n")
    return cli.BAD_INPUT if failed else cli.DONE
