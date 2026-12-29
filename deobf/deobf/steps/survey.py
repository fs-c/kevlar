"""Lists the functions of a program, those that are worth reading first at the top, and says which of them a protector changed.

Usage: python -m deobf survey [--run DIR]... [--out DIR] [--all] PROGRAM

Nothing is run or proved for that: it goes by a few signs in the instructions of each function in .pdata, see signs(). In programs that no protector
changed, these are in a few functions that somebody wrote in assembly.
"""

import collections
import json
import re
import sys
from pathlib import Path

import pefile

from ..base import cli
from ..machine.semantics import CALLEE_SAVED, GENERAL
from ..program import recorded
from ..program.image import Image
from . import folder, status

PROTECTED, PLAIN, GLUE, PIECE = "protected", "plain", "glue", "piece"

BEGINNING = 16  # instructions of a function in which it saves registers
SAVED = 3  # registers that callees may change: a compiler never saves so many of these
MOST = 1000  # instructions that are looked at of each
TABLE, ADDED = 12, 4  # instructions after which the jump of a `switch` follows the load of its offset, and what adds that to an address
VOLATILE = set(GENERAL) - set(CALLEE_SAVED) - {"rsp"}
ODD = {"lahf", "sahf", "smsw"}  # what compilers do not write: they save flags with setcc, or not at all

HELP = f"""\
A function is "{PROTECTED}" if it goes on at an address that it computes, but for the table of a switch, or calls glue.
"{GLUE}" is what a protector puts between the pieces of functions: it saves registers or flags that no compiler saves. A
"{PIECE}" is a part of protected functions, in a section that the protector added. deobf shows both with what they belong to.
Everything else is "{PLAIN}", and other decompilers read that better. This is a rule of thumb, by the code itself, and can be wrong.

"bytes" are those at the start, by the unwind data of the file: of a protected function, most code is elsewhere."""

Signs = collections.namedtuple("Signs", "saves computes calls goes_on")
Signs.__doc__ = """What is seen in the code of a function. saves: whether it saves what no compiler does; computes: whether it jumps to an address that it computes;
calls: the RVAs that it calls; goes_on: those outside of it that it jumps to with a stack that is not as at its start, which no tail call does."""


def signs(image, start, size=None):
    """The Signs of the code at an RVA: size bytes, or up to where it ends."""
    code, saved, saves, computes, calls, goes_on = image.data[start : start + (size or 16 * MOST)], set(), False, False, set(), set()
    deep, table, added = 0, -1, -1  # deep: bytes on the stack; the others: the instruction up to which a jump can be that of a switch
    for number, (at, _, mnemonic, operands) in enumerate(image.cs.disasm_lite(code, start)):
        if number < BEGINNING:
            if mnemonic == "push" and operands in VOLATILE:
                saved.add(operands)
            elif store := re.fullmatch(r"xmmword ptr \[.*\], (xmm[0-5])", operands):
                saved.add(store[1])
        saves |= mnemonic in ODD
        if mnemonic in ("push", "pop"):
            deep += 8 if mnemonic == "push" else -8
        elif change := re.fullmatch(r"rsp, (?:\[rsp ([+-]) )?(0x[0-9a-f]+|\d+)\]?", operands):
            deep += int(change[2], 0) * (1 if mnemonic == "sub" or change[1] == "-" else -1 if mnemonic in ("add", "lea") else 0)
        elif mnemonic.startswith("mov") and re.search(r"\*4[ \]]", operands):
            table = number + TABLE
        elif mnemonic == "call" and operands.startswith("0x"):
            calls.add(int(operands, 16))
        elif mnemonic == "jmp" and operands.startswith("0x"):
            if not start <= (to := int(operands, 16)) < start + len(code) and deep > 0:
                goes_on.add(to)
        elif mnemonic == "jmp" and operands in GENERAL:
            computes |= number > min(table, added)
        elif mnemonic == "add":
            added = number + ADDED
        if number == MOST or not size and mnemonic in ("ret", "jmp", "int3"):
            break
    return Signs(saves or len(saved) >= SAVED, computes, calls, goes_on)


def looks(image, functions):
    """What gives the Signs of a function by its RVA, and what gives its kind by these alone: "piece" is not among them. functions: {RVA: size, or None}."""
    known = {}

    def of(rva):
        if rva not in known:
            known[rva] = signs(image, rva, functions.get(rva)) if image.is_code(rva) else Signs(False, False, (), ())
        return known[rva]

    glued = lambda rva: any(of(to).saves for to in of(rva).calls)
    odd = lambda rva: of(rva).computes or glued(rva) or any(of(to).saves or of(to).computes or glued(to) for to in of(rva).goes_on)
    return of, lambda rva: GLUE if of(rva).saves else PROTECTED if odd(rva) else PLAIN


def kinds(image, functions, begun=()):
    """{RVA: its kind} of functions, given as {RVA: size, or None}. begun: those of which it is known that they are none's piece."""
    of, kind_of = looks(image, functions)
    out = {rva: kind_of(rva) for rva in functions}
    whole = {*begun, *(to for rva, kind in out.items() if kind == PLAIN for to in of(rva).calls)}
    return {rva: PIECE if kind == PROTECTED and not image.is_first_code(rva) and rva not in whole else kind for rva, kind in out.items()}


# What runs say.


def coverage(run, image):
    """The coverage.json of a program in an output directory of KEVLAR, or None if there is none."""
    if not (run / "summary.json").exists():
        raise ValueError(f"{run} is no output directory of KEVLAR")
    bases = {place.base for place in recorded.places_of(run, image.path)}
    every = (json.loads(cli.regular(path).read_text(encoding="utf-8")) for path in sorted(run.glob("coverage*.json")))
    found, functions = next((one for one in every if int(one["base"], 16) in bases), None), image.functions()
    sizes = [(int(one["rva"], 16), one["size"]) for one in found["functions"] if one.get("size")] if found else []
    if sum(functions.get(rva) == size for rva, size in sizes) < len(sizes) / 2:  # places_of() goes by the size of the file where the run recorded no code
        raise ValueError(f"{run} has no functions of {image.path}: is it a run of another file?")
    return found


def role(text):
    """The role of a function that KEVLAR names, in short: "create, close dispatch routine"."""
    kinds = collections.defaultdict(list)
    for one in text.split(", "):
        what, _, kind = one.partition(" ")
        kinds[kind].append(what)
    return ", ".join(f"{', '.join(some)} {kind}".strip() for kind, some in kinds.items())


# The table.

TITLES, RIGHT = ("function", "kind", "bytes", "ran", "role", "text"), {"bytes", "ran"}
WHAT = {PLAIN: "plain functions without a role, that no run got to", GLUE: "of glue", PIECE: "pieces of protected functions"}

Function = collections.namedtuple("Function", "rva kind size ran role text")
Function.__doc__ = "size: None where .pdata does not have it; ran: how often in all runs, or None without any; text: the state of what go wrote, or None."


def survey(image, runs=(), written=None):
    """The Functions of a program, those first that are worth reading first. runs: what coverage() gives; written: the "functions" of go's summary.json."""
    functions, roles, ran = image.functions(), collections.defaultdict(list), collections.Counter()
    named = [(image.entry, "entry point"), *((rva, f"export {name}") for name, rva in image.exports.items())]
    for run in runs:
        ran.update({int(one["rva"], 16): one["calls"] for one in run["functions"]})
        named += [(int(one["rva"], 16), role(one["role"])) for one in run["entry_points"]]
    for rva, said in named:
        if image.is_code(rva := image.leads_to(rva)) and said not in roles[rva]:
            roles[rva].append(said)
    functions |= {rva: None for rva in roles if rva not in functions}
    texts = {int(rva, 16): folder.state_of(record) for rva, record in (written or {}).items()}
    out = [Function(rva, kind, functions[rva], ran[rva] if runs else None, ", ".join(roles.get(rva, ())), texts.get(rva)) for rva, kind in kinds(image, functions, roles).items()]
    return sorted(out, key=lambda one: ((PROTECTED, PLAIN, PIECE, GLUE).index(one.kind), one.text == "complete", not one.role, not one.ran, not image.is_first_code(one.rva), -(one.size or 0), one.rva))


def row(one):
    return (f"{one.rva:#x}", one.kind, "" if one.size is None else str(one.size), "" if one.ran is None else str(one.ran), one.role or "-", one.text or "-")


def main(argv=None):
    parser = cli.parser("survey", __doc__, HELP)
    parser.add_argument("program", **cli.PROGRAM)
    parser.add_argument("--run", dest="runs", type=Path, action="append", default=[], metavar="DIR", help="the output directory of a KEVLAR run, which knows what ran, and the dispatch routines and callbacks; repeatable")
    parser.add_argument("--out", type=Path, metavar="DIR", help=f"what go wrote to, to say of what there is a text ({folder.OUT}/PROGRAM)")
    parser.add_argument("--all", action="store_true", help="also list the others: glue, pieces, and plain functions that have no role and did not run")
    args = parser.parse_args(argv)
    try:
        image = Image(args.program)
        written, runs, recording = folder.summary_of(folder.place_of(image, args.out)), [], ""
        for path in args.runs:
            if (found := coverage(path, image)) is None:
                print(f"{path} has no coverage of {Path(args.program).name}, so it does not show what ran", file=sys.stderr)
            else:
                runs.append(found)
            if recorded.find(path, image.path):  # go only makes use of those
                recording += f"--run {path} "
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return cli.BAD_INPUT
    found = survey(image, runs, written and written["functions"])
    listed = [one for one in found if args.all or one.kind == PROTECTED or one.kind == PLAIN and (one.role or one.text or one.ran and image.is_first_code(one.rva))]
    print("\n".join(status.table(TITLES, map(row, listed), RIGHT)))
    if left := collections.Counter(one.kind for one in found) - collections.Counter(one.kind for one in listed):
        print(f"\nnot listed: {', '.join(f'{n} {WHAT[kind]}' for kind, n in left.items())} (--all lists them)")
    if first := next((one for one in found if one.kind == PROTECTED and one.text != "complete"), None):
        print(f"\nto read the first one: deobf go {recording}{args.program} {first.rva:#x}")
    return cli.DONE
