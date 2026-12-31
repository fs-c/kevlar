"""Writes a function for reading: what it does, without what only the obfuscation needs.

Usage: python -m deobf read [--names FILE]... [--structs FILE]... [--ir] [-o FILE] DRIVER JUMPS RVA

JUMPS is from `resolve`, and for a function with hashed conditions then from `points`, without which
most of what the obfuscation added stays. The output begins with what read.py presumed to make it, and
says `deobf: assume[KIND]` at the lines that rest on it. Do not take it for a proof, and do not run it. Exits with 3 if jumps in it are not resolved, or blocks
not lifted: what comes after those is missing.
"""

import sys
from pathlib import Path

import pefile

from ..base import cli, plugin
from ..program import structs
from ..program.image import Image, lookups_in
from ..program.jumps import JumpsFile, write
from ..resolving import analysis
from . import guesses, notes
from .pieces import fetch
from .read import assumptions, known_fields, load_names, read, written


def main(argv=None):
    parser = cli.parser("read", __doc__)
    parser.add_argument("driver", **cli.PROGRAM)
    parser.add_argument("jumps", **cli.JUMPS)
    parser.add_argument("rva", **cli.RVA)
    parser.add_argument("--names", type=Path, action="append", default=[], metavar="FILE", help="names of functions and globals, `0xRVA<TAB>NAME[<TAB>TYPE]` a line, as KEVLAR's --dump-image writes them; repeatable")
    parser.add_argument("--structs", type=Path, action="append", default=[], metavar="FILE", help="C structures with the offsets of their fields, like kevlar/src/nt/ntoskrnl_struct.h; repeatable")
    parser.add_argument("--piece", type=Path, action="append", default=[], metavar="FILE", help="jumps, as JUMPS, of a piece of the protector that the function calls, to show what it does in place of the call; repeatable")
    parser.add_argument("--pieces", type=Path, metavar="DIR", help="the same for every such piece, with files that are made in DIR where it has none")
    parser.add_argument("--largest", type=int, metavar="N", help="leave the pieces of the protector with more than N blocks, that resolve followed as part of the function, as calls")
    parser.add_argument("--as", dest="views", action="append", default=[], metavar="FIELD=STRUCT", help="what a field that points to anything points to here, as SystemBuffer=REQUEST, with REQUEST from a file of --structs; repeatable")
    parser.add_argument("--guesses", type=Path, action="append", default=[], metavar="FILE", help="names that were made up from reading the output, see guesses.py; repeatable")
    parser.add_argument("--ir", action="store_true", help="write the LLVM IR instead")
    parser.add_argument("--assumed", type=cli.output, metavar="FILE", help="write what the output takes for granted to FILE, case by case")
    parser.add_argument("--jobs", **cli.JOBS)
    parser.add_argument("-o", "--output", **cli.out("where to write the C (stdout)"))
    args = parser.parse_args(argv)
    try:
        image = Image(args.driver)
        jumps = JumpsFile.load(args.jumps, image)
        jumps.gives.update(lookups_in(args.names))
        jumps.need(args.rva)
        names, types = load_names(args.names)
        guessed = [guess for path in args.guesses for guess in guesses.load(path.read_text(encoding="utf-8"))]
        fields = {name: field for path in args.structs for name, field in structs.load(path.read_text(encoding="utf-8")).items()}
        if fields and (unsized := structs.unknown({**known_fields(), **fields})):
            print(f"--structs: no size is known for {', '.join(unsized)}, so a field after one of these that has no offset of its own is at a wrong one", file=sys.stderr)
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return cli.BAD_INPUT
    plugin.need("opt")
    if args.pieces:
        fetched = fetch(image, analysis.resolver_of(image, jumps), args.pieces, args.piece, args.jobs)
        args.piece += fetched.files
        for note in fetched.notes:
            print(note, file=sys.stderr)
    if args.ir:  # also where what prints the C fails
        found = read(image, jumps, args.rva, {**image.imports, **names}, args.piece, largest=args.largest, jobs=args.jobs)
        text, unused = found.ir, ()
    else:
        text, unused, found = written(image, jumps, args.rva, names=names, types=types, fields=fields, views=dict(v.split("=", 1) for v in args.views), guessed=guessed, pieces=args.piece,
                                      largest=args.largest, jobs=args.jobs)
    for reason in unused:
        print(f"guess not used: {reason}", file=sys.stderr)
    if args.assumed:
        write(args.assumed, notes.listed(assumptions(args.rva, *found)))
    if args.output:
        write(args.output, text)
    else:
        sys.stdout.write(text)
    return cli.ended(found)
