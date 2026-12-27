"""What the commands have in common: what their exit codes say, and how they read the same arguments."""

import argparse
import math
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent  # of deobf: with native/ and include/, and .build/ of `mise run build`
DONE, DIFFERS, BAD_INPUT, INCOMPLETE, NOTHING, INTERNAL, ENDED = 0, 1, 2, 3, 4, 70, 128  # ENDED: and the number of a signal
EXIT_CODES = """\
exit codes, the same for all commands:
  0   done: nothing is left open, and nothing differs
  1   a check found a difference
  2   bad input or usage, or a file, program or package that is needed is missing
  3   incomplete: jumps are left open, a limit was reached, or a part failed
  4   nothing could be checked
  70  a mistake in deobf itself, with the traceback on stderr
  130, 143  ended by Ctrl-C or SIGTERM: what was found until then is written, if it is of use without the rest.
      A second one ends deobf at once, and leaves the file that was to be written as it was"""


class Unusable(Exception):
    """That an input, or something else that deobf needs, cannot be used. The text says why, to the user."""


class Result:
    """What a command found: a namedtuple with why, which says in a sentence what is missing of it, or None."""

    __slots__ = ()

    @property
    def incomplete(self):
        return self.why is not None


def parser(command, documentation, more="", **options):
    """The parser of a command, from the docstring of its module. more: what a user has to know."""
    return argparse.ArgumentParser(prog=f"deobf {command}", description=documentation.split("\n")[0] + (more and f"\n\n{more}"), **EPILOG, **options)


GENERATES = "compiles and runs small programs that it generates, in a temporary directory, and needs clang for that"  # what a user would not expect
EPILOG = {"epilog": EXIT_CODES, "formatter_class": argparse.RawDescriptionHelpFormatter}


def ended(result, **check):
    """The exit code of a command that gave a Result, whose last line says what is missing. check: of a check, as checked() takes it."""
    return finished(result.why, **check)


def finished(why, differs=False, compared=True):
    if why:
        print(f"incomplete: {why}", file=sys.stderr)
    return checked(differs, compared, bool(why))


def checked(differs, compared, incomplete=False):
    """The exit code of a check."""
    return DIFFERS if differs else INCOMPLETE if incomplete else DONE if compared else NOTHING


# Types of arguments. argparse shows their names where a value is wrong.


def rva(text):
    return int(text, 16)


def count(text):
    if int(text) < 1:
        raise argparse.ArgumentTypeError(f"{text} is less than 1")
    return int(text)


def limited(kind):
    """The type of a limit: what 0 gives is None, which is no limit for the functions. For these, 0 is one that was reached."""
    def limit(text):
        if not 0 <= kind(text) < math.inf:
            raise argparse.ArgumentTypeError(f"{text} is not 0 or more")
        return kind(text) or None

    limit.__name__ = kind.__name__
    return limit


def regular(path):
    """The path of a file that somebody else wrote, to be read whole: a device can be without an end, as /dev/zero is, and a pipe makes one wait for ever."""
    if Path(path).exists() and not Path(path).is_file() and not Path(path).is_dir():  # which open() says
        raise ValueError(f"{path} is no regular file")
    return path


def output(text):
    """A file to write, checked before the work of hours that it is for."""
    path = Path(text)
    if path.is_dir() or not path.parent.is_dir():
        raise argparse.ArgumentTypeError(f"{path} is a directory" if path.is_dir() else f"there is no directory {path.parent}")
    # jumps.write() makes another file next to it, and gives that its name, except for one like /dev/stdout.
    special, where = path.exists() and not path.is_file(), path.resolve()
    if not special and not os.access(where.parent, os.W_OK) or path.exists() and not os.access(path, os.W_OK):
        raise argparse.ArgumentTypeError(f"{path} cannot be written")
    return path


# What add_argument() is given for the same argument of several commands.
PROGRAM = {"help": "the driver, program or DLL"}
JUMPS = {"type": Path, "help": "what resolve found in it, also as points, likely or feedback wrote it"}
RVA = {"type": rva, "help": "where the function starts, in hex, relative to the image base"}
RVAS = {"nargs": "*", "type": rva, "metavar": "RVA", "help": "where functions start, in hex, relative to the image base (all entries of JUMPS)"}
JOBS = {"type": count, "default": 1, "metavar": "N", "help": "processes at a time, or threads where it searches numbers (1)"}  # nothing uses more unasked
SEED = {"type": int, "default": 1, "metavar": "N", "help": "of the made-up registers and memory: the same one gives the same runs (1)"}



def limit(what, kind=float, unit="S", default=None):
    """What add_argument() is given for a limit."""
    return {"type": limited(kind), "default": default, "metavar": unit, "help": f"{what} ({f'{default}; ' if default else ''}0: no limit)"}


STOP_AFTER = limit("end after S seconds of processor time, as with Ctrl-C: with what was found until then. With --jobs, of each process")
CALLEE_PATIENCE = limit("look at what a callee does for S seconds of processor time at most; then take it to follow the calling convention, which lift checks")


def out(what, **options):
    """What add_argument() is given for -o."""
    return {"type": output, "metavar": "FILE", "help": what, **options}
