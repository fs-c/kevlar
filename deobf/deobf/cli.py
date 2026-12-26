"""What the commands have in common: what their exit codes say, and how they read the same arguments."""

import argparse
from pathlib import Path

DONE, DIFFERS, BAD_INPUT, INCOMPLETE, NOTHING, INTERNAL = 0, 1, 2, 3, 4, 70
EXIT_CODES = """\
exit codes, the same for all commands:
  0   done: nothing is left open, and nothing differs
  1   a check found a difference
  2   bad input or usage, or a file, program or package that is needed is missing
  3   incomplete: jumps are left open, a limit was reached, or a part failed
  4   nothing could be checked
  70  a mistake in deobf itself, with the traceback on stderr"""


class Unusable(Exception):
    """That an input, or something else that deobf needs, cannot be used. The text says why, to the user."""


def parser(command, documentation, **options):
    """The parser of a command, from the docstring of its module."""
    return argparse.ArgumentParser(prog=f"deobf {command}", description=documentation.split("\n")[0], **EPILOG, **options)


EPILOG = {"epilog": EXIT_CODES, "formatter_class": argparse.RawDescriptionHelpFormatter}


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


def output(text):
    """A file to write, checked before the work of hours that it is for."""
    path = Path(text)
    if path.is_dir() or not path.parent.is_dir():
        raise argparse.ArgumentTypeError(f"{path} is a directory" if path.is_dir() else f"there is no directory {path.parent}")
    return path
