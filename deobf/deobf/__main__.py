"""Usage: python -m deobf COMMAND [ARGS...]

From a program to its functions in C:
  survey       list the functions, those first that are worth reading first, and which a protector changed
  go           write functions as C, and check them: takes the steps below, as long as they find more
  status       what go has written: a table, and what is missing

The steps that go takes, for a closer look at a function, in their order:
  resolve      find where computed jumps and calls go, and what decides them
  points       search for the inputs that conditions compare hashes of
  likely       try numbers that code compares with on what points presumes
  feedback     go on resolving from the targets that LLVM finds in the lift, or in what read makes of it
  read         write a function for reading, with names and without the obfuscation
  check-read   check what read wrote against the function
  check-jumps  check what resolve found against runs of trace, or one in KEVLAR

A function as LLVM IR that does the same:
  lift         lift a function along what resolve found
  check-lift   check lifted code against the program's code in an emulator
  check-frame  check that a function's own stack frame computes what the shared one does
  frame-claims find where a function's own frame accesses go that lift cannot tell, by running it

Others:
  origins      where the conditions of presumed branches come from
  trace        run functions in an emulator, and write where their jumps went
  cache        say where what took long is kept, and how much there is, or remove it

`python -m deobf COMMAND --help` describes one. With --no-cache, a command neither uses nor keeps what took long. Else its last
line on stderr says how much of that was there already.
"""

import importlib
import os
import sys
import traceback

from .base import cli, progress, stopping, store

# The module of each, whose main() it is.
COMMANDS = {
    "survey": "steps.survey", "go": "steps.go", "status": "steps.status",
    "resolve": "resolving.resolve", "points": "resolving.points", "likely": "steps.likely", "feedback": "reading.feedback", "read": "reading.read_command", "check-read": "checking.check_read", "check-jumps": "checking.check_jumps",
    "lift": "lifting.lift", "check-lift": "running.check_lift", "check-frame": "checking.check_frame", "frame-claims": "checking.frame_claims",
    "origins": "lifting.origins", "trace": "running.trace", "cache": "base.store"}

NO_CACHE = "--no-cache"


def main(arguments):
    store.use(NO_CACHE not in arguments)
    arguments = [argument for argument in arguments if argument != NO_CACHE]
    if not arguments or arguments[0] not in COMMANDS:
        asked = arguments[:1] in (["-h"], ["--help"])
        print(__doc__, cli.EXIT_CODES, sep="\n", file=sys.stdout if asked else sys.stderr)
        if arguments and not asked:
            print(f"\n{arguments[0]} is none of the commands", file=sys.stderr)
        return cli.DONE if asked else cli.BAD_INPUT
    store.begin()
    progress.begin()
    with stopping.heard():
        code = run(*arguments)
        ended_by = stopping.asked()
    if used := store.summary():
        print(used, file=sys.stderr)
    return cli.ENDED + ended_by if ended_by and code not in (cli.BAD_INPUT, cli.INTERNAL) else code


def run(command, *arguments):
    """The exit code of a command, unless a signal ended it."""
    try:
        # Imported here: check-jumps has to work without the other commands' packages.
        code = importlib.import_module(f".{COMMANDS[command]}", __package__).main(arguments)
        sys.stdout.flush()
        return code
    except stopping.OutOfTime:
        print(f"{stopping.why()}: there is nothing yet that is of use, and nothing was written", file=sys.stderr)
        return cli.INCOMPLETE
    except BrokenPipeError:  # what reads the output has seen enough, as head does
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return cli.INCOMPLETE
    except ModuleNotFoundError as error:
        if (error.name or "deobf").split(".")[0] == "deobf":
            traceback.print_exc()
            return cli.INTERNAL
        print(f"the Python package {error.name} is missing: `mise run setup` in {cli.ROOT} installs all", file=sys.stderr)
        return cli.BAD_INPUT
    except (cli.Unusable, OSError) as error:
        print(error, file=sys.stderr)
        return cli.BAD_INPUT
    except Exception:  # a mistake of ours must not look like what a check found
        traceback.print_exc()
        return cli.INTERNAL


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
