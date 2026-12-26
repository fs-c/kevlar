"""Usage: python -m deobf COMMAND [ARGS...]

Commands:
  resolve      find where computed jumps and calls go, and what decides them (resolve.py)
  lift         lift a function to LLVM IR along what resolve found (lift.py)
  read         write a function for reading, with names and without the obfuscation (read.py)
  check-lift   check lifted code against the driver's code in Unicorn (check_lift.py)
  check-frame  check that a function's own stack frame computes what the shared one does (check_frame.py)
  frame-claims find where a function's own frame accesses go that lift cannot tell, by running it (frame_claims.py)
  points       search for the inputs that conditions compare hashes of (points.py)
  likely       try numbers that code compares with on what points presumes (likely.py)
  feedback     go on resolving from the targets that LLVM finds in the lift (feedback.py)
  origins      where the conditions of presumed branches come from (origins.py)
  trace        run functions, and write where their jumps went (trace.py)
  check-read   check what read wrote against the function (check_read.py)
  check-jumps  check what resolve found against such runs, or one in KEVLAR (check_jumps.py; Python only)
  cache        say where what took long is kept, and how much there is, or remove it (store.py)

`python -m deobf COMMAND --help` describes one. With --no-cache, a command neither uses nor keeps what took long. Else its last
line on stderr says how much of that was there already.
"""

import importlib
import os
import sys
import traceback
from pathlib import Path

from . import cli, progress, store

COMMANDS = {"resolve": "resolve", "lift": "lift", "read": "read", "check-lift": "check_lift", "check-frame": "check_frame", "frame-claims": "frame_claims", "check-jumps": "check_jumps", "points": "points", "likely": "likely", "feedback": "feedback", "origins": "origins", "trace": "trace", "check-read": "check_read", "cache": "store"}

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
    try:
        # Imported here: check-jumps has to work without the other commands' packages.
        code = importlib.import_module(f".{COMMANDS[arguments[0]]}", __package__).main(arguments[1:])
        sys.stdout.flush()
        return code
    except BrokenPipeError:  # what reads the output has seen enough, as head does
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return cli.INCOMPLETE
    except ModuleNotFoundError as error:
        if (error.name or "deobf").split(".")[0] == "deobf":
            traceback.print_exc()
            return cli.INTERNAL
        print(f"the Python package {error.name} is missing: `mise run setup` in {Path(__file__).resolve().parent.parent} installs all", file=sys.stderr)
        return cli.BAD_INPUT
    except (cli.Unusable, OSError) as error:
        print(error, file=sys.stderr)
        return cli.BAD_INPUT
    except Exception:  # a mistake of ours must not look like what a check found
        traceback.print_exc()
        return cli.INTERNAL
    finally:
        if used := store.summary():
            print(used, file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
