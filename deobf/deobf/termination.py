"""termination.c, built and loaded before Triton is: only then does Triton call its function in place of Bitwuzla's. See solver.py."""

import ctypes
import hashlib
from pathlib import Path

from . import plugin


def build():
    """The path of the library built from termination.c, which has the hash of that in its name."""
    source = Path(__file__).with_name("termination.c")
    built = plugin.ROOT / ".build" / f"termination-{hashlib.sha256(source.read_bytes()).hexdigest()[:16]}.so"
    if not built.exists():
        plugin.library(built, ["clang", "-shared", "-fPIC", "-O2", source], f"{source} does not build")
    return built


LIBRARY = ctypes.CDLL(str(build()), mode=ctypes.RTLD_GLOBAL)  # where the functions of what is loaded later are looked for first
LIBRARY.solver_limit.argtypes, LIBRARY.solver_use.argtypes = [ctypes.c_int64], [ctypes.c_void_p]
