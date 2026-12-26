"""termination.c, loaded before Triton is: only then does Triton call its function in place of Bitwuzla's. See solver.py."""

import ctypes
import os
import subprocess
from pathlib import Path

from .plugin import ROOT


def build():
    """The path of the library built from termination.c, built if it is older than its source."""
    source, built = Path(__file__).with_name("termination.c"), ROOT / ".build" / "termination.so"
    if not built.exists() or built.stat().st_mtime < source.stat().st_mtime:
        built.parent.mkdir(exist_ok=True)
        part = built.with_suffix(f".{os.getpid()}")
        subprocess.run(["clang", "-shared", "-fPIC", "-O2", "-o", part, source], check=True)
        part.replace(built)  # at once, for others that look
    return built


LIBRARY = ctypes.CDLL(str(build()), mode=ctypes.RTLD_GLOBAL)  # where the functions of what is loaded later are looked for first
LIBRARY.solver_limit.argtypes, LIBRARY.solver_use.argtypes = [ctypes.c_int64], [ctypes.c_void_p]
