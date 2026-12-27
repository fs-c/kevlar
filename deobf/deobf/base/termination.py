"""native/termination.c, loaded before Triton is: only then does Triton call its function in place of Bitwuzla's. See solver.py."""

import ctypes

from . import plugin

LIBRARY = ctypes.CDLL(str(plugin.library("termination.c")), mode=ctypes.RTLD_GLOBAL)  # where the functions of what is loaded later are looked for first
LIBRARY.solver_limit.argtypes, LIBRARY.solver_use.argtypes = [ctypes.c_int64], [ctypes.c_void_p]
