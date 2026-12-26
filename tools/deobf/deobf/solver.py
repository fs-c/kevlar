"""Questions to the solver, each with a limit of processor time: with Triton's own, which goes by the clock on the
wall, a busy machine gives up more, and what is found depends on what else runs."""

import ctypes
from pathlib import Path

import triton
from triton import ARCH, SOLVER, TritonContext

from .termination import LIBRARY

NEVER = 2**31 - 1  # ms: Triton only gives Bitwuzla a callback, which termination.c replaces, where it has a limit


def context():
    """A context of Triton whose questions are for ask()."""
    ctx = TritonContext(ARCH.X86_64)
    ctx.setSolver(SOLVER.BITWUZLA)
    ctx.setSolverTimeout(NEVER)
    return ctx


def ask(ctx, query, ms):
    """(the model, the SOLVER_STATE) for a query, with at most ms of processor time to find it."""
    LIBRARY.solver_limit(ms)
    model, state, _ = ctx.getModel(query, True)
    return model, state


def connect():
    """Has termination.c know Bitwuzla's function, and makes sure that it is called in its place."""
    bitwuzla, = (Path(triton.__file__).parent / "triton_library.libs").glob("libbitwuzla-*")
    LIBRARY.solver_use(ctypes.cast(ctypes.CDLL(str(bitwuzla)).bitwuzla_set_termination_callback, ctypes.c_void_p))
    ctx = context()
    ast = ctx.getAstContext()
    ctx.getModel(ast.equal(ast.variable(ctx.newSymbolicVariable(64)), ast.bv(1, 64)))
    if not LIBRARY.solver_taken():  # its questions would have no limit at all
        raise ImportError("Triton does not call bitwuzla_set_termination_callback of termination.c: import deobf before triton")


connect()
