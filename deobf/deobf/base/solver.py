"""Triton, for all other modules, and the questions to its solver, each with a limit of processor time: with Triton's own,
which goes by the clock on the wall, a busy machine gives up more, and what is found depends on what else runs."""

import ctypes
from pathlib import Path

from .termination import LIBRARY  # before Triton, so that no other module may import that

import triton
from triton import ARCH, AST_NODE, CPUSIZE, EXCEPTION, MODE, SOLVER, SOLVER_STATE, SYMBOLIC, Instruction, MemoryAccess, TritonContext  # noqa: F401

from .cli import Unusable

NEVER = 2**31 - 1  # ms: Triton only gives Bitwuzla a callback, which termination.c replaces, where it has a limit


def context():
    """A context of Triton whose questions are for ask()."""
    ctx = TritonContext(ARCH.X86_64)
    ctx.setSolver(SOLVER.BITWUZLA)
    ctx.setSolverTimeout(NEVER)
    return ctx


def ask(ctx, query, ms):
    """(the model, the SOLVER_STATE) for a query, with at most ms of processor time to find it, or as long as it takes for None."""
    LIBRARY.solver_limit(NEVER if ms is None else ms)
    model, state, _ = ctx.getModel(query, True)
    return model, state


def connect():
    """Has termination.c know Bitwuzla's function, and makes sure that it is called in its place: a question would have no limit at all else."""
    where = Path(triton.__file__).parent / "triton_library.libs"
    if len(found := list(where.glob("libbitwuzla-*"))) != 1:
        raise Unusable(f"{where} does not have Bitwuzla as the version of Triton has that `mise run setup` installs, so that its questions cannot be limited")
    LIBRARY.solver_use(ctypes.cast(ctypes.CDLL(str(found[0])).bitwuzla_set_termination_callback, ctypes.c_void_p))
    ctx = context()
    ast = ctx.getAstContext()
    ctx.getModel(ast.equal(ast.variable(ctx.newSymbolicVariable(64)), ast.bv(1, 64)))
    if not LIBRARY.solver_taken():
        raise Unusable("Triton does not ask termination.c when to stop, so that its questions cannot be limited: import deobf.base.solver before triton")


connect()
