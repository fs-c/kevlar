"""What decides the computed jumps that have two targets."""

from triton import SOLVER_STATE

from .resolver import parallel_map
from .workers import Killed
from .semantics import test_node

CONDITION_TIMEOUT = 10000  # ms: proving a condition takes longer than finding targets
CONDITION_SAMPLES = 64


def condition(resolver, leader):
    """What decides between the two targets of the computed jump at the end of a block.

    In the drivers looked at, a hash of a few values ends in one bit there, and many
    instructions compute one of the two addresses from it. This finds the earliest value in
    the block that decides it: a register that is nonzero, odd or negative, or a flag that is
    set, after one of its instructions. The solver has to prove that the jump goes to "then"
    exactly when the test holds, with products unknown as in run(), so that it holds whatever
    they are. Returns None if no such value was found.
    """
    candidates = []
    observe = lambda machine, insn: candidates.extend(
        (insn.rva, value, test, test_node(machine.ctx, value, test)) for value, test in machine.tested_values(insn)
    )
    machine, node = resolver.run_once([leader], "all", observe=observe)
    machine.timeout = CONDITION_TIMEOUT
    ast = machine.ctx.getAstContext()
    first, second = resolver.jump_results()[leader][0]
    goes_first = ast.equal(node, ast.bv(first + resolver.image.base, 64))
    # A model of each side, even a rare one, and random values: a test that does not give
    # the same as the jump for all of them is not worth asking the solver about.
    variables = list(machine.ctx.getSymbolicVariables().values())
    samples = []
    for side in (goes_first, ast.lnot(goes_first)):
        model, state = machine.ask(side)
        if state != SOLVER_STATE.SAT:
            return None
        samples.append({v.getId(): model[v.getId()].getValue() if v.getId() in model else 0 for v in variables})
    for _ in range(CONDITION_SAMPLES):
        samples.append({
            v.getId(): machine.random.choice([0, 1, (1 << v.getBitSize()) - 1, machine.random.getrandbits(v.getBitSize())])
            for v in variables
        })
    def holds(sample, expression):
        for v in variables:
            machine.ctx.setConcreteVariableValue(v, sample[v.getId()])
        return bool(expression.evaluate())
    sides = [holds(sample, goes_first) for sample in samples]
    for rva, value, test, passes in candidates:
        same = opposite = True
        for sample, side in zip(samples, sides):
            result = holds(sample, passes)
            same, opposite = same and result == side, opposite and result != side
            if not (same or opposite):
                break
        for then, other, expected in ((first, second, same), (second, first, opposite)):
            if not expected:
                continue
            differs = ast.lnot(ast.iff(passes, ast.equal(node, ast.bv(then + resolver.image.base, 64))))
            if machine.ask(differs)[1] == SOLVER_STATE.UNSAT:
                return {"after": rva, "value": value, "test": test, "then": then, "else": other}
    return None


def conditions(resolver, leaders, jobs):
    """{leader: condition()}, without those that a process was killed at."""
    found = dict(zip(leaders, parallel_map(condition, resolver, leaders, jobs)))
    resolver.out_of_time |= Killed in found.values()
    return {leader: what for leader, what in found.items() if what is not Killed}


def find(resolver, jobs=1, changed=None):
    """Finds the condition() of each block that ends with a two-way computed jump; with changed,
    only of those blocks, and the others keep theirs."""
    if changed is not None:
        found = conditions(resolver, [leader for leader in resolver.two_way() if leader in changed], jobs)
        jumps = resolver.jump_results()
        resolver.conditions = {l: found.get(l) if l in changed else resolver.conditions.get(l) for l in sorted(jumps)}
        return
    found = conditions(resolver, resolver.two_way(), jobs)
    # None for the other computed jumps too, so that merge() sees where this found none.
    resolver.conditions = {leader: found.get(leader) for leader in sorted(resolver.jump_results())}


def proven(resolver):
    """The conditions found for blocks whose jump has the two targets they decide between.

    After merge(), a block can have more targets or none of its condition.
    """
    jumps, out = resolver.jump_results(), {}
    for leader, condition in sorted(resolver.conditions.items()):
        targets, status = jumps.get(leader, ([], None))
        if condition and status == "proven" and sorted(targets) == sorted((condition["then"], condition["else"])):
            out[leader] = condition
    return out
