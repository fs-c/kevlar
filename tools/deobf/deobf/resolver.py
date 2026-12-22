"""Finds the blocks of an obfuscated function and where its computed jumps and calls go."""

import collections
import multiprocessing
import sys
import time
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait

from capstone import CS_AC_WRITE
from capstone import x86_const as cx
from triton import SOLVER_STATE, MemoryAccess

from .image import Image, direct_target, is_branch, is_chunk_call
from .semantics import ENTRY, STACK, Facts, Machine

DONE = ("proven", "import")
MAX_BLOCK = 3000
MAX_INLINE = 60
MAX_CHAIN = 6
MAX_ROUNDS = 8  # of finding Facts and looking again with them
EXACT_TIMEOUT = 10000  # ms, for each side of a branch with exact products


Block = collections.namedtuple("Block", "insns kind site next")


class Resolver:
    """Finds the blocks of the code from some entries and where its computed jumps and calls go.

    A point is where control goes to a computed address: (leader, index) for the instruction at
    that index of the block, a jump at its end or a call inside it.
    """

    def __init__(self, image, timeout, limit=0, propagate=True, summaries=None):
        self.image, self.timeout, self.limit, self.propagate = image, timeout, limit, propagate
        self.point_info = {}  # point: (rva, mnemonic) of its instruction
        self.facts = {}  # leader: Facts at its start, from the blocks that lead there
        self.used = {}  # point or leader of a conditional jump: the Facts its result was found with
        self.blocks = {}  # leader: Block
        self.edges = collections.defaultdict(set)  # leader: leaders that lead there
        self.results = {}  # point: (targets, status)
        self.sides = {}  # leader of a block that ends with a conditional jump: sides it can take
        self.queue = collections.deque()
        self.calls, self.entries = set(), set()
        self.failed = {}  # entry: what went wrong
        self.havocked = collections.Counter()
        self.conditions = {}  # leader of a block that ends with a computed jump: what decides it, or None
        self.exactly = set()  # leaders whose branch or jump was settled with exact products
        self.chunked = False  # whether a block calls a chunk: then a ret may return within the function
        self.returns = set()  # the addresses that calls of chunks push
        self.summaries = summaries  # what callees are proved to do; made when first needed

    def inline(self, rva):
        """The instructions of a function without branches or calls, or None."""
        out = []
        while len(out) < MAX_INLINE:
            insn = self.image.insn(rva)
            if not insn:
                return None
            out.append(insn)
            if insn.mnemonic == "ret":
                return out
            if insn.mnemonic in ("call", "int3", "ud2", "hlt") or is_branch(insn):
                return None
            rva += insn.size
        return None

    def block(self, leader):
        """Decodes from leader to the next branch, through direct jumps."""
        if leader in self.blocks and self.blocks[leader].insns is not None:
            return self.blocks[leader]
        # Blocks that were merged or loaded are decoded again.
        insns, rva, seen = [], leader, set()
        kind, successors = "bad code", ()
        while len(insns) < MAX_BLOCK and rva not in seen and self.image.is_code(rva):
            seen.add(rva)
            insn = self.image.insn(rva)
            if not insn:
                break
            insns.append(insn)
            rva += insn.size
            if insn.mnemonic == "jmp":
                target = direct_target(insn)
                if target is None:
                    kind = "jump"
                    break
                rva = target
            elif is_branch(insn):
                kind, successors = "branch", (direct_target(insn), rva)
                break
            elif insn.mnemonic == "call" and is_chunk_call(self.image, insn):
                kind, successors = "chunk", (direct_target(insn),)
                self.chunked = True
                self.returns.add(rva)
                break
            elif insn.mnemonic == "ret":
                kind = "ret"
                break
            elif insn.mnemonic in ("int3", "ud2", "hlt", "iretq"):
                kind = "stop"
                break
        else:
            if rva in seen:
                kind = "loop"
        result = Block(insns, kind, insns[-1].rva if insns else leader, successors)
        self.blocks[leader] = result
        return result

    def points(self, leader):
        """The points of a block: its computed calls, then its computed jump."""
        block = self.block(leader)
        for index, insn in enumerate(block.insns):
            if insn.mnemonic == "call" and direct_target(insn) is None:
                yield leader, index
        if block.kind == "jump" or block.kind == "ret" and self.returns_within(leader):
            yield leader, len(block.insns) - 1

    def returns_within(self, leader, proven=False):
        """Whether the ret that ends a block may go somewhere other than to the function's caller:
        where the function calls chunks, unless the facts put rsp back where it was at the entry.
        With proven, whether the facts show that it does: rsp is not where it was."""
        if not self.chunked:
            return False
        facts = self.facts.get(leader)
        if facts is None or facts.rsp is None:
            return not proven
        machine, _ = self.run_once([leader], "all")  # with the ret: it pops the return address
        rsp = machine.ctx.getRegisterAst(machine.ctx.registers.rsp)
        return rsp.isSymbolized() or not machine.framed or rsp.evaluate() != STACK + 8

    def call_effects(self, leader, index, insn):
        """What a call may change, as Machine.call takes it: whether memory (its callee is not
        proved to write only its own frame), and the registers it is proved to give back."""
        target = direct_target(insn)
        if target is None:
            targets, status = self.results.get((leader, index), ([], None))
            if status != "proven" or len(targets) != 1:
                return True, ()
            target = targets[0]
        return self.callee_effects(target)

    def callee_effects(self, target):
        if self.summaries is None:
            from .summaries import Summaries
            self.summaries = Summaries(self.image, self.timeout)
        return not self.summaries.writes_only_own_frame(target)[0], self.summaries.preserved(target)[0]

    def run(self, path, index=None):
        """The targets of a path of blocks: of its last jump, or of the call at index of the last block.

        Products are treated as unknown at first: conditions compare hashes, which solvers cannot
        invert. That can only add targets, so a proof still holds, and targets that the exact
        values rule out are dropped.
        """
        first = None
        for abstract in ("all", "hashes", "none"):
            machine, node = self.run_once(path, abstract, index)
            targets, status = machine.targets(node)
            if status in ("proven", "import", "not code"):
                break
            first = first or (targets, status)
        else:
            return first
        # Exact values rarely rule out a target before the solver gives up, so they are only
        # tried where there are more targets than a condition gives.
        for abstract in ("hashes", "none"):
            if len(targets) < (2 if abstract == "hashes" else 3):
                break
            machine, node = self.run_once(path, abstract, index)
            targets = [t for t in targets if not machine.impossible(node, t)]
        return targets, status

    def run_once(self, path, abstract, index=None, observe=None):
        """The state at the end of a path of blocks and the address that control goes to there.

        With index, the path ends before that instruction of its last block, a computed call.
        observe is called with the machine and each instruction of the path once it has run,
        other than calls.
        """
        machine = Machine(self.image, self.timeout, abstract, self.facts.get(path[0]))
        return machine, self.run_path(machine, path, index, observe)

    def run_path(self, machine, path, index=None, observe=None):
        """Runs a path of blocks on a machine, as run_once: the address that control goes to."""
        for number, leader in enumerate(path):
            block = self.block(leader)
            last = number == len(path) - 1
            stop = index if last and index is not None else len(block.insns) - 1
            for position, insn in enumerate(block.insns[: stop if last else len(block.insns) - 1]):
                if insn.mnemonic == "call":
                    target = direct_target(insn)
                    body = self.inline(target) if target is not None else None
                    if body is None:
                        memory, keep = self.call_effects(leader, position, insn)
                        machine.call(memory=memory, keep=keep)
                    else:
                        for inner in (insn, *body):
                            machine.step(inner)
                elif insn.mnemonic != "jmp" and not is_branch(insn):
                    machine.step(insn)
                    if observe:
                        observe(machine, insn)
            if not last and block.kind in ("chunk", "ret"):
                machine.step(block.insns[-1])  # the call pushes, the ret pops
        self.havocked.update(machine.havocked)
        insn = block.insns[stop]
        if index is None and block.kind == "ret" and self.chunked:
            machine.ctx.setConcreteRegisterValue(machine.ctx.registers.rip, self.image.base + insn.rva)
            machine.prepare_read(machine.ctx.getConcreteRegisterValue(machine.ctx.registers.rsp), 8, False)
            node = machine.ctx.getMemoryAst(MemoryAccess(machine.ctx.getConcreteRegisterValue(machine.ctx.registers.rsp), 8))
            machine.step(insn)
            return node
        if index is None and block.kind == "chunk":
            machine.step(insn)
            return None
        if index is None and block.kind not in ("branch", "jump"):
            return None
        if block.kind == "branch" and index is None:
            machine.step(insn)
            return machine.ctx.getRegisterAst(machine.ctx.registers.rip)
        return self.target_ast(machine, insn)

    def target_ast(self, machine, insn):
        """The address that a jump or call to a register or to memory goes to."""
        op = insn.raw.operands[0]
        if op.type == cx.X86_OP_REG:
            return machine.ctx.getRegisterAst(getattr(machine.ctx.registers, insn.raw.reg_name(op.reg)))
        machine.ctx.setConcreteRegisterValue(machine.ctx.registers.rip, self.image.base + insn.rva)
        address, unknown = machine.address(insn, op.mem)
        machine.prepare_read(address, 8, unknown)
        return machine.ctx.getMemoryAst(MemoryAccess(address, 8))

    def add(self, source, target):
        if source is not None:
            self.edges[target].add(source)
        if target not in self.blocks and target not in self.queue:
            self.queue.append(target)

    def paths(self, leader, length):
        """Paths of up to length blocks that end with leader, or None if none can be that long.

        A path that starts at an entry, or at a block that nothing leads to, goes no further
        back: the Facts at its first block cover all the ways in, as for any path.
        """
        paths = [[leader]]
        for _ in range(length - 1):
            longer, grew = [], False
            for path in paths:
                before = self.edges[path[0]]
                if not before or path[0] in self.entries:
                    longer.append(path)
                    continue
                longer += [[p, *path] for p in before]
                grew = True
            if not grew or len(longer) > 16:
                return None
            paths = longer
        return paths

    def resolve(self, point, longest=MAX_CHAIN):
        """Targets of a point, with paths of up to longest blocks if one block is not enough."""
        leader, index = point
        index = index if self.block(leader).insns[index].mnemonic == "call" else None
        status = None
        for length in range(1, longest + 1):
            paths = self.paths(leader, length)
            if paths is None:
                break
            found = set()
            for path in paths:
                targets, status = self.run(path, index)
                found.update(targets)
                if status not in DONE:
                    break
            else:
                return sorted(found), status
        if index is None:
            induced = self.induct(leader, longest)
            if induced is not None:
                return induced, "proven"
        return [], status

    def prove_paths(self, suffix, longest):
        """The targets of the jump that ends a path of blocks, along each way to its first block
        of up to longest blocks in all; None where one way is not proven."""
        for length in range(1, max(longest - len(suffix) + 1, 0) + 1):
            paths = self.paths(suffix[0], length)
            if paths is None:
                return None
            found = set()
            for path in paths:
                targets, status = self.run(path + suffix[1:])
                if status not in DONE:
                    break
                found.update(targets)
            else:
                return found
        return None

    def induct(self, leader, longest=MAX_CHAIN):
        """The targets of the jump that ends a block that a loop leads to, by induction, or None.

        Facts join the iterations of a loop, and may keep nothing of what decides the jump after
        it, though each way through proves the same targets: the protector's addition, which
        carries until nothing is left to carry, loses what it adds. For each block before this
        one that branches back to itself and writes no memory, the targets that leaving it from
        a state gives hold on the ways into the loop (the base), and still hold after one more
        iteration from any state that the loop's Facts allow, where it goes round (the step):
        so they hold wherever it leaves. The other ways in are proven along paths.
        """
        before = self.edges.get(leader, set())
        if not before or leader in self.entries:
            return None
        loops = [p for p in before if p != leader and p in self.blocks and self.blocks[p].kind == "branch"
                 and p in self.successors(p) and not self.writes_memory(p)]
        if not loops:
            return None
        found = set()
        for p in before:
            if p in loops:
                if p in self.entries:
                    return None
                ways = [q for q in self.edges.get(p, set()) if q != p]
                if not ways:
                    return None
                for q in ways:
                    targets = self.prove_paths([q, p, leader], longest + 1)
                    if targets is None:
                        return None
                    found |= targets
            else:
                targets = self.prove_paths([p, leader], longest)
                if targets is None:
                    return None
                found |= targets
        if not found:
            return None
        for p in loops:
            if not self.step_keeps(p, leader, found):
                return None
        return sorted(found)

    def step_keeps(self, loop, leader, targets):
        """Whether, from any state that the Facts of loop allow, where leaving it would go to one
        of targets and the loop goes round, leaving after one more iteration does too."""
        machine = Machine(self.image, self.timeout, "none", self.facts.get(loop))
        ast = machine.ctx.getAstContext()
        start = machine.registers()
        rip = self.run_path(machine, [loop])
        again = ast.equal(rip, ast.bv(self.image.base + loop, 64))
        after = machine.registers()
        machine.set_registers(start)
        now = self.run_path(machine, [loop, leader])
        machine.set_registers(after)
        later = self.run_path(machine, [loop, leader])
        if now is None or later is None:
            return False
        values = [ast.bv(self.image.base + t, 64) for t in targets]
        query = ast.land([again, ast.lor([ast.equal(now, v) for v in values]) if len(values) > 1 else ast.equal(now, values[0]),
                          *[ast.distinct(later, v) for v in values]])
        _, state, _ = machine.ctx.getModel(query, True)
        return state == SOLVER_STATE.UNSAT

    def writes_memory(self, leader):
        """Whether a block has an instruction that may write memory."""
        for insn in self.block(leader).insns:
            if insn.mnemonic in ("push", "call", "pushfq", "enter") or insn.mnemonic.startswith(("stos", "movs", "rep")):
                return True
            for op in insn.raw.operands:
                if op.type == cx.X86_OP_MEM and op.access & CS_AC_WRITE and insn.mnemonic != "lea":
                    return True
        return False

    def explore(self, entries):
        """Follows the code from entries. Calls are not followed; their targets are in calls."""
        self.entries.update(entries)
        for entry in entries:
            self.add(None, entry)
        pending, rounds = set(), 0
        while True:
            while self.queue and not (self.limit and len(self.blocks) >= self.limit):
                leader = self.queue.popleft()
                if leader in self.blocks:
                    continue
                block = self.block(leader)
                for target in self.branch(leader, block):
                    self.add(leader, target)
                for insn in block.insns[:-1] if block.kind == "chunk" else block.insns:
                    if insn.mnemonic == "call" and (target := direct_target(insn)) is not None:
                        if self.inline(target) is None:
                            self.calls.add(target)
                for point in self.points(leader):
                    self.settle(point, pending, longest=1)
            before = len(self.blocks), len(pending)
            if self.limit and len(self.blocks) >= self.limit:
                break
            for point in sorted(pending):
                self.settle(point, pending)
            if not self.queue and (len(self.blocks), len(pending)) == before:
                if not self.propagate or rounds == MAX_ROUNDS or not self.refine(pending):
                    break
                rounds += 1
        if rounds == MAX_ROUNDS:
            self.forget_facts(pending)

    def successors(self, leader):
        """Where a block can go, as far as is known."""
        block = self.blocks[leader]
        if block.kind == "branch":
            return self.sides.get(leader, block.next)
        if block.kind in ("jump", "ret"):
            return self.results.get((leader, len(self.block(leader).insns) - 1), ([], None))[0]
        if block.kind == "chunk":
            return list(block.next)
        return []

    def find_facts(self):
        """The Facts at the start of each block, from all blocks that lead there.

        Starts from the entries and iterates until nothing changes. A block that cannot be
        reached from them starts with nothing known.
        """
        # Only blocks that can be reached from an entry lead anywhere: a block that a side
        # found impossible left behind does not.
        reached, stack = set(), sorted(self.entries & self.blocks.keys())
        while stack:
            leader = stack.pop()
            if leader not in reached:
                reached.add(leader)
                stack += [t for t in self.successors(leader) if t in self.blocks]
        before = collections.defaultdict(set)
        for leader in reached:
            for target in self.successors(leader):
                if target in self.blocks:
                    before[target].add(leader)
        unknown = Facts((), None, ())
        start = {leader: unknown for leader in self.blocks if leader not in reached}
        end = {}
        queue = collections.deque(sorted(self.entries & self.blocks.keys()))
        while queue:
            leader = queue.popleft()
            if leader in self.entries:
                facts = ENTRY
            else:
                ways = [end[p] for p in before[leader] if p in end]
                facts = ways[0]
                for other in ways[1:]:
                    facts = facts.join(other)
            if start.get(leader) == facts and leader in end:
                continue
            start[leader] = facts
            self.facts[leader] = facts
            machine, _ = self.run_once([leader], "all", self.last_point(leader))
            facts_after = machine.facts()
            if end.get(leader) != facts_after:
                end[leader] = facts_after
                queue += [t for t in self.successors(leader) if t in self.blocks]
        self.facts = start

    def forget_facts(self, pending):
        """Finds again without Facts what was found with them, as they did not settle."""
        self.facts = {}
        for key in [k for k, facts in self.used.items() if facts]:
            del self.used[key]
            if isinstance(key, tuple):
                self.settle(key, pending)
            else:
                self.branch(key, self.blocks[key])

    def last_point(self, leader):
        """Where run_once() should stop to see the whole block: before its last instruction."""
        block = self.block(leader)
        return len(block.insns) - 1 if block.insns[-1].mnemonic == "call" and block.kind != "chunk" else None

    def refine(self, pending):
        """Finds the Facts and looks again at what they could change. True if something did."""
        self.find_facts()
        changed = False
        points = [p for leader in self.blocks for p in self.points(leader)]
        for point in points:
            old = self.results.get(point)
            if old and old[1] in DONE and len(old[0]) < 2 or self.used.get(point) == self.facts.get(point[0]):
                continue
            if point[0] in self.exactly and self.blocks[point[0]].kind == "jump" and point == max(self.points(point[0])):
                continue
            self.used[point] = self.facts.get(point[0])
            self.settle(point, pending)
            new = self.results[point]
            if old is None or (sorted(old[0]), old[1]) != (sorted(new[0]), new[1]):
                changed = True
        for leader, sides in list(self.sides.items()):
            if len(sides) < 2 or self.used.get(leader) == self.facts.get(leader) or leader in self.exactly:
                continue
            self.used[leader] = self.facts.get(leader)
            if len(self.branch(leader, self.blocks[leader])) < 2:
                changed = True
        if changed:
            self.edges = collections.defaultdict(set)
            for leader in self.blocks:
                for target in self.successors(leader):
                    self.add(leader, target)
        return changed or bool(self.queue)

    def branch(self, leader, block):
        """The sides of a conditional jump that can be reached."""
        if block.kind != "branch" or not block.insns[-1].mnemonic.startswith("j"):
            return block.next
        targets, status = self.run([leader])
        if status != "proven" or not set(targets) < set(block.next):
            targets = list(block.next)
        self.sides[leader] = targets
        return targets

    def one_way(self):
        """Conditional jumps that go the same way from every block that leads there."""
        sides = collections.defaultdict(set)
        for leader, targets in self.sides.items():
            sides[self.blocks[leader].site].update(targets)
        return {site: next(iter(t)) for site, t in sorted(sides.items()) if len(t) == 1}

    def settle(self, point, pending, longest=MAX_CHAIN):
        leader, index = point
        targets, status = self.resolve(point, longest)
        # Once a ret is taken to return within, it stays so: the Facts that showed it depend on
        # where it goes, and would otherwise go back and forth.
        within = self.results.get(point, (None, None))[1] == "returns" or self.returns_within(leader, proven=True)
        if status not in DONE and self.blocks[leader].kind == "ret" and self.returns and within:
            # Where a chunk returns is not known: lift compares what the ret pops with the
            # addresses that calls of chunks push, and goes on where it says if none is it.
            targets, status = sorted(self.returns), "returns"
            for target in targets:
                self.add(leader, target)
            pending.add(point)
            self.results[point] = targets, status
            return
        if status in DONE:
            pending.discard(point)
            for target in targets:
                if self.blocks[leader].insns[index].mnemonic == "call":
                    self.calls.add(target)
                else:
                    self.add(leader, target)
        else:
            pending.add(point)
            targets = []
        self.results[point] = targets, status

    def jump_results(self):
        """leader: (targets, status) of the computed jump that ends the block, for such blocks."""
        last = {}
        for leader, index in self.results:
            last[leader] = max(index, last.get(leader, index))
        return {leader: self.results[leader, index] for leader, index in last.items() if self.blocks[leader].kind in ("jump", "ret")}

    def two_way(self):
        """The blocks that end with a computed jump that has two targets."""
        return sorted(l for l, (targets, status) in self.jump_results().items() if status == "proven" and len(targets) == 2)

    def point_insn(self, point):
        """The address and mnemonic of the instruction at a point."""
        if point not in self.point_info:
            insn = self.blocks[point[0]].insns[point[1]]
            self.point_info[point] = insn.rva, insn.mnemonic
        return self.point_info[point]

    def sites(self, mnemonic):
        """Targets and status of each computed jump or call, over all blocks that lead there."""
        out = {}
        for point, (targets, status) in self.results.items():
            rva, name = self.point_insn(point)
            if name != mnemonic:
                continue
            entry = out.setdefault(rva, [set(), "proven"])
            entry[0].update(targets)
            if status != "proven" and entry[1] in DONE:
                entry[1] = status
        return {site: (sorted(t), s) for site, (t, s) in sorted(out.items())}

    def exact_sides(self, leader):
        """The sides of the branch, or targets of the computed jump, at the end of a block that
        the solver cannot rule out with exact products. It mostly times out with them, so this
        is only tried once the code was explored."""
        machine, node = self.run_once([leader], "none")
        machine.ctx.setSolverTimeout(EXACT_TIMEOUT)
        if leader in self.sides:
            options = self.sides[leader]
        else:
            options = self.jump_results()[leader][0]
        return [target for target in options if not machine.impossible(node, target)]

    def settle_exactly(self, jobs=1):
        """Looks again with exact products at the branches and computed jumps that can go more
        than one way, and at what fewer ways change. True if something did."""
        jumps = self.jump_results()
        leaders = sorted(
            [leader for leader, sides in self.sides.items() if len(sides) > 1]
            + [leader for leader, (targets, status) in jumps.items() if status == "proven" and len(targets) > 1]
        )
        changed = False
        for leader, left in zip(leaders, parallel_map(Resolver.exact_sides, self, leaders, jobs)):
            if not left:
                continue  # it has to go somewhere: the semantics or the facts are wrong
            self.exactly.add(leader)
            if leader in self.sides:
                changed |= len(left) < len(self.sides[leader])
                self.sides[leader] = left
            else:
                point = max(self.points(leader))
                targets, status = self.results[point]
                changed |= len(left) < len(targets)
                self.results[point] = left, status
        if changed:
            self.edges = collections.defaultdict(set)
            for leader in self.blocks:
                for target in self.successors(leader):
                    self.add(leader, target)
            self.explore(sorted(self.entries))
        return changed

    def finish(self, exact=False, conditions=False, jobs=1):
        """What follows explore(), if asked for: settle_exactly(), then the conditions."""
        if exact:
            self.settle_exactly(jobs)
        if conditions:
            from . import conditions as found

            found.find(self, jobs)

    def merge(self, other):
        """Adds what another resolver found, from other entries of the same image.

        Blocks merged in keep only their kind, last instruction and successors, not their
        instructions: that would take gigabytes for a whole driver.
        """
        for leader, facts in other["facts"]:
            facts = facts and Facts(*facts)
            if leader in self.blocks:  # what holds for both
                known = self.facts.get(leader)
                facts = known and facts and known.join(facts)
            self.facts[leader] = facts
        for leader, kind, site, successors in other["blocks"]:
            self.blocks.setdefault(leader, Block(None, kind, site, successors))
        self.exactly.update(other["exactly"])
        self.point_info.update({tuple(point): tuple(info) for point, info in other["points"]})
        for (leader, index), (targets, status) in other["results"]:
            old = self.results.get((leader, index))
            if old:
                targets = sorted(set(targets) | set(old[0]))
                status = status if old[1] in DONE else old[1]
            self.results[leader, index] = targets, status
        for leader, targets in other["sides"]:
            self.sides[leader] = sorted(set(targets) | set(self.sides.get(leader, ())))
        self.calls.update(other["calls"])
        self.entries.update(other["entries"])
        for leader, condition in other["conditions"]:
            # Entries that reach a block can know different things there: a condition holds if
            # each entry that reached the block found it.
            if self.conditions.get(leader, condition) != condition:
                condition = None
            self.conditions[leader] = condition
        self.havocked.update(other["havocked"])

    def found(self):
        """What explore() found, in a form that merge() takes and processes can pass."""
        return {
            "blocks": [(leader, b.kind, b.site, b.next) for leader, b in sorted(self.blocks.items())],
            "points": [(point, self.point_insn(point)) for point in sorted(self.results)],
            "results": sorted(self.results.items()),
            "sides": sorted(self.sides.items()),
            "calls": sorted(self.calls),
            "entries": sorted(self.entries),
            "havocked": dict(self.havocked),
            "conditions": sorted(self.conditions.items()),
            "facts": [(leader, self.facts.get(leader)) for leader in sorted(self.blocks)],
            "exactly": sorted(self.exactly),
        }



WORKER = {}
SHARED = {}


def call_shared(item):
    return SHARED["function"](SHARED["resolver"], item)


def parallel_map(function, resolver, items, jobs):
    """function(resolver, item) for each item, in jobs processes that are forks of this one."""
    if jobs <= 1:
        return [function(resolver, item) for item in items]
    SHARED.update(function=function, resolver=resolver)
    with multiprocessing.get_context("fork").Pool(jobs) as pool:
        return pool.map(call_shared, items, chunksize=1)


def explore_one(arguments):
    """Explores the code from one entry, in a worker process."""
    path, timeout, limit, options, entry = arguments
    if WORKER.get("path") != path:
        WORKER.update(path=path, image=Image(path))
    resolver = Resolver(WORKER["image"], timeout, limit)
    try:
        resolver.explore([entry])
        resolver.finish(**options)
    except Exception as error:  # a bug for one entry should not end the others
        return entry, None, f"{type(error).__name__}: {error}"
    return entry, resolver.found(), None


def explore_all(path, image, entries, timeout, limit, jobs, follow_calls, options):
    """Explores from each entry on its own, in jobs processes, and merges what was found.

    Code that several entries reach is looked at once for each of them.
    """
    resolver = Resolver(image, timeout, limit)
    done, todo, started = set(), list(entries), time.time()
    with ProcessPoolExecutor(jobs) as pool:
        running = set()
        while todo or running:
            while todo and len(running) < jobs * 4:
                entry = todo.pop(0)  # in the order given
                if entry not in done:
                    done.add(entry)
                    running.add(pool.submit(explore_one, (path, timeout, limit, options, entry)))
            finished, running = wait(running, return_when=FIRST_COMPLETED)
            for future in finished:
                entry, found, error = future.result()
                if error:
                    resolver.failed[entry] = error
                    print(f"{entry:#x} failed: {error}", file=sys.stderr, flush=True)
                    continue
                resolver.merge(found)
                if follow_calls:
                    todo += [c for c in found["calls"] if c not in done and image.is_code(c)]
                print(f"{len(done) - len(running)} of {len(done) + len(todo)} entries, "
                      f"{len(resolver.blocks)} blocks, {time.time() - started:.0f}s", file=sys.stderr, flush=True)
    return resolver
