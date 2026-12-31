"""Finds the blocks of an obfuscated function and where its computed jumps and calls go."""

import collections
import contextlib
import functools
import heapq
import os
import time

from capstone import CS_AC_WRITE
from capstone import x86_const as cx

from ..base import stopping, workers
from ..base.solver import AST_NODE, SOLVER_STATE, MemoryAccess
from ..base.stopping import OutOfTime
from ..base.store import worked
from ..machine.segment import LiftError, Segment, strip
from ..machine.semantics import CALLEE_SAVED, ENTRY, FLAGS, GENERAL, LEAVES, STACK, XMM, Facts, Machine, entry_of
from ..program.image import Image, direct_target, is_branch, is_chunk_call
from ..program.jumps import DONE, LATE, Jump, joined, unsolved, weakest

MAX_BLOCK = 20000  # instructions, but for direct jumps: the entry of a program can be a chain of 65536. Hashes in a row take some thousand
MAX_INLINE = 60
MAX_CHAIN = 6
UNSURE = "goes to a function that a file of names says to give an import, but not known to return from there to the caller"
BRIEF = 2  # the same of a jump of which a run showed where it goes: hardly any needs more, and those that no path proves take the longest
MAX_PASSES = 256  # passes of a loop that induct() unrolls before it can leave
MAX_SOLVED = 72  # passes that run_loop() asks the solver about: a mask or a carry is gone after 64
MAX_SOLVED_AGAIN = 16  # the same, for a loop that went round more often once: it counts
MAX_ROUNDS = 8  # of finding Facts and looking again with them
HOME = 0x28  # from rsp at the entry to the arguments on the stack
AHEAD = 4  # points for which it is worth to have processes: to begin some takes as long as an easy one
MOST_AHEAD = 500  # blocks that first_look() takes at a time: some lead to code that is never reached
PATIENT_TIMEOUT = 5000  # ms, to show that a jump has no more targets than those found
LAST_TIMEOUT = 20000  # ms, for the same where a run showed only one target: this is done once
MAX_PATIENT = 4  # ways into a block that get as long
EXACT_TIMEOUT = 10000  # ms, for each side of a branch with exact products


Block = collections.namedtuple("Block", "insns kind site next")


class Clock:
    """When to stop, for a Resolver and those that look at callees for it. Any one runs out when the user asks for the end.

    Seconds are of processor time: by the clock on the wall, a busy machine would give up more, and what is
    found would depend on what else runs. With several processes, each counts what it does, and what was done before it began.
    """

    def __init__(self, seconds=None, outer=None, whole=False):
        """outer: another Clock, which stops this one too. whole: whether what it is for is to be done also when the user asks for the end."""
        self.seconds, self.outer, self.whole = seconds, outer, whole
        self.began, self.process, self.before, self.used = worked(), os.getpid(), 0, 0

    def left(self):
        """The seconds that are left, or None where there is no limit."""
        if self.process != os.getpid():  # a fork starts at 0
            self.began, self.process, self.before = 0, os.getpid(), self.used
        self.used = self.before + worked() - self.began
        found = [self.seconds - self.used] if self.seconds is not None else []
        if self.outer is not None and (outer := self.outer.left()) is not None:
            found.append(outer)
        return min(found, default=None)

    def stop(self):
        self.seconds = -1

    def ran_out(self):
        return stopping.asked() and not self.whole or (left := self.left()) is not None and left < 0

    def check(self):
        if self.ran_out():
            raise OutOfTime


class Resolver:
    """Finds the blocks of the code from some entries and where its computed jumps and calls go.

    A point is where control goes to a computed address: (leader, index) for the instruction at
    that index of the block, a jump at its end or a call inside it.
    """

    def __init__(self, image, timeout, limit=0, propagate=True, summaries=None, presume=None):
        self.image, self.timeout, self.limit, self.propagate = image, timeout, limit, propagate
        self.presume = presume  # options of points.presume_jump, if resolve() may presume targets
        self.presumed = {}  # leader of a block whose jump's target resolve() presumed: what of it
        self.presuming = False  # whether resolve() presumes now (explore, once nothing else changes)
        self.point_info = {}  # point: (rva, mnemonic) of its instruction
        self.facts = {}  # leader: Facts at its start, from the blocks that lead there
        self.used = {}  # point or leader of a conditional jump: the Facts its result was found with
        self.stale = set()  # those of a file whose result was found with other Facts than it has, as the time ran out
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
        self.elsewhere = {}  # leader of a block that ends with a ret: (Facts, targets of its calls, what returns_within found)
        self.returns = set()  # the addresses that calls of chunks push
        self.tailcalls = {}  # leader of a block whose jump is a call: (callee, where it returns to)
        self.partly = True  # whether explore() goes on along the ways of jumps that settle_partly finds
        self.patience = None  # seconds of work after which explore() follows no more of those ways, if limited
        self.clock = Clock()  # explore() stops when it runs out, with what it has until then
        self.jobs, self.looked = 1, {}  # processes that ahead() may use; {point: what ahead() went by when it last had it looked at}
        self.callee_patience = None  # seconds of work after which summaries gives up a callee, if limited
        self.given_up = set()  # those callees: taken to follow the calling convention, as unknown ones are
        self.gives = {}  # {callee that is said to give the address of an import: its name}, see takes()
        self.by_convention = {}  # {callee of which some ways are not known, and which is taken to follow it, too: why}, see summaries
        self.stopped = {}  # why it did not come to its end: {"time", "killed", "limit" or "patience": a sentence}
        self.partial = {}  # leader of a block whose jump resolve() cannot settle: the targets known (settle_partly)
        self.basis = {}  # leader of a block whose targets, or that its jump is a call, feedback found: see jumps.py
        self.went = {}  # site of a jump: where it went in runs (feedback), which resolve() takes if it cannot settle it
        self.varied = {}  # those of went where only runs from made-up values went
        self.patient_timeout = PATIENT_TIMEOUT
        self.tried = {}  # point of a jump that ran: (the Facts that try_in_full() tried it with, what that proved or None)
        self.only_follow = False  # whether explore() only follows the code: without Facts, and with short tries of what is hard
        self.new_code = False  # whether explore() stopped as the Facts led to new code, for the runs to be followed there first
        self.settled_with = {}  # point: the Facts that settle used last, None where no entry reached it
        self.ran = {}  # what run() depends on: what it gave
        self.hints = {}  # the same: what else can settle it, "time" (patiently) or a "table" (from_table)
        self.open_for = set()  # that of the path that run_afresh() runs
        self.patient = {}  # the same, with the time that patiently() gives the solver
        self.reached = set()  # the blocks that find_facts reached from the entries
        self.sided_reached = set()  # branches whose sides refine found where they were reached
        self.summaries_of_loops = {}  # leader: loop_summary()
        self.hard_loops = set()  # those that the solver gave up something of, as in unsolved
        self.afters = {}  # what facts_after() depends on: what it gave
        self.long_loops = set()  # the loops that run_loop left after MAX_SOLVED passes
        self.starts = None  # the functions of the unwind data
        self.summaries = summaries  # what callees are proved to do; made when first needed
        self.remembered = None  # a remembered.Paths, which keeps ran, afters and patient for the next time
        self.unknown = {}  # ("ran", "afters" or "patient", key there): what making it added to havocked
        self.uncounted = set()  # those of them that an earlier run made, and that havocked does not have yet
        self.unsolved = set()  # what could be known of blocks, had the solver not given up, as in jumps.unsolved()
        self.unsolved_in = {}  # as unknown, but what making it added to unsolved
        self.sites_in = {}  # {leader: (its Block, calls_in())}
        self.ends = {}  # {leader: the point of what ends the block}, of those that merge() took

    def takes(self, gives):
        """Takes the word of a file of names for what some callees give: they are not looked at, as those that are given up."""
        self.gives.update(gives)
        self.given_up.update(gives)

    def inline(self, rva):
        """The instructions of a function without branches or calls (or LEAVES), or None, as of one of which it is known what it gives."""
        out = []
        if rva in self.gives:
            return None
        while len(out) < MAX_INLINE:
            insn = self.image.insn(rva)
            if not insn:
                return None
            out.append(insn)
            if insn.mnemonic == "ret":
                return out
            if insn.mnemonic in ("call", "int3", "ud2", "hlt") or insn.mnemonic in LEAVES or is_branch(insn):
                return None
            rva += insn.size
        return None

    def block(self, leader):
        """Decodes from leader to the next branch, through direct jumps."""
        if leader in self.blocks and self.blocks[leader].insns is not None:
            return self.blocks[leader]
        # Blocks that were merged or loaded are decoded again, and stay what they were: a file can be from before it was known what a callee gives.
        was = self.blocks.get(leader)
        insns, rva, seen = [], leader, set()
        kind, successors, jumps = "bad code", (), 0
        while len(insns) - jumps < MAX_BLOCK and rva not in seen and self.image.is_code(rva):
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
                jumps += 1
            elif is_branch(insn):
                kind, successors = "branch", (direct_target(insn), rva)
                break
            elif insn.mnemonic == "call" and is_chunk_call(self.image, insn) and (direct_target(insn) not in self.gives or was and (was.kind, was.site) == ("chunk", insn.rva)):
                kind, successors = "chunk", (direct_target(insn),)
                self.chunked = True
                self.returns.add(rva)
                break
            elif insn.mnemonic == "ret":
                kind = "ret"
                break
            elif insn.mnemonic in ("int3", "ud2", "iretq"):  # not hlt, which goes on after an interrupt
                kind = "stop"
                break
        else:
            if rva in seen:
                kind, successors = "loop", (rva,)
            elif self.image.is_code(rva):
                kind = "too long"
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
        where the facts say that rsp is not where it was at the entry (code can push an address
        and return to it), and where they do not say and the function calls chunks. With proven,
        only the former."""
        facts = self.facts.get(leader)
        if facts is None or facts.rsp is None:
            return self.chunked and not proven
        calls = tuple(self.results.get((leader, i), ((), None)) for i, insn in enumerate(self.block(leader).insns[:-1]) if insn.mnemonic == "call")
        known = self.elsewhere.get(leader)
        if known is None or known[0] != facts or known[1] != calls:
            try:
                machine, _ = self.run_once([leader], "all")  # with the ret: it pops the return address
            except OutOfTime:
                if not self.out_of_time:
                    raise
                return self.chunked and not proven  # not known: what was found until then is being written
            offset = machine.stack_offset(machine.ctx.getRegisterAst(machine.ctx.registers.rsp))
            pops = self.block(leader).insns[-1].raw.operands
            known = self.elsewhere[leader] = facts, calls, offset is None or not machine.framed or offset != 8 + (pops[0].imm if pops else 0)
        return known[2]

    def returns_of(self, leader):
        """Where the ret that ends a block may return to, if it is that of a chunk: after the
        calls of the chunks that it is part of. Those are the ones whose code leads to it, with
        each call of a chunk on the way taken to come back. None, where it is part of no chunk (or
        not yet): it returns to the function's caller then, whatever rsp was taken to be."""
        out = set()
        for block in list(self.blocks.values()):
            if block.kind != "chunk":
                continue
            seen, stack = set(), list(block.next)
            while stack and leader not in seen:
                at = stack.pop()
                # At the address that the call pushed it has come back: one that pops it and jumps there does.
                if at in seen or at not in self.blocks or at == block.site + 5:
                    continue
                seen.add(at)
                inner = self.blocks[at]
                if inner.kind == "chunk":
                    stack.append(inner.site + 5)
                elif inner.kind != "ret":
                    stack += self.successors(at)
            if leader in seen:
                out.add(block.site + 5)
        return sorted(out)

    def call_effects(self, leader, index, insn):
        """What a call may change, as Machine.call takes it: whether memory (its callee is not
        proved to write only its own frame), and the registers it is proved to give back. A
        callee that is not one known place of the driver (a kernel function, or one that a
        pointer the driver computes says) is assumed to give back the registers that the
        calling convention says it keeps (CALLEE_SAVED): lift checks it after the call."""
        target = direct_target(insn)
        if target is None:
            targets, status = self.results.get((leader, index), ([], None))
            if status != "proven" or len(targets) != 1:
                return True, CALLEE_SAVED
            target = targets[0]
        return self.callee_effects(target)

    def callee_effects(self, target):
        if target is None:  # a function outside, called through a pointer: by the calling convention
            return True, frozenset(CALLEE_SAVED)
        if self.summaries is None:
            from .summaries import Summaries
            self.summaries = Summaries(self.image, self.timeout, self.presume, self.given_up, self.gives)
        self.summaries.clock, self.summaries.patience = self.clock, self.callee_patience
        changes, kept = not self.summaries.writes_only_own_frame(target)[0], self.summaries.preserved(target)[0]
        if target in self.summaries.by_convention:
            self.by_convention[target] = self.summaries.by_convention[target]
        else:  # an earlier run knew less of it
            self.by_convention.pop(target, None)
        return changes, kept

    def calls_in(self, leader):
        """[(position, instruction, whether where it goes is computed)] of the calls in a block that are not inlined."""
        block = self.block(leader)
        if leader not in self.sites_in or self.sites_in[leader][0] is not block:
            calls = [(position, insn, direct_target(insn)) for position, insn in enumerate(block.insns) if insn.mnemonic == "call"]
            self.sites_in[leader] = block, [(position, insn, to is None) for position, insn, to in calls if to is None or self.inline(to) is None]
        return self.sites_in[leader][1]

    def depends_on(self, path, index=None, free=False):
        """What the targets of a path of blocks depend on, to look up what was found for it: also what the calls that
        run_once() comes to may change, which is something else once a callee is given up."""
        calls, effects = [], []
        for number, leader in enumerate(path):
            last = number == len(path) - 1
            stop = index if last and index is not None else len(self.block(leader).insns) - 1
            for position, insn, computed in self.calls_in(leader):
                if computed:
                    targets, status = self.results.get((leader, position), (None, None))
                    calls.append((tuple(targets or ()), status))
                if position < stop:
                    effects.append(self.call_effects(leader, position, insn))
            if leader in self.tailcalls and (not last or index is None):
                effects.append(self.callee_effects(self.tailcalls[leader][0]))
        return (tuple(path), index, free, self.facts.get(path[0]), tuple(calls), tuple(effects), tuple(self.tailcalls.get(leader) for leader in path), self.chunked)

    def run(self, path, index=None, free=False):
        """What run_afresh gives, which is looked up where nothing that it depends on has changed:
        the solver takes most of the time, and jumps that stay open are looked at in each round."""
        key = self.depends_on(path, index, free)

        def afresh():
            self.open_for = set()
            found = self.run_afresh(path, index, free)
            self.hints[key] = self.open_for
            return found

        targets, status = self.look_up("ran", key, afresh)
        return list(targets), status

    def look_up(self, name, key, make):
        """What ran, afters or patient has for a key: what make() gives, where that is not there yet."""
        known = getattr(self, name)
        if key not in known and self.remembered is not None:
            self.remembered.look(name, key)
        if key not in known:
            before, outer, self.unsolved = self.havocked.copy(), self.unsolved, set()
            try:
                known[key] = make()
            finally:
                unsolved, self.unsolved = self.unsolved, outer | self.unsolved
            if unknown := self.havocked - before:
                self.unknown[name, key] = unknown
            if unsolved:
                self.unsolved_in[name, key] = unsolved
            if self.remembered is not None:
                self.remembered.made(name, key)
        elif (name, key) in self.uncounted:
            self.uncounted.remove((name, key))
            self.havocked.update(self.unknown[name, key])
        self.unsolved |= self.unsolved_in.get((name, key), set())
        return known[key]

    def run_afresh(self, path, index=None, free=False):
        """The targets of a path of blocks: of its last jump, or of the call at index of the last block,
        where control goes along the path; with free, where it goes along it but for the last
        step, into the last block, which it is not known to take.

        Products are treated as unknown at first: conditions compare hashes, which solvers cannot
        invert. That can only add targets, so a proof still holds, and targets that the exact
        values rule out are dropped. Where that proves nothing, and the exact values can go to a
        place that is no code, nothing else would: it takes less to be known. The sign bits that
        a hash ends in are taken as unknown, too (Machine.hide_bit): first for the algebra alone,
        which is much faster than a solver that gives up.
        """
        machines, at = {}, (path[-1], len(self.block(path[-1]).insns) - 1 if index is None else index)

        def not_settled():
            if any(machine.gave_up for machine, _ in machines.values()):
                self.unsolved.add((*at, "fewer" if index is None and self.block(path[-1]).kind == "branch" else "open"))
            return first

        def run(abstract):
            if abstract not in machines:
                machines[abstract] = self.run_once(path, abstract, index, free=free)
            return machines[abstract]

        machine, node = run("all")
        targets, status = machine.targets(node)
        settled, abstract = ("proven", "import", "not code"), "all"
        if status not in settled:
            first = targets, status
            exact, node = run("none")
            tried = exact.targets(node)
            if tried[1] == "solver gave up" and tried[0]:
                self.open_for.add("time")
            if exact.from_elements(node):
                self.open_for.add("table")
            if tried[1] == "depends on unknown values":
                return not_settled()
            machine, node = run("bits")
            if (few := machine.few_targets(node)) is not None:
                abstract, (targets, status) = "bits", few
            else:
                for abstract in ("none", "hashes", "bits") if machine.hidden else ("none", "hashes"):
                    machine, node = run(abstract)
                    targets, status = tried if abstract == "none" else machine.targets(node)
                    if status in settled:
                        break
                else:
                    return not_settled()
        # Exact values rarely rule out a target before the solver gives up, so they are only
        # tried where there are more targets than a condition gives, or where hidden bits gave
        # them, which can be ones that the code never has.
        enough = {"hashes": 2, "none": 2 if abstract == "bits" else 3}
        for abstract in enough:
            if len(targets) < enough[abstract]:
                break
            machine, node = run(abstract)
            before = machine.gave_up
            targets = [t for t in targets if not machine.impossible(node, t)]
            if machine.gave_up > before:
                self.unsolved.add((*at, "fewer"))
        return targets, status

    def run_once(self, path, abstract, index=None, observe=None, free=False, timeout=None):
        """The state at the end of a path of blocks and the address that control goes to there.

        With index, the path ends before that instruction of its last block, a computed call.
        observe is called with the machine and each instruction of the path once it has run,
        other than calls.
        """
        machine = Machine(self.image, timeout or self.timeout, abstract, self.facts.get(path[0]))
        return machine, self.run_path(machine, path, index, observe, free)

    def run_path(self, machine, path, index=None, observe=None, free=False, loops=True):
        """Runs a path of blocks on a machine, as run_once: the address that control goes to.
        The machine's path requires that each block goes on to the next (see run). A loop that
        it enters and leaves (one block that loop_summary describes, once on the path) is run
        until it leaves, unless not loops."""
        for number, leader in enumerate(path):
            self.clock.check()
            block = self.block(leader)
            last = number == len(path) - 1
            stop = index if last and index is not None else len(block.insns) - 1
            # A loop that the path enters and leaves runs until it leaves (see run_loop).
            if (loops and not last and path[number + 1] != leader and (number == 0 or path[number - 1] != leader)
                    and not (free and number == len(path) - 2) and (summary := self.loop_summary(leader)) is not None):
                self.run_loop(machine, leader, summary, path[number + 1])
                continue
            for position, insn in enumerate(block.insns[: stop if last else len(block.insns) - 1]):
                if insn.mnemonic == "call":
                    target = direct_target(insn)
                    body = self.inline(target) if target is not None else None
                    if body is None:
                        memory, keep = self.call_effects(leader, position, insn)
                        machine.call(memory=memory, keep=keep)
                        machine.note_returned(insn)
                    else:
                        for inner in (insn, *body):
                            machine.step(inner)
                elif insn.mnemonic != "jmp" and not is_branch(insn):
                    machine.step(insn)
                    if observe:
                        observe(machine, insn)
            if not last and block.kind in ("chunk", "ret"):
                machine.step(block.insns[-1])  # the call pushes, the ret pops
            if not last and not (free and number == len(path) - 2) and leader not in self.tailcalls:
                follow = self.image.base + path[number + 1]
                if block.kind == "branch":
                    machine.step(block.insns[-1])
                    machine.require(machine.ctx.getRegisterAst(machine.ctx.registers.rip), follow)
                elif block.kind == "jump":
                    machine.require(self.target_ast(machine, block.insns[-1]), follow)
                elif block.kind == "ret":
                    machine.require(machine.ctx.getRegisterAst(machine.ctx.registers.rip), follow)
            if leader in self.tailcalls and (not last or index is None):
                returns = self.tail_call(machine, leader)
                if last:
                    self.havocked.update(machine.havocked)
                    return returns
        self.havocked.update(machine.havocked)
        insn = block.insns[stop]
        if index is None and block.kind == "ret":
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

    def leaves(self, leader):
        """Whether the jump that ends a block leaves the function through a pointer that the
        driver keeps in a writable global (the kernel routines that it looked up), with rsp where
        it was at the entry: a tail call, to a place that is not known. Wherever that is, it
        returns to the function's caller, if it does."""
        block = self.block(leader)
        if block.kind != "jump":
            return False
        where = self.pointer_read(block)
        if where is None or not self.image.flags(where) or self.image.is_constant(where) or where in self.image.imports:
            return False
        return self.at_entry_rsp(leader)

    def leaves_to_read(self, leader):
        """Whether the jump that ends a block leaves the function to a pointer that the function
        read, from a place that is not known (`jmp [vtable + 8]`), a global, or an argument on
        the stack: a tail call, as in leaves(). As a jump within the function can read its target
        too, the function must have had a frame, and have given it back, all registers that a
        function has to give back must be as at the entry, and the pointer must not come from a place that says that it is of the function: read-only
        data, an element of an array, or the function's own frame."""
        if self.block(leader).kind != "jump" or not self.at_entry_rsp(leader):
            return False
        machine, node = self.run_once([leader], "none")
        registers = machine.ctx.registers
        if not any(address < STACK for address in machine.known):
            return False
        if any(entry_of(machine.ctx.getRegisterAst(getattr(registers, name)), 64) != name for name in CALLEE_SAVED if not name.startswith("xmm")):
            return False
        load = machine.load_of(node)
        if load is None:
            return False
        where, address, _, known, indexed = load
        global_at = lambda address: bool(self.image.flags(address - self.image.base)) and not self.image.is_constant(address - self.image.base)
        if known:
            offset = machine.stack_offset(where)
            if offset is not None:
                return offset >= HOME  # further down are the return address and the slots for registers
            return global_at(address)
        if not indexed and machine.values(where, 2, global_at):
            return True
        ast = machine.ctx.getAstContext()
        of_image = lambda value: self.image.flags(value - self.image.base)
        return not indexed and not any(of_image(number.evaluate()) for number in ast.search(where, AST_NODE.BV))

    def from_table(self, leader, longest):
        """The targets of the jump that ends a block where it goes to what a read-only table
        holds, on all ways into the block of up to longest blocks, which say how far into the
        table it can be (`cmp ecx, 7; ja other` before `jmp [table + 8*rcx]`), or None."""
        if self.block(leader).kind != "jump":
            return None
        for length in range(1, longest + 1):
            paths = self.paths(leader, length)
            if paths is None:
                return None
            found = set()
            for path in paths:
                self.run(path)
                if "table" not in self.hints[self.depends_on(path)]:
                    break
                machine, node = self.run_once(path, "none")
                targets = machine.table_values(node, lambda value: self.image.is_code(value - self.image.base))
                if targets is None:
                    break
                found.update(target - self.image.base for target in targets)
            else:
                return sorted(found)
        return None

    def patiently(self, leader, longest):
        """The targets of the jump that ends a block, where the solver found some on each way into
        it, but gave up before it had shown that there are no more: it gets longer for that. None
        where that is not enough, too."""
        if self.block(leader).kind != "jump":
            return None
        for length in range(1, longest + 1):
            paths = self.paths(leader, length)
            if paths is None:
                return None
            found, hard = set(), []
            for path in paths:
                targets, status = self.run(path)
                if status == "proven":  # one that leaves the function has no targets that would say so
                    found.update(targets)
                    continue
                key = self.depends_on(path)
                if "time" not in self.hints[key]:
                    break
                hard.append((key, path))
            else:
                if len(hard) > MAX_PATIENT:
                    return None
                for key, path in hard:
                    ms = PATIENT_TIMEOUT if self.patient.get((key, PATIENT_TIMEOUT), ((), None))[1] == "proven" else self.patient_timeout

                    def longer():
                        machine, node = self.run_once(path, "none", timeout=ms)
                        return machine.targets(node)

                    targets, status = self.look_up("patient", (key, ms), longer)
                    if status != "proven":
                        return None
                    found.update(targets)
                return sorted(found)
        return None

    def leaves_to_given(self, leader):
        """Whether the jump that ends a block leaves the function to an address that a register
        had at the entry: the protector's functions share pieces that keep all registers, and
        then go where the register that each function gives says. Not where the same jump is
        known to go on in the function from another block."""
        if self.block(leader).kind != "jump" or not self.at_entry_rsp(leader):
            return False
        if any(self.blocks[l].site == self.blocks[leader].site and found for (l, _), (found, _) in self.results.items() if l in self.blocks):
            return False
        return entry_of(self.run_once([leader], "all")[1], 64) is not None

    def leaves_to_returned(self, leader, longest=4):
        """Whether the jump that ends a block leaves the function to an address that a call
        returned, on all ways into the block: `call FIND; add rsp, 0x38; jmp rax`. The function
        has to have a frame at the call, and rsp to be where it was at the entry at the jump: the
        protector's `call CHUNK; jmp REG` also goes where a call says, but on in the function."""
        if self.block(leader).kind != "jump" or not self.at_entry_rsp(leader):
            return False
        for length in range(1, longest + 1):
            paths = self.paths(leader, length)
            if paths is None:
                return False
            if all(self.goes_to_returned(path) for path in paths):
                return True
        return False

    def goes_to_returned(self, path):
        machine, node = self.run_once(path, "all")
        while node.getType() == AST_NODE.REFERENCE:
            node = node.getSymbolicExpression().getAst()
        if not machine.framed or node.getType() != AST_NODE.VARIABLE:
            return False
        return machine.returned.get(node.getSymbolicVariable().getId(), 0) < 0

    def pointer_read(self, block):
        """The RVA that a block's computed jump loads its target from, unchanged, or None if that
        is not one address that the block has as a constant."""
        op = block.insns[-1].raw.operands[0]
        if op.type == cx.X86_OP_MEM and op.mem.base == cx.X86_REG_RIP and not op.mem.index:
            return block.insns[-1].rva + block.insns[-1].size + op.mem.disp
        # From the last call on: what it leaves is not known.
        calls = [number for number, insn in enumerate(block.insns) if insn.mnemonic == "call"]
        machine = Segment(self.image)
        try:
            for insn in block.insns[calls[-1] + 1 if calls else 0 : -1]:
                if insn.mnemonic != "jmp":
                    machine.step(insn)
            node = strip(machine.target(block.insns[-1]))
        except LiftError:
            return None
        if node.getType() != AST_NODE.VARIABLE:
            return None
        event = machine.loads.get(node.getSymbolicVariable().getId())
        if event is None:
            return None
        _, _, address, size = machine.events[event]
        return address.evaluate() - self.image.base if size == 8 and not address.isSymbolized() else None

    def at_entry_rsp(self, leader):
        """Whether the facts put rsp, before the jump that ends a block, where it was at the entry."""
        facts = self.facts.get(leader)
        if facts is None or facts.rsp is None:
            return False
        machine, _ = self.run_once([leader], "all")
        return machine.framed and machine.stack_offset(machine.ctx.getRegisterAst(machine.ctx.registers.rsp)) == 0

    def tail_call(self, machine, leader):
        """What the jump of a block that tailcalls has does: the callee runs, and returns to
        where the call that entered the chunk would have. That address, as a node."""
        callee, back = self.tailcalls[leader]
        memory, keep = self.callee_effects(callee)
        machine.call(memory=memory, keep=keep)
        machine.move_rsp(8)  # its ret pops
        return machine.ctx.getAstContext().bv(self.image.base + back, 64)

    def tail_call_of(self, leader, targets):
        """Where the jump that ends a block goes to the start of another function with an address
        of code on top of the stack, that a call of a chunk of this one or a push left there: it is a
        call of that function, which returns there (a thunk: it computes where the stub goes on, and
        jumps to what the stub calls). That address, or None; and None where the stub goes on through a
        register (jmp REG) that the callee is not proved to give back: the jump is followed as
        one within the function then, which sees more of it."""
        if self.blocks[leader].kind != "jump" or len(targets) != 1:
            return None
        if self.starts is None:
            self.starts = set(self.image.functions()) | self.image.helpers() | self.gives.keys()
        callee = targets[0]
        facts = self.facts.get(leader)
        if callee not in self.starts or callee in self.entries or facts is None or facts.rsp is None:
            return None
        machine, _ = self.run_once([leader], "all")
        if machine.stack_offset(machine.ctx.getRegisterAst(machine.ctx.registers.rsp)) is None or not machine.framed:
            return None
        rsp = machine.ctx.getRegisterAst(machine.ctx.registers.rsp)
        machine.prepare_read(rsp.evaluate(), 8, False)
        top = machine.ctx.getMemoryAst(MemoryAccess(rsp.evaluate(), 8))
        back = (self.always_on_top(leader) if top.isSymbolized() else top.evaluate()) or 0
        back -= self.image.base
        if back not in self.returns and not self.image.is_code(back):
            return None
        last, written = self.image.insn(back), set()
        while last is not None and last.mnemonic not in ("jmp", "ret") and not is_branch(last) and last.mnemonic != "call":
            written.update(last.raw.reg_name(r) for r in last.raw.regs_access()[1])
            last = self.image.insn(last.rva + last.size)
        if last is not None and last.mnemonic == "jmp" and last.raw.operands[0].type == cx.X86_OP_REG:
            register = last.raw.reg_name(last.raw.operands[0].reg)
            if register not in written and register not in self.callee_effects(callee)[1]:
                return None
        return back

    def always_on_top(self, leader):
        """The address of code that is on top of the stack at the end of a block, computed there, or None."""
        machine, _ = self.run_once([leader], "none")
        rsp = machine.ctx.getRegisterAst(machine.ctx.registers.rsp)
        offset = machine.stack_offset(rsp)
        if offset not in machine.code_on_stack():
            return None
        return machine.always(machine.ctx.getMemoryAst(MemoryAccess(STACK + offset, 8)))

    def target_ast(self, machine, insn):
        """The address that a jump or call to a register or to memory goes to."""
        op = insn.raw.operands[0]
        if op.type == cx.X86_OP_REG:
            return machine.ctx.getRegisterAst(getattr(machine.ctx.registers, insn.raw.reg_name(op.reg)))
        machine.ctx.setConcreteRegisterValue(machine.ctx.registers.rip, self.image.base + insn.rva)
        address, unknown = machine.address(insn, op.mem)
        machine.prepare_read(address, 8, unknown, machine.at)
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
                if path[0] in before and self.loop_summary(path[0]) is not None:
                    before = before - {path[0]}  # run_loop runs it until it leaves
                if not before or path[0] in self.entries:
                    longer.append(path)
                    continue
                longer += [[p, *path] for p in before]
                grew = True
            if not grew or len(longer) > 16:
                return None
            paths = longer
        return paths

    def ahead(self, what):
        """Has processes look at points, and leaders of conditional jumps, that this one is about to settle, each by itself. Only what they find of
        paths is kept, by all that it depends on. So this one still does everything in its order, and what comes out is the same for any number of
        them, but it mostly has to look that up. Where something else is known by the time that it gets there, it asks the solver itself."""
        if self.jobs == 1 or self.remembered is None or len(what) < AHEAD:
            return
        path_to = lambda one: ([one[0]], self.index_in(one)) if isinstance(one, tuple) else ([one], None)
        is_open = lambda path: self.ran.get(self.depends_on(*path), ((), None))[1] not in DONE
        for one in what:
            self.depends_on(*path_to(one))  # what callees do is known then, and not found by each process again
        self.run_ahead([path_to(one) for one in what])
        hard = [one for one in what if isinstance(one, tuple) and is_open(path_to(one))]
        # A few take as long as all others together, as each longer path does. So these are run at the same time, once one of two blocks shows nothing.
        unsolved, self.unsolved, far = self.unsolved, set(), hard  # of what may never be asked for
        for lengths in (2,), range(3, MAX_CHAIN + 1):
            paths = [(point, (paths[0], self.index_in(point))) for point in far for length in lengths if length <= self.how_far(point, MAX_CHAIN) and (paths := self.paths(point[0], length))]
            self.run_ahead([path for _, path in paths])
            far = [point for point, path in paths if is_open(path)]
        self.unsolved = unsolved
        parallel_map(lambda resolver, point: resolver.resolve(point) and None, self, hard, self.jobs, partly=True)

    def run_ahead(self, paths):
        """paths: what run() takes."""
        parallel_map(lambda resolver, path: resolver.run(*path) and None, self, paths, self.jobs, partly=True)

    def first_look(self):
        """The same for blocks that are not found yet: those in the queue, and those that branches, and jumps of which runs showed where they go, lead
        to from there, once there are enough of them. Some may never be reached."""
        if self.jobs == 1 or self.remembered is None or self.queue[0] in self.looked or self.queue[0] in self.blocks:
            return
        scout, new, rest = Resolver(self.image, self.timeout), {}, collections.deque(self.queue)  # another one: block() notes what it decodes as found
        scout.takes(self.gives)
        while rest and len(new) < MOST_AHEAD:
            if (leader := rest.popleft()) not in self.blocks and leader not in self.looked and leader not in new:
                new[leader] = block = scout.block(leader)
                rest += [*block.next, *sorted(self.went.get(block.site, ()))]
        self.looked.update(dict.fromkeys(new))
        if len(new) < AHEAD * self.jobs:
            return
        callees = {target for block in new.values() for insn in block.insns if insn.mnemonic == "call" and (target := direct_target(insn)) is not None and scout.inline(target) is None}
        parallel_map(lambda resolver, callee: resolver.callee_effects(callee) and None, self, sorted(callees), self.jobs, partly=True)
        self.run_ahead([([leader], None) for leader, block in new.items() if block.kind == "branch"] + [([leader], scout.index_in(point)) for leader in new for point in scout.points(leader)])

    def index_in(self, point):
        """The index as run() takes it, which is None for the jump that ends the block."""
        return point[1] if self.block(point[0]).insns[point[1]].mnemonic == "call" else None

    def went_from(self, point, longest):
        """Where runs went from a jump, if resolve() is to go by that."""
        return self.went.get(self.block(point[0]).site, ()) if self.index_in(point) is None and self.block(point[0]).kind == "jump" and (longest > 1 or self.only_follow) else ()

    def how_far(self, point, longest):
        """The length of the paths that resolve() looks at. A proof is not given up for being too long."""
        if ((went := self.went_from(point, longest)) or self.only_follow) and self.results.get(point, (None, None))[1] != "proven":
            return min(longest, 1 if went and self.only_follow else BRIEF)
        return longest

    def not_looked_ahead(self, pending):
        """Those of these points for which something is known that was not when this was last asked: most stay open, and are asked for again and again."""
        out = []
        for point in sorted(pending):
            leader = point[0]
            now = self.only_follow, self.facts.get(leader), [(before, self.facts.get(before)) for before in sorted(self.edges[leader])]
            if self.looked.get(point) != now:
                self.looked[point] = now
                out.append(point)
        return out

    def resolve(self, point, longest=MAX_CHAIN):
        """Targets of a point, with paths of up to longest blocks if one block is not enough."""
        leader, index = point[0], self.index_in(point)
        went = self.went_from(point, longest)
        if went and (tried := self.tried.get(point)) and tried[1] and tried[0] == self.facts.get(leader):
            return tried[1], "proven"
        longest, status = self.how_far(point, longest), None
        for length in range(1, longest + 1):
            paths = self.paths(leader, length)
            if paths is None:
                break
            found = []
            for path in paths:
                found.append(Jump(*self.run(path, index)))
                if (status := found[-1].status) not in DONE:
                    break
            else:
                if (all_ways := joined(found, call=index is not None)).status != "partial":
                    return all_ways.targets, all_ways.status
                status = "leaves along some ways"
                break
        if index is None and (self.leaves(leader) or self.leaves_to_returned(leader) or self.leaves_to_read(leader)):
            return [], "pointer"
        if index is None and (listed := self.from_table(leader, longest)) is not None:
            return listed, "proven"
        if went and went - set(self.partial.get(leader, ())):
            by = "varied" if self.varied.get(self.block(leader).site) else "ran"
            self.partial[leader], self.basis[leader] = sorted({*went, *self.partial.get(leader, ())}), weakest((by, self.basis.get(leader, "proven")))
        if index is None and leader in self.partial:
            return self.partial[leader], "partial"
        if index is None:
            induced = self.induct(leader, longest)
            if induced is not None:
                return induced, "proven"
        if index is None and (late := self.patiently(leader, longest)) is not None:
            return late, "proven"
        if index is None and self.presuming and self.block(leader).kind == "jump":
            from .points import presume_jump
            presumed = presume_jump(self, leader, self.presume)
            if presumed is not None:
                self.presumed[leader] = presumed[1]
                return presumed[0], "proven"
        return [], status

    def prove_paths(self, suffix, longest, free=False):
        """The targets of the jump that ends a path of blocks, along each way to its first block
        of up to longest blocks in all; None where one way is not proven. free as in run."""
        for length in range(1, max(longest - len(suffix) + 1, 0) + 1):
            paths = self.paths(suffix[0], length)
            if paths is None:
                return None
            found = set()
            for path in paths:
                targets, status = self.run(path + suffix[1:], free=free)
                if status != "proven":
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
        so they hold wherever it leaves. The base starts where the loop can first leave: where
        it goes round for certain on the first passes (a count it keeps), those cannot leave.
        Where it then leaves for certain too, from every way in, the base is all there is: no
        step. Before all that, each way in is unrolled (see unrolled): where the loop provably
        stops going round, that covers every way out without a step. The other ways in are
        proven along paths.
        """
        before = self.edges.get(leader, set())
        if not before or leader in self.entries:
            return None
        loops = [p for p in before if p != leader and p in self.blocks and self.blocks[p].kind == "branch"
                 and p in self.successors(p) and not self.writes_memory(p)]
        if not loops:
            return None
        found, stepped = set(), set()
        for p in before:
            if p in loops:
                if p in self.entries:
                    return None
                ways = [q for q in self.edges.get(p, set()) if q != p]
                if not ways:
                    return None
                for q in ways:
                    # Paths already run a loop that loop_summary describes until it leaves.
                    targets = self.unrolled(q, p, leader, longest) if self.loop_summary(p) is None else None
                    if targets is not None:
                        found |= targets
                        continue
                    passes, leaves = self.certain_passes(q, p)
                    if passes is None:
                        return None
                    if not leaves:
                        stepped.add(p)
                    # Into leader free: the step takes the base to hold where the loop does not leave.
                    targets = self.prove_paths([q] + [p] * passes + [leader], longest + passes, free=not leaves)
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
        for p in stepped:
            if not self.step_keeps(p, leader, found):
                return None
        return sorted(found)

    def unrolled(self, way, loop, leader, longest):
        """The targets of the jump that ends leader, which a loop leads to, along each way of up
        to longest blocks into the loop from way and then round it: where each pass can leave
        and the loop provably cannot go round more than MAX_PASSES times. None where a way out
        is not proven, or the loop may go round more often."""
        for length in range(1, max(longest - 2, 0) + 1):
            paths = self.paths(way, length)
            if paths is None:
                return None
            found = set()
            for path in paths:
                targets = self.unroll(path, loop, leader)
                if targets is None:
                    break
                found |= targets
            else:
                return found
        return None

    def unroll(self, path, loop, leader):
        """As unrolled, for one way into the loop: a path of blocks that ends where it enters."""
        found = set()
        for passes in range(1, MAX_PASSES + 1):
            machine, rip = self.run_once(path + [loop] * passes, "none")
            if rip is None:
                return None
            ast = machine.ctx.getAstContext()
            again = ast.equal(rip, ast.bv(self.image.base + loop, 64))
            states = [machine.ask(machine.query(side))[1] for side in (ast.lnot(again), again)]
            if machine.gave_up and any(state not in (SOLVER_STATE.SAT, SOLVER_STATE.UNSAT) for state in states):
                self.unsolved.add((leader, len(self.block(leader).insns) - 1, "open"))
                return None
            leaves, goes_round = (state == SOLVER_STATE.SAT for state in states)
            if leaves:
                targets, status = self.run(path + [loop] * passes + [leader])
                if status != "proven":
                    return None
                found.update(targets)
            if not goes_round:
                return found
        return None

    def certain_passes(self, way, loop):
        """How many passes a loop entered from a block makes before it can leave, at least one
        (the passes before that go round whatever the unknown values are), and whether it then
        leaves for certain; (None, False) past MAX_PASSES."""
        machine = Machine(self.image, self.timeout, "none", self.facts.get(way))
        rip = self.run_path(machine, [way, loop], loops=False)
        for passes in range(1, MAX_PASSES + 1):
            if rip is None or rip.isSymbolized() or rip.evaluate() != self.image.base + loop:
                return passes, rip is not None and not rip.isSymbolized()
            rip = self.run_path(machine, [loop])
        return None, False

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
        now = self.run_path(machine, [loop, leader], loops=False)
        machine.set_registers(after)
        later = self.run_path(machine, [loop, leader], loops=False)
        if now is None or later is None:
            return False
        values = [ast.bv(self.image.base + t, 64) for t in targets]
        query = ast.land([again, ast.lor([ast.equal(now, v) for v in values]) if len(values) > 1 else ast.equal(now, values[0]),
                          *[ast.distinct(later, v) for v in values]])
        _, state = machine.ask(query)
        if machine.gave_up:
            self.unsolved.add((leader, len(self.block(leader).insns) - 1, "open"))
        return state == SOLVER_STATE.UNSAT

    def loop_summary(self, leader):
        """What a block that branches back to itself keeps from pass to pass, where it calls
        nothing and leaves rsp as it is: (the registers it writes, the sums and differences of
        two of them that a pass keeps, as (op, a, b), whether it may write memory); None for
        other blocks.
        Proven from unknown registers, so for every state; the protector's addition keeps a + c
        (`while (c) { s = a ^ c; c = (a & c) << 1; a = s; }`)."""
        if leader in self.summaries_of_loops:
            self.unsolved |= {(leader, None, "loop")} & self.hard_loops
            return self.summaries_of_loops[leader]
        self.summaries_of_loops[leader] = None
        block = self.block(leader)
        if block.kind != "branch" or leader not in block.next:
            return None
        if any(insn.mnemonic in ("call", "push", "pushfq", "enter") for insn in block.insns):
            return None
        machine = Machine(self.image, self.timeout, "none")
        names = GENERAL + XMM + FLAGS
        regs = lambda: {n: machine.ctx.getSymbolicRegister(getattr(machine.ctx.registers, n)) for n in names}
        before = {n: machine.ctx.getRegisterAst(getattr(machine.ctx.registers, n)) for n in names}
        ids = {n: e and e.getId() for n, e in regs().items()}
        rsp = machine.ctx.getRegisterAst(machine.ctx.registers.rsp)
        try:
            self.run_path(machine, [leader])
        except MemoryError:
            raise
        except Exception:  # noqa: BLE001 -- no summary
            return None
        if machine.stack_offset(machine.ctx.getRegisterAst(machine.ctx.registers.rsp)) != machine.stack_offset(rsp):
            return None
        written = [n for n, e in regs().items() if (e and e.getId()) != ids[n]]
        after = {n: machine.ctx.getRegisterAst(getattr(machine.ctx.registers, n)) for n in names}
        ast = machine.ctx.getAstContext()
        general = [n for n in written if n in GENERAL]
        kept = []
        for i, a in enumerate(general):
            for b in general[i + 1 :]:
                for op in ("add", "sub", "rsub"):
                    value = lambda r: combine(ast, op, r[a], r[b])
                    if value(after).evaluate() != value(before).evaluate():
                        continue  # not for the values that the registers have here
                    _, state = machine.ask(ast.distinct(value(after), value(before)))
                    if state == SOLVER_STATE.UNSAT:
                        kept.append((op, a, b))
        if machine.gave_up:
            self.hard_loops.add((leader, None, "loop"))
            self.unsolved.add((leader, None, "loop"))
        self.summaries_of_loops[leader] = (tuple(written), tuple(kept), self.writes_memory(leader))
        return self.summaries_of_loops[leader]

    def run_loop(self, machine, leader, summary, exit_to):
        """Runs a loop on a machine until it leaves to exit_to, as the path requires: pass by
        pass while the solver says where each pass goes (a mask that doubles until it is zero
        goes round 64 times); from the first pass that can go either way, as its summary: the
        registers it writes are unknown but for what it keeps, which holds of every state at
        its head (enter_loop), and one more pass leaves (leave_loop). So it is, too, after
        MAX_SOLVED passes that the solver had to decide: a copy of a large block of unknown size
        goes round thousands of times for certain, and unrolling those shows nothing."""
        ast = machine.ctx.getAstContext()
        loop = ast.bv(self.image.base + leader, 64)
        # What the rest of the path says is not needed: without it more is possible, at most.
        solve = lambda side: machine.ask(ast.land([ast.equal(ast.bvtrue(), ast.bvtrue()), *machine.related(rip), side]))[1]
        possible, solved = False, 0  # whether some state is known to take the path so far
        # What the passes were proved to do. It follows from the path, and would only make the
        # queries here longer, but later ones, of where a jump goes, are solved faster with it.
        proved = []
        for _ in range(MAX_PASSES):
            if solved == (MAX_SOLVED_AGAIN if leader in self.long_loops else MAX_SOLVED):
                self.long_loops.add(leader)
                break
            rip = self.run_path(machine, [leader])
            if not rip.isSymbolized():
                if rip.evaluate() != self.image.base + leader:
                    machine.path += proved
                    machine.require(rip, self.image.base + exit_to)
                    return
                continue
            solved += 1
            leaves = solve(ast.distinct(rip, loop))
            # Where it cannot leave, all states that take the path go round.
            goes_round = SOLVER_STATE.SAT if possible and leaves == SOLVER_STATE.UNSAT else solve(ast.equal(rip, loop))
            if goes_round == SOLVER_STATE.UNSAT and leaves == SOLVER_STATE.SAT:
                machine.path += proved
                machine.require(rip, self.image.base + exit_to)
                return
            if leaves == SOLVER_STATE.UNSAT and goes_round == SOLVER_STATE.SAT:
                proved.append(ast.equal(rip, loop))
                possible = True
                continue
            break
        machine.path += proved
        # The state is at the head, or has left: the summary covers both, as what the loop
        # keeps was the same a pass before.
        values = self.enter_loop(machine, summary)
        rip = self.run_path(machine, [leader])
        machine.require(rip, self.image.base + exit_to)
        self.leave_loop(machine, summary, values)

    def enter_loop(self, machine, summary):
        """Puts a machine at the head of a loop from where it enters it into any state that the
        loop can be in there (see loop_summary): the registers it writes are unknown, but for
        what it keeps, and so is the stack where it may write memory. The values kept, as nodes."""
        written, kept, memory = summary
        ast = machine.ctx.getAstContext()
        reg = lambda n: machine.ctx.getRegisterAst(getattr(machine.ctx.registers, n))
        values = [combine(ast, op, reg(a), reg(b)) for op, a, b in kept]
        for name in written:
            machine.forget(name)
        if memory:
            machine.forget_memory()
        for (op, a, b), value in zip(kept, values):
            machine.path.append(ast.equal(combine(ast, op, reg(a), reg(b)), value))
        return values

    def leave_loop(self, machine, summary, values):
        """Once a pass from enter_loop's state left the loop: each register it writes that the
        path proves to be one of the values kept, 0, or a register before it, is that."""
        written = summary[0]
        ast = machine.ctx.getAstContext()
        model, state = machine.ask(machine.query(ast.equal(ast.bvtrue(), ast.bvtrue())))
        if state != SOLVER_STATE.SAT:
            return
        with machine.trying_values():
            for number, value in model.items():
                machine.ctx.setConcreteVariableValue(machine.ctx.getSymbolicVariable(number), value.getValue())
            candidates = [*values, ast.bv(0, 64)]
            found = {}
            for name in written:
                if name not in GENERAL:
                    continue
                node = machine.ctx.getRegisterAst(getattr(machine.ctx.registers, name))
                if not node.isSymbolized():
                    continue
                for candidate in candidates:
                    if candidate.evaluate() == node.evaluate():
                        found[name] = (node, candidate)
                        break
                candidates.append(node)
        for name, (node, candidate) in found.items():
            _, state = machine.ask(machine.query(ast.distinct(node, candidate)))
            if state == SOLVER_STATE.UNSAT:
                reg = getattr(machine.ctx.registers, name)
                machine.ctx.setConcreteRegisterValue(reg, candidate.evaluate())
                machine.ctx.assignSymbolicExpressionToRegister(machine.ctx.newSymbolicExpression(candidate), reg)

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
        """Follows the code from entries. Calls are not followed; their targets are in calls. When
        the clock runs out, what is not settled stays open: a later go_on() does the rest."""
        with self.in_time():
            self.follow(entries)
        if self.out_of_time:
            for leader in list(self.blocks):
                for point in self.points(leader):
                    self.results.setdefault(point, ([], LATE))

    @property
    def out_of_time(self):
        """Whether the clock ran out, or a process was killed that looked at something for it."""
        return not self.stopped.keys().isdisjoint(("time", "killed"))

    def why_stopped(self):
        """Why it did not come to its end, as a sentence, or None."""
        return "; ".join(sorted(self.stopped.values())) or None

    @contextlib.contextmanager
    def in_time(self):
        """Ends what runs in it where the clock runs out, which out_of_time then says."""
        try:
            yield
        except OutOfTime:
            self.stopped["time"] = stopping.why()

    def follow(self, entries):
        self.entries.update(entries)
        for entry in entries:
            self.add(None, entry)
        pending, rounds = {point for point, (_, status) in self.results.items() if status == LATE}, 0
        self.new_code = False
        self.following = Clock(self.patience)
        while True:
            while self.queue and not (self.limit and len(self.blocks) >= self.limit):
                self.first_look()
                leader = self.queue.popleft()
                if leader in self.blocks:
                    continue
                block = self.block(leader)
                for insn in block.insns[:-1] if block.kind == "chunk" else block.insns:
                    if insn.mnemonic == "call" and (target := direct_target(insn)) is not None:
                        if self.inline(target) is None:
                            self.calls.add(target)
                for target in self.branch(leader, block):
                    self.add(leader, target)
                for point in self.points(leader):
                    self.settle(point, pending, longest=1)
            before = len(self.blocks), len(pending)
            if self.limit and len(self.blocks) >= self.limit:
                self.stopped["limit"] = f"it was to look at {self.limit} blocks at most"
                break
            if self.jobs > 1:
                self.ahead(self.not_looked_ahead(pending))
            for point in sorted(pending):
                self.settle(point, pending)
            if not self.queue and (len(self.blocks), len(pending)) == before:
                if not self.propagate or self.only_follow or rounds == MAX_ROUNDS or not self.refine(pending):
                    if self.presume_pending(pending):
                        continue
                    if self.only_follow or not self.settle_partly(pending):
                        break
                    rounds = 0  # there is new code to find Facts for
                elif self.went and any(leader not in self.blocks for leader in self.queue):
                    self.new_code = True
                    break
                else:
                    rounds += 1
        if rounds == MAX_ROUNDS:
            self.forget_facts(pending)
            self.presume_pending(pending)

    def settle_partly(self, pending):
        """Takes what is known of the computed jumps that are not proven, once nothing else
        changes: that they leave to an address from the entry, which could go on in the function
        of a caller, so summaries do not count on it, or the targets of the ways into the block
        along which they are. Then the status is "partial": lift compares the address with the
        targets, and stops where it is none of them. True if that found a target."""
        changed = False
        jumps = [point for point in sorted(pending) if self.point_insn(point)[1] == "jmp" and self.results[point][1] not in ("returns", UNSURE)] if self.partly else []
        if jumps and self.following.ran_out():
            self.stopped["patience"] = f"after {self.patience:g} s of work it followed no more targets that only some ways prove"
            jumps = []
        for leader, index in jumps:
            known = self.partial.get(leader, [])
            targets = sorted((self.proven_ways(leader) | set(known)) - self.gives.keys())
            if not targets and self.leaves_to_given(leader):
                self.results[leader, index] = [], "pointer"
                pending.discard((leader, index))
            if targets != known:
                self.partial[leader] = targets
                self.results[leader, index] = targets, "partial"
                for target in targets:
                    self.add(leader, target)
                changed = True
        return changed

    def proven_ways(self, leader, longest=MAX_CHAIN):
        """The targets of a block's computed jump along the paths into it, of up to longest
        blocks, along which they are proven. Only the others are followed further back."""
        found, paths = set(), [[leader]]
        for _ in range(longest):
            longer = []
            for path in paths:
                targets, status = self.run(path)
                if status == "proven":
                    found.update(targets)
                elif path[0] not in self.entries:
                    longer += [[p, *path] for p in sorted(self.edges[path[0]]) if p != path[0]]
            if not longer or len(longer) > 16:
                break
            paths = longer
        return found

    def go_on(self, partial, jobs=1, called=None, basis=None):
        """Goes on from what a loaded Resolver has, with targets of some computed jumps that
        feedback found, by leader. The leaders of the blocks that are new or whose Facts changed:
        what was found with the Facts of the others still holds. called: {leader: (the
        callee, None for one outside, where it returns to)} of the jumps that feedback found to be calls.
        basis: {leader: what feedback found it by}.
        With only_follow, it only follows the code: what the new ways into known blocks change is left for the next time."""
        for leader, by in (basis or {}).items():
            self.basis[leader] = weakest((by, self.basis.get(leader, "proven")))
        facts = dict(self.facts)
        with self.in_time():  # where the time ran out
            for leader in [leader for leader, block in self.blocks.items() if block.kind == "branch" and leader not in self.sides]:
                self.branch(leader, self.block(leader))
        for leader in list(self.blocks):  # where a limit stopped it
            for target in self.successors(leader):
                self.add(leader, target)
        for point in [p for p, (_, status) in self.results.items() if status != LATE]:
            if point not in self.stale:
                self.used[point] = facts.get(point[0])
            self.settled_with[point] = facts.get(point[0])
        for leader in self.sides.keys() - self.stale:
            self.used[leader] = facts.get(leader)
        self.sided_reached.update(self.sides)
        for leader, (callee, back) in (called or {}).items():
            self.tailcalls[leader] = callee, back
            self.results[leader, len(self.block(leader).insns) - 1] = [] if callee is None else [callee], "call"
            self.add(leader, back)
        for leader, targets in partial.items():
            self.partial[leader] = targets = sorted({*targets, *self.partial.get(leader, ())})
            self.results[leader, len(self.block(leader).insns) - 1] = targets, "partial"
            for target in targets:
                self.add(leader, target)
        self.explore([])
        changed = {leader for leader in self.blocks if leader not in facts or self.facts.get(leader) != facts[leader]}
        # refine leaves alone what exact products settled: with weaker Facts that is open again.
        again = self.exactly & (changed | self.stale | {point[0] for point in self.stale if isinstance(point, tuple)})
        if again and not self.only_follow and not self.out_of_time:
            self.exactly -= again
            self.explore([])
            self.settle_exactly(jobs, again)
            changed = {leader for leader in self.blocks if leader not in facts or self.facts.get(leader) != facts[leader]}
        if not self.only_follow and not self.out_of_time:
            self.stale = set()
        return changed

    def try_in_full(self, jobs=1):
        """Looks for more targets of the jumps that went to only one place in all runs, which resolve() tried briefly: the
        others are ways that no run took. That takes seconds for each, so it is for when the Facts are found. True if there is a new target.
        Where the time runs out, what was proven until then is kept."""
        self.tried = {point: tried for point, tried in self.tried.items() if tried[0] == self.facts.get(point[0])}
        points, new, late = self.tried_briefly(), False, False
        found = parallel_map(Resolver.in_full, self, points, jobs)
        clock, self.clock = self.clock, Clock(whole=True)  # to take it takes no time, and is to be done if there is none left
        try:
            for point, proven in zip(points, found):
                leader, known = point[0], set(self.results[point][0])
                if proven is workers.Killed:
                    self.stopped["killed"] = workers.KILLED
                    continue
                if proven == LATE:
                    late = True
                    continue
                if proven and not known <= set(proven):
                    proven = None  # it went where this says that it cannot
                self.tried[point] = self.facts.get(leader), proven
                if proven:
                    self.partial.pop(leader, None)
                    self.basis.pop(leader, None)
                    self.results.pop(point)
                    self.settle(point, set())
                    new |= bool(set(proven) - known)
        finally:
            self.clock = clock
        if late:
            raise OutOfTime
        return new

    def tried_briefly(self):
        """The points of the jumps that went to one place in all runs, and may go elsewhere: try_in_full() did not look at them with these Facts."""
        return sorted(point for point, (targets, status) in self.results.items() if status == "partial" and len(targets) == 1
                      and self.went.get(self.block(point[0]).site) and point[0] not in self.tailcalls
                      and (point not in self.tried or self.tried[point][0] != self.facts.get(point[0])))

    def in_full(self, point):
        """The targets of a jump, if they are proven without what runs show, None if not, or LATE."""
        was = self.went, self.partial, self.presuming, self.patient_timeout
        self.went, self.partial = {}, {leader: targets for leader, targets in self.partial.items() if leader != point[0]}
        self.presuming, self.patient_timeout = False, LAST_TIMEOUT
        try:
            targets, status = self.resolve(point)
            return targets if status == "proven" else None
        except OutOfTime:
            return LATE
        finally:
            self.went, self.partial, self.presuming, self.patient_timeout = was

    def doubt(self, sites):
        """Looks again at jumps that are proven, but went elsewhere in a run. The sites of those that are open now.
        Not at those of exact products, which this would not find: the run can be of another function."""
        found = set()
        for leader, block in self.blocks.items():
            point = leader, len(self.block(leader).insns) - 1
            if block.site in sites and block.kind == "jump" and leader not in self.tailcalls and leader not in self.exactly and self.results.get(point, (None, None))[1] == "proven":
                known, now = self.results[point], self.resolve(point)
                if now[1] not in DONE:
                    self.partial[leader], self.basis[leader] = sorted({*known[0], *now[0]}), "ran"
                    self.results[point] = self.partial[leader], "partial"
                    found.add(block.site)
        return found

    def not_looked_at(self):
        """The points and leaders of conditional jumps whose result was found with other Facts than there are
        now: the time ran out before refine() came to them, and what was proven may not hold any more."""
        if not self.out_of_time or not self.used:  # without any, all was found with nothing known, or is of others (merge)
            return self.stale
        return {p for p in self.results if self.used.get(p) != self.facts.get(p[0])} | {l for l in self.sides if self.used.get(l) != self.facts.get(l)}

    def presume_pending(self, pending):
        """Settles the computed jumps that are not proven once more, presuming where they go
        (see resolve), once nothing else changes. True if that found blocks to follow."""
        if self.presume is None or not pending:
            return False
        blocks = len(self.blocks)
        self.presuming = True
        try:
            for point in sorted(pending):
                self.settle(point, pending)
        finally:
            self.presuming = False
        return any(leader not in self.blocks for leader in self.queue) or len(self.blocks) != blocks

    def successors(self, leader):
        """Where a block can go, as far as is known."""
        block = self.blocks[leader]
        if block.kind == "branch":
            return self.sides.get(leader, block.next)
        if block.kind == "jump" and leader in self.tailcalls:
            return [self.tailcalls[leader][1]]
        if block.kind in ("jump", "ret"):
            return self.results.get((leader, len(self.block(leader).insns) - 1), ([], None))[0]
        if block.kind in ("chunk", "loop"):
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
        self.reached = reached
        # In the order of the flow: what leads to a block is mostly settled before it is looked at, and loops run once.
        order = self.in_order(reached)
        if self.jobs > 1 and self.remembered is not None:
            self.facts_ahead(order)
        flow = Flow(self, order)
        queue = sorted(order[leader] for leader in self.entries & reached)
        waiting, at = set(queue), {number: leader for leader, number in order.items()}
        while queue:
            waiting.remove(number := heapq.heappop(queue))
            leader = at[number]
            if (entered := flow.enter(leader)) is None:
                continue
            self.facts[leader] = entered.facts
            for number in {order[t] for t in flow.leave(leader, *self.facts_through(entered))} - waiting:
                waiting.add(number)
                heapq.heappush(queue, number)
        self.facts = {leader: UNREACHED for leader in self.blocks if leader not in reached} | flow.start

    def facts_through(self, entered):
        """(the Facts at the end of a block, those where it leaves if it is a loop that run_loop runs, else None)"""
        after = self.facts_after(entered.leader)
        return after, None if entered.exit_to is None else self.facts_left(entered.leader, entered.entry, entered.exit_to) or after

    def facts_ahead(self, order):
        """As ahead(), for find_facts(): goes through the blocks as that does, but does each in a process, once those that lead there in the
        order of the flow are done. What it comes to is not used, only what was found on the way."""
        loops = [leader for leader in order if leader in self.successors(leader) and leader not in self.summaries_of_loops]
        if len(loops) >= AHEAD:
            for leader, found in zip(loops, parallel_map(lambda resolver, leader: (resolver.loop_summary(leader), resolver.hard_loops), self, loops, self.jobs, partly=True)):
                if found not in (workers.Killed, OutOfTime):
                    self.summaries_of_loops[leader], hard = found
                    self.hard_loops |= {loop for loop in hard if loop[0] == leader}
        flow, facts, self.facts, unsolved = Flow(self, order), self.facts, dict(self.facts), set(self.unsolved)
        waiting, busy = {order[leader]: leader for leader in self.entries & order.keys()}, set()
        try:
            with workers.pool(self.jobs, function=call_in_fork, shared=(through_in_fork, self)) as processes:
                while waiting or busy:
                    for number, leader in sorted(waiting.items()):
                        first = [p for p in flow.before[leader] if order[p] < number]
                        if leader in busy or any(p in busy or order[p] in waiting or p not in flow.end for p in first):
                            continue
                        del waiting[number]
                        if (entered := flow.enter(leader)) is None:
                            continue
                        self.facts[leader] = entered.facts
                        if (known := self.known_through(entered)) is not None:
                            waiting.update((order[t], t) for t in flow.leave(leader, *known))
                        else:
                            busy.add(leader)
                            processes.start(leader, entered)
                    if not busy:
                        continue
                    for leader, done in processes.done():
                        done, found = (done, None) if (done := workers.result(done)) in (workers.Killed, OutOfTime) else done
                        if found:
                            self.remembered.found_there(found)
                        if done in (workers.Killed, OutOfTime):
                            return
                        busy.remove(leader)
                        waiting.update((order[t], t) for t in flow.leave(leader, *done))
        finally:
            self.facts, self.unsolved = facts, unsolved

    def known_through(self, entered):
        """What facts_through() gives if nothing of it has to be found, else None. It is not noted that it was asked for."""
        keys = [self.after_depends_on(entered.leader)] + ([("left", *entered[:1], *entered[2:])] if entered.exit_to is not None else [])
        for key in keys:
            if key is not None and key not in self.afters:
                self.remembered.look("afters", key)
                if key not in self.afters:
                    return None
        after = entered.facts if keys[0] is None else self.afters[keys[0]]
        return after, (self.afters[keys[1]] or after) if len(keys) > 1 else None

    def in_order(self, reached):
        """{leader: number} of these blocks, so that each is after all that lead to it, but for the ways back of loops."""
        done, seen = [], set()
        for entry in sorted(self.entries & reached, reverse=True):
            stack = [] if entry in seen else [(entry, iter(sorted(self.successors(entry))))]
            seen.add(entry)
            while stack:
                leader, rest = stack[-1]
                if (target := next((t for t in rest if t in reached and t not in seen), None)) is None:
                    done.append(leader)
                    stack.pop()
                else:
                    seen.add(target)
                    stack.append((target, iter(sorted(self.successors(target)))))
        return {leader: number for number, leader in enumerate(reversed(done))}

    def after_depends_on(self, leader):
        """What the Facts at the end of a block depend on, or None for one without code, where a jump has a target too many."""
        if not (insns := self.block(leader).insns):
            return None
        effects = tuple(
            self.call_effects(leader, position, insn)
            for position, insn in enumerate(insns)
            if insn.mnemonic == "call" and ((target := direct_target(insn)) is None or self.inline(target) is None))
        tail = (self.tailcalls[leader], self.callee_effects(self.tailcalls[leader][0])) if leader in self.tailcalls else None
        return leader, self.facts[leader], effects, tail, self.chunked

    def facts_after(self, leader):
        """The Facts at the end of a block, from those at its start. Looked up where nothing that
        they depend on has changed: each round looks at all blocks, and few of them change."""
        if (key := self.after_depends_on(leader)) is None:
            return self.facts[leader]

        def afresh():
            machine, _ = self.run_once([leader], "all", self.last_point(leader))
            facts = machine.facts()
            if addresses := machine.code_on_stack():
                facts = self.with_addresses(leader, facts, addresses)
            return facts

        self.unsolved.discard((leader, None, "facts"))
        return self.look_up("afters", key, afresh)

    def with_addresses(self, leader, facts, offsets):
        """Facts with the addresses of code that a block leaves at some offsets of the stack, where they are
        always the same, though computed from what is not known (x * (x - 1) & 1 added): the address that
        a call written as a push and a jump returns to."""
        machine, _ = self.run_once([leader], "none", self.last_point(leader))
        stack = dict(facts.stack)
        for offset in offsets:
            value = machine.always(machine.ctx.getMemoryAst(MemoryAccess(STACK + offset, 8)))
            if value is not None and self.image.is_code(value - self.image.base):
                stack.update((offset + n, byte) for n, byte in enumerate(value.to_bytes(8, "little")))
        if machine.gave_up:
            self.unsolved.add((leader, None, "facts"))
        return facts._replace(stack=tuple(sorted(stack.items())))

    def facts_left(self, leader, entry, exit_to):
        """The Facts where a loop that loop_summary describes leaves, entered with the Facts
        entry; None where that fails. A loop calls nothing, so they depend on nothing else."""
        def afresh():
            machine = Machine(self.image, self.timeout, "all", entry)
            try:
                self.run_loop(machine, leader, self.loop_summary(leader), exit_to)
                facts = machine.facts()
                if machine.gave_up:
                    self.unsolved.add((leader, None, "loop"))
                return facts
            except MemoryError:
                raise
            except Exception:  # noqa: BLE001 -- a pass from facts as any block
                return None

        return self.look_up("afters", ("left", leader, entry, exit_to), afresh)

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
        changed = self.drop_callees(pending) | self.drop_returns(pending)
        points = [p for leader in self.blocks for p in self.points(leader)]
        # Facts get weaker as more ways lead to a block: what was proven with them is looked at
        # again, also one target or one side. What it gives is added to what was found: the ways
        # only grow, so the Facts only get weaker and settle. Only what was found before the
        # block was reached, with nothing known, may shrink.
        again = lambda what, leader: self.used.get(what) != self.facts.get(leader)
        exact = lambda point: point[0] in self.exactly and self.blocks[point[0]].kind == "jump" and point == max(self.points(point[0]))
        self.ahead([point for point in points if again(point, point[0]) and not exact(point)] + [leader for leader in self.sides if again(leader, leader) and leader not in self.exactly])
        for point in points:
            old = self.results.get(point)
            if not again(point, point[0]) or exact(point):
                continue
            self.settle(point, pending)
            self.used[point] = self.facts.get(point[0])  # only now: the time can run out in settle()
            new = self.results[point]
            if old is None or (sorted(old[0]), old[1]) != (sorted(new[0]), new[1]):
                changed = True
        for leader, sides in list(self.sides.items()):
            if not again(leader, leader) or leader in self.exactly:
                continue
            before = leader in self.sided_reached
            found = self.branch(leader, self.blocks[leader])
            self.used[leader] = self.facts.get(leader)
            if leader in self.reached:
                self.sided_reached.add(leader)
            if before:
                found = self.sides[leader] = sorted(set(found) | set(sides))
            if sorted(found) != sorted(sides):
                changed = True
        if changed:
            self.edges = collections.defaultdict(set)
            for leader in self.blocks:
                for target in self.successors(leader):
                    self.add(leader, target)
        return changed or bool(self.queue)

    def drop_callees(self, pending):
        """Drops the code of functions that a jump was followed into before the Facts showed that it calls
        them, where nothing else leads there. True if there was some."""
        stale, stack = set(), [callee for callee, _ in self.tailcalls.values()]
        while stack:
            leader = stack.pop()
            if leader in self.blocks and leader not in self.reached and leader not in stale:
                stale.add(leader)
                stack += self.successors(leader)
        for point in [p for p in self.results if p[0] in stale]:
            for known in (self.results, self.used, self.settled_with):
                known.pop(point, None)
            pending.discard(point)
        for leader in stale:
            for known in (self.blocks, self.facts, self.used, self.sides, self.partial, self.basis, self.conditions, self.presumed, self.tailcalls):
                known.pop(leader, None)
            for known in (self.sided_reached, self.exactly):
                known.discard(leader)
        return bool(stale)

    def drop_returns(self, pending):
        """Drops what was found for a ret before the Facts showed that it returns to the
        function's caller: it is no jump then. True if there was one."""
        stale = [point for point, (_, status) in self.results.items()
                 if self.blocks[point[0]].kind == "ret" and self.point_insn(point)[1].startswith("ret")
                 and status not in (*DONE, "returns") and not self.returns_within(point[0])]
        for point in stale:
            for known in (self.results, self.used, self.settled_with):
                known.pop(point, None)
            pending.discard(point)
        return bool(stale)

    def branch(self, leader, block):
        """The sides of a conditional jump that can be reached."""
        if block.kind != "branch" or not block.insns[-1].mnemonic.startswith("j"):
            return block.next
        self.unsolved.discard((leader, len(block.insns) - 1, "fewer"))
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
        """Settles a jump or computed call: its targets in results, and in pending if it is not
        proven. Once found with Facts of a block that an entry reaches, what it gives is added:
        targets to the targets found before, and a status that is not proven stays so (solver
        timeouts make it vary), as refine needs."""
        old, before = self.results.get(point), self.settled_with.get(point)
        self.settled_with[point] = self.facts.get(point[0]) if point[0] in self.reached else None
        self.settle_once(point, pending, longest)
        if old is not None and before is not None and point in self.results:
            targets, status = self.results[point]
            status = status if old[1] in DONE or status not in DONE else old[1]
            self.results[point] = sorted(set(old[0]) | set(targets)), status
            if status not in DONE:
                pending.add(point)

    def settle_once(self, point, pending, longest=MAX_CHAIN):
        leader, index = point
        if leader in self.tailcalls:
            pending.discard(point)
            return
        self.unsolved.discard((*point, "fewer"))
        targets, status = self.resolve(point, longest)
        if status == "proven" and (back := self.tail_call_of(leader, targets)) is not None:
            self.tailcalls[leader] = targets[0], back
            pending.discard(point)
            self.add(leader, back)
            self.results[point] = targets, status
            return
        if status == "proven" and len(targets) == 1 and targets[0] in self.gives:
            # It leaves the function for one that returns to its caller, as a jump to an import does. Before the Facts say so, it is not
            # followed: what a file of names says is there so that this one need not be looked at.
            self.callee_effects(targets[0])  # which notes that what is found rests on it
            targets, status = [], "import" if self.at_entry_rsp(leader) else UNSURE
        # Once a ret is taken to return within, it stays so: the Facts that showed it depend on
        # where it goes, and would otherwise go back and forth.
        within = self.results.get(point, (None, None))[1] == "returns" or self.returns_within(leader, proven=True)
        if status not in DONE and self.blocks[leader].kind == "ret" and within and (after := self.returns_of(leader)):
            # Where a chunk returns is not known: lift compares what the ret pops with the
            # addresses that calls of chunks push, and goes on where it says if none is it.
            targets, status = after, "returns"
            for target in targets:
                self.add(leader, target)
            pending.add(point)
            self.results[point] = targets, status
            return
        if status == "partial":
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
        found = collections.defaultdict(list)
        for point, jump in self.results.items():
            rva, name = self.point_insn(point)
            if name == mnemonic:
                found[rva].append(Jump(*jump))
        out = {site: joined(jumps, call=mnemonic == "call") for site, jumps in sorted(found.items())}
        if mnemonic == "ret":  # one that another block ends with, too, as what goes back to the caller
            for leader, block in self.blocks.items():
                if block.kind == "ret" and block.site in out and out[block.site].status in ("proven", "settled") and not self.has_result(leader):
                    out[block.site] = out[block.site]._replace(status="returns")
        return out

    def has_result(self, leader):
        """Whether the ret that ends a block may go on within the function, as it does from a chunk. The
        same ret may be the end of another block, from where it returns to the caller."""
        return (leader, len(self.block(leader).insns) - 1) in self.results

    def exact_sides(self, leader):
        """(the sides of the branch, or targets of the computed jump, at the end of a block that
        the solver cannot rule out with exact products, whether it gave up). It mostly times out with
        them, so this is only tried once the code was explored."""
        machine, node = self.run_once([leader], "none")
        machine.timeout = EXACT_TIMEOUT
        if leader in self.sides:
            options = self.sides[leader]
        else:
            options = self.jump_results()[leader][0]
        return [target for target in options if not machine.impossible(node, target)], machine.gave_up > 0

    def settle_exactly(self, jobs=1, only=None):
        """Looks again with exact products at the branches and computed jumps that can go more
        than one way, all or only some, and at what fewer ways change. True if something did."""
        jumps = self.jump_results()
        leaders = sorted(
            [leader for leader, sides in self.sides.items() if len(sides) > 1]
            + [leader for leader, (targets, status) in jumps.items() if status == "proven" and len(targets) > 1]
        )
        leaders = [leader for leader in leaders if only is None or leader in only]
        changed = False
        for leader, left in zip(leaders, parallel_map(Resolver.exact_sides, self, leaders, jobs)):
            if left is workers.Killed:
                self.stopped["killed"] = workers.KILLED
                continue
            left, gave_up = left
            fewer = {(leader, len(self.block(leader).insns) - 1, "fewer")}
            self.unsolved = self.unsolved | fewer if gave_up else self.unsolved - fewer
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
        if self.out_of_time:
            return
        with self.in_time():
            if exact:
                self.settle_exactly(jobs)
            if conditions and not self.out_of_time:
                from . import conditions as found

                found.find(self, jobs)

    def merge(self, other):
        """Adds what another resolver found, from other entries of the same image: what holds for all of them.

        Blocks merged in keep only their kind, last instruction and successors, not their
        instructions: that would take gigabytes for a whole driver.
        """
        both = self.blocks.keys() & {leader for leader, *_ in other["blocks"]}
        for leader, facts in other["facts"]:
            facts = facts and Facts(*facts)
            if leader in both:
                known = self.facts.get(leader)
                facts = known and facts and known.join(facts)
            self.facts[leader] = facts
        for leader, kind, site, successors in other["blocks"]:
            self.blocks.setdefault(leader, Block(None, kind, site, successors))
        self.exactly.update(other["exactly"])
        self.point_info.update({tuple(point): tuple(info) for point, info in other["points"]})
        results = {tuple(point): Jump(*jump) for point, jump in other["results"]}
        tailcalls = {leader: tuple(call) for leader, call in other["tailcalls"]}
        ends = {leader: (leader, index) for leader, index in results if self.point_info[leader, index][1] != "call"}
        for leader in both & (self.ends.keys() | ends.keys()):
            point = ends.get(leader) or self.ends[leader]
            missing = Jump((), "returns" if self.blocks[leader].kind == "ret" else LATE)  # a ret goes back to the caller of the function then
            found = [Jump(*self.results.get(point, missing)), results.pop(point, missing)]
            if self.tailcalls.get(leader) != tailcalls.get(leader):
                found = [Jump((), "a call, but not for all entries") if of.pop(leader, None) else jump for of, jump in zip((self.tailcalls, tailcalls), found)]
            late = LATE in {jump.status for jump in found}  # which --from looks at
            self.results[point] = joined(found).targets, LATE if late else joined(found).status
        for point, theirs in results.items():
            if point in self.results:
                theirs = joined((Jump(*self.results[point]), theirs), call=True)
            self.results[point] = tuple(theirs)
        self.ends |= ends
        self.tailcalls |= tailcalls
        for mine, theirs in (self.sides, dict(other["sides"])), (self.conditions, dict(other["conditions"])):
            for leader in both & (mine.keys() | theirs.keys()):
                if mine is self.sides and leader in mine and leader in theirs:
                    theirs[leader] = sorted({*mine[leader], *theirs[leader]})
                elif mine is self.sides:  # one of them did not come to look at it
                    mine.pop(leader, None)
                    theirs.pop(leader, None)
                elif mine.get(leader) != theirs.get(leader):  # a condition holds if each entry that reaches the block found it
                    theirs[leader] = None
            mine.update(theirs)
        self.calls.update(other["calls"])
        self.entries.update(other["entries"])
        self.given_up.update(other["given_up"])
        self.by_convention.update(other["by_convention"])
        self.unsolved |= other["unsolved"]
        self.stale |= {tuple(p) if isinstance(p, (list, tuple)) else p for p in other["stale"]}
        self.havocked.update(other["havocked"])
        self.presumed.update(other.get("presumed", ()))
        self.stopped.update(other["stopped"])
        self.basis |= {leader: weakest((basis, self.basis.get(leader, basis))) for leader, basis in other["basis"]}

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
            "tailcalls": sorted((leader, list(call)) for leader, call in self.tailcalls.items()),
            "basis": sorted(self.basis.items()),
            "presumed": sorted(self.presumed.items()),
            "given_up": sorted(self.given_up),
            "by_convention": dict(sorted(self.by_convention.items())),
            "unsolved": self.what_is_unsolved() | {(callee, None, "callee") for callee in (self.summaries.unsolved if self.summaries else ())},
            "stale": sorted(self.not_looked_at(), key=str),
            "stopped": dict(self.stopped),
        }

    def what_is_unsolved(self):
        return unsolved(self.unsolved, lambda point: self.results.get(point, (None, None))[1])

    def presumptions(self):
        """The targets that resolve() presumed and that are still all a jump goes to: leader: record."""
        jumps = self.jump_results()
        return {leader: p for leader, p in sorted(self.presumed.items()) if jumps.get(leader, ([], None))[0] == [p["target"]]}





UNREACHED = Facts((), None, ())  # what find_facts gives a block that no entry reaches

Entered = collections.namedtuple("Entered", "leader facts entry exit_to")  # a block, the Facts at its start, and, for a loop that run_loop runs, those from the ways into it, and where it leaves


class Flow:
    """The Facts of the blocks of a resolver that an entry reaches, as find_facts() comes to them."""

    def __init__(self, resolver, order):
        self.resolver, self.before = resolver, collections.defaultdict(set)
        for leader in order:
            for target in resolver.successors(leader):
                if target in resolver.blocks:
                    self.before[target].add(leader)
        # A loop that run_loop runs gives its exit what it gives from the ways into it: out.
        self.start, self.end, self.out = {}, {}, {}

    def enter(self, leader):
        """Entered, by what is known of the blocks that lead there, or None if that is what it was the last time."""
        r = self.resolver
        way = lambda p: self.out[p] if p in self.out and leader != p else self.end[p]
        join = lambda ways: functools.reduce(Facts.join, ways) if ways else None
        facts = ENTRY if leader in r.entries else join([way(p) for p in self.before[leader] if p in self.end])
        if self.start.get(leader) == facts and leader in self.end:
            return None
        self.start[leader], entry, exits = facts, None, [t for t in r.successors(leader) if t != leader]
        if leader in r.successors(leader) and len(exits) == 1 and r.loop_summary(leader) is not None:
            entry = ENTRY if leader in r.entries else join([way(p) for p in self.before[leader] if p != leader and p in self.end])
        return Entered(leader, facts, entry, None if entry is None else exits[0])

    def leave(self, leader, after, left):
        """Takes what facts_through() gives: the blocks that are to be looked at again."""
        changed = self.end.get(leader) != after or left is not None and self.out.get(leader) != left
        self.end[leader] = after
        if left is not None:
            self.out[leader] = left
        return [t for t in self.resolver.successors(leader) if t in self.resolver.blocks] if changed else []


def through_in_fork(resolver, entered):
    resolver.facts[entered.leader] = entered.facts
    return resolver.facts_through(entered)


def combine(ast, op, a, b):
    return ast.bvadd(a, b) if op == "add" else ast.bvsub(a, b) if op == "sub" else ast.bvsub(b, a)


def call_in_fork(function, resolver, item):
    """(what the function gives, what it found of paths, for remembered.Paths)"""
    if (kept := getattr(resolver, "remembered", None)) is not None:  # likely gives something else than a Resolver
        kept.begin_fork()
        resolver.jobs = 1
    try:
        out = function(resolver, item)
    except OutOfTime:  # which would end the process, and leave the pool waiting for it
        out = OutOfTime
    return out, kept.found_here() if kept is not None else None


def parallel_map(function, resolver, items, jobs, partly=False):
    """function(resolver, item) for each item, in jobs processes that are forks of this one, or workers.Killed. partly: with OutOfTime for
    those for which there was no time, which is raised else."""
    if jobs <= 1:
        return [function(resolver, item) for item in items]
    results = []
    for done in workers.each(call_in_fork, items, jobs, "blocks", function, resolver):
        result, found = (done, None) if done in (workers.Killed, OutOfTime) else done
        results.append(result)
        if found:
            resolver.remembered.found_there(found)
    if not partly and any(result is OutOfTime for result in results):
        raise OutOfTime
    return results


def explore_one(image, timeout, limit, options, whole, entry):
    """What is found from one entry, and why not if it failed, or OutOfTime as either. whole: the Clock of all entries."""
    from . import remembered  # which imports this module

    if whole.ran_out():
        return OutOfTime
    resolver = Resolver(image, timeout, limit, presume=options["presume"])
    resolver.takes(options["gives"])
    resolver.patience, resolver.callee_patience, resolver.clock = options["patience"], options["callee_patience"], Clock(options["stop_each_after"], whole)
    found_before = remembered.by(resolver)
    try:
        resolver.explore([entry])
        resolver.finish(options["exact"], options["conditions"])
    except Exception as error:  # a bug for one entry should not end the others
        return None, f"{type(error).__name__}: {error}"
    finally:
        found_before.save()
    return resolver.found(), OutOfTime if resolver.out_of_time else None


def explore_all(image, entries, timeout, limit, jobs, follow_calls, options, clock, tell):
    """Explores from each entry on its own, in jobs processes, and merges what was found. clock: when to stop, for each process.

    Code that several entries reach is looked at once for each of them. tell: called with a line of text for each that is done.
    """
    resolver = Resolver(image, timeout, limit, presume=options["presume"])
    resolver.takes(options["gives"])
    begun, todo, running, started = set(), list(entries), 0, time.time()
    lost = late = cut = 0  # entries whose process was killed, that there was no time for, and whose time ran out
    with workers.pool(jobs, function=explore_one, shared=(image, timeout, limit, options, clock)) as pool:
        while running or todo:
            while todo and running < jobs * 4:
                entry = todo.pop(0)  # in the order given
                if entry not in begun:
                    begun.add(entry)
                    pool.start(entry, entry)
                    running += 1
            for entry, result in pool.done():
                running, result = running - 1, workers.result(result)
                if result is workers.Killed:
                    resolver.failed[entry] = workers.KILLED
                    lost += 1
                    continue
                if result is OutOfTime:
                    late += 1
                    continue
                found, error = result
                if error is OutOfTime:
                    cut += 1
                    tell(f"{entry:#x} stopped: {stopping.why()}")
                elif error:
                    resolver.failed[entry] = error
                    tell(f"{entry:#x} failed: {error}")
                    continue
                resolver.merge(found)
                if follow_calls:
                    todo += [c for c in found["calls"] if c not in begun and image.is_code(c)]
                tell(f"{len(begun) - running} of {len(begun) + len(todo)} entries, {len(resolver.blocks)} blocks, {time.time() - started:.0f}s")
    if lost:
        workers.tell(lost, len(begun), "entries")
    if late or cut:
        resolver.stopped["time"] = f"{stopping.why()}: of {len(begun)} entries, {late} were not looked at, and {cut} not to their end"
    return resolver
