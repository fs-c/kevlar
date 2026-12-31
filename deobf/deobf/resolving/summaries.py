"""What is proved about callees.

preserves(): that a callee returns with rsp, gs and DF as it found them. lift keeps rsp and gs
across a call, and takes DF to be 0 after it. Where this proves that the callee does so, that is
a fact; where it does not, lift checks after the call that it is so, and stops where it is not
(see lift.Function.call).

writes_only_own_frame(): that a callee writes no memory but its own frame, below rsp at its
entry. The resolver then keeps what it knows of the caller's stack across the call, such as a
return address that a chunk of the caller returns to (see Resolver.returns_within).

preserved(): the registers that a callee gives back as it found them, on every way that returns,
where calls to places that are not known, and LEAVES, keep CALLEE_SAVED (an assumption, checked in the lift;
assumed lists the callees whose answer rests on it).
The protector's chunks keep what the function they belong to keeps, so that is all that a call
of a function keeps, see Machine.call. Facts follow the values that the registers had at the
entry (Facts.kept).
Where the callee has a jump that is not resolved, or is too large to follow, the same is assumed of the
ways through it that are not known. by_convention has these callees, and why.

reads(): (R, L), the registers whose values at the entry the callee may read, R, and those and the
ones that may reach what it gives back in the registers that it does not keep (preserved), L, on
every way that returns. A register not in L need not be in the state at the call, where the caller
goes on with its own values of the registers that are kept (lift.Function.call).
Found by liveness over the callee's blocks, run as lift runs them (segment.Segment): a register is
read where a load, store, call, condition or jump target, or a register that is read later,
depends on its value.

A callee can take hours, where it calls much protected code. With patience, one that takes longer (in
processor time, so that it does not depend on what else runs) is
given up: it is taken to follow the calling convention, as a call to a place that is not known is. The
callees that this happened to are in what resolve saves, so that lift and read take them the same.

All look only at the paths that can return: the resolver follows every jump of the callee (all
computed jumps proven, but for preserved), and every call on them goes to a callee that is proved the same (or to
one that resolve inlines). Paths that cannot return (a bugcheck, int3) are not looked at.
"""

import collections
import sys

from capstone import x86_const as cx

from ..base.solver import AST_NODE
from ..machine import abi
from ..machine.segment import REGISTERS, LiftError, Segment, splits
from ..machine.semantics import CALLEE_SAVED, KEPT, LEAVES, STACK, Machine, entry_of
from ..program.image import direct_target
from .resolver import DONE, Clock, OutOfTime, Resolver

CHANGES_GS_OR_DF = {"swapgs", "wrmsr", "iretq", "iret", "std", "popf", "popfq", "sysret", "sysexit"}
TOO_LONG = "looking at it took too long"
LIMIT = 400  # blocks of a callee that are followed; a bigger one is not proved
TOO_LARGE = f"more than {LIMIT} blocks"
READ_ONLY = {"cmp", "test", "lea", "nop", "bt", "ucomiss", "ucomisd", "comiss", "comisd", "ptest"}
OWN_FRAME = 0x100000  # how far below rsp at its entry a callee's frame may reach


class Summaries:
    def __init__(self, image, timeout=500, presume=None, given_up=None, gives=None):
        """given_up: callees that are not looked at, a set that those are added to which take too long. gives: as Resolver.gives, which are in it."""
        self.image, self.timeout, self.presume = image, timeout, presume
        self.given_up = set() if given_up is None else given_up
        self.gives = {} if gives is None else gives
        self.patience, self.asking = None, False  # seconds of work for a question from outside, if limited; whether one is asked
        self.known = {}  # (question, rva): (bool, why not)
        self.explored = {}  # rva: (resolver, leaders of the blocks that can reach a ret) or (None, why not)
        self.assumed = set()  # callees whose preserved() rests on CALLEE_SAVED for some call, or on a presumption
        self.by_convention = {}  # {callee that is not known to its end, and taken to give back what the calling convention says: why it is not}
        self.unsolved = set()  # callees of which more could be known, had the solver not given up
        self.clock = None  # of the Resolver that asks
        self.read = {}  # rva: (R, L) as reads() gives them, or None
        self.failed = set()  # callees that could not be looked at as something failed, such as for lack of memory: the next time may do better

    def preserves(self, rva):
        """Whether the callee at rva returns with rsp, gs and DF as it found them: (bool, why not)."""
        return self.in_time(rva, lambda: self.answer("preserves", rva, self.prove_preserves), (False, TOO_LONG))

    def writes_only_own_frame(self, rva):
        """Whether the callee at rva writes only below rsp at its entry, on every way that
        returns: (bool, why not)."""
        return self.in_time(rva, lambda: self.answer("own frame", rva, self.prove_own_frame), (False, TOO_LONG))

    def preserved(self, rva):
        """The registers that the callee at rva gives back as it found them, on every way that
        returns: (frozenset of names, why not all)."""
        found = self.in_time(rva, lambda: self.answer("preserved", rva, self.prove_preserved, frozenset()), (frozenset(CALLEE_SAVED), TOO_LONG))
        if rva in self.given_up and not self.image.is_stack_probe(rva):
            self.assumed.add(rva)
        return found

    def in_time(self, rva, ask, otherwise):
        """The answer to a question about a callee, or otherwise, where that took too long now or before."""
        if rva in self.given_up and not self.image.is_stack_probe(rva):
            return otherwise
        if self.asking or self.patience is None:  # those that a callee calls count as part of it
            return ask()
        outer, self.asking = self.clock, True
        self.clock = Clock(self.patience, outer)
        try:
            return ask()
        except OutOfTime:
            if outer is not None and outer.ran_out():
                raise
            self.given_up.add(rva)
            return otherwise
        finally:
            self.clock, self.asking = outer, False

    def on_stack(self, rva):
        """How many arguments the callee at rva takes, if it reads some from the stack, else 0, or None (abi.on_stack)."""
        if self.image.is_stack_probe(rva):
            return 0
        resolver, _ = self.explore(rva) if rva not in self.given_up else (None, TOO_LONG)
        return resolver and abi.on_stack(resolver, rva)

    def prove_preserved(self, rva):
        resolver, returning = self.explore(rva)
        if resolver is None:
            if returning != TOO_LARGE:
                return frozenset(), returning
            self.assumed.add(rva)
            self.by_convention[rva] = f"not followed to its end, {TOO_LARGE}"
            return frozenset(CALLEE_SAVED), returning
        calls, why = self.calls_on_returning_ways(resolver, returning, lambda target: (True, None), unknown=True, left_open=(unknown := []))
        if calls is False:
            return frozenset(), why
        # Where it is not known where the callee goes on, it is taken to give back in the end what the calling convention says. The
        # ways that are known have to do so.
        if unknown:
            self.assumed.add(rva)
            self.by_convention[rva] = f"{', '.join(unknown[:3])}{', ...' * (len(unknown) > 3)} not resolved"
        # The resolver took a call to an unknown place to keep CALLEE_SAVED (Resolver.call_effects).
        # Or it presumed where a jump goes (Resolver.presume).
        leaves = any(insn.mnemonic in LEAVES for leader in returning for insn in resolver.blocks[leader].insns)
        if leaves or any(callee == "unknown" or callee in self.assumed for _, _, callee in calls) or resolver.presumptions():
            self.assumed.add(rva)
        kept, ends = set(KEPT), tail_jumps(resolver)
        if returning & ends or unknown:  # what they leave for keeps no more than that
            kept &= set(CALLEE_SAVED)
        for leader in sorted(returning):
            block = resolver.blocks[leader]
            if leader not in ends and (block.kind != "ret" or resolver.returns_within(leader)):
                continue
            machine, _ = resolver.run_once([leader], "all")
            for name in list(kept):
                node = machine.ctx.getRegisterAst(getattr(machine.ctx.registers, name))
                if entry_of(node, 128 if name.startswith("xmm") else 64) != name:
                    kept.discard(name)
        if unknown:
            return frozenset(kept), self.by_convention[rva]
        return frozenset(kept), None if kept == set(KEPT) else f"not {', '.join(sorted(set(KEPT) - kept))}"

    def answer(self, question, rva, prove, unknown=False):
        if self.image.is_stack_probe(rva):
            return frozenset(KEPT) if question == "preserved" else True, None
        key = (question, rva)
        if key not in self.known:
            self.known[key] = (unknown, "calls itself")  # while it is looked at
            try:
                self.known[key] = prove(rva)
            except OutOfTime:
                del self.known[key]
                raise
            resolver, _ = self.explored.get(rva, (None, None))
            if self.known[key][1] is not None and resolver is not None and resolver.what_is_unsolved():
                self.unsolved.add(rva)
        return self.known[key]

    def explore(self, rva):
        if rva in self.explored:
            return self.explored[rva]
        resolver = Resolver(self.image, self.timeout, LIMIT, summaries=self, presume=self.presume)
        resolver.takes(self.gives)
        resolver.partly = False  # every jump has to be proven here
        resolver.clock, resolver.callee_patience = self.clock or resolver.clock, self.patience
        try:
            self.follow(resolver, rva)
        except Exception as error:  # noqa: BLE001 -- any failure means not proved
            self.explored[rva] = None, f"exploring it failed: {error}"
            self.fails(rva, error)
            return self.explored[rva]
        if len(resolver.blocks) >= LIMIT:
            self.explored[rva] = None, TOO_LARGE
            return self.explored[rva]
        before = collections.defaultdict(set)
        for leader in resolver.blocks:
            for target in resolver.successors(leader):
                before[target].add(leader)
        ends = tail_jumps(resolver)
        # A jump, or the ret of a chunk, that may go to a place that is not known may return from there.
        ends |= open_ends(resolver)
        returning, stack = set(), [l for l, b in resolver.blocks.items() if b.kind == "ret" and not resolver.returns_within(l) or l in ends]
        while stack:
            leader = stack.pop()
            if leader not in returning:
                returning.add(leader)
                stack += before[leader]
        if not returning:
            self.explored[rva] = None, "it does not return"
        else:
            self.explored[rva] = resolver, returning
        return self.explored[rva]

    def follow(self, resolver, rva):
        """Has the Resolver of a callee follow its code."""
        resolver.follow([rva])

    def fails(self, rva, error):
        self.failed.add(rva)
        print(f"looking at the callee {rva:#x} failed, so nothing is known of it: {type(error).__name__}: {error}", file=sys.stderr, flush=True)

    def calls_on_returning_ways(self, resolver, returning, question, unknown=False, left_open=None):
        """[(block, insn, callee, or None where it is inlined)] for the calls on returning ways,
        and None; or False and why the question does not hold for one of them. With unknown,
        a call that does not go to one known place is let through, with "unknown" for callee. left_open: a list that gets
        the jumps, and the rets of chunks, that may go to a place that is not known, which is no obstacle then."""
        jumps, calls = resolver.sites("jmp"), resolver.sites("call")
        ends, out, open_here = tail_jumps(resolver), [], open_ends(resolver)
        for leader in sorted(returning):
            block = resolver.blocks[leader]
            if left_open is not None and leader in open_here:
                left_open.append(f"{'jump' if block.kind == 'jump' else 'ret'} at {block.site:#x}")
            elif block.kind == "ret" and leader in open_here:
                return False, f"where the chunk's ret at {block.site:#x} goes is not proven"
            if block.kind == "jump":
                targets, status = jumps.get(block.site, ([], None))
                if leader in ends:  # a tail call to a place that is not known
                    if not unknown:
                        return False, f"the jump at {block.site:#x} leaves for a place that is not known"
                    out.append((leader, block.insns[-1], "unknown"))
                elif status != "proven" and (left_open is None or leader not in open_here):
                    return False, f"the jump at {block.site:#x} is {status}"
            if leader in resolver.tailcalls:
                callee = resolver.tailcalls[leader][0]
                if callee is None:
                    if not unknown:
                        return False, f"the jump at {block.site:#x} calls a place that is not known"
                    out.append((leader, block.insns[-1], "unknown"))
                    continue
                ok, why = question(callee)
                if not ok:
                    return False, f"the jump at {block.site:#x} to {callee:#x}: {why}"
                out.append((leader, block.insns[-1], callee))
            for insn in block.insns:
                if insn.mnemonic != "call" or block.kind == "chunk" and insn is block.insns[-1]:
                    continue
                target = direct_target(insn)
                if target is not None and resolver.inline(target) is not None:
                    out.append((leader, insn, None))
                    continue
                if target is None:
                    targets, status = calls.get(insn.rva, ([], None))
                    if status != "proven" or len(targets) != 1:
                        if unknown:
                            out.append((leader, insn, "unknown"))
                            continue
                        return False, f"the call at {insn.rva:#x} goes to {status or 'an unknown place'}"
                    target = targets[0]
                ok, why = question(target)
                if not ok:
                    return False, f"the call at {insn.rva:#x} to {target:#x}: {why}"
                out.append((leader, insn, target))
        return out, None

    def prove_preserves(self, rva):
        resolver, returning = self.explore(rva)
        if resolver is None:
            return False, returning
        calls, why = self.calls_on_returning_ways(resolver, returning, self.preserves)
        if calls is False:
            return False, why
        for _, insn, target in calls:
            if target is None and any(i.mnemonic in CHANGES_GS_OR_DF for i in resolver.inline(direct_target(insn))):
                return False, f"the call at {insn.rva:#x}"
        for leader in sorted(returning):
            block = resolver.blocks[leader]
            for insn in block.insns:
                if insn.mnemonic in CHANGES_GS_OR_DF:
                    return False, f"{insn.mnemonic} at {insn.rva:#x}"
            if block.kind == "ret" and not resolver.returns_within(leader):
                last = block.insns[-1]
                if last.ops.strip() not in ("", "0"):
                    return False, f"{last.mnemonic} {last.ops} at {last.rva:#x} pops its arguments"
                facts = resolver.facts.get(leader)
                if facts is None or facts.rsp is None:
                    return False, f"rsp is not known at {leader:#x}"
                machine, _ = resolver.run_once([leader], "none")
                if machine.stack_offset(machine.ctx.getRegisterAst(machine.ctx.registers.rsp)) != 8:  # the ret ran
                    return False, f"rsp at the ret at {last.rva:#x} is not where it was at the entry"
        return True, None

    def prove_own_frame(self, rva):
        resolver, returning = self.explore(rva)
        if resolver is None:
            return False, returning
        calls, why = self.calls_on_returning_ways(resolver, returning, self.writes_only_own_frame)
        if calls is False:
            return False, why
        goes_to = {insn.rva: callee for _, insn, callee in calls}
        for leader in sorted(returning):
            facts = resolver.facts.get(leader)
            if facts is None or facts.rsp is None:
                return False, f"rsp is not known at {leader:#x}"
            block = resolver.blocks[leader]
            machine = Machine(self.image, self.timeout, "all", facts)
            for insn in block.insns:
                if insn is block.insns[-1] and block.kind in ("branch", "jump") or insn.mnemonic == "jmp":
                    continue
                target = direct_target(insn) if insn.mnemonic == "call" else None
                inline = resolver.inline(target) if target is not None else None
                if insn.mnemonic == "call" and inline is None:
                    machine.call(memory=False, keep=self.preserved(goes_to.get(insn.rva, target))[0])  # proved above to write only its own frame
                    continue
                for step in (insn, *(inline or ())):
                    bad = self.write_outside(machine, step)
                    if bad:
                        return False, bad
                    machine.step(step)
        return True, None

    def write_outside(self, machine, insn):
        """Why an instruction may write memory outside the frame below rsp at the entry, or None.

        Any memory operand counts as written but the sources of instructions that write a
        register, and those of instructions that only compare.
        """
        writes = []
        if insn.mnemonic in LEAVES:
            return f"{insn.mnemonic} at {insn.rva:#x} may write anywhere"
        if insn.mnemonic in ("push", "pushfq", "call"):
            rsp = machine.ctx.getRegisterAst(machine.ctx.registers.rsp)
            if machine.stack_offset(rsp) is None:
                return f"rsp is not known at {insn.rva:#x}"
            writes.append((rsp.evaluate() - 8, 8))
        operands = insn.raw.operands
        for number, op in enumerate(operands):
            if op.type != cx.X86_OP_MEM or insn.mnemonic in READ_ONLY or insn.mnemonic.startswith("prefetch"):
                continue
            if number > 0 and operands[0].type == cx.X86_OP_REG and not insn.mnemonic.startswith(("xchg", "xadd", "cmpxchg")):
                continue  # a source
            machine.ctx.setConcreteRegisterValue(machine.ctx.registers.rip, self.image.base + insn.rva)
            address, unknown = machine.address(insn, op.mem)
            if unknown:
                return f"{insn.mnemonic} {insn.ops} at {insn.rva:#x} writes where an unknown value says"
            writes.append((address, op.size))
        for address, size in writes:
            if not (STACK - OWN_FRAME <= address and address + size <= STACK):
                return f"{insn.mnemonic} {insn.ops} at {insn.rva:#x} writes outside its own frame"
        return None


def tail_jumps(resolver):
    """The leaders of the blocks that end with a tail call out of the driver, or to where a
    pointer in a global says (Resolver.leaves): the function returns there, as with a ret."""
    return {leader for leader, (_, status) in resolver.jump_results().items()
            if status == "pointer" or status == "import" and resolver.at_entry_rsp(leader)}


def open_ends(resolver):
    """The leaders of the blocks that end with a computed jump, or with a ret of a chunk, that is
    not proven to go only to its targets."""
    return {leader for leader, (_, status) in resolver.jump_results().items()
            if status not in DONE and (resolver.blocks[leader].kind == "jump" or resolver.returns_within(leader))}


def variables_of(machine, nodes):
    """The registers whose values at the start of a Segment the nodes depend on."""
    ast = machine.ctx.getAstContext()
    out = set()
    for node in nodes:
        for variable in ast.search(node, AST_NODE.VARIABLE):
            name = machine.inputs.get(variable.getSymbolicVariable().getId())
            if name is not None:
                out.add(name)
    return out


def segment_effects(machine):
    """(the registers that the events of a Segment read, {register: the registers its value at the
    end depends on})."""
    nodes = []
    for event in machine.events:
        if event[0] == "load":
            nodes.append(event[2])
        elif event[0] == "call":
            nodes += event[2]
        else:
            nodes += [n for n in event[1:3] if not isinstance(n, int)]
    outputs = {}
    for name in REGISTERS:
        node = machine.ctx.getRegisterAst(getattr(machine.ctx.registers, name))
        outputs[name] = variables_of(machine, [node])
    return variables_of(machine, nodes), outputs


def reads(self, rva):
    """(R, L) for the callee at rva, as frozensets of names (see the module), or None where they
    are not known: a jump on a returning way not proven, a call to a place that is not known or
    whose reads are not known, or an instruction that lift does not run."""
    if self.image.is_stack_probe(rva):
        return frozenset({"rax"}), frozenset({"rax"})  # how much of the stack it touches
    if rva in self.given_up:
        return None
    if rva in self.read:
        return self.read[rva]
    self.read[rva] = None  # while it is looked at
    resolver, returning = self.explore(rva)
    if resolver is None or resolver.presumptions():
        return None
    calls, _ = self.calls_on_returning_ways(resolver, returning, lambda target: (self.reads(target) is not None, "its reads are not known"))
    if calls is False:
        return None
    callees = {(leader, insn.rva): target for leader, insn, target in calls}
    pieces = {}
    for leader in returning:
        try:
            pieces[leader] = self.block_pieces(resolver, leader, callees)
        except (LiftError, ValueError):  # what lift cannot run is not known
            return None
        except Exception as error:  # noqa: BLE001 -- as in explore()
            self.fails(rva, error)
            return None
    result = []
    for exit_live in (frozenset(), frozenset(REGISTERS) - self.preserved(rva)[0]):
        live_in = {leader: frozenset() for leader in returning}
        changed = True
        while changed:
            changed = False
            for leader in sorted(returning):
                block = resolver.blocks[leader]
                if block.kind == "ret" and not resolver.returns_within(leader):
                    live = set(exit_live)
                else:
                    live = set()
                    for target in resolver.successors(leader):
                        live |= live_in.get(target, frozenset())
                for piece in reversed(pieces[leader]):
                    if piece[0] == "segment":
                        _, used, outputs = piece
                        live = used | {r for name in live for r in outputs.get(name, {name})}
                    else:
                        kept = self.preserved(piece[1])[0]
                        r, l = self.reads(piece[1])
                        live = (set(l) if live - kept else set(r)) | (live & kept)
                new = frozenset(live)
                if new != live_in[leader]:
                    live_in[leader], changed = new, True
        result.append(live_in[rva] - {"rsp", "gs"})
    self.read[rva] = tuple(result)
    return self.read[rva]


def block_pieces(self, resolver, leader, callees):
    """A block as lift runs it: [("segment", registers read, outputs) or ("call", callee)]."""
    block = resolver.block(leader)
    kind = resolver.blocks[leader].kind
    pieces = []
    machine = Segment(self.image)
    body = block.insns if kind not in ("branch", "jump", "ret", "chunk") else block.insns[:-1]
    for insn in body:
        if insn.mnemonic == "jmp":
            continue
        if insn.mnemonic == "call":
            target = direct_target(insn)
            inline = resolver.inline(target) if target is not None else None
            if inline is not None:
                for inner in (insn, *inline):
                    machine.step(inner)
                continue
            callee = callees.get((leader, insn.rva))
            if callee is None or callee == "unknown":
                raise ValueError(f"the call at {insn.rva:#x}")
            pieces.append(("segment", *segment_effects(machine)))
            pieces.append(("call", callee))
            machine = Segment(self.image)
        elif splits(insn):
            raise ValueError(f"{insn.mnemonic} at {insn.rva:#x}")
        else:
            machine.step(insn)
    if kind in ("branch", "jump", "ret", "chunk") and not (kind == "jump" and leader in resolver.tailcalls):
        machine.step(block.insns[-1])
    used, outputs = segment_effects(machine)
    if kind in ("branch", "jump", "ret"):
        used |= variables_of(machine, [machine.ctx.getRegisterAst(machine.ctx.registers.rip)])
    pieces.append(("segment", used, outputs))
    if kind == "jump" and leader in resolver.tailcalls:
        if resolver.tailcalls[leader][0] is None:
            raise ValueError(f"the call at {block.site:#x}")
        pieces.append(("call", resolver.tailcalls[leader][0]))
    return pieces


Summaries.reads = reads
Summaries.block_pieces = block_pieces
