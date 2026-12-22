"""What is proved about callees.

preserves(): that a callee returns with rsp, gs and DF as it found them. lift keeps rsp and gs
across a call, and takes DF to be 0 after it. Where this proves that the callee does so, that is
a fact; where it does not, lift checks after the call that it is so, and stops where it is not
(see lift.Function.call).

writes_only_own_frame(): that a callee writes no memory but its own frame, below rsp at its
entry. The resolver then keeps what it knows of the caller's stack across the call, such as a
return address that a chunk of the caller returns to (see Resolver.returns_within).

preserved(): the registers that a callee gives back as it found them, on every way that returns,
where calls to places that are not known keep CALLEE_SAVED (an assumption, checked in the lift;
assumed lists the callees whose answer rests on it)
(the protector's chunks keep what the function they belong to keeps, so that is all that a call
of a function keeps, see Machine.call). Facts follow the values that the registers had at the
entry (Facts.kept).

All look only at the paths that can return: the resolver follows every jump of the callee (all
computed jumps proven), and every call on them goes to a callee that is proved the same (or to
one that resolve inlines). Paths that cannot return (a bugcheck, int3) are not looked at.
"""

import collections

from capstone import x86_const as cx

from .image import direct_target
from .resolver import Resolver
from .semantics import KEPT, STACK, Machine, entry_of

CHANGES_GS_OR_DF = {"swapgs", "wrmsr", "iretq", "iret", "std", "popf", "popfq", "sysret", "sysexit"}
LIMIT = 400  # blocks of a callee that are followed; a bigger one is not proved
READ_ONLY = {"cmp", "test", "lea", "nop", "bt", "ucomiss", "ucomisd", "comiss", "comisd", "ptest"}
OWN_FRAME = 0x100000  # how far below rsp at its entry a callee's frame may reach


class Summaries:
    def __init__(self, image, timeout=60, presume=None):
        self.image, self.timeout, self.presume = image, timeout, presume
        self.known = {}  # (question, rva): (bool, why not)
        self.explored = {}  # rva: (resolver, leaders of the blocks that can reach a ret) or (None, why not)
        self.assumed = set()  # callees whose preserved() rests on CALLEE_SAVED for some call, or on a presumption

    def preserves(self, rva):
        """Whether the callee at rva returns with rsp, gs and DF as it found them: (bool, why not)."""
        return self.answer("preserves", rva, self.prove_preserves)

    def writes_only_own_frame(self, rva):
        """Whether the callee at rva writes only below rsp at its entry, on every way that
        returns: (bool, why not)."""
        return self.answer("own frame", rva, self.prove_own_frame)

    def preserved(self, rva):
        """The registers that the callee at rva gives back as it found them, on every way that
        returns: (frozenset of names, why not all)."""
        key = ("preserved", rva)
        if key not in self.known:
            self.known[key] = (frozenset(), "calls itself")  # while it is looked at
            self.known[key] = self.prove_preserved(rva)
        return self.known[key]

    def prove_preserved(self, rva):
        resolver, returning = self.explore(rva)
        if resolver is None:
            return frozenset(), returning
        calls, why = self.calls_on_returning_ways(resolver, returning, lambda target: (True, None), unknown=True)
        if calls is False:
            return frozenset(), why
        # The resolver took a call to an unknown place to keep CALLEE_SAVED (Resolver.call_effects).
        # Or it presumed where a jump goes (Resolver.presume).
        if any(callee == "unknown" or callee in self.assumed for _, _, callee in calls) or resolver.presumptions():
            self.assumed.add(rva)
        kept = set(KEPT)
        for leader in sorted(returning):
            block = resolver.blocks[leader]
            if block.kind != "ret" or resolver.returns_within(leader):
                continue
            machine, _ = resolver.run_once([leader], "all")
            for name in list(kept):
                node = machine.ctx.getRegisterAst(getattr(machine.ctx.registers, name))
                if entry_of(node, 128 if name.startswith("xmm") else 64) != name:
                    kept.discard(name)
        return frozenset(kept), None if kept == set(KEPT) else f"not {', '.join(sorted(set(KEPT) - kept))}"

    def answer(self, question, rva, prove):
        key = (question, rva)
        if key not in self.known:
            self.known[key] = (False, "calls itself")  # while it is looked at
            self.known[key] = prove(rva)
        return self.known[key]

    def explore(self, rva):
        if rva in self.explored:
            return self.explored[rva]
        resolver = Resolver(self.image, self.timeout, LIMIT, summaries=self, presume=self.presume)
        try:
            resolver.explore([rva])
        except Exception as error:  # noqa: BLE001 -- any failure means not proved
            self.explored[rva] = None, f"exploring it failed: {error}"
            return self.explored[rva]
        if len(resolver.blocks) >= LIMIT:
            self.explored[rva] = None, f"more than {LIMIT} blocks"
            return self.explored[rva]
        before = collections.defaultdict(set)
        for leader in resolver.blocks:
            for target in resolver.successors(leader):
                before[target].add(leader)
        returning, stack = set(), [l for l, b in resolver.blocks.items() if b.kind == "ret" and not resolver.returns_within(l)]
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

    def calls_on_returning_ways(self, resolver, returning, question, unknown=False):
        """[(block, insn, callee, or None where it is inlined)] for the calls on returning ways,
        and None; or False and why the question does not hold for one of them. With unknown,
        a call that does not go to one known place is let through, with "unknown" for callee."""
        jumps, calls = resolver.sites("jmp"), resolver.sites("call")
        out = []
        for leader in sorted(returning):
            block = resolver.blocks[leader]
            if block.kind == "jump":
                targets, status = jumps.get(block.site, ([], None))
                if status != "proven":
                    return False, f"the jump at {block.site:#x} is {status}"
            if leader in resolver.tailcalls:
                callee = resolver.tailcalls[leader][0]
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
                if machine.stack_offset(machine.ctx.getRegisterAst(machine.ctx.registers.rsp)) != 0:
                    return False, f"rsp at the ret at {last.rva:#x} is not where it was at the entry"
        return True, None

    def prove_own_frame(self, rva):
        resolver, returning = self.explore(rva)
        if resolver is None:
            return False, returning
        calls, why = self.calls_on_returning_ways(resolver, returning, self.writes_only_own_frame)
        if calls is False:
            return False, why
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
                    machine.call(memory=False, keep=self.preserved(target)[0])  # proved above to write only its own frame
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
