"""What is proved about a callee: that it returns with rsp, gs and DF as it found them.

lift keeps rsp and gs across a call, and takes DF to be 0 after it. Where this proves that the
callee does so, that is a fact; where it does not, lift checks after the call that it is so,
and stops where it is not (see lift.Function.call).

A callee preserves them if, on every path that can return: the resolver follows every jump (all
computed jumps proven), every call goes to a callee that preserves them in turn (or to one that
resolve inlines), no instruction changes gs or DF (swapgs, wrmsr, iretq, std, popf, ...), and
rsp at each `ret` is where it was at the entry, with no bytes popped after the return address.
Paths that cannot return (a bugcheck, int3) are not looked at.
"""

import collections

from .image import direct_target
from .resolver import Resolver
from .semantics import STACK

CHANGES_GS_OR_DF = {"swapgs", "wrmsr", "iretq", "iret", "std", "popf", "popfq", "sysret", "sysexit"}
LIMIT = 400  # blocks of a callee that are followed; a bigger one is not proved


class Summaries:
    def __init__(self, image, timeout=60):
        self.image, self.timeout = image, timeout
        self.known = {}  # rva: (preserves, why not)

    def preserves(self, rva):
        """Whether the callee at rva returns with rsp, gs and DF as it found them: (bool, why not)."""
        if rva not in self.known:
            self.known[rva] = (False, "calls itself")  # while it is looked at
            self.known[rva] = self.prove(rva)
        return self.known[rva]

    def prove(self, rva):
        resolver = Resolver(self.image, self.timeout, LIMIT)
        try:
            resolver.explore([rva])
        except Exception as error:  # noqa: BLE001 -- any failure means not proved
            return False, f"exploring it failed: {error}"
        if len(resolver.blocks) >= LIMIT:
            return False, f"more than {LIMIT} blocks"
        jumps = resolver.sites("jmp")
        calls = resolver.sites("call")
        # The blocks from which a ret can be reached.
        before = collections.defaultdict(set)
        for leader in resolver.blocks:
            for target in resolver.successors(leader):
                before[target].add(leader)
        returning, stack = set(), [l for l, b in resolver.blocks.items() if b.kind == "ret"]
        while stack:
            leader = stack.pop()
            if leader not in returning:
                returning.add(leader)
                stack += before[leader]
        if not returning:
            return False, "it does not return"
        for leader in sorted(returning):
            block = resolver.blocks[leader]
            if block.kind == "jump":
                targets, status = jumps.get(block.site, ([], None))
                if status != "proven":
                    return False, f"the jump at {block.site:#x} is {status}"
            for insn in block.insns:
                if insn.mnemonic in CHANGES_GS_OR_DF:
                    return False, f"{insn.mnemonic} at {insn.rva:#x}"
                if insn.mnemonic != "call":
                    continue
                target = direct_target(insn)
                if target is not None and resolver.inline(target) is not None:
                    if any(i.mnemonic in CHANGES_GS_OR_DF for i in resolver.inline(target)):
                        return False, f"the call at {insn.rva:#x}"
                    continue
                if target is None:
                    targets, status = calls.get(insn.rva, ([], None))
                    if status != "proven" or len(targets) != 1:
                        return False, f"the call at {insn.rva:#x} goes to {status or 'an unknown place'}"
                    target = targets[0]
                ok, why = self.preserves(target)
                if not ok:
                    return False, f"the call at {insn.rva:#x} to {target:#x}: {why}"
            if block.kind == "ret":
                last = block.insns[-1]
                if last.ops.strip() not in ("", "0"):
                    return False, f"{last.mnemonic} {last.ops} at {last.rva:#x} pops its arguments"
                facts = resolver.facts.get(leader)
                if facts is None or facts.rsp is None:
                    return False, f"rsp is not known at {leader:#x}"
                machine, _ = resolver.run_once([leader], "none")
                rsp = machine.ctx.getRegisterAst(machine.ctx.registers.rsp)
                if rsp.isSymbolized() or rsp.evaluate() != STACK:
                    return False, f"rsp at the ret at {last.rva:#x} is not where it was at the entry"
        return True, None
