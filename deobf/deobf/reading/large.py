"""Pieces of the protector that a function calls and that read leaves as calls, for being large.

`resolve` follows `call CHUNK` into the piece as part of the function. Most pieces are short, and read
needs what they compute. Some are functions in their own right: one of the service has 1,294 blocks, and
what calls it is no easier to read with them inside. read --largest N leaves those with more blocks
as calls, if

  - all their ways end with a ret to after the call, or do not end;
  - rsp is known all along, and they touch no more than a few locals of what calls them: else they are
    a part of its body.

The call gets the registers that the piece reads, where that matters for what it gives back, jumps
by or writes, and gives back what it changes. Both are found from the blocks as they are, by
following copies between registers and the piece's own stack: it saves all registers, and puts back most.
An access at an address that is not known is taken to touch no such copy.

The call also gets the addresses of the locals that the piece touches. The protector hides such an
address in arithmetic, so these are from runs, too: what no run came to is missing.
"""

import collections
import random

from capstone import CS_AC_READ, CS_AC_WRITE, x86_const as cx
from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, x86_const as ux

from ..machine import abi
from ..machine.semantics import CALLEE_SAVED, GENERAL, LEAVES, STACK, XMM, Machine
from ..program.image import direct_target
from ..running import trace

CALL = 5  # bytes of `call CHUNK`
FOLLOWED = GENERAL + XMM
FAR = 0x100000  # from rsp: no address of the stack
FLAGS_LEFT = {"inc", "dec", "bt", "bts", "btr", "btc", "rol", "ror", "rcl", "rcr", "shl", "shr", "sar", "shld", "shrd"}  # not all written
PARTLY = {"bsf", "bsr", "movss", "movsd", "movhlps", "movlhps", "movlps", "movhps", "movlpd", "movhpd", "pinsrw", "pinsrd", "pinsrq", "pinsrb"}  # leave some of what they write to
ZERO = {"xor", "sub", "pxor", "xorps", "xorpd", "psubb", "psubw", "psubd", "psubq"}  # of a register with itself
COPIES = {"mov", "movabs", "movdqu", "movdqa", "movups", "movaps", "movupd", "movapd", "lddqu"}
IDLE = {"nop", "endbr64", "pause", "lfence", "mfence", "sfence"}

RUNS = 8  # of a piece, for the locals that it touches
LOCALS = 8  # as many a piece may touch
ABOVE = 0x10000  # how far above rsp a local may be

Piece = collections.namedtuple("Piece", "start blocks reads changes touches unsure")
Piece.__doc__ = """blocks: leaders; reads, changes: registers; touches: [(offset, size)] of locals of what calls it,
from rsp where the piece begins; unsure: how many instructions touch these at places that differ from run to run."""
Step = collections.namedtuple("Step", "uses copies writes part acts")
Step.__doc__ = """What an instruction does to places: registers, "flags", and (offset, ) bytes of the stack from rsp where
the piece begins. uses: read, but for copies: [(to, from)], each the tuple of a register or of bytes; writes: all of these,
part: of these maybe not all; acts: whether it matters whatever is done with what it writes."""


class PartOfCaller(Exception):
    """The piece is a part of the body of what calls it, or it is not known what it does."""


def places_of(register):
    name = abi.PARTS.get(register, register)
    return "flags" if name in ("eflags", "rflags") else name if name in FOLLOWED else None


def slot(offset, size):
    return tuple((offset + n,) for n in range(size))


def held_by(now, places):
    """The register whose value at the start is in a register, or in all bytes of a slot, or None."""
    if isinstance(places[0], str):
        return now.get(places[0])
    first = now.get(places[0])
    whole = first and first[1] == 0 and len(places) == (16 if first[0].startswith("xmm") else 8)
    return first[0] if whole and all(now.get(place) == (first[0], n) for n, place in enumerate(places)) else None


def step_of(machine, insn, top, touched):
    """The Step of an instruction that is about to run. touched: gets the bytes of the caller's locals that it touches."""
    raw, name = insn.raw, insn.mnemonic.split()[-1]
    if name in IDLE or name.startswith("prefetch"):
        return Step(set(), [], set(), set(), False)
    read, written = ({p for r in regs if (p := places_of(raw.reg_name(r)))} for regs in raw.regs_access())
    part = {"flags"} if name in FLAGS_LEFT else set()
    acts = insn.mnemonic in LEAVES or insn.mnemonic.startswith("rep") or name in ("int3", "ud2", "hlt")
    operands = [None] * len(raw.operands)

    def at(address, size, reads, writes):
        nonlocal acts
        offset = address - STACK - top
        if abs(address - STACK) >= FAR:
            acts |= writes
            return None
        if writes and offset < 8 < offset + size + 8:
            raise PartOfCaller(f"{insn.mnemonic} {insn.ops} at {insn.rva:#x} changes where it returns to")
        if offset >= 8:
            touched.update(range(offset, offset + size))
            acts |= writes
            return None
        found = slot(offset, size)
        if reads:
            read.update(found)
        if writes:
            written.update(found)
        return found

    for number, op in enumerate(raw.operands):
        if op.type == cx.X86_OP_REG:
            place = places_of(raw.reg_name(op.reg))
            operands[number] = (place,) if place and op.size in (8, 16) and (op.size == 16) == place.startswith("xmm") else None
            if op.access & CS_AC_WRITE and place and (op.size < 4 or name.startswith("cmov") or name in PARTLY):
                part.add(place)
        elif op.type == cx.X86_OP_MEM and name != "lea":
            machine.ctx.setConcreteRegisterValue(machine.ctx.registers.rip, machine.image.base + insn.rva)
            address, unknown = machine.address(insn, op.mem)
            sets = name.startswith("set")  # capstone has some of these, and of those that rotate, as only read
            writes = bool(op.access & CS_AC_WRITE) or sets or not number and name in FLAGS_LEFT - {"bt"}
            if op.mem.segment in (cx.X86_REG_GS, cx.X86_REG_FS) or unknown:
                acts |= writes
            else:
                operands[number] = at(address, op.size, bool(op.access & CS_AC_READ) and not sets, writes)
    rsp = machine.stack_offset(machine.ctx.getRegisterAst(machine.ctx.registers.rsp))
    if name in ("push", "pushfq", "call"):
        if rsp is None:
            raise PartOfCaller(f"rsp is not known at {insn.rva:#x}")
        operands.insert(0, at(STACK + rsp - 8, 8, False, True))
    elif name in ("pop", "popfq", "ret"):
        if rsp is None:
            raise PartOfCaller(f"rsp is not known at {insn.rva:#x}")
        operands.append(at(STACK + rsp, 8, True, False))
    copies = []
    if (name in COPIES or name in ("push", "pop")) and len(operands) == 2 and all(operands):
        copies = [tuple(operands)]
    elif name == "xchg" and all(operands):
        copies = [tuple(operands), tuple(reversed(operands))]
    if copies:  # their addresses are only of rsp, or of what is known to hold an address of the stack
        read = set()
    if name in ZERO and len(raw.operands) == 2 and raw.operands[0].type == raw.operands[1].type == cx.X86_OP_REG and raw.operands[0].reg == raw.operands[1].reg:
        read = set()
    return Step(read, copies, written, part, acts)


def steps_of(resolver, leader, top, touched):
    """The Steps of a block."""
    machine, block, out = Machine(resolver.image, resolver.timeout, "all", resolver.facts[leader]), resolver.block(leader), []
    for insn in block.insns:
        if insn.mnemonic == "jmp" and direct_target(insn) is not None:
            continue
        last = insn is block.insns[-1]
        if last and block.kind in ("branch", "jump"):
            step = step_of(machine, insn, top, touched)
            out.append(step._replace(uses=step.uses | {"flags"} if block.kind == "branch" else step.uses, acts=True))
            break
        target = direct_target(insn) if insn.mnemonic == "call" else None
        inline = resolver.inline(target) if target is not None and not (last and block.kind == "chunk") else None
        if insn.mnemonic == "call" and inline is None and not (last and block.kind == "chunk"):
            keeps = set(CALLEE_SAVED) if target is None else resolver.summaries.preserved(target)[0]
            read = None if target is None else resolver.summaries.reads(target)
            uses = set(abi.ARGUMENTS) if read is None else set(read[1])
            changed = {*FOLLOWED, "flags"} - set(keeps)
            out.append(Step(uses | step_of(machine, insn, top, touched).uses, [], changed, set(), True))
            machine.call(memory=False, keep=keeps)
            continue
        for one in (insn, *(inline or ())):
            out.append(step_of(machine, one, top, touched))
            machine.step(one)
    return out


def touched_in_runs(image, known, resolver, start):
    """(the bytes of its caller's locals that a piece touches in runs from made-up registers, as offsets from rsp
    where it begins, how many instructions touch some at offsets that differ)"""
    facts, places, returned = resolver.facts[start], collections.defaultdict(list), 0
    for number in range(RUNS):
        while True:
            rng = random.Random(f"{start} {number}")
            state, seed = trace.start(rng)
            state.update({r: v for r, v in facts.registers if r in state})
            memory, rsp, came = trace.RunMemory(image, seed), state["rsp"], set()
            memory.fixed.update({rsp + offset - facts.rsp: byte for offset, byte in facts.stack if offset >= facts.rsp + 8})
            memory.fixed.update({rsp + n: byte for n, byte in enumerate(trace.BACK.to_bytes(8, "little"))})
            run = trace.Run(known, state, memory, number)

            def access(uc, kind, address, size, value, data, came=came, rsp=rsp):
                if 8 <= address - rsp < ABOVE:
                    came.add((uc.reg_read(ux.UC_X86_REG_RIP), address - rsp, size))

            run.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access)
            if run.go(start).end != "again":
                break
        returned += run.end == "returned"
        for site, offset, size in came:
            places[site].append((offset, size))
    if not returned:
        raise PartOfCaller("no run of it returned")
    same = {site: found for site, found in places.items() if len(set(found)) == 1 and (len(found) > 1 or returned == 1)}
    return {offset + n for found in same.values() for offset, size in found for n in range(size)}, len(places) - len(same)


def together(offsets):
    """[(offset, size)] of bytes next to each other."""
    out = []
    for offset in sorted(offsets):
        if out and sum(out[-1]) == offset:
            out[-1] = out[-1][0], out[-1][1] + 1
        else:
            out.append((offset, 1))
    return out


def find(resolver, successors, largest, entry, jumps):
    """[Piece] of more than largest blocks that the blocks reached from entry call. jumps: the file that these are from."""
    called, seen, stack = collections.defaultdict(list), set(), [entry]
    while stack:
        leader = stack.pop()
        if leader not in seen:
            seen.add(leader)
            block = resolver.block(leader)
            if block.kind == "chunk":
                called[block.next[0]].append(block.site + CALL)
            stack += successors(leader)
    out, known = [], trace.Known(resolver.image, jumps)
    for start, returns in called.items():
        inside = blocks_of(resolver, successors, start, returns)
        if inside is not None and len(inside) > largest and entry not in inside:
            try:
                reads, changes, touched = effects(resolver, successors, start, inside)
                more, unsure = touched_in_runs(resolver.image, known, resolver, start)
                if len(touches := together(touched | more)) <= LOCALS:
                    out.append(Piece(start, inside, reads, changes, touches, unsure))
            except PartOfCaller:
                continue
    within = {leader for piece in out for leader in piece.blocks if leader != piece.start}
    return [piece for piece in out if any(at not in within for at in calls_of(resolver, seen, piece.start))]


def calls_of(resolver, leaders, start):
    return [leader for leader in leaders if resolver.blocks[leader].kind == "chunk" and resolver.blocks[leader].next[0] == start]


def blocks_of(resolver, successors, start, returns):
    """The leaders of a piece with those that it calls, or None if it has a way out other than to return."""
    seen, stack = set(), [start]
    while stack:
        leader = stack.pop()
        if leader in seen:
            continue
        seen.add(leader)
        block = resolver.blocks.get(leader)
        if block is None or resolver.facts.get(leader) is None or resolver.facts[leader].rsp is None:
            return None
        if block.kind == "chunk":
            stack += [block.next[0], block.site + CALL]
        elif block.kind == "ret":
            if ends(resolver, start, leader):
                continue
            targets = successors(leader)  # after the call of a piece that this one calls, or where a push says
            if not targets or set(targets) & set(returns):
                return None
            stack += targets
        elif block.kind != "stop":
            if not successors(leader):
                return None
            stack += successors(leader)
    return seen


def ends(resolver, start, leader):
    """Whether the ret of a block is that of the piece: it pops the address that is on top where it starts."""
    machine, _ = resolver.run_once([leader], "all")
    after = machine.stack_offset(machine.ctx.getRegisterAst(machine.ctx.registers.rsp))
    return after is not None and after == resolver.facts[start].rsp + 8


def effects(resolver, successors, start, inside):
    """(the registers that a piece reads, those that it changes, the bytes of its caller's locals that it is known to touch)"""
    top, touched = resolver.facts[start].rsp, set()
    steps = {leader: steps_of(resolver, leader, top, touched) for leader in inside}
    over = {leader for leader in inside if resolver.blocks[leader].kind == "ret" and ends(resolver, start, leader)}
    follow = {leader: [t for t in successors(leader) if t in inside] if leader not in over else [] for leader in inside}
    before = collections.defaultdict(set)
    for leader, targets in follow.items():
        for target in targets:
            before[target].add(leader)

    # What each place holds that a register held at the start.
    held, queue, kept = {start: {r: r for r in FOLLOWED}}, collections.deque([start]), None
    left = {}
    while queue:
        leader = queue.popleft()
        now = dict(held[leader])
        for step in steps[leader]:
            moved = [(to, held_by(now, source)) for to, source in step.copies]
            for place in step.writes:
                now.pop(place, None)
            for to, register in moved:
                if register is not None and (isinstance(to[0], str) or len(to) == (16 if register.startswith("xmm") else 8)):
                    now.update({place: register if isinstance(place, str) else (register, n) for n, place in enumerate(to)})
        left[leader] = now
        for target in follow[leader]:
            joined = now if target not in held else {place: what for place, what in held[target].items() if now.get(place) == what}
            if held.get(target) != joined:
                held[target] = joined
                queue.append(target)
    for leader in over & left.keys():
        same = {r for r in FOLLOWED if left[leader].get(r) == r}
        kept = same if kept is None else kept & same
    changes = set(FOLLOWED) - (kept or set())

    # What of the places matters later.
    live, queue = {leader: frozenset() for leader in inside}, collections.deque(sorted(inside))
    while queue:
        leader = queue.popleft()
        now = set(changes) if leader in over else set().union(*(live[t] for t in follow[leader]))
        for step in reversed(steps[leader]):
            wanted = [place for to, source in step.copies if now & set(to) for place in source]
            matters = step.acts or bool(now & step.writes)
            now -= step.writes - step.part
            now.update(wanted)
            if matters:
                now |= step.uses
        if now != live[leader]:
            live[leader] = frozenset(now)
            queue += before[leader]
    order = {r: n for n, r in enumerate(FOLLOWED)}
    return sorted(live[start] & set(FOLLOWED), key=order.get), sorted(changes, key=order.get), touched
