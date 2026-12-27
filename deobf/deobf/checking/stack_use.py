"""What a run of a function shows of the variables on its stack, for check_read.py: which bytes only a callee can have
written, and which only a callee can have a use for.

read gives each callee the locals of which it gets the address, and guesses where they end. LLVM then drops what the
function does with bytes behind the end, as if no callee knew of them. Compilers leave out what is of no use. So a
callee has the address of a byte that the function
  - reads after a call, but never wrote: that is certain,
  - reads after a call, and wrote before it, if it is a constant, or behind what the callee got,
  - writes before a call, and never reads.
The last two only hold for what compilers write by themselves. A protector adds code that does the same for no reason,
and a variable that has no register for some time is written and read just so.

Places are offsets from rsp at the entry of the function.
"""

import collections
import re

from ..base.ir import parse, size
from ..reading import locals

ENOUGH = 10  # runs in which something is the same, for it to be a constant
WORD = (1 << 64) - 1


def locals_of(ir):
    """[(first, the one after the last)] of the bytes of each local of what read wrote."""
    return sorted(named(map(parse, ir.split("\n"))).values())


def named(code):
    found = ((e, re.fullmatch(r"%(?:local|own\d+)_([0-9a-f]+)", e.name)) for e in code if e.op == "alloca")
    return {e.name: (-int(m[1], 16), size(e.of) - int(m[1], 16)) for e, m in found if m}


def for_later_calls(ir):
    """The bytes, as locals_of() has them, that the text keeps for any later call: those of locals of which LLVM is told that a
    callee may keep the address, and what is stored to where the frame is no local."""
    lines, out = ir.split("\n"), set()
    code = [e for e in map(parse, lines) if e]
    names, addresses = named(code), locals.Addresses(lines, "\0")
    for e in code:
        if e.op == "store" and (found := addresses.pointer(e.args[0]))[0] == "%frame":
            place = found[2] - locals.FRAME
            out.add((place, 0 if found[1] else place + (size(e.type) or 16)))
    more = names
    while more:
        more = {e.name: names[v] for e in code if e.type == "ptr" and e.op in ("getelementptr", "phi", "select") and e.name not in names for v in e.uses if v in names}
        names = names | more
    for e in code:
        if e.variadic or e.how == "touches_locals":
            out |= {names[v] for v in re.findall(r"\bptr (?:nonnull )?(%[\w.$-]+)", e.text) if v in names}  # not with captures(none)
        elif e.op == "store" and e.type == "ptr" or e.op == "ptrtoint":
            out |= {names[v] for v in e.args[-1:] if v in names}
    return out


class Frame:
    """The stack of a function in one run."""

    def __init__(self, rsp, size, locals, later, kept):
        """locals, later: as locals_of() and for_later_calls() give them; kept: the values at the entry of registers that a function has to keep."""
        self.rsp, self.own, self.locals, self.later, self.kept = rsp, range(rsp - size, rsp), locals, later, kept
        self.calls = [None]  # of each that there was, the callee and where the function's own part of the stack starts
        self.since = {}  # {a byte: how many calls came before it was last written}
        self.unread = {}  # {a byte that was not read since: the instruction that wrote it}
        self.given = {}  # {one of the locals: the last call that got an address in it}
        self.watched = []  # (call, argument, the address, where the local ends) of those that may be longer
        self.known = False  # whether a callee can have an address of the stack
        self.copied, self.lowest = None, 0  # of what is copied right now, since; and the lowest place that anything was copied from
        self.used, self.left = set(), {}  # the instructions of which it reads what they wrote, and {one of which only a callee can: (place, the next call)}
        self.same = {}  # {(an instruction that reads, place): (the next call after what it reads was written, if a callee can have changed it, or None, the value)}
        self.behind = {}  # {(call, argument, offset from it): (the value that is read there, whether the function wrote it)}

    def call(self, name, own):
        """The function calls. own: where what the callee gets on the stack ends."""
        self.calls.append((name, own - self.rsp))

    def gives(self, address):
        """The local that has an address which the callee gets, or nothing at that place."""
        place = address - self.rsp
        local = next(((start, end) for start, end in self.locals if start <= place < end), (place, place))
        self.given[local] = len(self.calls) - 1
        return local

    def watch(self, argument, address, end):
        """Has read() look at what is behind a local that a callee got and that may be longer than up to end."""
        if end < 0:
            self.watched.append((len(self.calls) - 1, argument, address, end))

    def wrote(self, address, size, value, by):
        now, copied, self.copied = len(self.calls) - 1, self.copied, None
        for n, at in enumerate(range(address, address + size)):
            if at not in self.own:
                self.known = self.known or size == 8 and value & WORD in self.own
                continue
            self.over(at)
            self.since[at] = copied[n] if copied else now
            if not copied and (size < 8 or value & WORD not in self.kept):
                self.unread[at] = by

    def read(self, address, size, value, by, how):
        """how: the mnemonic of the instruction."""
        if how.startswith("rep movs"):
            # The protector gives a callee arguments on the stack by copying the function's part of it to where rsp is. What is
            # below that part is only the protector's.
            self.copied, self.lowest = [self.since.get(at, -1) for at in range(address, address + size)], min(self.lowest, address - self.rsp)
            return
        since, place = max(self.since.get(at, -1) for at in range(address, address + size)), address - self.rsp
        lacks = address in self.unread and how != "ret" and self.lacks(place, since)
        self.same[by, place] = since + 1 if lacks else None, value
        self.used |= {self.unread.pop(at) for at in range(address, address + size) if at in self.unread}
        if any(start <= place < end and call > since for (start, end), call in self.given.items()) or value in self.kept:
            return
        for call, argument, given, end in reversed(self.watched):
            if call > since and end <= place:
                self.behind[call, argument, address - given] = value, since >= 0
                return

    def forget(self, address, size):
        """Nothing is of use there any more."""
        for at in range(address, address + size):
            self.since.pop(at, None)
            self.unread.pop(at, None)

    def over(self, at):
        """What is in a byte is over with."""
        by, since = self.unread.pop(at, None), self.since.get(at, -1)
        if by is not None and self.lacks(at - self.rsp, since):
            self.left.setdefault(by, (at - self.rsp, since + 1))

    def lacks(self, place, since):
        """Whether calls came since then of which one may know that byte, but in the text no callee gets it."""
        return (self.known and since + 1 < len(self.calls) and place >= max(self.calls[since + 1][1], self.lowest or -len(self.own))
                and not any(start <= place < end for start, end in [*self.later, *(local for local, call in self.given.items() if call > since)]))

    def cookie(self, value):
        """The function's cookie, which it reads as the value that is xored with an address of its stack, goes to its check."""
        self.behind = {key: found for key, found in self.behind.items() if found[0] ^ value not in self.own}

    def end(self):
        for at in list(self.unread):
            self.over(at)


class Uses:
    """What the runs of a function show together."""

    def __init__(self):
        self.used, self.left, self.same, self.behind = set(), {}, collections.defaultdict(list), {}

    def add(self, frame):
        """Takes what a run shows. Gives what is certain to be wrong in the text, as sentences."""
        out = []
        self.used |= frame.used
        for by, (place, call) in frame.left.items():
            self.left.setdefault(by, (place, call, frame.calls[call][0]))
        for key, found in frame.same.items():
            self.same[key].append(found)
        for (call, argument, at), (_, written) in frame.behind.items():
            name = frame.calls[call][0]
            if written:
                self.behind[name, argument] = min(at, self.behind.get((name, argument), at))
            else:
                out.append(f"what only call {call}, {name}, can have written at {at:#x} behind its argument {argument} is in no local that it gets")
        return out

    def unsure(self, base, is_call):
        """Where the text may lack something, as sentences. is_call: whether an instruction only wrote where to return to."""
        out = [f"{name} may write what is {at:#x} behind its argument {argument}, which is another variable in the text" for (name, argument), at in sorted(self.behind.items())]
        out += [f"{by - base:#x} stores to {-place:#x} below rsp at the entry what nothing here reads, so it may be for a callee: in the text, neither call {call}, {name}, nor a later one gets it"
                for by, (place, call, name) in sorted(self.left.items()) if by not in self.used and not is_call(by)]
        for (by, place), found in sorted(self.same.items()):
            calls = [call for call, _ in found if call]
            if calls and len(found) >= ENOUGH and len({value for _, value in found}) == 1:
                out.append(f"{by - base:#x} reads what was the same in all runs, but which call {calls[0]} may change: {-place:#x} below rsp at the entry, which no callee gets in the text")
        return out
