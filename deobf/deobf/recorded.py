"""Reads what KEVLAR records of a thread (--record): for check-jumps and feedback, where its jumps went, and
for check-read, what it had where a function began and where calls came back to it.

The form of the files is in src/engine/record.h. Where each jump, call or return went is the instruction
after it, or what the thread ran outside the driver.
"""

import collections
import mmap
import struct
from pathlib import Path

PREFIXES = {*range(0x40, 0x50), 0x66, 0x67, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65}
STATE = 1 + 8 + 16 * 8 + 8 + 16 * 16  # kind, rip, registers, rflags, xmm
REGISTERS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", *(f"r{n}" for n in range(8, 16)))  # as they are in it
START, LEAVES, BACK = 0, 1, 2  # kinds of a state

State = collections.namedtuple("State", "registers memory")
State.__doc__ = """What a thread had at a place. memory: {address: byte}, of what the recording shows that it read there before it wrote it."""


def records(data, accesses=False):
    """("C", address, bytes), ("I", address) or ("S", kind, rip, registers) of a file, in order, and, if accesses are
    asked for, ("R" or "W", address, size, value). One that ends in the middle of a record is of a run that was stopped there."""
    at = 0
    try:
        while at < len(data):
            kind = data[at : at + 1]
            at += 1
            if kind == b"I":
                yield "I", struct.unpack_from("<Q", data, at)[0]
                at += 8
            elif kind in b"RW":
                if accesses:
                    yield kind.decode(), *struct.unpack_from("<QBQ", data, at)
                at += 17
            elif kind == b"C":
                address, size = struct.unpack_from("<QB", data, at)
                yield "C", address, data[at + 9 : at + 9 + size]
                at += 9 + size
            elif kind == b"S":
                yield "S", *struct.unpack_from("<BQ", data, at), struct.unpack_from("<16Q", data, at + 9)
                at += STATE + 2 + struct.unpack_from("<H", data, at + STATE)[0]
            else:
                raise ValueError(f"no record of KEVLAR at {at - 1:#x}")
    except struct.error:
        return


def mapped(path):
    """The bytes of a file. They can have gigabytes."""
    with open(path, "rb") as file:
        return mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) if Path(path).stat().st_size else b""


def kind_of(code):
    """"jump" or "computed call" for one to an address that is computed, "ret", "branch" for a conditional
    jump, "call" for a call of a fixed address, else None."""
    at = next((k for k, b in enumerate(code) if b not in PREFIXES), len(code))
    first, second = (*code[at : at + 2], 0, 0)[:2]
    if first == 0xFF and second >> 3 & 7 in (2, 4):
        return "jump" if second >> 3 & 7 == 4 else "computed call"
    if first in (0xC2, 0xC3):
        return "ret"
    if first == 0xE8:
        return "call"
    return "branch" if 0x70 <= first < 0x80 or first == 0x0F and second & 0xF0 == 0x80 else None


def read(path, base, end):
    """(targets, sides, rets, returned) of one file, by the RVA of the jump, as check_jumps.observe() gives
    the first two, but with where a branch went as its side; rets: the same of returns; returned:
    {site: {(RVA, that of the call just before it, or None)}} where the thread came back to from outside the
    driver after a jump. With a call before it, it can be a tail call: of the function that was called there."""
    found = {kind: collections.defaultdict(collections.Counter) for kind in ("jump", "branch", "ret")}
    found["computed call"] = found["jump"]
    back, code, before, left, after_calls = collections.defaultdict(set), {}, None, None, {}
    for record in records(mapped(path)):
        if record[0] == "C":
            code[record[1]] = kind_of(record[2]), len(record[2])
        elif record[0] == "I":
            address = record[1]
            if before is not None and base <= address < end and (kind := code.get(before, (None,))[0]) in found:
                found[kind][before - base][address - base] += 1
            before = address if base <= address < end else None
            if (known := code.get(address, (None, 0)))[0] in ("computed call", "call"):
                after_calls[address + known[1]] = address - base
        elif record[1] == 1 and before is not None:  # it leaves the driver
            if code.get(before, (None,))[0] in ("jump", "computed call"):
                found["jump"][before - base][f"outside the driver: {record[2]:#x}"] += 1
                left = before
            before = None
        elif record[1] == 2:
            if left is not None and base <= record[2] < end:
                back[left - base].add(record[2] - base)
            before = left = None
    returned = {site: {(place, after_calls.get(place + base)) for place in places} for site, places in back.items()}
    return found["jump"], found["branch"], found["ret"], returned


def merged(paths, base, end):
    """The same of several files."""
    out = *(collections.defaultdict(collections.Counter) for _ in range(3)), collections.defaultdict(set)
    for path in paths:
        for into, found in zip(out, read(path, base, end)):
            for site, seen in found.items():
                into[site].update(seen)
    return out


def states(paths, base, end, to):
    """What the threads of a run had where recordings of them begin, and where they came back to from outside the driver:
    [{RVA: [State]}], one for each thread, in the order that they came there. What was in the image, from base to end, is moved to an
    image at to, and so are pointers into it."""
    threads = collections.defaultdict(list)
    for path in paths:
        thread, *number = (int(n) for n in Path(path).stem.split("-")[1:])
        threads[thread].append((*(number or [1]), path))
    move = lambda value: value - base + to if base <= value < end else value
    out = []
    for _, files in sorted(threads.items()):
        found = collections.defaultdict(list)
        for _, path in sorted(files):
            memory, written = None, set()
            for record in records(mapped(path), accesses=True):
                if record[0] == "S":
                    memory = None
                    if record[1] in (START, BACK) and base <= record[2] < end:
                        memory, written = {}, set()
                        found[record[2] - base].append(State({name: move(value) for name, value in zip(REGISTERS, record[3])}, memory))
                elif memory is not None and record[0] in "RW":
                    kind, address, size, value = record
                    address, value = move(address), move(value) if size == 8 else value
                    if kind == "W":
                        written.update(range(address, address + size))
                        continue
                    for n in range(min(size, 8)):  # the record has no more of it
                        if address + n not in written:
                            memory.setdefault(address + n, value >> 8 * n & 0xFF)
        out.append(dict(found))
    return out
