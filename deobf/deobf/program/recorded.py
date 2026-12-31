"""Reads what KEVLAR records of a thread (--record): for check-jumps and feedback, where its jumps went, and
for check-read, what it had where a function began and where calls came back to it. And what `deobf trace` wrote.

The form of the files is in kevlar/src/engine/record_format.h. Where each jump, call or return went is the instruction
after it, or what the thread ran outside the driver.

find() gives the recordings of a run that are of one image, and says where that was. It needs the header that the files begin
with; of runs of an older KEVLAR, whose files have none, it takes what kevlar.log says, with a warning.
"""

import collections
import hashlib
import itertools
import json
import mmap
import re
import struct
import sys
from pathlib import Path

from ..base import cli
from .image import ANY

PREFIXES = {*range(0x40, 0x50), 0x66, 0x67, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65}
STATE = 1 + 8 + 16 * 8 + 8 + 16 * 16  # kind, rip, registers, rflags, xmm
REGISTERS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", *(f"r{n}" for n in range(8, 16)))  # as they are in it
START, LEAVES, BACK = 0, 1, 2  # kinds of a state
MAGIC = b"KVRECORD"
HEADER = struct.Struct("<8s4I4Q32s128s")
VERSION, ONLY_JUMPS = 1, 1
OUTSIDE = "outside the driver: "  # and where that is
FUNCTION = re.compile(rf"{OUTSIDE}((?:[^!+]+!)?[A-Za-z_?@$][\w?@$]*)")
KERNEL = 1 << 47  # addresses from here on are the same in all processes
SAMPLE = 1000  # instructions of a recording to compare with those of a file
MAPPED = re.compile(r"Mapped 'DriverImage' at (0x[0-9a-fA-F]+) \(size (0x[0-9a-fA-F]+)\)")
RECORDED = re.compile(r"\[record\] (.+) of process (\d+) is at (0x[0-9a-fA-F]+) \(size (0x[0-9a-fA-F]+)\)")

Place = collections.namedtuple("Place", "process name base size sha256")
Place.__doc__ = """Where a run had an image. process: None for a driver; sha256: of its file, None for an older run."""
Recording = collections.namedtuple("Recording", "path base end only_jumps")
Recording.__doc__ = """A file, and where the image was that it is read for."""
State = collections.namedtuple("State", "registers memory")
State.__doc__ = """What a thread had at a place. memory: {address: byte}, of what the recording shows that it read there before it wrote it."""


def records(data, accesses=False):
    """("C", address, bytes), ("I", address) or ("S", kind, rip, registers, name) of a file, in order, and, if accesses are
    asked for, ("R" or "W", address, size, value). One that ends in the middle of a record is of a run that was stopped there."""
    at = struct.unpack_from("<I", data, 12)[0] if data[:8] == MAGIC else 0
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
                size = struct.unpack_from("<H", data, at + STATE)[0]
                yield "S", *struct.unpack_from("<BQ", data, at), struct.unpack_from("<16Q", data, at + 9), data[at + STATE + 2 : at + STATE + 2 + size].decode(errors="replace")
                at += STATE + 2 + size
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


def header(path):
    """(the Place where a recording began, whether it only has jumps), or None for a file of an older KEVLAR."""
    with open(cli.regular(path), "rb") as file:
        data = file.read(HEADER.size)
    if data[:8] != MAGIC:
        if data and data[:1] != b"S":
            raise ValueError(f"{path} is no recording of KEVLAR")
        return None
    if len(data) < HEADER.size:
        raise ValueError(f"{path} ends in its header")
    _, version, _, flags, _, _, process, base, size, sha256, name = HEADER.unpack(data)
    if version != VERSION:
        raise ValueError(f"{path} is of version {version}, this reads {VERSION}")
    return Place(None if base >= KERNEL else process, name.rstrip(b"\0").decode(errors="replace"), base, size, sha256.hex()), bool(flags & ONLY_JUMPS)


class File:
    """An executable, as far as it says which one it is."""

    def __init__(self, path):
        self.data = data = Path(path).read_bytes()
        at = struct.unpack_from("<I", data, 0x3C)[0] if data[:2] == b"MZ" and len(data) > 0x40 else len(data)
        if data[at : at + 4] != b"PE\0\0" or len(data) < at + 84:
            raise ValueError(f"{path} is not an executable")
        self.sha256, self.size = hashlib.sha256(data).hexdigest(), struct.unpack_from("<I", data, at + 80)[0]
        count, optional = struct.unpack_from("<H", data, at + 6)[0], struct.unpack_from("<H", data, at + 20)[0]
        self.sections = [struct.unpack_from("<4I", data, at + 24 + optional + 40 * n + 8) for n in range(count)]  # size, RVA, size and place in the file

    def code(self, rva, size):
        return next((self.data[raw + rva - low : raw + rva - low + size] for _, low, there, raw in self.sections if low <= rva < low + there), b"")


told = set()


def warn(text):
    if text not in told:
        print(text, file=sys.stderr)
    told.add(text)


def places(run):
    """Every Place that a run tells of: of its drivers, and of the programs that it recorded."""
    found = [there[0] for path in sorted(run.glob("record-*.bin")) if (there := header(path))]
    try:
        drivers = json.loads(cli.regular(run / "summary.json").read_text(encoding="utf-8")).get("drivers", [])
    except (OSError, ValueError):  # a run that was killed has none
        drivers = []
    found += [Place(None, Path(d["path"]).name, int(d["base"], 16), int(d["size"], 16), d["sha256"]) for d in drivers if "sha256" in d]
    if not found and (log := run / "kevlar.log").exists():
        with open(cli.regular(log), encoding="utf-8", errors="replace") as file:
            for line in file:
                if match := MAPPED.match(line):
                    found.append(Place(None, "a driver", *(int(n, 16) for n in match.groups()), None))
                elif match := RECORDED.match(line):
                    found.append(Place(int(match[2]), match[1], int(match[3], 16), int(match[4], 16), None))
    return list(dict.fromkeys(place for place in found if place.size))


def of_process(paths, place):
    """The recordings of threads that see an image: those of its process, or for a driver those of all drivers."""
    return [path for path in paths if not (there := header(path)) or there[0].process == place.process]


def same_code(file, place, paths):
    """Whether the recordings show the code of a file in an image. Not all of it has to be the same: addresses in it are relocated."""
    seen = same = 0
    for path in paths:
        code = (record for record in records(mapped(path)) if record[0] == "C" and place.base <= record[1] < place.base + place.size)
        for _, address, there in itertools.islice(code, SAMPLE):
            seen += 1
            same += file.code(address - place.base, len(there)) == there
    return same > 0.9 * seen


def places_of(run, program=None):
    """Where a run had one image: program, a file, or, without one, the first driver, or else the only program that it recorded.
    The file can also be another form of the image that has the same code, such as an unpacked one."""
    if not (found := places(run)):
        raise ValueError(f"{run} does not say where a driver was, nor a program that was recorded")
    names = ", ".join(sorted({place.name for place in found}))
    if program is None:
        if drivers := [place for place in found if place.process is None]:
            return [min(drivers, key=lambda place: place.base)]
        if len({(place.name, place.sha256) for place in found}) > 1:
            raise ValueError(f"{run} has recordings of {names}: --image FILE says which of them is meant")
        return found
    file = File(program)
    if same := [place for place in found if place.sha256 == file.sha256]:
        return same
    pages, paths = lambda n: (n + 0xFFF) // 0x1000, sorted(run.glob("record-*.bin"))
    for place in found:
        shown = of_process(paths, place) if place.sha256 else ()
        if same_code(file, place, shown) if shown else pages(place.size) == pages(file.size):
            same.append(place)
    if not same:
        raise ValueError(f"{run} has nothing of {program}, but of {names}: is it a run of another file?")
    if same[0].sha256:
        warn(f"{program} is not the file that ran in {run}, but like {same[0].name} there")
    return same


def find(run, program=None):
    """The recordings of a run, a directory, that are of one image, see places_of()."""
    if not (paths := sorted(path for path in run.glob("record-*.bin") if path.stat().st_size)):
        return []
    there = places_of(run, program)
    if any(header(path) is None for path in paths):
        there = there[:1]
        warn(f"the recordings in {run} are of an older KEVLAR and do not say of what: taken to be of {there[0].name} at {there[0].base:#x}")
    return [Recording(path, place.base, place.base + place.size, bool((of := header(path)) and of[1])) for place in there for path in of_process(paths, place)]


def read(recording):
    """(targets, sides, rets, returned) of one Recording, by the RVA of the jump, as check_jumps.observe() gives
    the first two, but with where a branch went as its side; rets: the same of returns; returned:
    {site: {(RVA, that of the call just before it, or None)}} where the thread came back to from outside the
    driver after a jump. With a call before it, it can be a tail call: of the function that was called there."""
    path, base, end, _ = recording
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
                found["jump"][before - base][f"{OUTSIDE}{record[4] or hex(record[2])}"] += 1
                left = before
            before = None
        elif record[1] == 2:
            if left is not None and base <= record[2] < end:
                back[left - base].add(record[2] - base)
            before = left = None
    returned = {site: {(place, after_calls.get(place + base)) for place in places} for site, places in back.items()}
    return found["jump"], found["branch"], found["ret"], returned


def merged(recordings):
    """The same of several."""
    out = *(collections.defaultdict(collections.Counter) for _ in range(3)), collections.defaultdict(set)
    for recording in recordings:
        for into, found in zip(out, read(recording)):
            for site, seen in found.items():
                into[site].update(seen)
    return out


def functions(runs):
    """{site: the function outside of the image that a jump or call went to each time, as KEVLAR names it, or ANY for several}, but
    for those that went to none with a name. runs: the targets that read() has of each."""
    found = collections.defaultdict(set)
    for targets in runs:
        for site, went in targets.items():
            found[site] |= {match[1] if isinstance(to, str) and (match := FUNCTION.fullmatch(to)) else None for to in went}
    return {site: next(iter(names)) if len(names) == 1 else ANY for site, names in found.items() if names != {None}}


def states(recordings, to):
    """What the threads of a run had where recordings of them begin, and where they came back to from outside the driver:
    [{RVA: [State]}], one for each thread, in the order that they came there. What was in the image is moved to one at to, and so
    are pointers into it."""
    threads = collections.defaultdict(list)
    for recording in recordings:
        if recording.only_jumps:
            raise ValueError(f"{recording.path} only has jumps: record without \"jumps\" for what calls gave")
        thread, *number = (int(n) for n in Path(recording.path).stem.split("-")[1:])
        threads[thread].append((*(number or [1]), recording))
    out = []
    for _, files in sorted(threads.items()):
        found = collections.defaultdict(list)
        for _, (path, base, end, _) in sorted(files):
            move = lambda value: value - base + to if base <= value < end else value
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


def read_trace(path):
    """What `deobf trace` wrote, as check_jumps.observe() gives it. A side is where the jump went."""
    data = json.loads(cli.regular(path).read_text(encoding="utf-8"))
    if data.get("kind") != "deobf trace":
        raise ValueError(f"{path} is not from deobf trace")
    number = lambda where: int(where, 16) if where.startswith("0x") else where
    return tuple({int(site, 16): {number(where): n for where, n in seen.items()} for site, seen in data[what].items()} for what in ("targets", "sides"))
