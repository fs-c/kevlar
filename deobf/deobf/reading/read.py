"""Makes a function readable, for the command `read` (read_command.py), and for go, check-read and feedback.

read() starts from a lift (reader.py) and goes over it many times (passes.py), and unlike `lift` drops and presumes things: that calls follow the calling
convention, that a test of a hash fails, that arithmetic which gives a sum for all values tried is
that sum, that a callee touches no locals but those that it is given. written() has the C, which begins with what
it presumed.
"""

import collections
import re

from ..base import cli, plugin, progress, store
from ..base.ir import calls as calls_of
from ..machine.semantics import CALLEE_SAVED, GENERAL
from ..program import prototypes, structs
from ..program.image import direct_target, names_in
from ..program.jumps import BASES, CHECKED, JumpsFile
from ..resolving import analysis
from ..resolving.resolver import Clock
from . import calls, guesses, junk, locals, parts, passes, searched, show
from .reader import CALLEE_PATIENCE, MORE, NO_CODE, SELF, Names, Reader

STRUCTS = sorted((cli.ROOT / "include").glob("*.h"))  # that are always known


class Read(cli.Result, collections.namedtuple("Read", "reader ir presumed")):
    """What read() gives: the Reader, the IR for reading, and the tests presumed."""

    @property
    def why(self):
        lacks = self.reader.jumps.lacks(self.reader.entry, ruled_out(self.reader, self.ir))
        return "; ".join(self.reasons([f"code can be missing, as the jumps are not complete: {'; '.join(lacks)}"] * bool(lacks))) or None

    def unresolved(self):
        """The jumps that are not resolved in the text, in their order, also those of pieces, and returns that go on in the function."""
        return sorted({int(e.args[1]) for e in calls_of(self.ir, "jump_unresolved")})

    def reasons(self, lacks=None):
        """What is missing, as sentences. lacks: those about the jumps, if others than in the heading."""
        left, failed = len(calls_of(self.ir, "jump_unresolved")), len(self.reader.failed)
        parts = [f"{left} jumps are not resolved"] * bool(left) + [f"{failed} blocks are not lifted"] * bool(failed)
        return [*[f"{' and '.join(parts)}: what comes after them is missing"] * bool(parts), *more_targets(self.ir), *no_code_in_pieces(self.reader, self.ir), *(incomplete(self.reader, self.ir) if lacks is None else lacks), *self.reader.not_tried(), *self.reader.overlaps()]


def read(image, jumps, entry, names, pieces=(), looking=False, largest=None, jobs=1, patience=None, callee_patience=None):
    """Reads the function at entry. pieces: files of jumps, from resolve or
    points, of pieces of the protector that the function calls. largest: blocks of a piece that resolve
    followed, of which those with more are left as calls. jobs: threads that search, which makes no difference to what is found.
    patience: seconds of processor time for these searches: tests that need more stay as comparisons of hashes. callee_patience: the same for what
    each callee keeps, CALLEE_PATIENCE if not given."""
    callee_patience = CALLEE_PATIENCE if callee_patience is None else callee_patience
    searched.THREADS, searched.CLOCK = jobs, None if patience is None else Clock(patience)
    searched.UNTRIED.clear()
    names, found, files = Names(names, image), {}, [jumps, *(JumpsFile.load(file, image) for file in pieces)]
    for piece in files[1:]:
        for rva in piece.entries:
            found[rva] = Reader(image, analysis.resolver_of(image, piece), piece, rva, names, found, callee_patience)
    reader = Reader(image, analysis.resolver_of(image, jumps), jumps, entry, names, found, callee_patience)
    reader.looking = looking
    if largest is not None:
        reader.leave_large(largest)

    depends = image, plugin.version(), [file.text() for file in files], entry, looking, largest, callee_patience, searched.BITS, searched.SEVERAL
    with progress.doing(f"reading {entry:#x}"):
        made = store.result("read", depends, lambda: passes.made(reader, names), lambda made: all(names.matters(rva) == name for rva, name in made["names"].items()), lambda: not reader.summaries.failed and not searched.UNTRIED)
    for what in ("pointers", "tails", "constant", "returns", "sampled", "failed", "untried", "unsettled", "strays", "beside"):
        setattr(reader, what, made[what])
    reader.names = Names(names, image, thunks=made["thunks"])
    reader.summaries.given_up.update(made["given up"])
    for one in (reader, *found.values()):
        one.split_calls()
    return Read(reader, named(made["ir"], reader), made["presumed"])


def named(ir, reader):
    """The IR with the names of the functions that it calls by where they are."""
    names, declared, out = dict(reader.names), set(), []

    def name(m):
        rva = int(m[1], 16)
        known = names.get(rva) if rva not in reader.large and (rva != reader.entry or m[2]) else None
        return m[0] if not known else f"@{known}" if re.fullmatch(r"[A-Za-z_.$-][\w.$-]*", known) else f'@"{known}"'

    for line in re.sub(rf'@"?sub_([0-9a-f]+)({re.escape(SELF)})?"?(?=\()', name, ir).splitlines(keepends=True):
        if line.startswith("declare "):
            if (function := line[line.index("@") : line.index("(", line.index("@"))]) in declared:
                continue  # two that have the same name
            declared.add(function)
        out.append(line)
    return "".join(out)


def load_names(paths):
    """({rva: name}, {rva: type}) from files with a line `0xRVA<TAB>NAME[<TAB>TYPE]` for each. The type
    of a global is such as `DRIVER_OBJECT *`, that of a function is that of its parameters."""
    out, types = {}, {}
    for path in paths:
        for rva, name, more in names_in(path, "0xRVA, NAME and maybe TYPE"):
            out[rva] = name
            if more and more[0].strip():
                types[rva] = more[0].strip()
    return apart(out), types


OWN_WORDS = re.compile(rf"(?:{'|'.join(GENERAL)}|arg\d+)(_at_entry|_left_by_call)?|return_address|uninitialized|arguments|(sub|g)_[0-9a-f]+(_r\w+)?|(rot|fsh)[lr]\d*|min|max|abs|[us]\d+|bool|true|false|void|char|short|int|long"
                       r"|signed|unsigned|struct|if|else|for|while|do|switch|case|default|break|continue|return|goto|sizeof|unreachable")


def apart(names):
    """The names with where it is behind each that is there already, or that the text uses itself: `Thing` and `Thing_3010`. But
    several can be the same function of the kernel, as one that only jumps to it."""
    out, seen = {}, set()
    for rva, name in sorted(names.items()):
        if name not in prototypes.KNOWN and "!" not in name and (name in seen or OWN_WORDS.fullmatch(name) and name not in (f"sub_{rva:x}", f"g_{rva:x}")):
            name = f"{name}_{rva:x}"
        seen.add(name)
        out[rva] = name
    return out


OLD = ", before all ways to it were known"


def tried(jumps):
    """[(block, the number of its presumed inputs, a line that says what was tried)] of the branches
    that `points` takes to go one way."""
    out = []
    for leader, how in sorted(jumps.presumed.items()):
        line = f"at {jumps.blocks[leader].site:#x}, in block {leader:#x}: goes to {how['keep']:#x}"
        if "inputs" in how:
            line += (f", never to {how['never']:#x}" if "never" in how else "") + f"; tried {', '.join(how['inputs'])} with {how['searched']}"
        if not jumps.searched_as_now(leader):
            line += OLD
        out.append((leader, len(how.get("inputs", ())), line))
    return out


def called(reader, blocks):
    """{a function that is no piece of the protector: a block that calls it}: it is named, or in the
    section that the entry points of the program's own code are in."""
    out = {}
    for leader in sorted(blocks):
        block = reader.resolver.blocks.get(leader)
        for insn in (block.insns or ()) if block else ():
            if insn.mnemonic == "call":
                found = (call.targets if (call := reader.jumps.indirect_calls.get(insn.rva)) else ()) or [direct_target(insn)]
                for to in found:
                    if to is not None and (reader.names.get(to) or to in own_code(reader.image)):
                        out.setdefault(to, leader)
    return out


def own_code(image):
    """The RVAs of the first section: the protector adds its own behind it."""
    start, end, *_ = image.sections[0]
    return range(start, end)


ELSEWHERE = "elsewhere"
SHOWN_BY = {
    "read": "in what `read` made of what was known of the function",
    "tried": "for the values tried of what the address is computed from", "ran": "in the runs that `feedback --ran` got", ELSEWHERE: "in what `read` made of another function that has the same code"}


def ends_in_no_code(reader):
    """{block of the function that runs into bytes that are no code: where these are}"""
    return {leader: reader.image.behind(block.site) for leader in reader.jumps_here() if (block := reader.resolver.block(leader)).kind == "bad code"}


def ruled_out(reader, ir):
    """Those of these blocks that nothing in the output leads to: a jump had a target too many, which it is shown never to go to."""
    left = {int(e.args[0]) for e in calls_of(ir, NO_CODE)}
    return {leader for leader, at in ends_in_no_code(reader).items() if at not in left}


def incomplete(reader, ir):
    """That code can be missing, and why in short, as a sentence, if that is so."""
    return [f"code can be missing: {', '.join(lacks)}"] if (lacks := reader.jumps.lacks_in_short(reader.entry, ruled_out(reader, ir))) else []


def no_code_in_pieces(reader, ir):
    """The ways in the output that run into bytes that are no code, as a sentence, but for those of the function itself, which incomplete() has."""
    sites = sorted({int(e.args[0]) for e in calls_of(ir, NO_CODE)} - set(ends_in_no_code(reader).values()))
    return [f"{len(sites)} ways in pieces that it calls run into bytes that are no code ({', '.join(map(hex, sites[:6]))}{', ...' * (len(sites) > 6)})"] if sites else []


def more_targets(ir):
    """What is to be said of the jumps in the output that are partial, as a sentence, if there are any."""
    sites = sorted({int(e.args[0]) for e in calls_of(ir, MORE)})
    where = ", ".join(map(hex, sites[:6])) + ", ..." * (len(sites) > 6)
    return [f"{len(sites)} jumps can go elsewhere, too, and that code is missing ({where})"] if sites else []


def by_basis(reader):
    """[(what is taken to be so of jumps that are not proven, the addresses of these)], as assumptions()."""
    jumps, found = reader.jumps, collections.defaultdict(set)
    for leader in reader.jumps_here():
        end, basis = reader.ends.end(leader), reader.ends.rests_on(leader)
        if end and end.status in ("settled", "call") and basis in CHECKED:
            if end.status == "call" and basis == "read" and reader.entry not in jumps.called_in.get(leader, [reader.entry]):
                basis = ELSEWHERE
            found[end.status == "call", basis].add(jumps.blocks[leader].site)
    return [(f"{len(sites)} jumps are calls, as they were {SHOWN_BY[basis]}" if call else
             f"{len(sites)} jumps go only where they do {SHOWN_BY[basis]}", [hex(site) for site in sorted(sites)])
            for (call, basis), sites in sorted(found.items(), key=lambda item: (item[0][0], (*BASES, ELSEWHERE).index(item[0][1])))]


SAMPLED = {
    "conditions": "conditions that were written shorter ask for the same: they do for all values tried",
    "sums": "expressions stand for longer code that gives the same: it does for all values tried",
    "loops": "loops end, and what they compute is what they did for all values tried",
    "unset": "values of locals that nothing was written to are shown as 0"}


def address_of(entry, block, case):
    """What is taken for granted in a block, with its address in front."""
    return f"{f'{entry:#x}' if block == 'entry' else block.replace('b_', '0x').split('.')[0]}: {case}"


def assumptions(entry, reader, ir, presumed):
    """[(what the output takes to be so, [each case])]"""
    one, several = ([line for _, n, line in tried(reader.jumps) if (n > 1) == more] for more in (False, True))
    out = []
    if one:
        least = min((int(n) for line in one for n in re.findall(r"\|v\| < 2\^(\d+)", line)), default=32)
        out.append((f"{len(one)} branches always go one way: all values up to {least} bits were tried for the one input that would change that", one))
    if several:
        out.append((f"{len(several)} branches always go one way: the same with several inputs, for which far fewer values were tried", several))
    if old := [line for line in one + several if line.endswith(OLD)]:
        out.append((f"{len(old)} of these still do, as more ways to them were found since then: `points` looks again", old))
    if blocks := [b.replace("b_", "0x") for b in presumed if b not in (junk.RESULT, junk.NO_RESULT)]:
        out.append((f"tests in {len(blocks)} blocks fail: they are of a hash of what a register or the stack is left with (a rule of thumb)", blocks))
    out += by_basis(reader)
    for what, says in SAMPLED.items():
        if cases := [address_of(entry, block, case) for block, those in sorted(reader.sampled.get(what, {}).items()) for case in sorted(those)]:
            out.append((f"{len(cases)} {says}", cases))
    if junk.RESULT in presumed:
        out.append(("the result is one byte, and what is above it is what a register is left with", []))
    if others := junk.lost(presumed, reader.image):
        out.append((f"it returns nothing, as the result is left over from something else on some way, or in part: {len(others)} values are not shown for that", [address_of(entry, *case.split(": ", 1)) for case in others]))
    if "call i64 (...) @" in ir:
        out.append(("callees follow the calling convention, and touch no locals but those that they, or calls before them, are given", []))
    if back := locals.handed_back(ir, f"sub_{entry:x}"):
        out.append((f"{len(back)} addresses that callees give back, or leave in what they get, are of no local variable that one of them got", back))
    if reader.large:
        out.append((f"{len(reader.large)} large pieces of the protector, shown as calls, read only the registers and touch only the locals that they are given, as far as runs show the latter", [
            f"sub_{rva:x}: {len(p.blocks)} blocks, changes {', '.join(p.changes) or 'nothing'}"
            + (f"; may read {', '.join(xmm)}, too" if (xmm := [r for r in p.reads if r not in GENERAL]) else "")
            + (f"; {p.unsure} instructions touch locals at places that differ" if p.unsure else "") for rva, p in sorted(reader.large.items())]))
    if late := sorted((reader.summaries.given_up | reader.resolver.given_up) & set(called(reader, reader.jumps_here()))):
        out.append((f"{len(late)} callees that took too long to look at follow the calling convention, too", [hex(rva) for rva in late]))
    if reader.returns:
        sites = sorted({hex(site) for site in reader.returns})
        out.append((f"{', '.join(sites)} {'returns' if len(sites) == 1 else 'return'}, though the stack pointer is not known there", []))
    if n := len(calls_of(ir, "touches_locals")):
        out.append((f"{n} addresses that are not understood may be of local variables", []))
    if reader.strays:
        out.append((f"{reader.strays} addresses that are computed from the stack pointer, and not understood, are of no local variables", []))
    return out


def saves_volatile(image, rva):
    """Whether code outside the first section starts by saving registers that callees may change, as pieces
    of the protector do, and no compiler."""
    if image.is_first_code(rva):
        return False
    for _ in range(16):
        insn = image.insn(rva)
        if not insn or insn.mnemonic != "push":
            return False
        if insn.ops in set(GENERAL) - set(CALLEE_SAVED):
            return True
        rva += insn.size
    return False


def heading(entry, reader, ir, presumed, text=""):
    """What the output rests on, as comments."""
    blocks = reader.jumps_here()
    out = [f"// The function at {entry:#x} ({len(blocks)} blocks), for reading: not proved to be the same."]
    out += [f"// {what[0].upper()}{what[1:]}." for what in incomplete(reader, ir)]
    if reader.jumps.of_unknown_origin():
        out.append("// The jumps do not say what they were made from, nor whether they are complete.")
    if reader.jumps.stale is None:
        out.append("// They are from before `resolve` looked again at proofs with facts that changed since: some may not hold.")
    if unnamed := sum(not name for name in reader.image.imports.values()):
        out.append(f"// {unnamed} of {len(reader.image.imports)} import slots of the program have no name, so calls through these do not say of what.")
    if assumed := assumptions(entry, reader, ir, presumed):
        out += ["// It takes for granted that:", *(f"//   - {what}" for what, _ in assumed)]
        if any(cases for _, cases in assumed):
            out.append("// --assumed FILE lists each case.")
    here = called(reader, blocks)
    if gone := {to: at for to, at in called(reader, set(reader.resolver.blocks) - set(blocks)).items() if to not in here} if reader.jumps.presumed else {}:
        shown = [f"{reader.names.get(to) or f'sub_{to:x}'} (at {at:#x})" for to, at in gone.items()]
        out.append(f"// Ways that are taken to be dead call {len(gone)} functions that this does not: {', '.join(shown[:6])}{', ...' if len(shown) > 6 else ''}.")
    calls = {direct_target(insn): insn.rva for leader in blocks if (block := reader.resolver.blocks.get(leader)) for insn in block.insns or () if insn.mnemonic == "call"}
    if unknown := {to: at for to, at in calls.items() if to is not None and to not in reader.pieces and saves_volatile(reader.image, to)}:
        shown = [f"sub_{to:x} (at {at:#x})" for to, at in unknown.items()]
        out.append(f"// What {', '.join(shown[:6])}{', ...' if len(shown) > 6 else ''} compute is not known here, and conditions on it may be missing: pieces of the protector, which --pieces DIR looks into.")
    if not reader.jumps.presumed and len(blocks) > 100:
        out.append("// `points` did not look at the conditions of these jumps: hashes that decide nothing are likely left.")
    if reader.results:
        out.append(f"// It has a convention of its own: it keeps all registers but {', '.join(reader.results)}, and returns {reader.results[0]}.")
    if any(re.search(rf"(?<![\w>.&]){v}(?: \+=? | -=? )", text) for v in re.findall(r"\b(?:(?!PVOID|HANDLE)[A-Z][A-Z_0-9]+) \*(\w+)", text)):
        out.append("// What is added to pointers here is in bytes.")
    if reader.failed:
        out.append(f"// Not lifted: {', '.join(f'{site:#x} ({why})' for site, why in reader.failed)}.")
    if n := len(calls_of(ir, "jump_unresolved")):
        out.append(f"// {n} jumps are not resolved.")
    out += [f"// {what[0].upper()}{what[1:]}." for what in [*more_targets(ir), *no_code_in_pieces(reader, ir), *reader.not_tried(), *reader.overlaps()]]
    return "\n".join(out) + "\n"


class Written(cli.Result, collections.namedtuple("Written", "text unused read")):
    """The C of a function, with its heading; why guesses were not used, as sentences; and the Read that it is from."""

    @property
    def why(self):
        return self.read.why


def written(image, file, rva, *, names=None, types=None, fields=None, views=None, guessed=(), pieces=(), largest=None, jobs=1, patience=None, callee_patience=None):
    """The function at rva in C, by what a JumpsFile says of it. names, types: as load_names() gives them, of more than the imports.
    fields: of more structures, as structs.load() does. views: {a field that points to anything: the structure that it points to}. guessed: as guesses.load()
    does. The others are those of read()."""
    names = {**image.imports, **(names or {})}
    found = read(image, file, rva, names, pieces, largest=largest, jobs=jobs, patience=patience, callee_patience=callee_patience)
    text = show.Printer(found.ir, f"sub_{rva:x}", image, names, types or {}, {**known_fields(), **(fields or {})}, views or {}).show()
    text, said, unused = guesses.apply(text, rva, guessed)
    return Written(heading(rva, *found, text) + said + text, unused, found)


def known_fields():
    return {name: field for path in STRUCTS for name, field in structs.load(path.read_text(encoding="utf-8")).items()}
