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
from . import calls, guesses, junk, locals, notes, parts, passes, searched, show
from .notes import Assumed, Case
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
        piece.gives.update(jumps.gives)
        piece.ran_to = jumps.ran_to
        for rva in piece.entries:
            found[rva] = Reader(image, analysis.resolver_of(image, piece), piece, rva, names, found, callee_patience)
    reader = Reader(image, analysis.resolver_of(image, jumps), jumps, entry, names, found, callee_patience)
    reader.looking = looking
    if largest is not None:
        reader.leave_large(largest)

    depends = image, plugin.version(), [file.text() for file in files], entry, looking, largest, callee_patience, searched.BITS, searched.SEVERAL
    with progress.doing(f"reading {entry:#x}"):
        made = store.result("read", depends, lambda: passes.made(reader, names), lambda made: all(names.matters(rva) == name for rva, name in made["names"].items()), lambda: not reader.summaries.failed and not searched.UNTRIED)
    for what in ("pointers", "tails", "constant", "returns", "sampled", "failed", "caches", "by_run", "untried", "unsettled", "strays", "beside"):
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
    of a global is such as `DRIVER_OBJECT *`, that of a function is that of its parameters, or what lookups_in() has."""
    out, types = {}, {}
    for path in paths:
        for rva, name, more in names_in(path, "0xRVA, NAME and maybe TYPE"):
            out[rva] = name
            if more and more[0].strip() and not more[0].strip().startswith("->"):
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
        if (to := reader.resolver.tailcalls.get(leader, (None,))[0]) is not None or (to := reader.constant.get(block.site if block else None)) is not None:
            out.setdefault(to, leader)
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
    "read": "shown by what `read` made of what was known of the function",
    "tried": "tried values of what the address is computed from", "ran": "seen in the runs that `feedback --ran` got",
    "varied": "seen in runs of the function by itself, from made-up values", ELSEWHERE: "shown by what `read` made of another function with the same code"}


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
    """What is taken to be so of jumps that are not proven, as Assumed."""
    jumps, found = reader.jumps, collections.defaultdict(dict)
    for leader in reader.jumps_here():
        end, basis = reader.ends.end(leader), reader.ends.rests_on(leader)
        if end and end.status in ("settled", "call") and basis in CHECKED:
            if end.status == "call" and basis == "read" and reader.entry not in jumps.called_in.get(leader, [reader.entry]):
                basis = ELSEWHERE
            found[end.status == "call", basis].setdefault(jumps.blocks[leader].site, leader)  # one jump can end several blocks
    return [Assumed("jump-is-call" if call else "jump-targets", [Case(leader, f"{site:#x}") for site, leader in sorted(sites.items())], about={"basis": SHOWN_BY[basis]})
            for (call, basis), sites in sorted(found.items(), key=lambda item: (item[0][0], (*BASES, ELSEWHERE).index(item[0][1])))]


def made_up_ways(reader):
    """What only runs from made-up values went to, as Assumed."""
    jumps, here = reader.jumps, set(reader.jumps_here())
    cases = [Case(min(leaders), f"{site:#x} to {', '.join(map(hex, targets))}") for site, targets in sorted(jumps.varied.items()) if (leaders := here & set(jumps.at.get(site, ())))]
    return [Assumed("made-up-way", cases)] if cases else []


SAMPLED = {"conditions": "short-condition", "sums": "short-expression", "loops": "loop-result", "unset": "unset-local"}


def in_block(entry, block, case):
    """What is taken for granted in a block of the IR, with its address in front."""
    at = notes.address(block, entry)
    return Case(at, f"{block if at is None else f'{at:#x}'}: {case}")


def partly_known(reader):
    """{callee that is taken to follow the calling convention, as it is not known to its end: why it is not}"""
    late = {rva: "analysis ran out of time" for rva in reader.summaries.given_up | reader.resolver.given_up}
    known = {**reader.jumps.by_convention, **reader.summaries.by_convention, **late, **dict.fromkeys(reader.jumps.gives, "not looked at, as a file of names says that it gives imports")}
    calls = {**called(reader, reader.jumps_here()), **calls_from(reader)}
    return {rva: why for rva, why in sorted(known.items()) if rva in calls and rva not in reader.jumps.blocks and rva not in reader.jumps.lookups}  # else the function has its code


def calls_from(reader):
    """{a function that is called directly, and not read as a part of this one: where}"""
    blocks = [reader.resolver.blocks.get(leader) for leader in reader.jumps_here()]
    calls = {direct_target(insn): insn.rva for block in blocks if block for insn in block.insns or () if insn.mnemonic == "call"}
    return {to: at for to, at in calls.items() if to is not None and to not in reader.pieces and to not in reader.jumps.blocks}


def assumptions(entry, reader, ir, presumed):
    """What the output takes to be so, as Assumed."""
    one, several = ([case for case in tried(reader.jumps) if (case[1] > 1) == more] for more in (False, True))
    branches = lambda cases: [Case(leader, f"{reader.jumps.blocks[leader].site:#x}", line) for leader, _, line in cases]
    out = []
    if one:
        least = min((int(n) for *_, line in one for n in re.findall(r"\|v\| < 2\^(\d+)", line)), default=32)
        out.append(Assumed("opaque-branch", branches(one), about={"bits": least}))
    if several:
        out.append(Assumed("opaque-branch-multi", branches(several)))
    if old := [case for case in one + several if case[2].endswith(OLD)]:
        out.append(Assumed("opaque-branch-old", branches(old)))
    if blocks := [b for b in presumed if b not in (junk.RESULT, junk.NO_RESULT)]:
        out.append(Assumed("leftover-test", [Case(at := notes.address(b, entry), b if at is None else f"{at:#x}") for b in blocks]))
    out += by_basis(reader) + made_up_ways(reader)
    for what, kind in SAMPLED.items():
        if cases := [in_block(entry, block, case) for block, those in sorted(reader.sampled.get(what, {}).items()) for case in sorted(those)]:
            out.append(Assumed(kind, cases))
    if junk.RESULT in presumed:
        out.append(Assumed("byte-result"))
    if others := junk.lost(presumed, reader.image):
        out.append(Assumed("no-result", [in_block(entry, *case.split(": ", 1)) for case in others]))
    if "call i64 (...) @" in ir:
        out.append(Assumed("callee-convention"))
    if partly := partly_known(reader):
        out.append(Assumed("callee-partial", [Case(None, f"sub_{rva:x}: {why}") for rva, why in partly.items()]))
    if gives := {rva: name for rva, name in sorted(reader.jumps.lookups.items()) if rva in {**calls_from(reader), **called(reader, reader.jumps_here())}}:
        out.append(Assumed("import-lookup", [Case(None, f"{reader.names.get(rva) or f'sub_{rva:x}'}: {name}") for rva, name in gives.items()]))
    if reader.caches:
        out.append(Assumed("import-kept", [Case(None, f"g_{rva:x}: {reader.names[rva]}") for rva in sorted(reader.caches)]))
    if reader.by_run:
        at = {rva: leader for (leader, _), (rva, _) in reader.jumps.points.items()}
        out.append(Assumed("callee-ran", [Case(at.get(site), f"{site:#x}: {name}") for site, name in sorted(reader.by_run.items())]))
    if back := locals.handed_back(ir, f"sub_{entry:x}"):
        out.append(Assumed("callee-pointer", [Case(None, what) for what in back]))
    if reader.large:
        out.append(Assumed("large-piece", [Case(None, f"sub_{rva:x}: {len(p.blocks)} blocks, changes {', '.join(p.changes) or 'nothing'}"
                                                + (f"; may read {', '.join(xmm)}, too" if (xmm := [r for r in p.reads if r not in GENERAL]) else "")
                                                + (f"; {p.unsure} instructions touch locals at places that differ" if p.unsure else "")) for rva, p in sorted(reader.large.items())]))
    if reader.returns:
        at = {block.site: leader for leader, block in reader.jumps.blocks.items()}
        out.append(Assumed("return-stack", [Case(at.get(site), f"{site:#x}") for site in sorted(set(reader.returns))]))
    if n := len(calls_of(ir, "touches_locals")):
        out.append(Assumed("local-alias", count=n))
    if reader.strays:
        out.append(Assumed("stack-address", count=reader.strays))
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
    """What the output rests on, as comments, which say that they are generated (notes.py)."""
    blocks, said = reader.jumps_here(), []
    say = lambda what, text: said.append(f"{notes.MARK} {what}: {text}")
    say("function", f"{entry:#x}, {len(blocks)} blocks")
    say("equivalence", "not proved, output is for reading only")
    for what in incomplete(reader, ir):
        say("warning[incomplete]", what)
    if reader.jumps.of_unknown_origin():
        say("warning[jumps]", "the file does not say what it was made from, nor whether it is complete")
    if reader.jumps.stale is None:
        say("warning[jumps]", "the file is from before `resolve` looked again at proofs with facts that changed since: some may not hold")
    if n := len(calls_of(ir, "jump_unresolved")):
        say("warning[unresolved]", f"{n} jumps are not resolved")
    if reader.failed:
        say("warning[not-lifted]", ", ".join(f"{site:#x} ({why})" for site, why in reader.failed))
    for kind, sentences in ("missing", [*more_targets(ir), *no_code_in_pieces(reader, ir)]), ("search", reader.not_tried()), ("overlap", reader.overlaps()):
        for what in sentences:
            say(f"warning[{kind}]", what)
    several = lambda shown: ", ".join(shown[:6]) + (f", and {len(shown) - 6} more" if len(shown) > 6 else "")
    if unknown := {to: at for to, at in calls_from(reader).items() if saves_volatile(reader.image, to)}:
        say("warning[pieces]", f"{several([f'sub_{to:x} (at {at:#x})' for to, at in unknown.items()])}: pieces of the protector that were not read (see --pieces DIR), conditions on what they compute may be missing")
    if not reader.jumps.presumed and len(blocks) > 100:
        say("warning[points]", "`points` did not look at the conditions of these jumps, hashes that decide nothing are likely left")
    here = called(reader, blocks)
    if gone := {to: at for to, at in called(reader, set(reader.resolver.blocks) - set(blocks)).items() if to not in here} if reader.jumps.presumed else {}:
        shown = [f"{reader.names.get(to) or f'sub_{to:x}'} (at {at:#x})" for to, at in gone.items()]
        say("info[dead-calls]", f"{len(gone)} functions are only called where this takes the code to be dead: {several(shown)}")
    if unnamed := sum(not name for name in reader.image.imports.values()):
        say("info[imports]", f"{unnamed} of {len(reader.image.imports)} import slots have no name, calls through them do not say of what")
    if reader.results:
        say("info[convention]", f"its own: keeps all registers but {', '.join(reader.results)}, returns {reader.results[0]}")
    if any(re.search(rf"(?<![\w>.&]){v}(?: \+=? | -=? )", text) for v in re.findall(r"\b(?:(?!PVOID|HANDLE)[A-Z][A-Z_0-9]+) \*(\w+)", text)):
        say("info[pointers]", "what is added to a pointer is in bytes")
    if assumed := assumptions(entry, reader, ir, presumed):
        say("assumptions", "the output is only right where all of these hold; `assume[NAME]` in the text is where one matters, --assumed FILE lists each case")
        said += [f"{notes.MARK}   {one.says()}" for one in assumed]
    return "\n".join([notes.GENERATED, *said]) + "\n"


def annotated(entry, printer, reader, ir, presumed):
    """The C of a Printer, with what was assumed where it matters."""
    assumed, (head, lines) = assumptions(entry, reader, ir, presumed), printer.lines()
    lines = notes.place(lines, assumed, entry, {leader: reader.successors(leader) for leader in reader.jumps_here()})
    why = {printer.known(rva).split("!")[-1] or f"sub_{rva:x}": ("callee-partial", what) for rva, what in partly_known(reader).items()}
    why |= {f"sub_{rva:x}": ("large-piece", f"{len(piece.blocks)} blocks, not read") for rva, piece in reader.large.items()}
    return "\n".join([*head, *notes.behind_calls(lines, why), "}"]) + "\n"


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
    printer = show.Printer(found.ir, f"sub_{rva:x}", image, names, types or {}, {**known_fields(), **(fields or {})}, views or {})
    text = annotated(rva, printer, *found)
    text, said, unused = guesses.apply(text, rva, guessed)
    return Written(heading(rva, *found, text) + said + text, unused, found)


def known_fields():
    return {name: field for path in STRUCTS for name, field in structs.load(path.read_text(encoding="utf-8")).items()}
