"""Finds where the accesses and values of a function's own frame go that lift cannot tell.

Usage: python -m deobf frame-claims [--trials N] [--seed N] [-o FILE] [--lend-frame] DRIVER JUMPS RVA

lift --own-frame follows the addresses of the stack through + and - and the constants the
solver proves (see lift.Frame), but not through values the protector computes from the hashes
of earlier blocks. An access at such an address may or may not be in the frame: lift makes it a
select at run time, and LLVM then keeps every store to the frame. A value of the stack at such
an offset that leaves the frame lets the frame escape.

This lifts the function with probes at each of them, compiles it, and runs it in Unicorn from
random registers and memory, as check-frame does. For each access, where every run found it:
outside the frame, or at one offset from rsp at the entry; and the values that a run found to be
addresses in the frame. Where an access goes says what the slots of the frame hold, and so which
other values may be addresses of it: with the claims so far, it lifts and runs again until they
stay the same. lift --frame-claims takes these to hold and checks them (see
lift.Frame): this is evidence from runs, not a proof; an access no run made gets no claim.

Writes JSON: {"function", "trials", "runs", "frame_size", "accesses": {RVA: "outside" or offset},
"in_frame": [value keys], "seen": {key: [offsets]}} (at most 8 offsets each). Exits with 3 if the claims
still changed in the last round, and with 4 if there was nothing to probe, or if all runs faulted.
"""

import json
import random
import struct
import sys
import tempfile
import zlib
from pathlib import Path

import pefile

from . import analysis, cli, lift, plugin
from .check_frame import PointerMemory, build, calls, pointer_state, run_lifted
from .check_lift import TOOLS
from .image import Image
from .resolver import Resolver

ROUNDS = 5
SITE, OFFSET = zlib.crc32(b"frame_probe_site"), zlib.crc32(b"frame_probe_offset")


def probes(logged, count):
    """(probe number, offset) pairs from a run's log of calls."""
    values = struct.unpack(f"<{count}Q", logged[: 8 * count])
    out = []
    for this, after in zip(values, values[1:]):
        if this ^ SITE < 1 << 32:
            offset = after ^ OFFSET
            out.append((this ^ SITE, offset - 2**64 if offset >= 2**63 else offset))
    return out


def main(argv=None):
    parser = cli.parser("frame-claims", __doc__)
    parser.add_argument("driver", **cli.PROGRAM)
    parser.add_argument("jumps", **cli.JUMPS)
    parser.add_argument("rva", **cli.RVA)
    parser.add_argument("--trials", type=cli.count, default=32, metavar="N", help="runs of the function in each round (32)")
    parser.add_argument("--seed", **cli.SEED)
    parser.add_argument("--lend-frame", action="store_true", help="lift the own frame with lift --lend-frame")
    parser.add_argument("-o", "--output", **cli.out("where to write the claims, for --frame-claims (stdout)"))
    args = parser.parse_args(argv)
    try:
        image = Image(args.driver)
        jumps = json.loads(args.jumps.read_text(encoding="utf-8"))
        resolver = analysis.load(image, args.jumps) if "version" in jumps else Resolver(image, 500, propagate=False)
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return cli.BAD_INPUT
    plugin.need(*TOOLS)
    out = None
    for _ in range(ROUNDS):
        known = out
        out = probe(image, resolver, jumps, args, known)
        if out is None:
            print("nothing was probed: the frame escapes even with every claim", file=sys.stderr)
            return cli.NOTHING
        if known and all(out[key] == known[key] for key in ("accesses", "in_frame")):
            steady = True
            break
    else:
        steady = False
        print(f"the claims still change after {ROUNDS} rounds", file=sys.stderr)
    text = json.dumps(out, indent=1) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    accesses = out["accesses"]
    print(f"{out['runs']} of {args.trials} runs; {out['probed']} accesses probed, {len(accesses)} claimed "
          f"({sum(v == 'outside' for v in accesses.values())} outside); {len(out['in_frame'])} values found in the frame", file=sys.stderr)
    if not out["runs"]:
        print("there are no claims: no run came to its end", file=sys.stderr)
        return cli.NOTHING
    return cli.DONE if steady else cli.INCOMPLETE


def probe(image, resolver, jumps, args, known):
    """What the runs find, as the file has it, for a lift with the claims known so far (or None);
    None if the frame escapes."""
    function = lift.Function(image, resolver, jumps, args.rva)
    function.probe = True
    function.lend_frame = args.lend_frame
    if known:
        function.frame_claims = {"accesses": {int(k, 16): v for k, v in known["accesses"].items()}, "in_frame": set(known["in_frame"])}
    ir = function.lift(own_frame=True)
    if not function.frame_size:
        return None
    keys = function.probe_keys
    seen = {}
    runs = 0
    with tempfile.TemporaryDirectory() as directory:
        program = build(ir, Path(directory), "probe")["probe as lifted"]
        rng = random.Random(args.seed)
        for _ in range(args.trials):
            state = pointer_state(rng)
            result = run_lifted(program, f"sub_{args.rva:x}", state, PointerMemory(image, rng.getrandbits(32)))
            if isinstance(result, str):
                continue
            runs += 1
            for number, offset in probes(*reversed(calls(program, result[1]))):
                if number < len(keys):
                    seen.setdefault(keys[number], set()).add(offset)
    size = function.frame_size
    in_frame = lambda o: -size <= o < 0
    # An access claimed to be at one offset is not probed again.
    accesses, values = {k: v for k, v in (known or {"accesses": {}})["accesses"].items() if v != "outside"}, []
    for key, offsets in sorted(seen.items()):
        kind, where = key.split(" ", 1)
        if kind == "access":
            if not any(in_frame(o) for o in offsets):
                accesses[where] = "outside"
            elif len(offsets) == 1:
                accesses[where] = next(iter(offsets))
        elif any(in_frame(o) for o in offsets):
            values.append(key)
    sites = {k.split(" ", 1)[1] for k in keys if k.startswith("access ")} | accesses.keys()
    return {"function": f"{args.rva:#x}", "trials": args.trials, "runs": runs, "frame_size": size, "probed": len(sites),
            "accesses": dict(sorted(accesses.items())), "in_frame": sorted(values),
            "seen": {k: sorted(v)[:8] for k, v in sorted(seen.items())}}
