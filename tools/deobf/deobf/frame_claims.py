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
addresses in the frame. lift --frame-claims takes these to hold and checks them (see
lift.Frame): this is evidence from runs, not a proof; an access no run made gets no claim.

Writes JSON: {"function", "trials", "runs", "frame_size", "accesses": {RVA: "outside" or offset},
"in_frame": [value keys], "seen": {key: [offsets]}} (at most 8 offsets each).
"""

import argparse
import json
import random
import struct
import sys
import tempfile
import zlib
from pathlib import Path

import pefile

from . import analysis, lift
from .check_frame import PointerMemory, build, calls, pointer_state, run_lifted
from .image import Image
from .resolver import Resolver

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
    parser = argparse.ArgumentParser(prog="deobf frame-claims", description=__doc__.split("\n")[0])
    parser.add_argument("driver")
    parser.add_argument("jumps", type=Path)
    parser.add_argument("rva", type=lambda v: int(v, 16))
    parser.add_argument("--trials", type=int, default=32)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--lend-frame", action="store_true", help="lift the own frame with lift --lend-frame")
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(argv)
    try:
        image = Image(args.driver)
        jumps = json.loads(args.jumps.read_text(encoding="utf-8"))
        resolver = analysis.load(image, args.jumps) if "version" in jumps else Resolver(image, 500, propagate=False)
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return 2
    function = lift.Function(image, resolver, jumps, args.rva)
    function.probe = True
    function.lend_frame = args.lend_frame
    ir = function.lift(own_frame=True)
    if not function.frame_size:
        print("the frame escapes even with every claim: nothing to probe", file=sys.stderr)
        return 2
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
    accesses, values = {}, []
    for key, offsets in sorted(seen.items()):
        kind, where = key.split(" ", 1)
        if kind == "access":
            if not any(in_frame(o) for o in offsets):
                accesses[where] = "outside"
            elif len(offsets) == 1:
                accesses[where] = next(iter(offsets))
        elif any(in_frame(o) for o in offsets):
            values.append(key)
    out = {"function": f"{args.rva:#x}", "trials": args.trials, "runs": runs, "frame_size": size,
           "accesses": accesses, "in_frame": values,
           "seen": {k: sorted(v)[:8] for k, v in sorted(seen.items())}}
    text = json.dumps(out, indent=1) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    sites = {k.split(" ", 1)[1] for k in keys if k.startswith("access ")}
    print(f"{runs} of {args.trials} runs; {len(sites)} accesses probed, {len(accesses)} claimed "
          f"({sum(v == 'outside' for v in accesses.values())} outside); {len(values)} values found in the frame", file=sys.stderr)
    return 0
