"""Finds the inputs for which the conditions of two-way branches hold, by searching for them.

Usage: python -m deobf points [--bits N] [--jobs N] [-o FILE] DRIVER JUMPS

JUMPS is a file from resolve --json. In the driver looked at, a condition is mostly of the form
((H1(x) - K1) | (H2(y) - K2) | ...) == 0, or its negation: each conjunct compares a hash of one
value with a constant. The hashes are built from steps such as t * rol(t, 32), so a solver
cannot invert them, and they are not one-to-one, so the condition cannot be proved impossible
either: some x may well have H1(x) == K1. What H1 hides is a point, the x that the comparison
looks for.

For each branch, and each computed jump with a condition from resolve --conditions, this takes
the side of its condition that splits into such conjuncts, makes each conjunct with one input (a
register, or an 8-byte stack slot) a C function, checks that against predicates.Expr on random
inputs, and runs it on every x with |x| < 2^N, as a 64-bit two's complement value: with the
default of 32, every 32-bit value, zero- or sign-extended, which covers NTSTATUS codes. A conjunct
that some x satisfies is a test of x, such as a bit test, and the values found are printed. One
that none satisfies hides a point outside that range: a value as random as the constants of the
hash, which the code never has. The branch is then taken to never go that way.

That is an assumption, not a proof: the point exists, or may, and the code could have it.
Running the driver tests it: check-jumps reports a branch that went the way it was taken to
never go. -o writes JUMPS with those branches as one-way, for lift and check-jumps, and lists
them under "presumed" with the conjunct and the range searched. Blocks from different leaders
can end with the same jump; the file has one entry for each jump, which is one-way only where
all of them are presumed to go one way, and "presumed_blocks" has where each block goes, which
lift uses.

Prints a line for each branch with a conjunct of one input, and counts. Exits with 0, or 2 if a
file cannot be read or the C does not build or does not compute what Expr does.
"""

import argparse
import collections
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

import pefile
from triton import AST_NODE, SYMBOLIC

from . import analysis, predicates
from .image import Image
from .resolver import parallel_map
from .semantics import STACK, test_node

SAMPLES = 8  # random inputs on which the C has to compute what Expr does
MAX_HITS = 4  # inputs found per conjunct and thread


def plain(node):
    while node.getType() == AST_NODE.REFERENCE:
        node = node.getSymbolicExpression().getAst()
    return node


def condition(resolver, leader):
    """(formula, target it goes to where the formula holds, the target, machine), or None.

    The formula is the condition of a branch, or the proven condition of a computed jump.
    """
    proven = resolver.conditions.get(leader)
    captured = []
    observe = None
    if proven:
        after = proven["after"] if isinstance(proven["after"], int) else int(proven["after"], 16)

        def observe(machine, insn):
            if insn.rva == after:
                captured.append(test_node(machine.ctx, proven["value"], proven["test"]))

    machine, node = resolver.run_once([leader], "none", observe=observe)
    if captured:
        return captured[-1], proven["then"], node, machine
    rip = plain(node)
    if rip.getType() == AST_NODE.ITE and not rip.getChildren()[1].isSymbolized():
        return rip.getChildren()[0], rip.getChildren()[1].evaluate() - resolver.image.base, node, machine
    return None


def leaf_maker(expr):
    """The leaf callback of predicates.from_triton that makes each 8-byte stack slot one input."""
    slots = {}

    def leaf(variable, width):
        address = variable.getOrigin()
        if variable.getType() == SYMBOLIC.MEMORY_VARIABLE and abs(address - STACK) < 0x1000000 and width == 8:
            base = address & ~7
            if base not in slots:
                slots[base] = expr.make("var", 64, ("slot", base))
                expr.variables[slots[base]] = ("slot", base - STACK)
            low = (address - base) * 8
            return expr.make("extract", 8, low + 7, low, slots[base])
        n = expr.make("var", width, variable.getId())
        expr.variables[n] = ("register", variable.getOrigin()) if variable.getType() == SYMBOLIC.REGISTER_VARIABLE else ("variable", variable.getId())
        return n

    return leaf


def input_name(machine, facts, kind, where):
    if kind == "register":
        return machine.ctx.getRegister(where).getName()
    if kind == "slot":
        # Offsets from rsp at the start of the block; STACK stands for it unless facts know rsp.
        offset = where - facts.rsp if facts is not None and facts.rsp is not None else where
        return f"[rsp{offset:+#x}]"
    return f"v{where}"


def examine(resolver, leader):
    """What the condition of a block's branch or computed jump splits into: a dict, or None."""
    found = condition(resolver, leader)
    if found is None:
        return None
    formula, true_target, node, machine = found
    targets = resolver.sides.get(leader) or resolver.jump_results()[leader][0]
    if len(targets) != 2 or true_target not in targets:
        return None
    expr = predicates.Expr()
    root = predicates.from_triton(expr, formula, leaf_maker(expr))
    for side, holds_true in ((root, True), (predicates.negation(expr, root), False)):
        parts = predicates.conjuncts(expr, side)
        if parts:
            break
    else:
        return None
    # Where random inputs go: a hash conjunct practically never holds for them, so that is the
    # other side, which a check below expects.
    rng = random.Random(leader)
    went = set()
    for _ in range(SAMPLES):
        for variable in machine.ctx.getSymbolicVariables().values():
            machine.ctx.setConcreteVariableValue(variable, rng.getrandbits(variable.getBitSize()))
        went.add(node.evaluate() - resolver.image.base)
    side_goes = true_target if holds_true else next(t for t in targets if t != true_target)
    facts = resolver.facts.get(leader)
    conjuncts = []
    for part, value in parts:
        inputs = expr.inputs(part)
        entry = {"inputs": sorted(input_name(machine, facts, *expr.variables[i]) for i in inputs)}
        if len(inputs) == 1:
            (var,) = inputs
            try:
                entry["c"] = predicates.to_c(expr, part, "F")
            except predicates.Unsolved as error:
                entry["why"] = str(error)
            else:
                width = expr.width(var)
                known, _ = expr.known[part]
                entry["free_bits"] = max(expr.width(part), 1) - bin(known).count("1")
                entry["hash"] = any(expr.nodes[n][0] == "mul" for n in expr.symbolic_nodes(part))
                xs = [rng.getrandbits(width) for _ in range(SAMPLES)] + [0, 1, predicates.mask(width)]
                entry.update(target=value, width=width, result_width=expr.width(part),
                             samples=[(x, expr.evaluate(part, {var: x})) for x in xs])
        conjuncts.append(entry)
    return {
        "kind": resolver.blocks[leader].kind,
        "site": resolver.blocks[leader].site,
        "goes": side_goes,  # where the side with the conjuncts goes
        "other": next(t for t in targets if t != side_goes),
        "random": sorted(went),
        "conjuncts": conjuncts,
    }


HARNESS = r"""
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
typedef unsigned __int128 u128;
%(functions)s
static int (*const holds[])(uint64_t) = { %(holds)s };
static const unsigned widths[] = { %(widths)s };
enum { THREADS = %(threads)d, HITS = %(hits)d };
static int current; static uint64_t start, count;
static uint64_t found[THREADS][HITS]; static int found_count[THREADS];

static void *search(void *argument) {
  long thread = (long)argument;
  uint64_t m = widths[current] >= 64 ? ~0ULL : (1ULL << widths[current]) - 1;
  for (uint64_t i = thread; i < count; i += THREADS) {
    uint64_t x = (start + i) & m;
    if (holds[current](x) && found_count[thread] < HITS) found[thread][found_count[thread]++] = x;
  }
  return 0;
}

int main(int argc, char **argv) {
  if (argc == 2) {  /* "values": lines "function x", the value of each */
    int i; unsigned long long x;
    while (scanf("%%d %%llu", &i, &x) == 2) {
      u128 v = 0;
      switch (i) { %(cases)s }
      printf("%%llu %%llu\n", (unsigned long long)(v >> 64), (unsigned long long)v);
    }
    return 0;
  }
  /* START COUNT: for each function, the inputs from START on, COUNT of them, that satisfy it */
  start = strtoull(argv[1], 0, 0); count = strtoull(argv[2], 0, 0);
  for (current = 0; current < %(n)d; current++) {
    pthread_t threads[THREADS];
    for (long t = 0; t < THREADS; t++) { found_count[t] = 0; pthread_create(&threads[t], 0, search, (void *)t); }
    for (int t = 0; t < THREADS; t++) pthread_join(threads[t], 0);
    printf("%%d", current);
    for (int t = 0; t < THREADS; t++)
      for (int k = 0; k < found_count[t]; k++) printf(" %%llu", (unsigned long long)found[t][k]);
    printf("\n");
  }
  return 0;
}
"""


class BuildError(Exception):
    pass


def search(conjuncts, bits, threads, directory):
    """The inputs found for each conjunct (dicts from examine) with |x| < 2^bits."""
    functions, holds, cases = [], [], []
    for i, c in enumerate(conjuncts):
        rw = c["result_width"]
        t = "u128" if rw > 64 else "uint64_t" if rw else "int"
        target = f"(((u128){c['target'] >> 64:#x}ULL << 64) | {c['target'] & predicates.mask(64):#x}ULL)" if rw > 64 else f"{c['target']:#x}ULL"
        functions.append(c["c"].replace(" F(", f" F{i}(") + f"static int H{i}(uint64_t x) {{ return F{i}(x) == ({t}){target}; }}\n")
        holds.append(f"H{i}")
        cases.append(f"case {i}: v = F{i}(x); break;")
    source = HARNESS % {
        "functions": "\n".join(functions), "holds": ", ".join(holds), "n": len(conjuncts), "threads": threads,
        "hits": MAX_HITS, "widths": ", ".join(str(c["width"]) for c in conjuncts), "cases": " ".join(cases),
    }
    (directory / "points.c").write_text(source, encoding="utf-8")
    program = directory / "points"
    try:
        subprocess.run(["clang", "-O2", "-march=native", "-pthread", "-w", "-o", program, directory / "points.c"], check=True)
    except subprocess.CalledProcessError as error:
        raise BuildError(f"the search does not build: {error}") from error
    # The C has to compute what Expr does, or what it finds means nothing.
    lines = "".join(f"{i} {x}\n" for i, c in enumerate(conjuncts) for x, _ in c["samples"])
    values = iter(subprocess.run([program, "values"], input=lines, capture_output=True, text=True, check=True).stdout.split("\n"))
    for i, c in enumerate(conjuncts):
        for x, want in c["samples"]:
            high, low = map(int, next(values).split())
            got = (high << 64 | low) & (predicates.mask(c["result_width"]) if c["result_width"] else 1)
            if got != want:
                raise BuildError(f"the C of conjunct {i} gives {got:#x} for {x:#x}, Expr {want:#x}")
    hits = collections.defaultdict(set)
    for start in (0, (1 << 64) - (1 << bits)):
        out = subprocess.run([program, str(start), str(1 << bits)], capture_output=True, text=True, check=True).stdout
        for line in out.splitlines():
            index, *xs = line.split()
            hits[int(index)].update(int(x) for x in xs)
    return [sorted(hits[i]) for i in range(len(conjuncts))]


def main(argv=None):
    parser = argparse.ArgumentParser(prog="deobf points", description=__doc__.split("\n")[0])
    parser.add_argument("driver")
    parser.add_argument("jumps", type=Path)
    parser.add_argument("--bits", type=int, default=32)
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(argv)
    try:
        image = Image(args.driver)
        jumps = json.loads(args.jumps.read_text(encoding="utf-8"))
        resolver = analysis.load(image, args.jumps)
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return 2
    leaders = sorted(set(l for l, s in resolver.sides.items() if len(s) > 1) | set(resolver.two_way()))
    examined = dict(zip(leaders, parallel_map(examine, resolver, leaders, args.jobs)))
    # Each distinct conjunct is searched once.
    distinct, places = {}, collections.defaultdict(list)
    for leader, found in examined.items():
        for c in (found or {}).get("conjuncts", []):
            if "c" in c:
                key = (c["c"], c["target"], c["result_width"])
                distinct.setdefault(key, c)
                places[key].append(leader)
    keys = list(distinct)
    try:
        with tempfile.TemporaryDirectory() as directory:
            hits = search([distinct[k] for k in keys], args.bits, max(args.jobs, 1), Path(directory))
    except BuildError as error:
        print(error, file=sys.stderr)
        return 2
    found_for = {k: h for k, h in zip(keys, hits)}
    lines, never_goes, counts = {}, {}, collections.Counter()  # never_goes: leader: (found, conjunct)
    for leader, found in sorted(examined.items()):
        if not found:
            continue
        searched = [c for c in found["conjuncts"] if "c" in c]
        if not searched:
            counts["no conjunct of one input"] += 1
            continue
        never = [c for c in searched if not found_for[(c["c"], c["target"], c["result_width"])]]
        described = []
        for c in searched:
            xs = found_for[(c["c"], c["target"], c["result_width"])]
            text = " ".join(hex(x) for x in xs[:6]) + (" ..." if len(xs) > 6 else "") if xs else "none"
            if xs and c["hash"] and c["free_bits"] <= args.bits + 8:
                # A hash of so few bits matches some x in the range by chance.
                text += f" (compares {c['free_bits']} bits: may be chance)"
            described.append(f"{c['inputs'][0]}: {text}")
        if never and found["random"] != [found["other"]]:
            # Random inputs should take the other side; if not, something here is wrong.
            lines[leader] = f"random inputs go to {', '.join(hex(t) for t in found['random'])}: left two-way"
            counts["left two-way: random inputs disagree"] += 1
            continue
        if never:
            never_goes[leader] = (found, never[0])
            lines[leader] = f"never goes to {found['goes']:#x}: {'; '.join(described)}"
        else:
            lines[leader] = f"goes to {found['goes']:#x} for: {'; '.join(described)}"
            counts["every conjunct of one input has values"] += 1
    # The jumps file has one entry for each jump instruction, and blocks from different
    # leaders can end with the same one: it goes one way only if all of them are presumed to.
    by_site = collections.defaultdict(list)
    for leader in leaders:
        by_site[resolver.blocks[leader].site].append(leader)
    presumed = {}
    counts["presumed one-way"] = len(never_goes)
    for leader, (found, c) in never_goes.items():
        sharing = by_site[found["site"]]
        if any(other not in never_goes or never_goes[other][0]["other"] != found["other"] for other in sharing):
            lines[leader] += f" (only this block: {len(sharing) - 1} others end with the same jump)"
            counts["of them in blocks that share their jump"] += 1
            continue
        presumed[hex(found["site"])] = {
            "leaders": [hex(l) for l in sharing], "kind": found["kind"], "never": found["goes"],
            "keep": found["other"], "input": c["inputs"][0], "target": hex(c["target"]), "searched": f"|x| < 2^{args.bits}",
        }
    for leader, line in sorted(lines.items()):
        print(f"{leader:#x}: {line}")
    print(f"{len(examined)} two-way branches and jumps, {len(keys)} distinct conjuncts of one input searched with "
          f"|x| < 2^{args.bits}: {dict(counts)}", file=sys.stderr)
    if args.output:
        out = dict(jumps)
        out["one_way"], out["jumps"] = dict(jumps["one_way"]), {k: dict(v) for k, v in jumps["jumps"].items()}
        out["conditions"] = dict(jumps.get("conditions", {}))
        for site, p in presumed.items():
            if p["kind"] == "branch":
                out["one_way"][site] = p["keep"]
            else:
                out["jumps"][site]["targets"] = [p["keep"]]
                for leader in p["leaders"]:
                    out["conditions"].pop(leader, None)
        out["presumed"] = presumed
        # By block, for lift: a block's condition is presumed for the paths through it.
        out["presumed_blocks"] = {hex(leader): found["other"] for leader, (found, _) in sorted(never_goes.items())}
        args.output.write_text(json.dumps(out, indent=1), encoding="utf-8")
    return 0
