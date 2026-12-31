"""Finds the inputs for which the conditions of two-way branches hold, by searching for them.

Usage: python -m deobf points [--bits N] [--multi-bits M] [--no-multi] [--jobs N] [-o FILE] DRIVER JUMPS

JUMPS is a file from resolve. In the driver looked at, a condition is mostly of the form
((H1(x) - K1) | (H2(y) - K2) | ...) == 0, or its negation: each conjunct compares a hash of one
value with a constant. The hashes are built from steps such as t * rol(t, 32), so a solver
cannot invert them, and they are not one-to-one, so the condition cannot be proved impossible
either: some x may well have H1(x) == K1. What H1 hides is a point, the x that the comparison
looks for.

For each branch, and each computed jump with a condition from resolve --conditions, this takes
the side of its condition that splits into such conjuncts, makes each conjunct a C function of
its inputs (registers, and 8-byte words of memory, such as stack slots), checks that against
predicates.Expr on random inputs, and runs it on 2^(N+1) values: with one input, every x with
|x| < 2^N, as a 64-bit two's complement value (--bits, by default 24, which leaves out NTSTATUS codes:
likely tries these. 32 has every 32-bit value, zero- or sign-extended, and takes 256 times as long); with
several, 2^(M+1) values (--multi-bits, by default 24), every value of the inputs of a byte or less and the bits left shared out between
the wider ones, such as |x|, |y| < 2^12. An input is what the conjunct reads: the field at 4 of an
8-byte word is one of 32 bits, whose values are not near 0 as ones of the word. A conjunct that some values satisfy is a test, such as
a bit test or x == y, and the values found are printed. One that none satisfies hides a point
outside them: values as random as the constants of the hash, which the code never has. The
branch is then taken to never go that way, but for a conjunct that predicates.solve inverts and that
asks for a number that code does have, such as 8 characters of a name.

That is an assumption, not a proof: the point exists, or may, and the code could have it.
Running the driver tests it: check-jumps reports a branch that went the way it was taken to
never go. -o writes JUMPS with "presumed", which has for each block that ends with such a branch where
that goes, the conjunct and the range searched. lift keeps the condition, and stops where the presumption
fails. Blocks from different leaders can end with the same jump: nothing is presumed of the others, and what
check-jumps goes by, "one_way", has the jump only where all of them go one way.

The search covers less of each input when there are several, so a presumption that rests only on
conjuncts of several inputs is weaker: with --no-multi, such branches stay two-way ("may never go
to"). "presumed" lists the inputs of the conjunct each presumption rests on.

Prints a line for each branch with a conjunct that was searched, and counts. What it
did not search, and why, is on stderr. Exits with 3 if the time ran out.
"""

import argparse
import collections
import copy
import itertools
import math
import os
import random
import resource
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pefile

from ..base import cli, plugin, progress, stopping, store
from ..base.solver import AST_NODE, SYMBOLIC
from ..base.workers import KILLED, Killed
from ..machine import predicates
from ..machine.semantics import STACK, test_node
from ..program.image import Image
from ..program.jumps import JumpsFile
from . import analysis, remembered
from .resolver import DONE, Clock, OutOfTime, parallel_map

SAMPLES = 8  # random inputs on which the C has to compute what Expr does
MAX_HITS = 4  # inputs found per conjunct and thread
AT_ONCE, VALUES = 100, 1 << 34  # conjuncts, and values tried of them, after which what was found is kept: some 20 seconds of processor time
MAX_INPUTS = 8
RELATED = 6  # values of the other inputs for which relates() looks for one that fits
MIN_BITS = 6  # of each input wider than a byte, below which a conjunct is not searched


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
    """The leaf callback of predicates.from_triton that makes the bytes Triton reads from memory
    one input for each 8 aligned bytes: a stack slot, or what a pointer points to."""
    words = {}

    def leaf(variable, width):
        address = variable.getOrigin()
        if variable.getType() == SYMBOLIC.MEMORY_VARIABLE and width == 8:
            base = address & ~7
            if base not in words:
                words[base] = expr.make("var", 64, ("memory", base))
                on_stack = abs(base - STACK) < 0x1000000
                expr.variables[words[base]] = ("slot", base - STACK) if on_stack else ("memory", base)
            low = (address - base) * 8
            return expr.make("extract", 8, low + 7, low, words[base])
        n = expr.make("var", width, variable.getId())
        expr.variables[n] = ("register", variable.getOrigin()) if variable.getType() == SYMBOLIC.REGISTER_VARIABLE else ("variable", variable.getId())
        return n

    return leaf


def input_name(machine, facts, kind, where, low=0):
    """low: the first bit of it that is read, for a part of an input (predicates.by_parts)."""
    if kind == "slot":
        # Offsets from rsp at the start of the block; STACK stands for it unless facts know rsp.
        offset = where - facts.rsp if facts is not None and facts.rsp is not None else where
        out, low = f"[rsp{offset + low // 8:+#x}]", low % 8
    elif kind == "memory":
        out, low = "[pointer]", 0  # an address Triton chose for an unknown pointer: it means nothing
    elif kind == "register":
        out = machine.ctx.getRegister(where).getName()
    else:
        alias = machine.ctx.getSymbolicVariable(where).getAlias()
        out = alias.removeprefix("entry_") if alias else f"v{where}"
    return f"{out} >> {low}" if low else out


def meant(expr, part, value):
    """The number that a conjunct of one input compares it with, if that is one that code has, such as
    a name of 8 characters, and not as random as what the protector compares with; or None."""
    try:
        solutions = predicates.solve(expr, part, value)
    except predicates.Unsolved:
        return None
    numbers = [x for solution in solutions for x in solution.values()]
    return next((x for x in numbers if not predicates.patternless(str(x), 64)), None) if len(numbers) <= MAX_HITS else None


def relates(expr, part, value, inputs):
    """Whether a conjunct of several inputs only compares them, as `a == b ^ 0xf678`: that has a solution
    for whatever the others are, but none where all are small. One with a hash looks for values of its own."""
    if len(inputs) < 2 or any(expr.nodes[n][0] == "mul" for n in expr.symbolic_nodes(part)):
        return False
    rng = random.Random(1)
    tries = [{i: rng.getrandbits(expr.width(i)) for i in inputs} for _ in range(RELATED)]
    return any(all(solution(expr, part, value, i, given) is not None for given in tries) for i in inputs)


def solution(expr, part, value, unknown, given):
    """A number for one input with which a conjunct holds, the others being given, or None: from its
    lowest bit up, as sums and bitwise operations have no way from a higher bit to a lower one."""
    width, some = expr.width(part), [0]
    if not width:  # a truth value
        return None
    inputs = tuple(sorted(given.keys() | {unknown}))
    function, values = expr.function(part, inputs), [given.get(i) for i in inputs]
    at = inputs.index(unknown)
    run = lambda x: function(*values[:at], x, *values[at + 1 :])
    for bit in range(expr.width(unknown)):
        wrong = (2 << min(bit, width - 1)) - 1
        some = [x for low in some for x in (low, low | 1 << bit) if not (run(x) ^ value) & wrong][:MAX_HITS]
    return next((x for x in some if run(x) == value), None)


def examine(resolver, leader):
    """What the condition of a block's branch or computed jump splits into: a dict, or None."""
    found = condition(resolver, leader)
    if found is None:
        return None
    formula, true_target, node, machine = found
    targets = resolver.sides.get(leader) or resolver.jump_results()[leader][0]
    if len(targets) != 2 or len(set(targets)) != 2 or true_target not in targets:  # both ways may go to one place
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
        part = predicates.by_parts(expr, part)
        inputs = sorted(expr.inputs(part), key=lambda i: (expr.width(i), str(expr.variables[i])))
        entry = {"inputs": [input_name(machine, facts, *expr.variables[i]) for i in inputs]}
        if not inputs or len(inputs) > MAX_INPUTS:
            entry["why"] = f"{len(inputs)} inputs"
            conjuncts.append(entry)
            continue
        try:
            entry["c"] = predicates.to_c(expr, part, "F", inputs)
        except predicates.Unsolved as error:
            entry["why"] = str(error)
            conjuncts.append(entry)
            continue
        widths = [expr.width(i) for i in inputs]
        known, _ = expr.known[part]
        samples = []
        for number in range(SAMPLES + 3):
            if number < SAMPLES:
                xs = [rng.getrandbits(w) for w in widths]
            else:
                xs = [[0, 1, predicates.mask(w)][number - SAMPLES] & predicates.mask(w) for w in widths]
            samples.append((xs, expr.evaluate(part, dict(zip(inputs, xs)))))
        entry.update(target=value, widths=widths, result_width=expr.width(part), samples=samples,
                     free_bits=max(expr.width(part), 1) - bin(known).count("1"), relates=relates(expr, part, value, inputs),
                     hash=any(expr.nodes[n][0] == "mul" for n in expr.symbolic_nodes(part)), meant=meant(expr, part, value) if len(inputs) == 1 else None)
        conjuncts.append(entry)
    return {
        "kind": resolver.blocks[leader].kind,
        "site": resolver.blocks[leader].site,
        "goes": side_goes,  # where the side with the conjuncts goes
        "other": next(t for t in targets if t != side_goes),
        "random": sorted(went),
        "conjuncts": conjuncts,
    }


def examine_in_time(resolver, leader):
    """(what examine() finds, the callees given up on until then, those that are taken to follow the calling convention), with OutOfTime for
    what is not looked at any more."""
    try:
        resolver.clock.check()
        found = examine(resolver, leader)
    except OutOfTime:
        found = OutOfTime
    return found, sorted(resolver.given_up), resolver.by_convention


def domains(widths, bits):
    """(first value, how many) for each input: 2^(bits + 1) values in all, two's complement
    values around 0, as many bits of them for each input that is wider than a byte, and all
    values of inputs of a byte or less. None if that leaves too few for the wide ones, or if those
    of a byte or less have more values than that."""
    narrow = sum(w for w in widths if w <= 8)
    wide = [w for w in widths if w > 8]
    each = (bits + 1 - narrow) // len(wide) if wide else 0
    if wide and each < MIN_BITS or narrow > bits + 1:
        return None
    out = []
    for w in widths:
        if w <= 8 or each >= w:
            out.append((0, 1 << w))
        else:
            out.append(((-(1 << (each - 1))) & predicates.mask(min(w, 64)), 1 << each))
    return out


def describe(domain, widths):
    parts = []
    for (first, count), w in zip(domain, widths):
        parts.append(f"all {w}-bit values" if first == 0 and count == 1 << w else f"|v| < 2^{count.bit_length() - 2}")
    return ", ".join(parts)


COMPILED = ("-O2", "-march=native", "-mno-avx512f", "-pthread", "-w")  # without AVX-512: clang 23.1.5 gets some of these functions wrong with it
HARNESS = r"""
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
typedef unsigned __int128 u128;
%(functions)s
static int (*const holds[])(const u128 *) = { %(holds)s };
static int (*const scans[])(const u128 *, uint64_t, uint64_t, u128) = { %(scans)s };
static const u128 targets[] = { %(targets)s };
enum { THREADS = %(threads)d, HITS = %(hits)d, INPUTS = %(inputs)d, N = %(n)d };
static const int inputs[N] = { %(counts)s };
static const unsigned widths[N][INPUTS] = { %(widths)s };
static const uint64_t firsts[N][INPUTS] = { %(firsts)s }, sizes[N][INPUTS] = { %(sizes)s };
static int current;
static u128 found[THREADS][HITS][INPUTS]; static int found_count[THREADS];

static u128 input(int k, uint64_t i) {  /* the i-th value of input k: first + i, two's complement */
  unsigned w = widths[current][k];
  int64_t x = (int64_t)(firsts[current][k] + i);
  u128 v = (u128)(__int128)x;  /* sign-extended, for inputs wider than 64 bits */
  return w >= 128 ? v : v & (((u128)1 << w) - 1);
}

/* The values are gone through in runs of the last input, with the others fixed: scans[] says if any
   of a run satisfies the conjunct, in a loop of its own for each that the compiler can vectorize. */
enum { RUN = 1 << 14 };
static uint64_t next;

static void *search(void *argument) {
  long thread = (long)argument;
  int last = inputs[current] - 1;
  uint64_t others = 1, size = sizes[current][last], runs = (size + RUN - 1) / RUN;
  for (int k = 0; k < last; k++) others *= sizes[current][k];
  u128 v[INPUTS];
  for (;;) {
    uint64_t batch = __atomic_fetch_add(&next, 64, __ATOMIC_RELAXED);
    if (batch >= others * runs) return 0;
    for (uint64_t r = batch; r < batch + 64 && r < others * runs; r++) {
      uint64_t rest = r / runs, from = r %% runs * RUN, count = size - from < RUN ? size - from : RUN;
      for (int k = 0; k < last; k++) { v[k] = input(k, rest %% sizes[current][k]); rest /= sizes[current][k]; }
      if (!scans[current](v, firsts[current][last] + from, count, targets[current])) continue;
      for (uint64_t i = from; i < from + count; i++) {
        v[last] = input(last, i);
        if (!holds[current](v)) continue;
        for (int k = 0; k <= last; k++) found[thread][found_count[thread]][k] = v[k];
        if (++found_count[thread] == HITS) return 0;
      }
    }
  }
}

static u128 value(int i, const u128 *v) {
  u128 r = 0;
  switch (i) { %(cases)s }
  return r;
}

int main(int argc, char **argv) {
  prctl(PR_SET_PDEATHSIG, SIGKILL);  /* not to go on for hours for nobody */
  if (argc == 3) {  /* "check loops": the conjuncts whose loop does not find an input by its value */
    uint64_t random = 88172645463325252ULL;
    for (current = 0; current < N; current++)
      for (int planted = 0; planted < 64; planted++) {
        u128 v[INPUTS] = {0};
        int last = inputs[current] - 1;
        uint64_t at = 0;
        for (int k = 0; k <= last; k++) {
          random ^= random << 13; random ^= random >> 7; random ^= random << 17;
          at = (random >> 16) %% sizes[current][k];
          v[k] = input(k, at);
        }
        uint64_t size = sizes[current][last], from = at & ~(uint64_t)1023, count = size - from < 1024 ? size - from : 1024;
        if (!scans[current](v, firsts[current][last] + from, count, value(current, v))) { printf("%%d\n", current); break; }
      }
    return 0;
  }
  if (argc == 2) {  /* "values": lines "function high low high low ...", the value of each */
    int i;
    while (scanf("%%d", &i) == 1) {
      u128 v[INPUTS] = {0}, r;
      for (int k = 0; k < inputs[i]; k++) { unsigned long long h, l; scanf("%%llu %%llu", &h, &l); v[k] = (u128)h << 64 | l; }
      r = value(i, v);
      printf("%%llu %%llu\n", (unsigned long long)(r >> 64), (unsigned long long)r);
    }
    return 0;
  }
  for (current = 0; current < N; current++) {  /* the inputs in the domains that satisfy each */
    pthread_t threads[THREADS];
    next = 0;
    for (long t = 0; t < THREADS; t++) { found_count[t] = 0; pthread_create(&threads[t], 0, search, (void *)t); }
    for (int t = 0; t < THREADS; t++) pthread_join(threads[t], 0);
    printf("%%d", current);
    for (int t = 0; t < THREADS; t++)
      for (int h = 0; h < found_count[t]; h++) {
        printf(" ");
        for (int k = 0; k < inputs[current]; k++)
          printf("%%s%%llx:%%llx", k ? "," : "", (unsigned long long)(found[t][h][k] >> 64), (unsigned long long)found[t][h][k]);
      }
    printf("\n");
    fflush(stdout);
  }
  return 0;
}
"""


SCAN = r"""static int S%(i)d(const u128 *others, uint64_t first, uint64_t count, u128 target) {
  uint64_t any = 0;
  u128 v[%(last)d + 1];
  for (int k = 0; k < %(last)d; k++) v[k] = others[k];
  for (uint64_t i = 0; i < count; i++) {
    v[%(last)d] = (u128)(__int128)(int64_t)(first + i)%(mask)s;
    any |= (uint64_t)(F%(i)d(v) == (%(type)s)target);
  }
  return any != 0;
}
"""


class BuildError(Exception):
    pass


SEARCHED = {}  # {key: what was found}, for each process


def batches(conjuncts):
    """[(key, conjunct), ...] of some at a time."""
    some, values = [], 0
    for key, c in conjuncts.items():
        more = math.prod(n for _, n in c["domain"])
        if some and (len(some) == AT_ONCE or values + more > VALUES):
            yield some
            some, values = [], 0
        some.append((key, c))
        values += more
    if some:
        yield some


def search(conjuncts, threads, clock=None):
    """The inputs found for each conjunct (dicts from examine, with "domain"), as tuples: looked up, if it was searched before.
    With a clock, None for each that was not searched to the end when it ran out."""
    keys = [store.key("searches", COMPILED, source_of([c], 1)) for c in conjuncts]  # which says all that is searched, and how
    known = {key: found for key in dict.fromkeys(keys) if key not in SEARCHED and (found := store.load("searches", key)) is not None}
    store.note("searches", kept=len(known))
    SEARCHED.update(known)
    todo = {key: c for key, c in zip(keys, conjuncts) if key not in SEARCHED}
    for some in batches(todo):
        began = time.time()
        with tempfile.TemporaryDirectory() as directory, progress.doing(f"searching the inputs of {len(some)} of {len(todo)} conditions"):
            try:
                found = searched_afresh([c for _, c in some], threads, Path(directory), clock)
            except OutOfTime:
                if clock is None:
                    raise
                found = [None] * len(some)
        found, took = {key: hits for (key, _), hits in zip(some, found) if hits is not None}, time.time() - began
        for key, hits in found.items():
            store.save("searches", key, hits, took / len(found))
        store.note("searches", made=len(found), seconds=took)
        SEARCHED.update(found)
    return [SEARCHED.get(key) for key in keys]


def limited(clock):
    """What has the system end a program, with SIGXCPU, once its threads took the processor time that a clock has left."""
    if clock is None or (left := clock.left()) is None:
        return None
    seconds = max(math.ceil(left), 1)
    return lambda: (resource.setrlimit(resource.RLIMIT_CPU, (seconds, seconds + 1)), resource.setrlimit(resource.RLIMIT_CORE, (0, 0)))


def source_of(conjuncts, threads):
    """The C that searches for the inputs of some conjuncts."""
    functions, holds, cases, targets = [], [], [], []
    pad = lambda values: "{" + ", ".join(values + ["0"] * (MAX_INPUTS - len(values))) + "}"
    for i, c in enumerate(conjuncts):
        rw = c["result_width"]
        t = "u128" if rw > 64 else "uint64_t" if rw else "int"
        target = f"(((u128){c['target'] >> 64:#x}ULL << 64) | {c['target'] & predicates.mask(64):#x}ULL)" if rw > 64 else f"{c['target']:#x}ULL"
        functions.append(c["c"].replace(" F(", f" F{i}(") + f"static inline __attribute__((always_inline)) int H{i}(const u128 *v) {{ return F{i}(v) == ({t}){target}; }}\n")
        last = len(c["widths"]) - 1
        targets.append(f"((u128){c['target'] >> 64:#x}ULL << 64 | {c['target'] & predicates.mask(64):#x}ULL)")
        functions.append(SCAN % {"i": i, "type": t, "last": last, "mask": f" & (((u128)1 << {c['widths'][last]}) - 1)" if c["widths"][last] < 128 else ""})
        holds.append(f"H{i}")
        cases.append(f"case {i}: r = F{i}(v); break;")
    return HARNESS % {
        "functions": "\n".join(functions), "holds": ", ".join(holds), "targets": ", ".join(targets), "scans": ", ".join(f"S{i}" for i in range(len(holds))), "n": len(conjuncts), "threads": threads,
        "hits": MAX_HITS, "inputs": MAX_INPUTS, "counts": ", ".join(str(len(c["widths"])) for c in conjuncts),
        "widths": ", ".join(pad([str(w) for w in c["widths"]]) for c in conjuncts),
        "firsts": ", ".join(pad([f"{f:#x}ULL" for f, _ in c["domain"]]) for c in conjuncts),
        "sizes": ", ".join(pad([f"{n:#x}ULL" for _, n in c["domain"]]) for c in conjuncts),
        "cases": " ".join(cases),
    }


def searched_afresh(conjuncts, threads, directory, clock=None):
    """As search(), of what was not searched before."""
    if clock and clock.ran_out():
        return [None] * len(conjuncts)
    (directory / "points.c").write_text(source_of(conjuncts, threads), encoding="utf-8")
    program = directory / "points"
    try:
        # If the limit ends it, clang takes that for a crash: it would say so, write a report, and leave what it has in the directory for temporary files.
        plugin.run(["clang", *COMPILED, "-fno-crash-diagnostics", "-o", program, directory / "points.c"],
                   check=True, capture_output=True, text=True, preexec_fn=limited(clock), env={**os.environ, "TMPDIR": str(directory)})
    except subprocess.CalledProcessError as error:
        if clock and clock.ran_out():
            return [None] * len(conjuncts)
        raise BuildError(f"the search does not build: {error}\n{error.stderr}") from error
    # The C has to compute what Expr does, or what it finds means nothing.
    lines = "".join(
        f"{i} " + " ".join(f"{x >> 64} {x & predicates.mask(64)}" for x in xs) + "\n"
        for i, c in enumerate(conjuncts) for xs, _ in c["samples"]
    )
    values = iter(stopping.run([program, "values"], input=lines, capture_output=True, text=True, check=True).stdout.split("\n"))
    for i, c in enumerate(conjuncts):
        for xs, want in c["samples"]:
            high, low = map(int, next(values).split())
            got = (high << 64 | low) & (predicates.mask(c["result_width"]) if c["result_width"] else 1)
            if got != want:
                raise BuildError(f"the C of conjunct {i} gives {got:#x} for {[hex(x) for x in xs]}, Expr {want:#x}")
    # The loops are compiled on their own: each has to find inputs by the values that the function has there.
    if wrong := stopping.run([program, "check", "loops"], capture_output=True, text=True, check=True).stdout.split():
        raise BuildError(f"the loops of conjuncts {' '.join(wrong)} miss inputs that they should find")
    hits = [None] * len(conjuncts)
    done = stopping.run([program], capture_output=True, partly=clock is not None, preexec_fn=limited(clock))
    if done.returncode not in (0, -signal.SIGXCPU) and not stopping.asked():
        done.check_returncode()
    for line in done.stdout.decode().split("\n")[:-1]:  # one for each that was searched to the end
        index, *found = line.split()
        hits[int(index)] = sorted({tuple(int(h, 16) << 64 | int(l, 16) for h, l in (v.split(":") for v in tuple_.split(","))) for tuple_ in found})
    return hits


MAX_PRESUME_CHAIN = 24  # blocks of the paths along which presume_jump looks at a jump


def presume_jump(resolver, leader, options):
    """Where the computed jump at the end of a block goes, presumed as main presumes a branch
    goes one way: ([target], record), or None.

    resolve() cannot prove a target where it is an opaque value: in the driver looked at, one
    that a sum such as a(x) * K + b(x) makes the same whatever x, which neither the solver nor
    Expr sees. Along each path of the shortest length at which the address depends on at most
    one input (several with options["multi"]), random inputs and 0, 1 and -1 have to give one
    address, and none of 2^(bits + 1) values of the input, searched as main searches a conjunct,
    may give another. Where one does, the jump is not presumed: it does go elsewhere.

    An assumption, as main's: lift checks it (presumed_blocks) and stops where it fails.
    """
    for length in range(1, MAX_PRESUME_CHAIN + 1):
        paths = resolver.paths(leader, length)
        if paths is None:
            return None
        found = [examine_target(resolver, leader, path, options) for path in paths]
        if any(f is None for f in found):
            continue
        if any(search([c for _, c in found], options.get("threads", 1))):
            return None
        targets = sorted({t for t, _ in found})
        if len(targets) != 1:
            return None  # one jump goes to one place
        inputs = sorted({", ".join(c["inputs"]) for _, c in found})
        return targets, {"target": targets[0], "paths": len(paths), "length": length, "inputs": inputs,
                         "searched": sorted({describe(c["domain"], c["widths"]) for _, c in found})}
    return None


def examine_target(resolver, leader, path, options):
    """(the address that random inputs give, a conjunct for search() that holds where an input
    gives another) for the computed jump at the end of a path, or None."""
    machine, node = resolver.run_once(path, "none")
    expr = predicates.Expr()
    root = predicates.by_parts(expr, predicates.from_triton(expr, node, leaf_maker(expr)))
    inputs = sorted(expr.inputs(root), key=lambda i: (expr.width(i), str(expr.variables[i])))
    if not inputs or len(inputs) > MAX_INPUTS or (len(inputs) > 1 and not options.get("multi")):
        return None
    widths = [expr.width(i) for i in inputs]
    domain = domains(widths, options.get("bits", 32) if len(inputs) == 1 else options.get("multi_bits", 26))
    if domain is None:
        return None
    rng = random.Random(leader)
    tries = [[rng.getrandbits(w) for w in widths] for _ in range(SAMPLES * 8)]
    tries += [[v & predicates.mask(w) for w in widths] for v in (0, 1, -1)]
    went = {expr.evaluate(root, dict(zip(inputs, xs))) for xs in tries}
    if len(went) != 1:
        return None
    address = went.pop()
    if not resolver.image.is_code(address - resolver.image.base):
        return None
    elsewhere = expr.make("ne", 0, root, expr.const(address, expr.width(root)))
    try:
        c = predicates.to_c(expr, elsewhere, "F", inputs)
    except predicates.Unsolved:
        return None
    facts = resolver.facts.get(path[0])
    return address - resolver.image.base, {
        "c": c, "target": 1, "widths": widths, "result_width": 0, "domain": domain,
        "inputs": [input_name(machine, facts, *expr.variables[i]) for i in inputs],
        "samples": [(xs, expr.evaluate(elsewhere, dict(zip(inputs, xs)))) for xs in tries[:SAMPLES] + tries[-3:]],
    }


def carry(old, new):
    """Takes what points presumed, and feedback showed, over from a file into a newer one of the same code, for the blocks that this has."""
    new.presumed |= {leader: how for leader, how in old.presumed.items() if leader in new.blocks and leader not in old.by_resolve}
    new.ran_to, new.varied = dict(old.ran_to), dict(old.varied)
    new.shown, new.called_in = dict(old.shown), {leader: rvas for leader, rvas in old.called_in.items() if leader in new.tailcalls}


def settle_presumed(resolver, file):
    """Settles again, along the ways that the presumptions of a file leave, the computed jumps that were
    not proven, and puts those that are now in file.settled.

    Sound for lift whether it checks the presumptions or trusts them: where one fails, the
    lifted code has stopped before it gets there. The resolver itself goes on without them.
    """
    resolver = copy.copy(resolver)
    for name in ("sides", "results", "facts", "partial", "basis", "presumed", "elsewhere"):  # not what is looked up by all that it depends on
        setattr(resolver, name, dict(getattr(resolver, name)))
    presumed = {leader: how["keep"] for leader, how in file.presumed.items()}
    file.settled = {}
    for leader, keep in presumed.items():
        block = resolver.blocks.get(leader)
        if block is None:
            continue
        if block.kind == "branch":
            resolver.sides[leader] = [keep]
        else:
            resolver.results[leader, len(resolver.block(leader).insns) - 1] = [keep], "proven"
    reached, stack = set(), sorted(resolver.entries & resolver.blocks.keys())
    while stack:
        leader = stack.pop()
        if leader not in reached:
            reached.add(leader)
            stack += [t for t in resolver.successors(leader) if t in resolver.blocks]
    open_points = [p for p, (_, status) in resolver.results.items() if status not in DONE and p[0] in reached and p[0] not in presumed]
    if not open_points:
        return
    # The ways into each block that the presumptions leave, for the paths that resolve() runs.
    resolver.edges = collections.defaultdict(set)
    for leader in reached:
        for target in resolver.successors(leader):
            resolver.edges[target].add(leader)
    resolver.find_facts()
    resolver.ahead(open_points)
    for point in open_points:
        targets, status = resolver.resolve(point)
        if status == "proven" and resolver.point_insn(point)[1] != "call":
            file.settled[point[0]] = targets


class Presumed(cli.Result, collections.namedtuple("Presumed", "file lines counts looked_at searched skipped why")):
    """What presume() found. file: the JumpsFile with what it presumes; lines: {leader: what was found of its condition}; counts: a Counter
    of these; looked_at: how many branches and jumps it looked at; searched: for how many distinct conjuncts; skipped: a Counter of what it did not search,
    by the reason."""


def presume(image, file, *, bits=24, multi_bits=24, multi=True, stop_after=None, callee_patience=None, jobs=1, tell=None, options=None):
    """Searches for the inputs of the conditions in a JumpsFile. The options are those of the command, tell, options and None as for resolve().
    What was not looked at stays as it is."""
    new = file.copy()
    new.made = analysis.made(image, "points", options, file)
    plugin.need("clang")
    tell, resolver = tell or (lambda text: None), analysis.resolver_of(image, file)
    leaders = sorted(set(l for l, s in resolver.sides.items() if len(s) > 1) | set(resolver.two_way()), key=lambda leader: (leader in file.presumed and file.searched_as_now(leader), leader))
    clock, resolver.callee_patience = Clock(stop_after), callee_patience
    # Half of the time for looking at them: without the searches, that shows nothing. Those that an earlier call decided come last, or it would never get to the others.
    resolver.clock, resolver.jobs = clock if stop_after is None else Clock(stop_after / 2, clock), jobs
    found_before = remembered.by(resolver)
    examined, late, missing = {}, collections.Counter(), set()  # missing: what there was no time for
    with progress.doing(f"looking at {len(leaders)} two-way branches and jumps"):
        looked_at = parallel_map(examine_in_time, resolver, leaders, jobs, partly=True)
    for leader, result in zip(leaders, looked_at):
        found, given_up, by_convention = (result, (), {}) if result in (Killed, OutOfTime) else result
        resolver.given_up.update(given_up)
        resolver.by_convention.update(by_convention)
        late["branches and jumps"] += found in (OutOfTime, Killed)
        if found in (OutOfTime, Killed):
            found = None
            missing.add(leader)
        examined[leader] = found
    resolver.clock = clock
    # Each distinct conjunct is searched once.
    distinct = {}
    for leader, found in examined.items():
        for c in (found or {}).get("conjuncts", []):
            if "c" in c:
                c["domain"] = domains(c["widths"], bits if len(c["widths"]) == 1 else multi_bits)
                c["key"] = (c["c"], c["target"], c["result_width"])
                if c["domain"] is not None:
                    distinct.setdefault(c["key"], c)
    keys = sorted(distinct, key=lambda k: len(k[0])) if stop_after else list(distinct)  # the quick ones first
    tell(f"looked at {len(leaders)} branches and jumps: {len(keys)} distinct parts of conditions to search")
    hits = search([distinct[k] for k in keys], max(jobs, 1), resolver.clock)
    found_for = {k: found for k, found in zip(keys, hits) if found is not None}
    late["conjuncts"] = len(keys) - len(found_for)
    lines, never_goes, counts = {}, {}, collections.Counter()  # never_goes: leader: (found, conjunct)
    for leader, found in sorted(examined.items()):
        if not found:
            continue
        searched = [c for c in found["conjuncts"] if c.get("domain") and c["key"] in found_for]
        if any(c.get("domain") and c["key"] not in found_for for c in found["conjuncts"]):
            missing.add(leader)
        if not searched:
            counts["no conjunct searched"] += 1
            continue
        never = [c for c in searched if not found_for[c["key"]] and c["meant"] is None and not c["relates"]]
        described = []
        for c in searched:
            xs = found_for[c["key"]]
            show = (lambda t: hex(t[0])) if len(c["inputs"]) == 1 else (lambda t: "(" + ", ".join(hex(x) for x in t) + ")")
            text = " ".join(show(t) for t in xs[:6]) + (" ..." if len(xs) > 6 else "") if xs else "one for each value of the others" if c["relates"] else "none" if c["meant"] is None else f"{c['meant']:#x}, which is no random number"
            if xs and c["hash"] and c["free_bits"] <= bits + 8:
                # A hash of so few bits matches some values in the domain by chance.
                text += f" (compares {c['free_bits']} bits: may be chance)"
            described.append(f"{', '.join(c['inputs'])}: {text}")
        if never and found["random"] != [found["other"]]:
            # Random inputs should take the other side; if not, something here is wrong.
            lines[leader] = f"random inputs go to {', '.join(hex(t) for t in found['random'])}: left two-way"
            counts["left two-way: random inputs disagree"] += 1
            continue
        # The evidence is weaker when every conjunct without values has several inputs: the
        # values searched are a smaller part of each. --no-multi does not presume through those.
        never.sort(key=lambda c: len(c["inputs"]))
        if never and len(never[0]["inputs"]) > 1 and not multi:
            lines[leader] = f"may never go to {found['goes']:#x} (several inputs; not with --no-multi): {'; '.join(described)}"
            counts["left two-way: only conjuncts of several inputs have no values"] += 1
        elif never:
            never_goes[leader] = (found, never[0])
            if len(never[0]["inputs"]) > 1:
                counts["presumed only through conjuncts of several inputs"] += 1
            lines[leader] = f"never goes to {found['goes']:#x}: {'; '.join(described)}"
        else:
            lines[leader] = f"goes to {found['goes']:#x} for: {'; '.join(described)}"
            counts["every conjunct searched has values"] += 1
    # Blocks from different leaders can end with the same jump. What is presumed of one says nothing of the others.
    by_site = collections.defaultdict(list)
    for leader in leaders:
        by_site[resolver.blocks[leader].site].append(leader)
    counts["presumed one-way"] = len(never_goes)
    # What an earlier run presumes goes, but for what this one had no time for, if as much is known of it as then, and for what resolve presumed.
    new.presumed = {leader: how for leader, how in file.presumed.items() if leader in file.by_resolve or leader in missing and file.searched_as_now(leader)}
    for leader, (found, c) in never_goes.items():
        sharing = by_site[found["site"]]
        if any(other not in never_goes or never_goes[other][0]["other"] != found["other"] for other in sharing):
            lines[leader] += f" (only this block: {len(sharing) - 1} others end with the same jump)"
            counts["of them in blocks that share their jump"] += 1
        new.presumed[leader] = {"kind": found["kind"], "never": found["goes"], "keep": found["other"], "inputs": c["inputs"],
                                "target": hex(c["target"]), "searched": describe(c["domain"], c["widths"]), "facts": file.hash_of_facts(leader)}
    skipped = collections.Counter({"branches and jumps, as their condition is not known": sum(not found for found in examined.values()) - late["branches and jumps"]})
    for c in (c for found in examined.values() if found for c in found["conjuncts"]):
        if "c" not in c:
            skipped[f"parts of conditions ({c['why']})"] += 1
        elif c["domain"] is None:
            skipped["parts of conditions, with too many inputs for --multi-bits"] += 1
    skipped["computed jumps, as they are open"] = sum(status not in DONE and len(targets) != 2 for targets, status in resolver.jump_results().values())
    missing = " and ".join(f"{n} {what}" for what, n in late.items() if n)
    why = f"{KILLED if any(one is Killed for one in looked_at) else stopping.why()}: {missing} were not looked at" if missing else None
    resolver.clock = Clock()
    with resolver.in_time():
        settle_presumed(resolver, new)
    if resolver.out_of_time and not why:
        why = f"{stopping.why()}: not all jumps were looked at again along the ways that are left"
    found_before.save()
    new.given_up, new.by_convention = resolver.given_up - resolver.gives.keys(), dict(resolver.by_convention)
    new.stops("points", why)
    return Presumed(new, lines, counts, len(examined), len(found_for), skipped, why)


def main(argv=None):
    parser = cli.parser("points", __doc__, f"It {cli.GENERATES}.")
    parser.add_argument("driver", **cli.PROGRAM)
    parser.add_argument("jumps", **cli.JUMPS)
    parser.add_argument("--bits", type=int, default=24, metavar="N", help="search numbers of up to N bits, and down to -2^N, for a conjunct of one input (default: %(default)s)")
    parser.add_argument("--multi-bits", type=int, default=24, metavar="N", help="as --bits, for all inputs of a conjunct of several together (default: %(default)s)")
    parser.add_argument("--multi", action=argparse.BooleanOptionalAction, default=True, help="also presume through conjuncts of several inputs, of which only few values can be tried (yes)")
    parser.add_argument("--stop-after", **cli.STOP_AFTER)
    parser.add_argument("--callee-patience", **cli.CALLEE_PATIENCE)
    parser.add_argument("--jobs", **cli.JOBS)
    parser.add_argument("-o", "--output", **cli.out("where to write JUMPS with what it presumes"))
    args = parser.parse_args(argv)
    try:
        image = Image(args.driver)
        jumps = JumpsFile.load(args.jumps, image)
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return cli.BAD_INPUT
    options = analysis.chosen(parser, args, "driver", "jumps", "output", "jobs")
    try:
        found = presume(image, jumps, bits=args.bits, multi_bits=args.multi_bits, multi=args.multi, stop_after=args.stop_after, callee_patience=args.callee_patience, jobs=args.jobs, options=options)
    except BuildError as error:
        print(error, file=sys.stderr)
        return cli.INTERNAL
    for leader, line in sorted(found.lines.items()):
        print(f"{leader:#x}: {line}")
    print(f"{found.looked_at} two-way branches and jumps, {found.searched} distinct conjuncts searched, 2^{args.bits + 1} "
          f"values each, 2^{args.multi_bits + 1} for several inputs: {dict(found.counts)}", file=sys.stderr)
    if any(found.skipped.values()):
        print(f"not searched: {', '.join(f'{n} {what}' for what, n in found.skipped.items() if n)}", file=sys.stderr)
    if found.file.given_up:
        print(f"{len(found.file.given_up)} callees took too long to look at, and are taken to follow the calling convention: {' '.join(map(hex, sorted(found.file.given_up)))}", file=sys.stderr)
    if args.output:
        found.file.save(args.output)
    return cli.ended(found)
