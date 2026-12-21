# Deobfuscation

Tools for drivers whose code is obfuscated. `resolve_jumps.py` finds where computed jumps and
calls go, and `check_jumps.py` checks that against a KEVLAR run. `lift.py` lifts a function to
LLVM IR along those jumps, and `check_lift.py` checks that the lifted code computes what the
driver's code does.

The tools but `check_jumps.py` need packages, which `mise.toml` installs into `.venv` here, apart
from what the project needs; `check_jumps.py` only needs Python. `lift.py` and `check_lift.py`
also run LLVM's `opt`, `clang` and `ld.lld`:

```sh
cd tools/deobf
mise trust && mise install && mise run setup
mise exec -- python resolve_jumps.py ../../build/driver.sys 0x7e940
```

Each script's docstring has its full usage.

## resolve_jumps.py

Finds where the computed jumps and calls of an obfuscated driver go. Some protectors replace every
branch with code that computes a target address from opaque predicates and junk arithmetic, then
jumps to a register. Disassemblers stop at such a jump, so the protected functions look like a few
unconnected blocks.

From each RVA given, and with `--all` from each function in the exception directory (`.pdata`),
it follows the code. At a jump or call to a register or to memory it runs the block that computes
the address symbolically with [Triton](https://triton-library.github.io/), starting from unknown
registers and memory, and asks the solver for all values the address can have. If that is not
enough, it adds the blocks that lead there. Conditional jumps get the same check, for a side that
can never be taken.

```sh
mise exec -- python resolve_jumps.py --json jumps.json ../../build/driver.sys 0x7e940
```

prints one line per jump and call, and counts at the end:

```
0x7f143 jmp rcx: 0x7e997 0xbc307 (proven)
0xc7bcd jmp rsi: ? (depends on unknown values)
782 blocks, they end with: {'jump': 176, 'branch': 603, 'ret': 3}
104 computed jumps by number of targets: {1: 44, 2: 56, 'depends on unknown values': 3, 3: 1}
5 computed calls by number of targets: {'depends on unknown values': 2, 1: 3}
```

Protectors often keep `.pdata`, which then lists the protected functions too, so `--all` finds
code that no call leads to. `--jobs N` explores from N entries at once, in separate processes;
`--calls` also follows calls to the functions they go to.

| Status                      | Meaning                                                          |
| --------------------------- | ---------------------------------------------------------------- |
| `proven`                    | it goes to one of these targets and nowhere else                 |
| `import`                    | a call or tail call through the import table                     |
| `not code`                  | the only value it can have is outside the driver's code          |
| `depends on unknown values` | the targets depend on values from before the paths it looked at  |
| `solver gave up`            | the solver timed out (`--timeout`, in ms)                        |

`--json FILE` writes the jumps, the calls, the conditional jumps that always go one way and the
blocks found.

### Conditions

Most jumps with two targets are the conditional jumps of the code before obfuscation: a hash of
a few values ends in one bit, and a hundred or so instructions turn that bit into one of two
addresses. Proving that the jump goes to one of them exactly when the values are, say, zero
would need the hash inverted, which the solver cannot do. `--conditions` looks for the bit
instead: the earliest register in the block that is nonzero, odd or negative, or flag that is
set, after one of its instructions, exactly when the jump goes to one target. The proof treats
products as unknown, so it holds whatever they are. `--json` writes them by block:

```json
"0x97d48": {"after": "0xc1f3f", "value": "rdi", "test": "nonzero", "then": 690291, "else": 755116}
```

`lift.py` then branches on that value, and what computed the address from it drops out; the
hash that computes the value stays, as what it compares is not known.
A condition holds given what is known at the start of its block, as the targets do, so it is
not proven for blocks that other entries reach with less known: `--all` drops a condition that
two entries found differently. With one RVA, `--jobs` looks for conditions in that many
processes.

### Targets that never occur

A jump can have more targets than occur. Each run starts with unknown values, where the real code
has values that earlier blocks fixed. The solver can then pick values for them that never occur.
The same happens where the tool forgets a value on purpose:

- **Products.** Conditions compare hashes, and the solver cannot invert multiplications, so it
  first runs with every product unknown, then with only products by large constants unknown.
  Exact values are only used to rule out targets where a jump has three or more, because the
  solver nearly always times out on them.
- **Instructions it does not model:** `rdtscp`, `cpuid`, `vmread` and the like, and calls.
  Their results are unknown.

A jump with two targets therefore might be a condition, or a jump with one target and one that
never occurs. Running the driver tells them apart for the paths that ran.

### Assumptions

Targets that occur are never missing, given that the code does not change itself, that stores
through unknown pointers do not hit the current stack frame, that CR0 has PG and PE set and that
Triton's semantics are right. Triton's semantics were checked against Unicorn for the instruction
forms in one protected function, and with `check_lift.py` for every block of it; the tool
replaces Triton's for `smsw`, `psadbw`, packed shifts by a register and rotates of registers,
treats `bt*` on memory with a register offset as unknown, repeats `rep` string instructions while
their count is known, and forgets flags that the architecture leaves undefined.

## check_jumps.py

Checks what `resolve_jumps.py --json` found against a KEVLAR run. It writes a config file with a
probe at each jump, and then compares what the probes saw with what was found:

```sh
python3 check_jumps.py probes jumps.json -o probes.conf
kevlar --config probes.conf --json --out run driver.sys
python3 check_jumps.py compare jumps.json run
```

A target that was seen but not found, or a one-way jump that went both ways, is a mistake of
`resolve_jumps.py`, and the exit code is 1. A jump with two targets that went only one way may
have a condition that did not change in that run, or a target that never occurs. Only jumps
that ran are checked.

## lift.py

Lifts the function at an RVA to LLVM IR, along the jumps of a `resolve_jumps.py --json` result,
and with `--opt` runs LLVM's `-O2` on it:

```sh
mise exec -- python lift.py --opt -o 7e940.ll ../../build/driver.sys jumps.json 0x7e940
```

Each block is run with Triton from unknown registers, and its loads, stores, registers and where
it goes are written as IR. The registers live in a `%state` that the function takes; memory is
addressed from `@ram`. Calls, and instructions Triton has no semantics for (`cpuid`, `vmread`,
...), become calls that take the state. Conditional jumps branch on their condition, computed
jumps go to their proven targets, and those with a proven condition branch on it.

## check_lift.py

Checks `lift.py` against the driver's code: each block of a function, up to its first call, is
lifted as a unit, compiled once as lifted and once after `opt -O2`, and run in Unicorn next to the
original instructions, from the same random registers and memory:

```sh
mise exec -- python check_lift.py ../../build/driver.sys jumps.json 0x7e940
```

Registers, defined flags, the next address and every byte written are compared. Code that reads
flags the architecture leaves undefined (`lahf` or `cmov` after `bsf`, `seto` after a shift by more
than 1) may differ without either side being wrong, since processors differ there; such units
are marked and do not fail the check. The optimized build uses LLVM's optimizer only and compiles
its output without optimization: LLVM 23.1.5's `x86-fixup-bw-insts` miscompiles some units.

For 0x7e940: 759 of 773 units checked in 8 trials each, 2 differ, both after reading an undefined
CF; 14 fault in every trial from random registers, 5 start with a call.
