# Deobfuscation

Tools for drivers whose code is obfuscated, as commands of the Python package `deobf/`.
`resolve` finds where computed jumps and calls go, and `check-jumps` checks that against a
KEVLAR run. `points` searches for the values that hashed conditions look for. `lift` lifts a
function to LLVM IR along the jumps, and `check-lift` checks that the lifted code computes what
the driver's code does; `check-frame` checks the stack frame that `lift` gives the function.
`read` writes a function as C-like code for reading, which is not proved to be the same.

`check-jumps` and `cache` only need Python. The other commands need packages, which `mise run setup` installs into `.venv` here,
apart from what the project needs, and a library that limits the solver, which it builds from `native/`: that takes a C
compiler, `make` and CMake, which mise installs. No command builds anything of deobf itself. After an update of deobf or of
LLVM, `mise run build` does that; a command says so if it has to.

These commands also run tools of LLVM, which have to be in `PATH`. deobf was tried with version 23, and warns of others:

| Command                                                      | What it runs                                       |
| ------------------------------------------------------------ | -------------------------------------------------- |
| `points`, `resolve --presume`                                | `clang`                                            |
| `read`                                                       | `opt`, and `clang` for some functions              |
| `feedback`, but for `--rounds 0`                             | `opt`, and with `--read` also `clang`              |
| `lift --opt`, `lift --trusted`, `origins`                    | `opt`                                              |
| `check-read`, `check-lift`, `check-frame`, `frame-claims`    | `opt`, `clang`, `ld.lld` and `llvm-nm`             |

`lift --opt`, `check-frame`, `frame-claims` and `origins` also need passes for that `opt`, which `mise run build` makes if it finds
a C++ compiler and the headers of the same LLVM, 22 or newer. It says so if it does not, and builds the rest.

```sh
cd deobf
mise trust && mise install && mise run setup
mise exec -- python -m deobf resolve ../build/driver.sys 0x7e940
```

From another directory, and without `mise`, `bin/deobf COMMAND` does the same: it, or a link to it, can be in `PATH`.

`python -m deobf COMMAND --help` gives a command's options, and its module's docstring its full
usage. The other modules are what the commands share:

| Module         | What it has                                                                   |
| -------------- | ----------------------------------------------------------------------------- |
| `image`        | the driver's image and its instructions                                       |
| `solver`       | Triton, and the questions to its solver, each with a limit of processor time  |
| `semantics`    | running instructions with Triton, and our semantics where Triton's are wrong  |
| `resolver`     | exploring the code: blocks, targets, sides of branches, facts                 |
| `conditions`   | what decides a computed jump with two targets                                 |
| `analysis`     | the file `resolve --json` writes, and loading a `Resolver` back from it       |
| `predicates`   | conditions as expression DAGs: conjuncts, solving affine steps, C for them    |
| `abi`          | what says that a function follows the calling convention, for `lift --trusted` |
| `summaries`    | proving what a callee keeps: rsp, gs, DF, registers, the caller's stack       |
| `plugin`       | LLVM's tools, and the libraries built from `native/`                          |
| `origins`      | where the conditions of presumed branches come from                           |
| `locals`       | the stack as local variables, for `read`                                      |
| `linear`       | sums and comparisons in place of arithmetic that hides them, for `read`       |
| `refuted`      | values for which a condition is not the comparison that it seems to be, for `linear` |
| `adders`       | sums and copies in place of loops that go bit by bit, for `read`              |
| `loops`        | formulas in place of loops that only compute, by running them, for `read`     |
| `mixed`        | short sums in place of long ones of bitwise expressions, for `read`           |
| `proved`       | constants and shorter sums that the algebra of `predicates` proves, for `read` |
| `hashed`       | what a comparison of a hash asks for, for `read`                              |
| `junk`         | hash tests, arguments and results that mean nothing, for `read`               |
| `searched`     | what a comparison of a hash asks for, by compiled search, for `read`          |
| `sets`         | conditions on a value as the set of numbers they allow, for `read`            |
| `tables`       | values that a few conditions decide, as choices, for `read`                   |
| `parts`        | addresses that are put together from parts, for `read`                        |
| `calls`        | one call each for a computed call of a few known functions, for `read`        |
| `shared`       | which values can have one variable, for `show`                                |
| `structs`      | C structures with the offsets of their fields, for `read`                     |
| `show`         | C-like code from LLVM IR, for `read`                                          |
| `prototypes`   | what the kernel's functions take, return and fill in (`kernel.h`), for `read` |
| `kinds`        | types of values and globals, from how they are used, for `read`               |
| `named`        | names of statuses, access rights, control codes and tags, for `read`          |
| `constants`    | constant data in place of loads from it, for `read`                           |
| `lifetimes`    | a local for each of the variables that share a slot of the stack, for `read`  |
| `guesses`      | names that were made up from reading the output, for `read`                   |
| `trace`        | running functions in Unicorn, and where their jumps went                      |
| `recorded`     | what KEVLAR recorded of a thread: where its jumps went, for `check-jumps` and `feedback`, and what calls gave it, for `check-read` |
| `wishes`       | values that a function compares with, for the runs of `check-read`            |
| `large`        | large pieces of the protector that `read` leaves as calls (`--largest`)       |
| `store`        | what took long, kept from one run to the next in `~/.cache/deobf`             |
| `remembered`   | what is known of callees and of the paths of a function, kept there            |
| `progress`     | a line now and then on what a command does, on a terminal                     |
| `check_read`   | running what `read` wrote next to the function                                |
| `compiled`     | `check-read --printed`: the C that `read` prints as something that compiles   |

## Programs and their imports

The input is any x64 PE file: a driver, or a program for user mode. Unpack one that is packed
first, with `../unpack.py`. Import table slots come from the headers, from `FILE.pointers.tsv` next to the
file, which `unpack.py` writes, and from code that calls through a read-only slot that still holds
what the linker put there: a protector that resolves the imports itself removes them from the
headers. `resolve` prints the names of the imports that calls and jumps go to directly, and
`lift` adds them as comments.

`service-e.exe` is such a program: its first call decrypts the names, looks them up in the
exports by itself, and fills the slots after a direct system call to make them writable. With
`unpack.py --until 0x6224 --exports DIR`, that runs in the emulator too, and all 82 have names.

## Tests

| What                         | Run with                                | Needs the samples |
| ---------------------------- | --------------------------------------- | ----------------- |
| mechanisms, imports, instructions | `mise run test`                    | no                |
| obfuscated functions         | `mise run test`: a few fixed seeds      | no                |
| more seeds                   | `python tests/obfuscate.py --seeds A-B` | no                |
| real functions               | `mise run baseline`                     | yes               |
| how much work it takes       | `python tests/speed.py`                 | yes               |

`tests/test_mechanisms.py` has a small function for each thing that deobf has to get right, and
`tests/test_read.py` does so for `read`, whose code has to do the same as the machine code there, and
`tests/test_instructions.py` runs the lift of each instruction form that occurs in the samples
(`tests/forms.txt`) against Unicorn. A test marked `wrong` is a known mistake, with the reason;
the mark is strict, so whoever fixes it is told to remove it. `DEOBF_CODE=DIR` runs the tests
against the package in another directory: a test for a mistake that was fixed has to fail on a
worktree of the commit before.

`tests/obfuscate.py` obfuscates the functions of `tests/programs.c` the way the protector of the
samples does, as far as that is understood, and knows where each jump really goes. A run that goes
where `resolve` proved that it cannot, or a lift (also `read`'s) that computes something else than
the function as compiled, is a mistake, and so is what `check-read` finds in what `read` prints with what
`points` presumes; it then looks for the fewest transforms that still show it. What it makes
is simpler than the samples: that everything in it is found does not mean that it is there.

There is no truth for the samples (`samples/README.md`), so `tests/baseline.py` compares two
versions: what was lost, what was gained, and where they contradict each other. A loss is a
failure until somebody accepts it, with a reason, as it may be a wrong proof that is gone. It also
runs each function (`trace`): a jump that goes where `resolve` rules it out is a failure in any case:

```sh
mise run baseline
python tests/baseline.py accept --reason "vmcall changes registers" samples/quick.json
```

`record --set full` looks at the slow functions, up to 782 blocks, which takes minutes, and
`--set huge` at two more ways into the largest one.

## resolve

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
mise exec -- python -m deobf resolve --json jumps.json ../build/driver.sys 0x7e940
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
`--calls` also follows calls to the functions they go to. Following `partial` targets can lead
through much of a large function, each stub to the next, and what is not known at one is not known
at those behind it: `--patience S` ends that after S seconds of work from an entry.

Some functions take hours. `--stop-after S` ends the search after S seconds of processor time, as Ctrl-C
does at any time, and `--stop-each-after S` that from each entry; `--json` then has what was found until there, with `out of time` for what was not
looked at, and `--from FILE` goes on from it. Often the time goes into one callee that calls much
protected code, to prove what it keeps: 0x24d8 did not get past 91 blocks in many minutes because of
0x14375. With `--callee-patience S`, a callee that takes longer is taken to follow the calling
convention, like a call to a place that is not known (see What callees give back); 0x24d8 then has all of its
97 blocks after a minute. The file lists these callees under `"given_up"`, for `lift`, which checks after
each call of one what that rests on, and for `read`.

All limits are of processor time, also those of the solver (`--timeout`): by the clock on the wall, a busy machine
would give up more, and what is found would depend on what else runs, also later, as much of it is kept.
With `--jobs`, each process counts what it does, and what was done before it began. To stop at some time by the
clock, use `timeout 600 python -m deobf resolve ...`: SIGTERM ends a command as Ctrl-C does, with what it has, if that is
of use without the rest.

| Status                      | Meaning                                                          |
| --------------------------- | ---------------------------------------------------------------- |
| `proven`                    | it goes to one of these targets and nowhere else                 |
| `import`                    | a call or tail call through the import table                     |
| `pointer`                   | a tail call through a pointer that is kept in a global or an object, was given as an argument, or that a call returned; or a call that goes outside along some ways, and to the targets along the others |
| `not code`                  | the only value it can have is outside the driver's code          |
| `depends on unknown values` | the targets depend on values from before the paths it looked at  |
| `partial`                   | it goes to one of these targets, or to a place that is not known: some ways into the block prove them (or `feedback` found them), and `lift` compares the address with them. `read` takes them to be all, and says so |
| `settled`                   | as `proven`, but `points` or `feedback` found it. `"basis"` says how, and `lift` checks it if that is less than a proof: see [jumps.py](deobf/jumps.py) |
| `call`                      | it is a call, as `feedback` found: of the target, or of a function outside. The same goes for its `"basis"` |
| `solver gave up`            | the solver timed out (`--timeout`, in ms)                        |

`--json FILE` writes the jumps, the calls, the conditional jumps that always go one way and the
conditions, which the other commands read, and under `"analysis"` the rest of what was found,
facts included, so that the tools can go on from it without exploring again (`analysis.load`).

A `pointer` jump loads its target from one writable global, with rsp where it was at the entry:
wherever it goes, the function ends there and its caller goes on. The driver looked at keeps the
kernel routines it looked up in a table in `.data` and jumps through it (`add rsp, 0x48; jmp
[KeReleaseMutex]`); a quarter of the jumps that `--all` had left open were these, and 148 of its
945 incomplete entries had no others. Or it jumps to what a call has just returned, once it has
freed its frame (`call FIND; add rsp, 0x38; jmp rax`). Or it is a piece that several functions
share, which gives all registers back and jumps to the one that each of them put an address in
(`push rax; ...; pop rax; jmp rdi`): on its own it goes to no place that is known. Or it goes to a pointer that it read from an object
(`mov rax, [rcx]; ...; jmp [rax + 0x18]`, a virtual function) or was given on the stack. As the
protector's own jumps read their targets, too, that takes a function that had a frame, and has given
it and all registers back; a target from read-only data, from an array, or from the function's own
frame stays open. `summaries` takes all of them for returns, of a callee that is not known.

A jump through a read-only table (a `switch`, or the ends of `memcpy`) is `proven` where the way to
it allows only so many places in the table, and each holds an address of code. Where the solver finds
targets but gives up before it has shown that there are no more, it gets five seconds for that, once.

### Chunks

The protector splits a function into a stub that keeps the compiler's prologue and epilogue,
and chunks of its body in the protected sections, which the stub enters with `call CHUNK`
right before `jmp REG`: the chunk returns with `ret`, and leaves in REG where the stub goes on,
normally its epilogue. In the driver looked at, 0x13e5 is such a stub: prologue, `call
0x7e940; jmp r14`, and the epilogue at 0x1415 (`mov rsp, r11; pop r14; ret`), which is where
`jmp r14` went in each of 2,092 runs in KEVLAR. The unwind data lists the chunks as functions
(0x7e940 to 0xd68c3), 3,702 of the 4,325 entries. Stubs nest: 0x13e5 is entered the same way
or by a `jmp` from protected code (0x233b35d, in the system thread that DriverEntry starts at
0x6cc4), so the boundary that Windows calls with its calling convention is higher up.

`resolve` follows such a call into the chunk as part of the function (block kind `chunk`),
pushing the return address as the call does. A `ret` is then a computed jump where rsp may not
be back at the function's entry: where the facts prove where it returns, that is its target;
otherwise its targets are the addresses that the calls of the chunks it is part of push
(status `returns`), and none where it is part of no chunk: that is the function's own `ret`. (With
the calls of all chunks as targets, what is known of rsp was lost in 0x17480, which has many
stubs, and it ended at 115 blocks instead of 799 or more.) `lift` compares what the `ret` pops with them and goes on at the popped address where it is
none of them, as the processor does. To keep the return address known across a call, the
callee has to be proved to write nothing but its own frame (`summaries`; the stack-cookie check
is, `sub_25680` writes through pointers and is not). `points -o` settles again, along the ways
that its presumptions leave, the jumps that were not proven (`"basis": "presumed"`): `jmp r14` in
0x13e5 goes to 0x1415 along them. That is sound for the lifted code either way: where a
presumption fails, it has stopped before.

0x13e5 lifted so (with the presumptions of 0x7e940 carried over) is 206 blocks, and its main
function the size of 0x7e940's, plus the prologue, the epilogue and the dispatch of the `ret`.

Not every `call X; jmp REG` enters a body chunk: many X are thunks, which compute REG, put back
the registers they saved and jump to the start of an ordinary function, which returns to the
stub (in the thread routine 0x1a0f967, `call 0x2118996; jmp r12` jumps to 0x15f7c). Of the 400
such X in that routine, 283 end with a `ret` and most of the rest are thunks.

A proven jump to the start of a function of the unwind data, with an address of code on top of
the stack that the function itself put there, by such a call or a push (`push BACK; jmp REG`), is
a tail call: `resolve` runs it as a call of that function (what summaries prove it gives back)
that returns there, and `lift` makes it a call and a branch. Only where the callee is proved to
give back the register that the code at that address jumps through without setting it: else the
jump is followed into the function as one within it, which sees more of it. The pushed address may
have a sum added that is always 0 (`x * (x - 1) & 1`), which the solver shows. It is lost where it
then goes through a loop that adds it up from parts: the callee is followed as part of the function
then, and its `ret` stays open.

### Loops

The protector adds with a loop that carries until nothing is left to carry
(`while (c) { s = a ^ c; c = (a & c) << 1; a = s; }`, about 30 copies of one shape in the
driver), and goes through the bits of a value with a mask that doubles until it is zero. Facts
join the passes of a loop, so what decides a jump after it is lost, though every way through
gives the same target.

A path that enters and leaves a loop (a block that branches back to itself, calls nothing and
leaves rsp as it is) runs it until it leaves (`Resolver.run_loop`), and paths do not go round
it themselves. It runs pass by pass while the solver says where each pass goes: a mask that
starts at 1 goes round 64 times. From the first pass that can go either way, it runs the
loop's summary (`loop_summary`): the registers that a pass writes are unknown but for the sums
and differences of two of them that a pass keeps, proven from unknown registers and so for
every state at the head (the addition keeps a + c), and the stack where it may write memory;
one more pass leaves, and a register that the path then proves to be a value kept, 0 or
another register is that (a + c, where c is 0). The exit of such a loop gets its Facts from that
too, from the ways into the loop.

Where a jump cannot be proven so and a loop of another kind leads to it, `resolve` unrolls it
along each way in: at each pass, the solver says whether it can leave there (then the targets
of leaving there are proven along that path) and whether it can go round once more; where it
provably cannot within 256 passes, that covers every way out. Otherwise it proves the jump by
induction: the targets hold where the loop can first leave (along paths, the base; the passes
before that go round for certain), and if leaving it from some state goes to them, so does
leaving it after one more iteration from that state, for any state that the loop's Facts
allow (the step, one solver query over the two runs from the same registers). The thunk
0x2118996 is proven so (its `jmp rbx` goes to 0x15f7c), and with it 342 blocks of the thread
routine instead of 7.

In 0x172ad, six loops of both kinds lead to the jump at 0x20cde0c. Run so, its target depends
only on r8 at the entry, through a hash: the solver finds 0x210d44b and does not finish
proving that there is no other (an opaque predicate on a register, as `points` presumes).

### Paths

A path of blocks is run with what its first block's Facts say, and each block on it has to go
on to the next one: the condition of its branch, the target of its computed jump or its `ret`
is required to be that block (the machine's `path`, part of each solver query). Targets are
those of the executions that take the path, and a path that none takes has none.

### The stack

rsp is a variable (`stack`, the value it has at the entry) plus an offset, not a number, and an
address is on the stack where it is that variable plus a constant (`Machine.stack_offset`):
the driver computes with its stack addresses as data (0x172ad mixes the bits of `rsp+0x4a0`
into a hash), and what resolve proves has to hold wherever the stack is. Facts keep such
addresses as offsets (`pointers`: which register or stack slot holds which). Resolving 0x13e5,
0x7e940 and the thread routine with the stack at 0x7fff00000000, 0x7fff00123450 and
0xffffd30c4a7e9f70 the old way, with the stack a number, gave the same targets everywhere.

### What callees give back

Facts also follow the values that registers had at the entry (`kept`: which register or 8- or
16-byte stack slot holds which one), so `summaries.preserved` proves the registers that a callee
gives back as it found them, and a call forgets all registers but those (and memory, unless the
callee is proved to write only its own frame). `__security_check_cookie` (0x253f0) gives back
all but rcx, 0x25680 the callee-saved ones and r10, r11, xmm1-15. The proof needs every way that
returns. A call to a place that resolve does not know as one place of the driver (0x15f7c calls
ntoskrnl.exe+0x91f1f0 through a pointer that the driver found by reading the kernel's headers,
in KEVLAR's run) is assumed to give back what the Windows x64 calling convention says a callee
keeps: rbx, rbp, rsi, rdi, r12-r15 and xmm6-15 (`CALLEE_SAVED`). So is
`syscall`, `int` or a call of a hypervisor (`LEAVES`). `summaries.assumed` lists the
callees whose answer rests on that, and `lift` checks it after each such call. 0x15f7c is
still not proved: on another way that returns it calls the protected 0x172ad, whose jump at
0x20cde0c is not proven (see Loops).

### Conditions

In the driver looked at, most jumps with two targets look like the conditional jumps of the
code before obfuscation: a hash of a few values ends in one bit, and a hundred or so
instructions turn that bit into one of two addresses. Proving that the jump goes to one of them exactly when the values are, say, zero
would need the hash inverted, which the solver cannot do. `--conditions` looks for the bit
instead: the earliest register in the block that is nonzero, odd or negative, or flag that is
set, after one of its instructions, exactly when the jump goes to one target. The proof treats
products as unknown, so it holds whatever they are. `--json` writes them by block:

```json
"0x97d48": {"after": "0xc1f3f", "value": "zf", "test": "set", "then": 756140, "else": 687223}
```

`lift` then branches on that value, and what computed the address from it drops out; the
hash that computes the value stays, as what it compares is not known.
A condition holds given what is known at the start of its block (the facts), as the targets
do. Other entries can reach a block knowing less, so with `--all` a condition is kept only if
every entry that reached the block found the same one. With one RVA, `--jobs` looks for
conditions in that many processes.

### Exact products

`--exact` looks again at each branch and computed jump that can go more than one way, with
exact products and 10 s for each side. The solver mostly times out with them, so it is slow:
11 minutes for 0x7e940 in 16 processes. Where it rules a side out, the code is explored again
with fewer ways in, as facts can grow. In 0x7e940, 16 conditional jumps then go one way instead
of 11, and one more computed jump has one target; most of the rest time out on one side, which
looks like opaque predicates that the solver cannot prove.

### Targets that never occur

A jump can have more targets than occur. Each run starts with unknown values, where the real code
has values that earlier blocks fixed. The solver can then pick values for them that never occur.
The same happens where the tool forgets a value on purpose:

- **Products.** Conditions compare hashes, and the solver cannot invert multiplications, so it
  first runs with every product unknown, then with only products by large constants unknown.
  Exact values are only used to rule out targets where a jump has three or more, because the
  solver nearly always times out on them, and with `--exact`.
- **Instructions it does not model:** `rdtscp`, `cpuid`, `vmread` and the like, and calls.
  Their results are unknown.

A jump with two targets therefore might be a condition, or a jump with one target and one that
never occurs. Running the driver tells them apart for the paths that ran.

### Assumptions

Targets that occur are never missing, given that the code does not change itself, that stores
through unknown pointers do not hit the current stack frame, that CR0 has PG and PE set, that a
call to a place that resolve does not know gives back `CALLEE_SAVED` (checked in the lift) and
that Triton's semantics are right. Triton's semantics were checked against Unicorn for the instruction
forms in one protected function, and with `check-lift` for every block of it; the tool
replaces Triton's for `smsw`, `psadbw`, packed shifts by a register and rotates of registers,
treats `bt*` on memory with a register offset as unknown, repeats `rep` string instructions while
their count is known, and forgets flags that the architecture leaves undefined.

### Presumed targets (experimental)

`--presume` adds presumptions, off by default. Once nothing else changes, `explore` settles the
jumps that are not proven once more with `points.presume_jump`: along the paths into the jump,
at the shortest length where its address depends on one input (several with `--presume-multi`),
random inputs and 0, 1, -1 must give one address, and a compiled search must find no value of
2^33 that gives another. That covers what neither the solver nor `Expr` can prove: 0x172ad's
jump at 0x20cde0c goes to 0x210d44b through `a(x) * 0x127c8c3b + b(x) + 0x3bd9c2a6`, which is
the same for every r8 at the entry (the search takes 12 s). Summaries rest on them too, for
callees (`summaries.assumed`). The JSON lists them as `points -o` does (`presumed_blocks`,
`presumed`, and `presume` for lift's summaries), and lift checks each.

Known problems: exploring 0x172ad so takes 21 minutes instead of 82 s, as paths through the
bit loops run again and again; after the last refine its jump is back to "depends on unknown
values", with the presumed target kept and still listed. The next jump, 0x203c202, is neither
proven nor presumed.

## points

Searches for the inputs that the conditions of two-way branches look for. In the driver looked
at, most conditions are `((H1(x) - K1) | (H2(y) - K2) | ...) == 0` or its negation: each
conjunct compares a hash of one value with a constant. The hashes (with steps such as
`t * rol(t, 32)`, and xxHash's constants) are neither invertible nor one-to-one, so the solver
cannot decide them, and no proof could rule the conjunct out: some `x` may have `H1(x) == K1`.
What `H1` hides is a point, the value of `x` that the comparison looks for.

`points` makes each conjunct a C function of its inputs (registers, and 8-byte words of
memory such as stack slots), checks it against `predicates.Expr` on random inputs, and runs it
on 2^(N+1) values. With one input, that is every `x` with `|x| < 2^N` (`--bits`): by default
every 32-bit value, zero- or sign-extended. With several, it is 2^(M+1) values (`--multi-bits`,
by default 26): every value of the inputs of a byte or less, and the bits left shared out
between the wider ones, so two registers get `|x|, |y| < 2^13`. For 0x7e940 that takes an hour
in 16 threads; `--bits 24 --multi-bits 24` takes 25 seconds.

`--stop-after S` ends it after S seconds of processor time, of all threads together: what was not searched by then stays two-way, and the output says how much
that is. The shortest conjuncts are searched first. `--callee-patience S` is for callees that take
long to look at, as for `resolve`; one can keep `points` busy for hours before it searches anything.

```sh
mise exec -- python -m deobf points --jobs 16 -o points.json ../build/driver.sys jumps.json
```

```
0xc51f3: goes to 0xc6c8d for: rbp: 0xc0000185 0xffffffffc0000185
0x84d0c: goes to 0xc76ef for: [pointer], rbx: (0xfffffffffffff000, 0xfffffffffffff000) ...
0x7fa81: never goes to 0x8099f: rcx: 0x0; r14: none
0x8053b: never goes to 0xc0413: rax, rcx: none
```

A conjunct that values in the range satisfy is a test of its inputs: `rax == 0`, a bit or range
test, a word in memory equal to rbx (0x84d0c), or a comparison with a constant that the hash
hides, as `ebp == 0xC0000185` (STATUS_IO_DEVICE_ERROR) above. A hash that compares few bits
matches some values by chance; those are marked. A hash may be of a part of a word, like its upper
half (a length in a UNICODE_STRING next to its maximum): the search then goes through the values of
that part, and what it finds is said of it. A conjunct that no value in the range satisfies
hides a point outside it, as random as the hash's constants, and `points` takes the branch to
never go that way. That is an assumption, not a proof: 24 bits miss the NTSTATUS codes and
SHA-256 constants that 32 bits find, and with several inputs the range is smaller still, so a
presumption that only such conjuncts support is weaker: such a branch stays two-way, printed as
"may never go to", unless `--multi` is given, and `"presumed"` lists the inputs.

A conjunct that only compares its inputs, such as `[pointer] == rbx ^ 0xf678`, is not presumed: no
two small numbers satisfy it, but each value of one has a number of the other that does
(`points.relates`). It says "one for each value of the others". 0x384c lost such a test of a PCI
capability before that. One with a multiplication is taken for a hash as before.

A file that `points` wrote keeps its presumptions when `points` or `feedback` reads it. To have them
looked at again, as after a fix of `points`, start from the file that `resolve` wrote.

`-o` writes the jumps file with where each block goes that ends with such a branch, under `"presumed"`.
A presumption is about the block whose condition it is; where blocks from several leaders end with the
same jump, `lift` takes nothing for granted of the others, and `check-jumps`, which reports a branch
that went the way it was taken to never go, tests it only if all of them go one way. `lift` keeps the condition of a presumed branch: its other side calls
`@presumption_failed(LEADER)` and returns, so that the lifted code says where it stops being
the driver's.

In 0x7e940, of 637 two-way branches and computed jumps, 435 are presumed one-way through a
conjunct of one input, and 153 more with `--multi`; 45 have only tests, and one has no conjunct
that could be searched. With the 435, it lifts to 475 blocks instead of 771, and after `-O2` to
16k instructions, and 7.8k in the conditions instead of 40k; with all 588, to 203 blocks, 2.7k
instructions and 139 in the conditions. KEVLAR runs of the driver take one path through 0x7e940,
whatever r10 or the argument registers hold at its entry: 40 presumed jumps ran there, 10 of
them presumed through conjuncts of several inputs, and all went the way `points` expected.

### What the presumed conditions are

Where `predicates.solve` gets through every step of a conjunct (55 of the single-input
conjuncts of 0x7e940's presumed branches), it has exactly one solution: the conjunct is
`x == c`. For some, `c` is 0; for the others, it is a 64-bit constant that looks random, such as
`rdx == 0x9ea0ea4650820d07` at 0xb49e1 or `rbx == 0xaf7a81e0f8fc40b6` at 0xba1e5. So a
presumed branch is not dead: it goes the other way when its input has that value. The hashes
of the other conjuncts have a step that mixes the same value two ways, such as
`(t*c1 + (t*c1 >> 29)) ^ (t*c2 + rol(t*c3, 21))` (278 of them), which the solver cannot invert,
so for those `c` is not known.

`lift` makes each conjunct that `predicates.solve` inverts the equalities of its inputs with its
solutions (`predicates.equalities`; `--keep-hashes` leaves them): exact, as `solve` finds every
solution, and checked against the original on the solutions and on random inputs. In 0x7e940 it
rewrites 84 conditions, but only 7 lose all their hashes, so the code they need hardly shrinks:
the main function keeps its size, the conditions shrink by 0.1%.

The conjuncts it cannot invert (745 of them over all presumed blocks) all have the same shape:
two different chains of products, rotations and shifts of the same input, each through a step
such as `t * rol(t, 32)`, added to a rotation or shift of themselves and xored together:
`(A(x) + rol(A(x), k)) ^ (B(x) + (B(x) >> m))`. Where `solve` does find `c`, it is often a
`movabs` right before the hash (`movabs rcx, c; sub rbx, rcx`): the condition is `x == c`,
hashed as `H(x - c) == H(0)`. For the others, no immediate of the block is a solution: `c` is
only in the constant compared with. Finding it would take a search of all 2^64 inputs per
conjunct, and proving that it is the only solution as much again.

### likely

`--bits 24 --multi-bits 24` is quick, but takes `status == 0xC0000004` to never hold, and `read`
then writes a function without what it does for that error: it looks right, and random inputs do not
show it. `likely` tries such numbers on what `points` presumed, in a few seconds:

```sh
mise exec -- python -m deobf likely --jobs 16 --values ../kevlar/src/nt/nt_status.cpp -o likely.json ../build/driver.sys points.json
```

```
0x4b7ff0, in block 0x4a242a: goes to 0x4b9a93 for [rsp+0x138] = 0xc0000004
154 presumptions, 1 fail
```

It runs each block with a presumed branch by itself, with its inputs set to NTSTATUS codes, the ends of
ranges, pointers and the like, and to the numbers in the files that `--values` names. `-o` writes the
file without the presumptions that fail. `points` makes them again, so `likely` comes after it. In the
driver looked at, a third of the functions had some, but nearly all of these compare what the stack or a
register was left with, which `read` finds itself. One was real: 0x6688 asks again while its buffer is
too small.

## feedback

`resolve` looks at up to 6 blocks at a time, so a jump whose target depends on values from further
back stays open, and the lift ends there. The lift has the whole function, though: after `-O2`, the
address that an open jump passes to `@jump_unresolved` can be a choice of a few constants.
`feedback` lifts the function with everything checked, reads those, adds them as targets, lets
`resolve` go on from there, and starts over until a round finds nothing new:

```sh
mise exec -- python -m deobf feedback --jobs 8 -o more.json ../build/driver.sys points.json 0x13e5
```

```
round 1: 0xc7bcd goes to 0xa0c48 0xa6790
round 1: 245 blocks, 0 not lifted, 2 jumps open, 1 with new targets
round 2: 374 blocks, 0 not lifted, 2 jumps open, 0 with new targets
left open: 0xb158b
```

A third of 0x13e5 was missing before this, and every size given here for it before is of what was
there. Nothing rests on LLVM alone: `lift` compares the address with the targets, and calls
`@jump_unresolved` where it is none of them; a target that only code found later gives turns up
there in the next round. In the last round LLVM shows that nothing gets there, and the jump is
written as `settled`. (0xb158b is the `ret` of the chunk, which `lift`
compares with where the calls of chunks return.) `resolve` only looks again at what the new ways
change; for 0x13e5 a round takes 4 minutes. The presumptions of the input stay; blocks that are
new have none until `points` runs again.

`--ran RUN` starts with the targets that a run showed, a file of `trace` or the output of a KEVLAR run
of a driver or a program with `--record`, before anything is lifted. Where a jump that is open went, `resolve` goes on from, with
the jumps behind it that the run went through, too; a jump into the kernel after which that came back to
the function is a call. For a function that `resolve` does not get into, as its first jumps depend on
something that it does not know, that is the quickest way to more of it. The jumps stay `partial`: a run
says where one went, not that it goes nowhere else. What contradicts a proof is looked at again: it is
open if nothing shows it any more, as in a file of a `resolve` that was stopped, and else printed.
All that the run went through is followed first, with one short try for each jump, and only then does `resolve` look
at what is known in the blocks, once: for thousands of blocks that takes minutes, and `--stop-after` and `--stop-each-after` should leave time for it.
A jump that ran is tried along two blocks at most until then. In the end those that went to only one place in all runs are
tried in full, in `--jobs` processes, as the others are ways that no run took, and what is found there is followed, too. For 366
such jumps of 5,849 blocks, that took 23 minutes with 8 processes on a busy machine, and showed 122 more targets; for a function
of 86 blocks it is less than a minute. Where `--stop-after` ends it, what was found until then is kept.

```sh
kevlar --config scenario.conf --record "0x958c 0xffffff0" --out run driver.sys  # to its end: nothing is at 0xffffff0
mise exec -- python -m deobf feedback --ran run --stop-after 300 -o more.json driver.sys jumps.json 0x958c
```

`--try N` makes such runs itself, short ones: of what is before each open jump, from the last call of a piece of the protector on,
N times from made-up registers and what `resolve` knows there. A piece computes where the
function goes on with arithmetic that no solver gets through in time, but out of the same one or two places
whatever it gets. If the jump goes to up to four places in the code, these are its targets, and it goes
on with the jumps behind. In the main loop of a service, that settled all 20 open jumps, and the six
of them that recorded runs had come to went to the same places there; of 44 open jumps of 16 functions of `driver.sys`, it settled 6. No
run may ever take one of the targets, as nothing says that the registers can be so, and one that needs a
rare value can be missing. The jumps stay `partial`.

```sh
mise exec -- python -m deobf feedback --try 60 --rounds 0 --jobs 4 --stop-after 300 -o more.json driver.sys jumps.json 0x958c
```

A jump that is open in the file, but that nothing in the optimized lift leads to, is told apart from the
others: what leads there is presumed not to happen, or is lost. `--stop-after` and `--callee-patience` are as for `resolve`.

It is for functions like this one, and not what keeps most others open: in a sample of 174 blocked
entries of up to 120 blocks, it settles 7 of 272 open jumps. Those mostly go where a value from a
stack slot or a register from before a call says.

### feedback --read

What keeps those open is mostly a call in disguise: the code pushes the address to go on at, and
jumps to a kernel function through its pointer. `resolve` knows neither the callee nor where it
returns, and the function seems to end after a few blocks. With `--read`, `feedback` looks at what
`read` makes of the function instead, which also shows what is on top of the stack at an open jump:
a jump to a kernel function, or to a function of the driver's own code, with an address in the
function there is a call that returns to it. So is one to a pointer that a call gave, also where the
code decodes it first, as programs do that find functions of Windows by their name. Where an address in
the image is a part of what is jumped to, as with a table, it is none.

The other end of a function that stops early is the `ret` of a piece of the protector, where the stack
pointer is not known: it was taken to be that of the function. With `--read`, `feedback` goes on after the
call of the piece. `--ran` does where a run showed it. Those that are left are printed.

```sh
mise exec -- python -m deobf resolve --json jumps.json ../build/driver.sys 0xaced
mise exec -- python -m deobf feedback --read --names names.tsv -o more.json ../build/driver.sys jumps.json 0xaced
```

```
round 1: 0x18853 calls a function outside, which returns to 0xafdc
round 1: 3 blocks, 0 not lifted, 0 jumps open, 0 with new targets
round 1: resolve went on: 22 new blocks
```

The other thing is an address that is computed with hashes, of which nothing depends on what they
are of: `x < 2 ? 0x1dc1bc3 + x * (x - 1) * y : 0x1dc3e83`. With `--read`, `feedback` computes it for
many values of what it is made from. If all that comes out is up to four places in the code, the jump
goes to those. The file says of them that they were `tried`, and `read` says so above the function.

0xaced looked like 3 blocks, and has more than 145. The targets rest on what `read` takes for
granted, so the result is for `read`; `lift` checks each of them, and stops where one is wrong. Start from a file of that function alone: in
one with many entries, what callers of its blocks do not agree on (rsp, mostly) is unknown, and stays so.

A function that `resolve` follows for a hundred blocks and more before it stops at some jump is
better taken the other way round. Its open jumps are mostly behind branches that never go there, and
with all of those `read` takes very long. So run `points` first, for which `--bits 24 --multi-bits 24`
will do, and `read`. Where a jump is still open, `feedback --read --rounds 1` follows it from what
`points` wrote, also into code behind the jumps that `points` settled, and then `points` again looks
at the new conditions:

```sh
mise exec -- python -m deobf points --multi --bits 24 --multi-bits 24 -o points.json ../build/driver.sys jumps.json
mise exec -- python -m deobf feedback --read --rounds 1 --names names.tsv -o more.json ../build/driver.sys points.json 0x6688
mise exec -- python -m deobf points --multi --bits 24 --multi-bits 24 -o points.json ../build/driver.sys more.json
```

It goes on until a round ends without a new jump or `points` closes all that are left. For a function
of up to some 300 blocks, `--rounds 6` saves runs of `points`; it also goes on by itself where closing
jumps, which it found to go nowhere, brings new ones to light.

## origins

Where the condition of each presumed branch comes from: lifts the function, runs `-O2`, and
then the LLVM pass `deobf-origins` (`native/Origins.cpp`), which follows the condition back
through values, phis and memory (with MemorySSA and alias analysis: a load reads every store
that may write there and what was there before) to what the function does not compute itself.

```sh
mise exec -- python -m deobf origins ../build/driver.sys points.json 0x7e940
```

For 0x7e940 with `--multi`, 82 of 147 presumed branches come from one or two registers at the
entry, and some from rsp too (rax, rcx, rdx, r8 to r11, rsp), and the other 65 from nearly
everything, as they meet values from many ways in phis. The only call of 0x7e940 is at 0x1423, in
the function at 0x13e5, after `mov rax, [0x2a138]; xor rax, rsp`: rax at the entry is the stack
cookie, random at each boot, xor rsp, and r10 and r11 are what that function's caller left. So
the callers cannot decide these conditions either: what decides them is random or arbitrary, and
the branches go the other way exactly when it equals a 64-bit constant.

## check-jumps

Checks what `resolve --json` found against runs of the program. They come from `trace`, which works
for any program, or, for a driver, from KEVLAR.

`trace` runs functions on their own in Unicorn, from random registers and memory, and writes where
their jumps went:

```sh
mise exec -- python -m deobf trace -o run.json samples/service-e.unpacked.exe jumps.json
python3 -m deobf check-jumps compare jumps.json run.json
```

Calls within the image run, calls that leave it return made-up values. A run is followed only for as
long as `resolve` has something to say: not past a jump that it left open, nor past a call to an
unknown place that did not keep the registers that `resolve` takes it to keep. Half of the runs vary
an earlier one that got somewhere new; still, random values hardly ever meet a condition on a hash,
so that a target was not seen says little. `tests/baseline.py` traces each function that it looks at.

For KEVLAR, it writes a config file with a probe at each jump, and then compares what the probes
saw. Those are the values that the driver really has, along the few ways that it takes:

```sh
python3 -m deobf check-jumps probes jumps.json -o probes.conf
kevlar --config probes.conf --json --out run driver.sys
python3 -m deobf check-jumps compare jumps.json run
```

A target that was seen but not found, or a one-way jump that went both ways, is a mistake of
`resolve`, and the exit code is 1. Where a jump went that `resolve` left open is listed: in
0x3b52e2f of the service, `jmp` at 0x3b53d7c goes to 0x3b5b698 each time. A jump with two targets that went only one way may
have a condition that did not change in that run, or a target that never occurs. Only jumps
that ran are checked. A KEVLAR run with `--record` needs no probes: `compare` reads the recordings.
In a run of a driver and a program, `--image FILE` says which of them `JUMPS` is of (without it, the driver).

## lift

Lifts the function at an RVA to LLVM IR, along the jumps of a `resolve --json` result,
and with `--opt` runs LLVM's `-O2` on it, without its vectorizers (they turn 64-bit arithmetic into
SSE code that is much harder to read):

```sh
mise exec -- python -m deobf lift --opt -o 7e940.ll ../build/driver.sys jumps.json 0x7e940
```

Each block is run with Triton from unknown registers, and its loads, stores, registers and where
it goes are written as IR. The registers live in a `%state` that the function takes; memory is
addressed from `@ram`. Calls, and system instructions such as `vmcall` and `wrmsr`, become calls
that take the state; they keep rsp and gs, as callees return with the stack as they found it
(only `swapgs`, `wrmsr` and `iretq` are taken to change them). Instructions whose results the
processor decides become calls that take and give exactly the values the Intel SDM says they read
and write, so that LLVM knows what they cannot touch:

| Instruction                       | Call                                                       |
| --------------------------------- | ---------------------------------------------------------- |
| `cpuid`                           | `{i32, i32, i32, i32} @x86_cpuid(i32 eax, i32 ecx)`        |
| `rdtsc`                           | `i64 @x86_rdtsc()`, edx:eax                                |
| `rdtscp`                          | `{i64, i32} @x86_rdtscp()`, edx:eax and ecx                |
| `rdmsr`, `rdpmc`, `xgetbv`        | `i64 @x86_rdmsr(i32 ecx)`, edx:eax                         |
| `vmread`                          | `{i64, i8} @x86_vmread(i64 field)`, the value and a status |
| `vmwrite`                         | `i8 @x86_vmwrite(i64 field, i64 value)`, a status          |
| `str`                             | `i16 @x86_str()`                                           |
| `lfence`, `mfence`, `sfence`, `pause` | `void @x86_lfence()`                                   |

A status is 0 for VMsucceed, 1 for VMfailInvalid (CF set) and 2 for VMfailValid (ZF set);
`vmread` writes its destination only on success. Forms with a memory operand are not lifted yet. Conditional jumps branch on their condition, computed
jumps go to their proven targets, and those with a proven condition branch on it.

The condition of each branch is computed by a function of its own, `i1 @cond_LEADER(...)`, that
takes the values it reads and touches nothing else, so that a decompiler shows it as one call.
Conditions that compute the same thing from their arguments share one function.

After `-O2`, `--opt` runs `deobf-sinks`, an LLVM pass in `native/Sinks.cpp`. Most junk that is left only
feeds a sink: the registers stored to the state at calls and returns, or a branch's condition.
Whatever has no side effect, cannot trap, reads no memory and is used only by such sinks moves
into a function of its own: the stores in a row become `call @regs_BLOCK_N(ptr %state, ...)`,
and a condition of more than four instructions `call i1 @check_BLOCK(...)`. The functions
compute exactly what the instructions did, at the sink; `--no-outline` leaves them where they
were.

`rep movs` and `rep stos` with a known count become one `memmove` or `memset` (DF is taken to be
0, as the ABI has it at calls). 0x7e940 calls a stub around each of its calls that copies its
216 bytes of stack arguments on with `rep movsb`, which was 430 loads and stores a time.

Calls keep rsp and gs: the code after a call goes on with the values from before it. Where
`summaries` proves that the callee returns with them as it found them (every returning path
followed, no instruction that changes gs or DF, rsp back at each `ret`, and the same of every
callee it calls), that is a fact. Elsewhere it is checked after the call: where the state's rsp
or gs differ, or DF is set, the function stops at `@assumption_failed(SITE)`. DF is not in the
state; `i1 @x86_df()` reads it. Each block is lifted with DF clear, so the function checks DF at
its entry, and a block that leaves DF set or unknown is not lifted.

A call passes all registers in the state, unless `summaries` proves more. Where nothing is
checked after the call, the registers that `summaries.preserved` proves the callee gives back
stay the caller's own values across it, and `summaries.reads` gives the registers the state
needs: liveness over the callee's returning blocks, each run as `lift` runs it (a register is
read where a load, store, call, condition, jump target or a register read later depends on its
value; callees of the callee by their own reads; nothing known, all). The state then holds only
what it may read, and what may reach what it gives back without being given back as it was:
rcx for `__security_check_cookie`, rcx, rdx, r8, r9 and xmm0 for `memset` (0x25680). LLVM drops
the rest. In 0x13e5 that takes the main function from 2445 to 2394 instructions after `-O2`, with
presumptions trusted (4434 to 4236 in all); assuming the calling convention at every call instead
would give 2241, so the rest is the shared frame. Each callee's reads are tested by running its
lift from states that agree only on them (the outputs and memory written agree, or a register
passes through); dropping one of its registers from them makes every run differ.

`--own-frame` gives the function a frame of its own: the stack below rsp at the entry is an
alloca `%frame`, so that LLVM can drop the stores to it that nothing reads. Before it writes IR,
`lift` runs every block until nothing changes, to find out at the start of each block which
registers and 8-byte stack slots may hold an address of the stack, and at what offset from rsp at
the entry where it is the same on every way in. A store to a slot replaces what it held; a store
to an address that may or may not be in the frame makes every slot that held an address one that
may hold any; where the ways in differ, or only one of them has an address there, the offset is
not known. Offsets are followed through `+` and `-`, through xmm registers, and through terms
that the solver proves to be one constant (the opaque constants the protector adds to them); any
other value computed from an address may be an address at an offset not known (0x13e5 stores
through `0 - (0 - a)`, at 0x929a7 and 0xcafdd, which an older rule missed). If
an address of the frame is in a register at a call, or stored outside the frame, the frame stays
in `@ram`. Otherwise a call sees the 0x100 bytes above its rsp, copied to `@ram` before it and back
after it, and an access that may or may not be in the frame, at an offset not known, chooses at
run time (never the frame for an address in the driver's image, so that LLVM drops the choice
where it finds the address to be a global). This rests on assumptions the default does not make: that callees touch no more of the
caller's stack (the Windows x64 ABI), and that resolve's facts give rsp.

`--lend-frame` keeps the frame its own where a call is given an address of it in a register
(0x13e5 gives `&local`, entry-184, to a kernel routine at 0xd1f14): such a call sees all of the
frame, copied to `@ram` before it and back after it, may leave addresses of the frame in any of its
slots, and gives back registers that may hold one (`memset` gives back what it was given). This
assumes what the ABI does not say: that the callee leaves no address of the frame in memory
outside it, that is keeps none after it returns, and that a store of fewer than 8 bytes
leaves no part of one there that the address is put together from again (0xc5dd9 in 0x13e5 stores
the low byte of a value that can be one). 0x13e5 needs claims as well (`frame-claims
--lend-frame`): with them, and its presumptions trusted, its main function has 2016 instructions
after `-O2` (3719 in all), against 2394 (4236) with the shared frame; checked, 3780 (24.4k) against
4177 (22.9k). `check-frame --lend-frame --frame-claims` agrees in 32 of 32 trials. (All before
`feedback` found the last third of it. The whole function has 2233 (3605) trusted, and passes too.) 0x7e940 still
escapes: it stores a byte of a value that may be an address of the frame outside it.

The protector adds values computed from the hashes of earlier blocks to addresses of the stack,
so some offsets cannot be followed: in 0x13e5, 8 accesses and the values a few registers hold. An
access that chooses at run time makes LLVM keep every store to the frame, and such a value that
leaves the frame makes it escape. `frame-claims` (below) runs the function to find where they go,
and `--frame-claims FILE` takes that to hold: an access outside the frame, or at one offset, and a
value that leaves the frame not an address in it. Each claim is checked where it is made, and the
function stops at `@assumption_failed(LEADER)` where one fails (unchecked with `--trusted`). A
check that something is outside the frame needs only the address or value, which the code needs
anyway, so it keeps nothing alive; a check of an offset keeps the address's computation.

In 0x7e940, the main function has after `-O2`:

| Presumed          | Before | Copies as `memmove` | Frame its own                       |
| ----------------- | ------ | ------------------- | ----------------------------------- |
| none              | 80k    | 68k                 | 83k: the slots meet in 26k phis     |
| 435 (one input)   | 23k    | 16.3k               | 16.2k: 481 stores instead of 888    |
| 588 (`--multi`)   | 8.0k   | 3.8k                | 2.7k: 232 stores instead of 2.2k    |

With the frame its own, but copied whole around calls instead of 0x100 bytes, there is little
left to gain: 3.8k and 20.3k instead of 2.8k and 17.5k (with `deobf-sinks`), against 4.2k and
18.3k with the shared frame.

`--trusted FILE` also writes the lift that takes the presumptions to hold, unchecked: presumed
branches go only the presumed way, and a comment at the top lists them. Nor does it check that
callees keep rsp, gs, DF and, where they are not known, `CALLEE_SAVED`; the comment lists those
calls too. It also takes calls and returns to follow the Windows x64 calling convention where
there is evidence that they do (`abi.py`), and lists them. By it, the state needs only the
arguments, rsp and gs at a call, and only rax, xmm0 and what a callee keeps at a return. A call
counts where its callee is

- a function whose unwind data saves registers, all of which the convention says to keep, and
  whose prologue makes room with `sub rsp`: a compiler wrote it. The protector's functions
  save volatile registers or none, or use `lea rsp`. Of the 3712 functions of the exception
  directory that are not in `.text`, 13 pass, and those looked at are compiled functions that the
  protector moved there; in `.text`, 185 of 613 do.
- a kernel routine: the target is loaded from the import table, or from a fixed address in the
  driver's writable globals, as LLVM shows after `-O2`

and no `jmp REG` follows the call. Any other call passes all registers, as before. This is
evidence, not proof, so the lift that checks everything does not go by it. For 0x13e5, which has
three such calls (0xd1f14 and 0x80ecd of kernel routines, 0xb25a1 of 0x172ad), it takes the
trusted lift from 3605 instructions to 2733. `check-frame --trusted` compares the two.

The checks compare registers full of hashes, and so kept what computes them. It equals the driver
only on runs where none of them goes the other way, that is where none of the values they
compare equals its 64-bit constant. For 0x7e940 its main function has 2.4k instructions with
`--multi` and 13.5k by default, against 4.2k and 18.4k with the presumptions checked.

### What a lift rests on

| What                                                         | How                                     |
| ------------------------------------------------------------ | --------------------------------------- |
| a branch that `points` presumed one-way                      | checked: `@presumption_failed(LEADER)`  |
| `resolve --presume`: a computed jump's one target, and what a callee gives back where that rests on one | checked: `@presumption_failed(LEADER)`, and after the call: `@assumption_failed(SITE)` |
| a callee keeps rsp and gs and leaves DF clear                 | proved (`summaries`), else checked: `@assumption_failed(SITE)` |
| a callee reads no register but those in the state at the call, and gives back the rest | proved (`summaries.reads`, `summaries.preserved`), else all are passed |
| a call to an unknown place keeps rbx, rbp, rsi, rdi, r12-r15, xmm6-15, as resolve takes it | checked after the call and after calls whose summary rests on it: `@assumption_failed(SITE)` |
| DF is clear at the entry                                     | checked: `@assumption_failed(ENTRY)`    |
| the targets of computed jumps                                | proved by `resolve`, else a `switch` to `%unknown` or `@jump_unresolved` |
| `--own-frame`: callees touch 0x100 bytes of the caller's stack, rsp is what resolve's facts say | assumed |
| `--lend-frame`: a callee given an address of the frame keeps none after it returns, and nothing puts one together from single bytes stored outside it | assumed |
| `--frame-claims`: where accesses and values of the stack whose offset `lift` cannot follow go, as `frame-claims` found in runs | checked: `@assumption_failed(LEADER)` |

## read

Writes a function as C-like code, to find out what it does. `lift` keeps to what the driver
computes, or stops where an assumption fails; `read` instead drops and presumes what is likely, for
the result to be short. It is not to be run, nor a proof of anything.

```sh
mise exec -- python -m deobf resolve --json jumps.json ../build/driver.sys 0x13e5
mise exec -- python -m deobf points --multi -o points.json ../build/driver.sys jumps.json
mise exec -- python -m deobf read --names names.tsv --structs ../kevlar/src/nt/ntoskrnl_struct.h ../build/driver.sys points.json 0x13e5
```

```c
    NTSTATUS status = RtlUnicodeStringToAnsiString(&local_b8, &driverObject->DriverName, 0);
    u64 length = NT_SUCCESS(status) ? local_b8.Length : 0;
    local_a8[length + 1] = (u8)index;
```

`points` matters: where it did not search the conditions, most of the function is hashes that
decide nothing. `--names` has lines `0xRVA<TAB>NAME[<TAB>TYPE]`, for functions, globals and the
pointers to kernel routines that KEVLAR writes with `--dump-image`; the type of a function is its
parameters. The names of imports come from the file and from its `.pointers.tsv`. `--ir` writes the
LLVM IR instead.

- `--piece FILE` has the jumps of a piece of the protector (below) that the function calls, from
  `resolve` or `points`: it is then written where it is called, in place of the call.
- `--pieces DIR` does that for every such piece: it finds those that the function calls, runs `resolve`
  and `points` for the ones that DIR has no file of, and leaves out those with jumps that stay open.
  Without it, a function that calls pieces can look as if it did something else: what they compute and
  copy is missing, and what they give back in registers shows as left over. The heading names such callees: code outside
  the first section that starts by saving registers a callee need not keep. `check-read` has it too.
- `--largest N` leaves pieces with more than N blocks as calls that `resolve` followed as part of
  the function (`call CHUNK; jmp REG`, see Chunks). The other way round from `--piece`: one of a real program has 1,294
  blocks, and `read` did not get done with the function around it. The call gets the registers that the piece
  reads and the addresses of the function's locals that it touches, and gives back where the function
  goes on; `sub_X_rdx(...)` is what it leaves in rdx. The registers are from its code. The locals are also from
  8 runs of it from made-up registers, as the protector hides their addresses in arithmetic: one that no run came
  to is missing. A piece that touches more than 8 locals, has another way out or does not return in any run
  is part of the function's body, and stays in it. `--assumed` lists what each piece changes. To read a piece
  by itself, give `resolve` its RVA. `check-read` has the option too: it takes the pieces for calls, and does not check them.
- `--as FIELD=STRUCT` says what a pointer without a type leads to: `SystemBuffer=MEMORY_REQUEST`,
  with the structure in a file of its own as another `--structs`. What is in `include/` is always
  known: the headers of images, and what callbacks get. Types of fields whose size `read` cannot tell are
  listed on stderr: a field after one of these is at a wrong offset, unless its line says which it has
  (`//0x18`, as in the headers of the repository). `x + *(s32 *)(x + 0x3c)` can only be the
  headers of an image at `x`, so `x`, that and the sections after it get their types.

The output starts with what it takes for granted in this function, and with the globals that it uses,
their types, whether it writes them, and what the file has there. `--assumed FILE` writes each case,
such as the blocks whose test is presumed to fail.

Text that a function decodes on the stack, as `~` of each character, is written as text: LLVM works
out loops that only change constants in a local.

Names and types come from rules: a value has the name of the field, or of the parameter in `kernel.h`,
that it comes from or goes to, and globals and locals have the type that these say. What needs
judgement goes into a file for `--guesses`, by hand or by a model that has read the output:

```
0x17480<TAB>object_5<TAB>target<TAB>ObfDereferenceObject(object_5);<TAB>the process that the request is about
*<TAB>g_2a228<TAB>g_ProtectedProcess<TAB><TAB>its handles lose rights in 0x2984
```

A guess only changes a name, is listed with its reason at the top, and is left out, with a message,
once the statement that it goes by is no longer in the output.

What it takes to be so, where `lift` would prove or check it:

- Calls follow the calling convention, and touch no locals but the buffers they are given.
- A branch that `points` presumed goes one way.
- A comparison of a hash that cannot be solved fails, if the hash is of what a call or the caller
  left in a register, or of an argument that nothing else uses; so does one of a value with a
  64-bit number without a pattern. The output's first lines list where.
- Arithmetic that gives the same as a sum for all values tried is that. For a comparison or a
  test of a bit, a solver looks for values where it is not, too: only where it finds no answer within a second is that
  taken for granted. So a hash that a condition is mixed with, and that makes no difference to it, goes.
- A computed jump goes to one of the targets that were found.
- The bits above an argument of 32 bits or less on the stack, which nothing writes, are 0.
- An access whose address is not known does not touch the function's locals, unless one of the
  addresses that it is found to have in the course of simplifying is that of a local: then `read`
  starts over with it.
- Kernel functions write as much through their pointers as `SIZES` in `locals.py` says.
- A jump that `resolve` left open, with rsp as at the entry, to a function or through a pointer to one
  is a tail call, and written as a call whose result is returned.
- What a function returns is no result, if on some way it is what was left in the register. If it is
  a value with another low byte put into it, that byte is the result.
- The result of a callee has 32 bits, if nothing looks at more of it than to return it. The output
  shows it as `u32`, and the type of the function too, where that is all it returns.
- A kernel function that fills in a variable (`_Out_` in `kernel.h`) does so if it succeeds: what was
  there before may be read only where its status says that it failed.

The protector's own pieces follow a convention of their own: they save all registers, also those
that a callee may change, and give back one or more that they do not restore. `read` takes a
function for one if it restores a register that no compiler would. It then returns the first of
these registers, writes the others as `set_REG(VALUE)`, and says so at the top. Most of such a piece is
arithmetic that comes to a constant, which it proves instead of trying values, also separately for
either side of the comparisons in it. What is left can be as short as this, of 8 blocks:

```c
    return (u32)rdx == 0x5270fce0 ? sub_2ea6e22 : sub_2ea470d;
```

In what it writes, a value and those that it is merged with share a variable where no two of them are
needed at a time (`shared.py`), so `status = ...; goto out;` does not copy anything.

A comparison with a hash that can be solved is written as what it asks for: `hash(n) == 0x5bd1...`
as `n == 5`. Any other stays, and shows as arithmetic.

A callee that takes longer than two minutes to look at is taken to follow the calling convention, as with
`resolve --callee-patience`; the heading says so, and it is remembered like the other answers.

### check-read

`read` presumes, so what it writes can be wrong. `check-read` compiles it, runs it and the function's
own code in Unicorn from the same random registers and memory, and compares the calls with their
arguments, the results, and what is left in memory outside the function's frame:

```sh
mise exec -- python -m deobf check-read samples/service-e.unpacked.exe jumps.json 0x335ca21
mise exec -- python -m deobf check-read --printed --names names.tsv samples/service-e.unpacked.exe jumps.json 0x335ca21
```

The first runs the IR, and so says nothing of the printing, nor of the types and widths that only
the text has. With `--printed` it compiles the text itself (`compiled.py`), with globals as accesses
to their addresses, which is what to go by: a `memcpy` that the printing dropped was in the IR. The
text for that differs from what `read` writes in two things that a reader does not need: `(u64)`
where a small number becomes a wide one, and names for copies that are no calls of a function. A
function that uses a structure of the kernel by its fields does not compile this way.

Callees do not run: both sides get the same made-up values from them, and only `memcpy`, `memmove`
and `memset`, where they have their names, fill anything. What a function reads of a buffer that its
callee should have filled can therefore differ with no mistake behind it. Instructions like `cpuid` and `rdtsc` give made-up values, too, the same on both sides. A run that faults says nothing, of one
that goes past a jump that `resolve` left open only the calls before it are compared, and random values do not meet the hash tests that
`read` presumes to fail, so it does not check those. `tests/baseline.py` does this for each function of the quick set.

Random values are hardly ever what a function compares with, and what is behind such a comparison
would never run: a missing call there stayed unnoticed. So half of the runs start with values in
registers and memory that some comparisons of the function ask for (`wishes.py`), and others vary a run
that came to new code. It prints how many of the blocks of what `read` wrote ran, and `--verbose` which did
not: agreement says nothing of those.

It takes the last `read` of the same function from the cache (`store.py`), and so does not wait for another one.

Where the heading of `read` says that a `ret` returns "though the stack pointer is not known there",
`check-read` takes it to return, too: a callee gave rsp, and here gives any number. So it does not check that.

#### With a recording

A large function leaves as soon as a call fails, and with `--largest`, where it goes on after each piece of the
protector is a result, too: with random ones, the main loop of a service was left after 20 to 80 calls, of 370 in a
real run. `--recorded RUN` gives the calls the results that they had in a run in KEVLAR. `--places NAME` prints
the options for that run, one for the function's entry and one for each place where a call comes back to, NAME being the
file's name in the run:

```sh
F="driver.sys jumps.json 0x4590"
mise exec -- python -m deobf check-read $F --places driver.sys > places
eval "kevlar --config scenario.conf --out run $(tr '\n' ' ' < places) driver.sys"
mise exec -- python -m deobf check-read $F --recorded run --runs 300
```

These recordings end after 300 instructions, so they are small and hardly slow the run down: 878 places took 34 seconds and 5 MB. The first run
for each recorded thread does what the thread did. In the others, some calls give something made up instead, and what
came to new code is repeated up to some call and goes another way from there. For the main loop, 1,800 runs with
recordings of two runs came to 331 of its 395 blocks, and as many without came to 216.

- Both sides get the same: the registers and the memory that the thread read at the entry, and for each call its result, and
  what it read outside its frame in the 300 instructions after it. Pointers into the image are moved to where it is here.
- KEVLAR records a place only when a thread gets there first. In a loop, the calls of later rounds give what
  the first gave, or something made up, by chance.
- What a callee writes to locals is not replayed, as the locals of what `read` wrote are at other places. What depends on that
  goes on with made-up values, like a length, and may take too long.
- Where a piece gives the same result twice, but something else in other registers, both get what came with the first: the text
  does not say which call it means.

#### Arguments

For a function that does nothing without proper arguments, like device control, random ones check
little. It takes scenarios made for it: a caller that is let in, a request, what the kernel functions
return.

## check-frame

With `--trusted`, it checks the calling convention that `lift --trusted` goes by instead: the
trusted lift with it against the one without, on the registers that a function gives back. The
stubs do what the convention allows, so this checks that `lift` applies it correctly, not that
the driver's callees follow it. For 0x13e5, 32 of 32 trials agree, and all of them call 0x172ad.

Checks that `--own-frame` computes what the shared frame does, and that `deobf-sinks` does not
change what the code computes. It lifts the function
both ways, compiles each as lifted, after `-O2`, and after `-O2` and `deobf-sinks` (below), and
runs all six in Unicorn from the same
random registers and memory (every register and every 8 bytes of memory an address that can be
mapped, so that the function's chains of pointers do not fault). Callees are stubs that do what
the ABI allows them: read the registers and the 0x100 bytes above rsp, log a hash of them, and
write the home space, the volatile registers and what rcx points to. The runs have to agree on
the registers, the calls with their arguments and every byte written outside the frame.

```sh
mise exec -- python -m deobf check-frame ../build/driver.sys points.json 0x7e940
```

It only tests the frame against the ABI's assumption, not the assumption: a callee that reads more
of its caller's stack would see stale bytes. For 0x7e940, 32 of 32 trials agree, with and without
presumptions; without the copies around calls, all of them differ.

## frame-claims

Finds where the accesses and values of a function's own frame go that `lift --own-frame` cannot
follow: it lifts the function with a probe at each, compiles it, and runs it in Unicorn from
random registers and memory, as `check-frame` does. An access that every run found outside the
frame, or at one offset, gets that claim; one that no run made gets none and still chooses at run
time; a value that leaves the frame and that a run found to be an address in it lets the frame
escape. Where an access goes says what the slots of the frame hold, so it starts over with the
claims so far until they stay the same. This is evidence from runs, not a proof, which is why
`lift` checks each claim.

```sh
mise exec -- python -m deobf frame-claims ../build/driver.sys points.json 0x7e940 -o claims.json
mise exec -- python -m deobf lift ../build/driver.sys points.json 0x7e940 --own-frame --frame-claims claims.json
```

For 0x7e940 as a function of its own, 10 of the 18 accesses `lift` cannot place ran, all outside
its frame (in its caller's, at rsp+40 to +66 at the entry, or in memory from random pointers);
with those claims `check-frame --frame-claims` agrees in 32 of 32 trials. In 0x13e5 (the stub
with 0x7e940 as its chunk), the 5 that ran are at one offset each inside the frame (-158 to -184),
and rcx at the call at 0xd1f14 is the address of a local (-184), given to a kernel routine: the
frame escapes there, as it should.

## check-lift

Checks `lift` against the driver's code: each block of a function, up to its first call, is
lifted as a unit, compiled once as lifted and once after `opt -O2`, and run in Unicorn next to the
original instructions, from the same random registers and memory. With a file from `resolve
--json`, the registers and stack hold the facts known at the start of each block, and each block
with a condition is a second unit, `c_LEADER`, that goes where its condition says; that checks
the condition and that `lift` takes its value from the right place:

```sh
mise exec -- python -m deobf check-lift ../build/driver.sys jumps.json 0x7e940
```

The instructions that become calls with exact inputs and results do not end a unit: both sides
give them the same made-up results, functions of their inputs (`check_lift.HELPERS`), which
checks that `lift` passes the right values and puts the results in the right places, though not
that the SDM agrees on what they read and write. Calls end units, so that they keep rsp is not
checked.

Registers, defined flags, the next address and every byte written are compared. Code that reads
flags the architecture leaves undefined (`lahf` or `cmov` after `bsf`, `seto` after a shift by more
than 1) may differ without either side being wrong, since processors differ there; such units
are marked and do not fail the check. The optimized build uses LLVM's optimizer only and compiles
its output without optimization: LLVM 23.1.5's `x86-fixup-bw-insts` miscompiles some units.

For 0x7e940 with its conditions: 836 of 855 units (83 of them conditions) checked in 8 trials
each, 2 differ, both after reading an undefined CF; 19 fault in every trial from random
registers, and 1 condition is in a block where a call comes before the jump.
