# How deobf works

This is for those who change deobf: what the parts are, what they rest on, and why. How a module does its work is in
its docstring, and is not repeated here. The words for how sure a result is (`proven`, `presumed`, ...) are defined in
[`jumps.py`](deobf/program/jumps.py).

## The code that it reads

The protector takes the machine code of a compiled function apart, and hides what is left:

- **Jumps.** A branch becomes a computation of its target, followed by `jmp REG`. A hundred instructions turn one bit
  into one of two addresses.
- **Hashes.** `n == 5` becomes `H(n) == H(5)`, often several of them joined by `|`. Among the real conditions are ones
  of values that mean nothing, such as what a register was left with: they never hold. The hashes are chains of
  multiplications and rotations, which a solver cannot invert.
- **Pieces.** The body of a function is cut into *chunks*. The *stub* that is left of the function enters one with
  `call CHUNK` right before `jmp REG`: the chunk leaves in REG where to go on. Other pieces are shared by several
  functions. They save all registers, also those that no compiler would, and give their result in one that they do not
  restore.
- **Arithmetic.** `a + b` becomes a long expression of `&`, `|`, `^` and `*`, or a loop that carries until nothing is
  left to carry. Copies go bit by bit. Addresses of the stack are computed like data.

So little of it can be decided by looking at one place, and some of it cannot be proven at all: that a hash of 64 bits
never has a certain value is not true, only that code never has that value there. This is why deobf has two outputs.
`lift` proves or checks. `read` guesses, says what it guessed, and is checked by running it.

## The parts

A command is a module with the same name, but for `cache`, which is in `store`, and `read`, which is in
`read_command`. The steps from a program to a text are `resolve`, `feedback`, `points`, `likely` and `read`, or
`lift`. They hand on a file of jumps, which says what each result rests on. `go` [takes them by turns](#how-go-decides).

The packages are layers: a module only imports from its own package and from those above it in this table, also inside
functions. `tests/test_layers.py` checks that, and that no two modules have the same name.

| Package | What it has | Modules |
| --- | --- | --- |
| `base` | What all commands use: exit codes, limits, processes, the cache | `cli`, `stopping`, `progress`, `workers`, `store` |
| | The tools of LLVM, the text of its IR, the solver | `plugin`, `ir`, `solver`, `termination` |
| `program` | The program: bytes, instructions, imports, unwind data | `image` |
| | What is known of Windows | `prototypes`, `structs`, `named`, `headers` |
| | Files: the jumps that were found, and what a run did | `jumps`, `recorded` |
| `machine` | Running instructions with unknown values, and the calling convention | `semantics`, `segment`, `predicates`, `abi` |
| `resolving` | Finding the code, and what callees keep | `resolve`, `resolver`, `summaries`, `conditions` |
| | Searching what cannot be proven | `points` |
| | Going on from a file of jumps, and from what the cache has | `analysis`, `remembered` |
| `lifting` | A function as LLVM IR that does the same | `lift`, `origins` |
| `running` | Running the lift and the program's code in an emulator | `check_lift`, `trace`, `vary` |
| `reading` | A function as C for a reader: the command, and the pieces that a function calls | `read_command`, `pieces` |
| | The lift that it starts from, and the pieces that stay calls | `reader`, `large` |
| | The passes, and the stack as variables | `passes`, `locals`, `indexes`, `lifetimes`, `parts` |
| | Arithmetic | `linear`, `refuted`, `places`, `algebra`, `mixed`, `proved`, `adders`, `loops`, `constants` |
| | Hashes, conditions and calls | `hashed`, `searched`, `junk`, `sets`, `tables`, `merged`, `calls`, `cached` |
| | The text, and its heading | `read`, `notes`, `show`, `typed`, `kinds`, `shared`, `guesses` |
| | Going on from what the whole function shows | `feedback` |
| `checking` | Comparing what the others made with runs | `check_jumps`, `check_frame`, `frame_claims`, `check_read`, `compiled`, `wishes`, `stack_use` |
| `steps` | All steps in one command, and what it writes | `survey`, `go`, `turns`, `likely`, `folder`, `status` |

`native/` has what is in C and C++: `termination.c` for the [limits](#limits-of-time), and two passes for LLVM,
`Sinks.cpp` for `lift --opt` and `Origins.cpp` for `origins`. Nothing in Python compiles them: a command refuses a
library that was built from another source or for another LLVM. What is compiled while a command runs is made from the
program that is looked at: the searches of `points`, and what the checks run.

## Finding the code

`resolve` follows the code from an entry. At a computed jump, it runs the block symbolically with
[Triton](https://triton-library.github.io/), from registers and memory of which nothing is known, and asks the solver
for every address that can come out. As nothing was assumed, the answer holds wherever the block is reached from.

Often that is not enough, and more is let in, step by step:

1. **Facts.** What holds at the start of a block on all ways to it: constants, offsets from the stack pointer, and
   which places still hold a register as it was at the entry. They are found by iteration over all known blocks. A new
   way into a block can end a fact, so what was found with it is looked at again.
2. **Paths.** The blocks that lead to the jump are run before it, up to 6 blocks and 16 paths. A path has to be
   possible: the condition of each branch on it is part of the question.
3. **Loops.** Facts join the passes of a loop, and lose what decides a jump after it. A loop of one block is run until
   it leaves, or described by what a pass keeps, such as `a + carry`. Other loops are unrolled, or the jump is proven
   by induction over the passes. `Resolver.run_loop`, `unrolled` and `induct` have the details.

**Products are unknown first.** Conditions compare hashes, and a solver that gets the multiplications tries to invert
them until its time is over. Without them, the question is easy, and the answer can only have too many targets. Exact
values are then used to rule out some of them. `resolve --exact` does that everywhere, slowly. So a jump with two
targets can be a condition, or have one target that never occurs.

**The stack pointer is a variable plus an offset**, never a number. Protected code computes with the addresses of its
stack, and what is proven has to hold wherever the stack is.

**Chunks are part of the function.** `resolve` follows `call CHUNK; jmp REG` into the chunk, with the return address
on the stack as the call leaves it. A `ret` is then a computed jump as well. If the facts do not say where it goes,
its targets are the places after the calls of the chunks that it is part of (`returns`). With the calls of all chunks
as targets, the ways through the function would mix, and nothing would be known of the stack pointer any more.

**A jump can leave the function**, or be a call in disguise:

- With the stack pointer as it was at the entry, a jump through a pointer from outside is a tail call (`pointer`). The
  protector's own jumps read their targets, too, so this takes more evidence: `Resolver.leaves` and the functions
  after it say which.
- With an address of the function's code on top of the stack, a jump to the start of another function is a call that
  returns there. If the callee is one place that `resolve` knows, it finds this itself. If not, `feedback --read`
  does, as it sees more of the function.

**Callees.** After a call, nothing is known of the registers and the stack but what `summaries` proves that the callee
keeps. For that, the callee is explored in the same way, with its own callees. This is where most of the time goes, so
it is kept [from run to run](#cache). A callee for which `--callee-patience` runs out is taken to follow the calling
convention, like one that is not known. So is one that is too large, or has a jump that is not resolved, but then the
ways through it that are known have to give the registers back. The file of jumps lists these with the reason
(`by_convention`), and `read` says it at each call.

### What a proof assumes

A target that occurs is never missing from a `proven` jump, given that

- the code does not change itself, and data in read-only sections stays as it is in the file;
- a store through a pointer of which nothing is known does not hit the function's own stack frame;
- `CR0` has paging and protection enabled;
- a call to a place that is not known, a system call or a call of the hypervisor gives back the registers that the
  calling convention says (`CALLEE_SAVED`), and so does a callee of which not all code is known. `lift` checks this
  after the call;
- the semantics of the instructions are right. `semantics.py` replaces what Triton has wrong.
  `tests/test_instructions.py` and `check-lift` compare the rest with Unicorn.

## Presuming

The hash of an opaque condition has a solution, or may have one: `H(x) == K` holds for some x of 64 bits. That cannot
be ruled out, but x is as random as K, and code has no such numbers. `points` goes by that. It makes each part of a
condition a C function of its inputs, compiles that, and runs it for all values near 0, positive and negative. If some
value fits, the condition is a real question, and the values say which. If none does, the branch is presumed to go one
way.

What makes this less than a proof, and what is done about it:

- **The range.** `--bits 32` covers each number of 32 bits, extended by zeros or the sign, and so all status codes. 24
  bits, the default, do not, which is what `likely` is for.
- **Several inputs** share the range, so each gets fewer bits. The file lists the inputs of such branches.
- **Comparisons of inputs** with each other, such as `a == b ^ 0x1234`, have no solution near 0, but many elsewhere.
  They are never presumed (`points.relates`).
- **More ways to a block are found later.** A presumption is about a block and its condition, and stays. That a jump
  goes nowhere else, given the presumptions, is about the ways that were known: `lift` and `read` look whether that is
  still so (`JumpsFile.holds`).

`points` keeps the presumptions of the file that it is given. To look at all of them anew, start from the file that
`resolve` wrote. `resolve --presume` does the same for the target of a jump that is one opaque number. Callees that
rest on such a target are checked after each call.

## Going on

`resolve` sees a few blocks at a time. `feedback` looks at the whole function: it lifts it, lets LLVM optimize it, and
reads off which constants reach a jump that is open. `resolve` goes on from these, and so on, until nothing is new.
The targets need no trust: `lift` compares the address with them, and goes to `@jump_unresolved` if it is another. If
LLVM shows in the last round that this call is never reached, the jump is `settled`. Until then it is `partial`: `read`
goes to the known targets only, and as other code is missing then, it says so at the place and in the heading, and
ends as incomplete.

The other sources give more, and prove less. `--read` takes the IR of `read`, with all that it presumes. `--try` runs
the code before the jump from made-up registers. `--ran` takes what a run did. `--vary` runs the function by itself.
The targets are the same kind of thing in all cases, so only the basis tells them apart, and each step that uses a
jump looks at the basis first. A result that joins several has the weakest one.

**Runs from made-up values** (`vary`) find in seconds what `--read` finds one layer at a time, as they go on past each
open jump until the function returns. What stops them are conditions, so a run that came to something new is taken as
the start of others, in which a few of the places that it read have another value: 0, a pointer, a small number.

- **Such values can be impossible in the program**, and what is behind them never run there. The file has these targets
  by themselves (`varied`), the text names them where they matter, and once a run of the program goes there, they
  are like all others.
- **They say nothing against a proof**, which goes by what holds in the program.
- **A jump that went to many places** took its address from what was made up. It is left out.
- **What no run went to stays open**: a condition on a hash, or on two places at once, is seldom met. That is for
  `points` and `--read`.

If a run contradicts a proof, the jump is looked at again. If it is proven again, `feedback` says so: then an
assumption above does not hold, or deobf has a mistake.

## The lift

The function becomes `void @sub_RVA(ptr %state)`, block by block. The registers are in `%state` at the entry and at
calls, and in variables between. All memory is `@ram` plus the address, so LLVM can tell `[rsp + 8]` from
`[rsp + 16]`. Each block is run from unknown registers, as in `resolve`, and what it computes is written as IR. LLVM's
`-O2` then removes what nothing uses. Its vectorizers are off, as they make arithmetic unreadable.

**Conditions.** A computed jump with two targets becomes a comparison of the address, and all that computes it stays.
`resolve --conditions` finds the value in the block that decides between the two, and proves it (`conditions`): then
the lift branches on that value.

**Calls** take the state. If nothing is known of the callee, all registers go in and come out. If `summaries` proves
which ones it reads and keeps, the others stay out of the state, and LLVM can drop what computes them.

**What is not proven is checked** where the code relies on it. A check that fails ends the function in a call with a
telling name, so the lift never goes on with something wrong:

| What the lift relies on | If it does not hold |
| --- | --- |
| a branch goes the way that `points` presumes | `@presumption_failed` |
| a callee keeps `rsp`, `gs` and the registers that `resolve` took it to keep, and leaves DF clear | `@assumption_failed`, after the call |
| DF is clear at the entry | `@assumption_failed`, at the start |
| a jump that `feedback` found to be a call goes there, and returns where it said | `@assumption_failed`, before the call |
| a jump goes to one of its targets, if these are not proven, lifted or presumed | `@jump_unresolved` |
| an access of the stack is where `--frame-claims` says | `@assumption_failed`, at the access |

`--trusted` leaves the checks out. They compare hashes, and so keep all code alive that computes these. It also takes
calls to follow the calling convention where `abi.py` finds evidence for that. Above the code, it lists what it took
for granted.

**The frame.** In `@ram`, a callee could read each value that the function ever stored on its stack, so LLVM has to
keep all stores. `--own-frame` moves the frame to a variable of the function. This assumes the calling convention: a
callee sees 0x100 bytes above its `rsp`, and nothing else of the frame. It only works if no address of the frame gets
out, or with `--lend-frame`, if no callee keeps one (see `lift.Frame`). Where the place of an access cannot be told,
`frame-claims` runs the function and writes down where it went. That is evidence and no proof, so the lift checks it.

**Outlining.** After all that, much is left that only computes what registers hold at a call. The pass `deobf-sinks`
moves this into functions of its own, `@regs_...` and `@check_...`, so that the function shows what it does.

## Reading

`read` starts from the lift, without its checks. A call takes its arguments, and gives back `rax`. Then many small
steps change the IR, each with a rule of its own, and after each that changed something, LLVM runs again. They make
room for each other: a sum that is found makes an address known, which makes a load known, which makes a condition
known. So they are repeated until nothing changes. `passes.settle` and `passes.finish` have the order.

- **The stack** becomes variables (`locals`). This has to know each address. One that is not understood is taken to be
  elsewhere, and if it turns out later to be in the frame, `read` begins again with that knowledge. What an index can
  reach is one variable (`indexes`). If it is not known how far it goes, the heading says so.
- **Arithmetic** is mostly not transformed, but asked: a step runs an expression on random values, looks which short
  form fits, and compares both on more values (`linear`, `mixed`, `loops`). It does not matter then by which rules the
  protector made it. But what holds for all but a few values can be missed: `add al, 5` adds 5 to all of `rax` but
  where `al` overflows. So `refuted` asks a solver for values for which the short form gives something else, unless
  algebra proves it, or a look at each bit by itself (`algebra`, `places`). Where the solver does not find out, the
  heading says that it was only tried. `proved` takes the forms that algebra gives.
- **Hashes** are solved where that is possible, searched as `points` does where it is not, and else taken to fail if
  they are of something that means nothing (`hashed`, `searched`, `junk`).
- **Hidden imports** that the function looks up where it calls them first, and keeps encoded in a global, are taken to be
  there already, for functions that a file of names says to find imports (`cached`). A made-up address stands for the
  import, as for a slot of the import table, and LLVM works out that what is in the global is decoded to it. The heading
  says of how many globals this is taken for granted.
- **The text** is printed from the IR by the dominator tree (`show`). Names and types come from what a value is given
  to: the parameters in `kernel.h` and `win32.h`, the fields of structures. `typed` knows the type that C gives each
  expression, and between which numbers it is, and has a cast where C would compute something else than the IR, and
  nowhere else.

### What read takes for granted

The heading of the output lists what was presumed in this function. It does not say what holds for each function:

- A function whose parameter is `_Out_` in `kernel.h` or `win32.h` does not read what is there, and writes it if its result
  says that it succeeded.
- What a function returns is no result if on some way it is only what the register was left with.
- A callee takes as many arguments as it reads from the stack. Where that is not known of one that a compiler made, or it
  is another number each time, as of `printf`, it takes those that the function stores next to each other for it since the
  call before.
- What the function did not write of an argument on the stack is 0, as above a number of 32 bits.
- A jump that is still open, with the stack pointer as at the entry, to a function or through a pointer, is a tail
  call.
- A local that a callee gets the address of ends where the next one starts, at a register that the function gives back,
  or at its cookie. It goes on from there if the function uses what follows as makes sense only for something that a
  callee has: it reads a constant again after the call, or stores what it never reads (`locals.asked`). Too early an
  end loses code, and `check-read` says where there may be one.
- Once a callee was given a local, any later call may read and change it: drivers have a request made with an
  `IO_STATUS_BLOCK`, which the call of another driver fills in. Only of functions in `kernel.h` and `win32.h` is it
  known that they keep no address, but for those marked there with `__drv_aliasesMem`.
- A function that restores registers which no compiler would restore is a piece of the protector. It returns the
  registers that it does not restore: the first as its result, others as `set_REG(...)`.

`check-read` tests all of this: it runs the function and what `read` made of it from the same values, half of them
made to meet comparisons in the function (`wishes`). What `read` gets wrong shows if a run gets there.

## How go decides

`go` calls the functions that the commands are made of, and looks at the results that they return, never at what they
print. The loop is in `turns.py`, and knows nothing of functions or files, so its tests take no time:

- `resolve`, `feedback --vary`, `points` and `feedback --read` take turns, each going on from the best file so far.
  `--vary` has other random numbers each time, and comes first if there is a file from an earlier call. `points` comes
  before `feedback --read`, which reads the whole function, and so takes long with all that is behind conditions that
  never hold. For the same reason, it is left out while no jump is open, as `--vary` is. `likely` is a part of `points`
  here, which would presume again what `likely` took back.
- With runs, `resolve` is what `feedback --rounds 0 --ran` does: it follows the code to where the runs went, and only
  then looks for facts, and for where else jumps can go. Otherwise it would spend its time on the first jumps that are
  hard, and not come to the code behind them.
- A file only takes the place of the best one if more is known in it: more blocks, then fewer open jumps, then more
  places that jumps go to, then more conditions that are decided, then what rests on more (`go.knows`). It is written at
  once, so a kill loses one step.
- The loop ends when no step finds anything in the best file. A step that fails does not end it: the others go on.
- Each step gets a quarter of the time that is left. One that ran out of it without finding anything gets twice as much
  in its next turn. So a slow step does not take the time of the others, but gets it if nothing else is left to do.
- `feedback` goes through one round in any case, whatever its share is: only the budget or a signal ends it. Reading takes
  minutes for a function of some hundred blocks, and a round that is cut off shows nothing. The share says when no other
  round begins, and how long `resolve` follows what a round shows, or what was known before.
- The searches of hashes in a round are short at first (`go.SEARCHES`): most targets show without them, as a test that
  stays in the text fails for all values that are tried. A round that finds nothing, but had no time for some, does not
  count as one that looked at all: the next one has eight times as long for them, and the fourth has no limit. So they
  are only left out for good where the budget ends. What was searched to the end is kept.
- A fifth of the budget is for the text and the checks. Looking at the pieces of the protector that it calls, or
  searching hashes, can take hours in a large function: each gets a part of that time, and the rest shows in the text
  as calls and tests. If the last text is not of the best file when the budget is used up, or after a signal, there is
  half a minute more for one, without looking at pieces, and without checks.

What a jump rests on decides nothing here but which file is better. `Function.why` and `Function.next` say what is
missing and what can be done, from the results of the steps.

## Limits of time

All limits are of processor time, and results that a limit cut off say so. By the clock, a busy machine would give up
more, and as results are kept, one bad day would last. Only the budget of `go` is by the clock, as somebody waits for
it: what it cuts off is not kept. Triton gives its solver a callback that goes by the clock.
`termination.c` is loaded before Triton, and takes the place of the function that sets it.

`--stop-after`, Ctrl-C and SIGTERM are the same to the code: it asks between its steps whether to stop
(`stopping.py`). A handler that raises an exception would lose it inside Triton or Unicorn, and leave other processes
waiting. So a command ends within seconds, and only a second signal ends it at once.

Work is spread over forks of the process (`workers.py`). `--jobs` must not change a result, only how long it takes, as
long as no limit is reached. The solver's limits are reached a little earlier where all processors are busy, as each is slower then.

Where a function goes depends on what was found before, so `resolver.py` settles one jump after the other. But most of what
it asks the solver is known in advance. So forks ask the same first (`Resolver.ahead`, `first_look` and `facts_ahead`),
and only what the cache keeps of paths is taken from them. Then the same code runs as with one process, and mostly looks up
the answers. What they asked in vain costs time, but changes nothing. So they must not leave anything else in the resolver.

## Cache

An entry is found by a hash of everything that it depends on: the program, the options, the versions of the packages,
and the code. For the code, `STAGES` in [`store.py`](deobf/base/store.py) has the module that each stage begins with, and
the hash is of that and all that it imports, also in functions. It leaves out comments and docstrings. So a change of
`show.py` leaves all proofs there, and one of `semantics.py` none.

Proofs are kept in small parts: of a callee by its address, of a path by the block that it ends with. So functions
with the same code share them, and so do callees, `resolve --all` and what goes on from its file. `read` keeps the lift
that it starts from, after the first run of LLVM, and what the passes make of it, so a change of a pass costs neither, and
one of the text no pass.

For a change, this means:

- A new import counts by itself. One from `remembered.py`, or from what that imports, makes all proofs depend on one
  more module: a function that two of them need may be better off in the smaller one. The same goes for `reader.py`, which
  has to know no pass, and `passes.py`, which has to know nothing of the text.
- Nothing old can come out, so there is no version to raise by hand. What only depends on what was asked
  outlasts changes of the code: the searches of `points`, by the C that searches, and what the solver answered to
  `read`, by how the question was made. So keep the cache when you try a change: with an empty one, a few functions
  take minutes. When you measure time, use `--no-cache` or a `DEOBF_CACHE` of your own.

What was given up is kept with the time that it had, and is tried again if there is more. The last line of a command
says how often the solver gave up, and `unsolved` in a jumps file, of which blocks and callees more could be known.
What a signal or `--stop-after` cut off is not kept.
