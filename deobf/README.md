# deobf

deobf reads functions of 64-bit Windows drivers and programs that a protector obfuscated: it finds where their
computed jumps go, takes out what the obfuscation added, and writes the rest as C-like code. The text also says what
the function does with inputs that no run had. [KEVLAR](../kevlar/README.md) shows what a driver does in one run, and
deobf can use [such runs](#runs-of-kevlar).

It knows one way to obfuscate: each branch computes its target with arithmetic that hides it, conditions compare
hashes in place of values, and functions are cut into pieces that call each other. Code that is not obfuscated can be
read, too.

## Setup

deobf runs on Linux. It needs a C compiler, `make`, [mise](https://mise.jdx.dev), which installs Python, CMake and the
packages, and LLVM: its tools, and for some commands its headers and a C++ compiler. It was tried with LLVM 23, and
warns of other versions.

```sh
cd deobf
mise trust && mise install
mise run setup
bin/deobf --help
```

`bin/deobf`, or a link to it, works from any directory. `mise run setup` installs the Python packages into `.venv`,
and builds what deobf has in C and C++. After an update of deobf or of LLVM, `mise run build` does the latter again; a
command says so if it has to. No command compiles anything of deobf itself, but these run tools of LLVM, which have to
be in `PATH`:

| Command | Tools of LLVM | A pass |
| --- | --- | --- |
| `points`, `resolve --presume` | `clang` | |
| `feedback` | `opt`, but for `--rounds 0`; with `--read` also `clang` | |
| `read` | `opt`; for some functions also `clang` | |
| `lift --opt` | `opt` | yes |
| `lift --trusted` | `opt` | |
| `origins` | `opt` | yes |
| `go`, `check-read`, `check-lift` | `opt`, `clang`, `ld.lld`, `llvm-nm` | |
| `check-frame`, `frame-claims` | `opt`, `clang`, `ld.lld`, `llvm-nm` | yes |

`points`, `read` and `resolve --presume` try billions of numbers on the hashes of a function, and compile these to a
program for that. The checks compile what they compare, and run it in an emulator. Both happen in a temporary
directory.

The passes only fit the `opt` that they were built for. `mise run build` makes them if there are a C++ compiler and
the headers of the same LLVM, 22 or newer. It says so if not, and builds the rest.

## From a program to a text

The input is any x64 PE file: a driver, a program or a DLL. A function is given by its RVA in hex, as KEVLAR writes it
(`driver.sys+0x1400`), or by the name of an export.

```sh
deobf survey driver.sys
deobf go --jobs 4 driver.sys 0x1400
deobf status
```

`survey` lists the functions, and says which of them a protector changed. That is a rule of thumb, and takes seconds.
With `--run DIR`, it knows from a run of KEVLAR what Windows calls, such as dispatch routines, and lists that first.

`go` writes the function as C-like code, and compares runs of that with runs of the code. It takes the
[steps below](#the-steps) by turns until they find nothing more, and prints a line on each. At the end it says whether
the function is complete or what is missing, what it took for granted, and what can be done for more. `status` prints
that later: a table of all functions, and below it what is missing in those that are not complete.

- **It ends** after 10 minutes for each function, or what `--budget` says, if the steps are not through by then. That
  time is by the clock on the wall, so it gets less far on a busy machine. After that, or after Ctrl-C, it still
  writes a text of what it has, for which it takes up to half a minute. If that is too short, as it can be for a
  function of hundreds of blocks, it says so: a longer budget helps.
- **It goes on** from what is there with the same command, or one with another budget. It starts anew if the program
  is another one.
- **`--jobs`** works on that many functions at a time, or on parts of one.
- **`--run DIR`** takes what KEVLAR recorded: see [below](#runs-of-kevlar).

It writes into `deobf-out/PROGRAM`, or the directory of `--out`:

| File | What it has |
| --- | --- |
| `0x1400.c` | the function. The first lines say what is missing, and what was taken for granted: read them first |
| `0x1400.json` | its jumps, for the other commands |
| `pieces/` | the same of pieces of the protector that the functions call |
| `summary.json` | what `status` prints, for scripts. [`folder.py`](deobf/steps/folder.py) describes it |
| `record.conf` | the options for KEVLAR to record what shows where open jumps go |

### The steps

For a closer look, or for other options than those of `go`, its steps are commands, too:

```sh
deobf resolve -o jumps.json driver.sys 0x1400
deobf points --jobs 8 -o points.json driver.sys jumps.json
deobf likely --jobs 8 -o likely.json driver.sys points.json
deobf read -o 1400.c driver.sys likely.json 0x1400
```

Each step but the last writes a file of jumps, which the next one goes on from:

| Step | What it does |
| --- | --- |
| `resolve` | follows the code from the entry, and asks a solver for all places that each computed jump can go to |
| `feedback` | goes on where jumps are left open: it looks at the whole function (`--read` finds the most, for reading only), at runs (`--ran`), runs it by itself from made-up values (`--vary`), or tries values (`--try`) |
| `points` | searches for the numbers that conditions with hashes look for. A branch for which it finds none is taken to go one way |
| `likely` | tries numbers that code does compare with, such as error codes, on these branches, and takes back what fails |
| `read` | writes the function. `--ir` writes LLVM IR instead |

- If `resolve` leaves jumps open, it ends with 3. Then let `feedback --read` and `points` take turns until neither
  finds anything new. If the function already has hundreds of blocks, begin with `points`: most open jumps are behind
  branches that are never taken, and `feedback` takes long with all of these.
- `likely` comes last, as `points` presumes again what it took back. Without it, a text can lack what the function
  does for one error code, and look right. It ends with 4 if there was nothing to try, and without `-o`, when it only
  looks, with 1 if one fails. `points --bits 32` finds such codes itself where a condition is of one value, but
  searches 256 times as long.
- Some functions take hours. Ctrl-C ends `resolve`, `points` and `feedback` with what they have, as `--stop-after S`
  does, and `resolve --from FILE` goes on from there. Often one callee takes most of the time: `--callee-patience S`
  gives up on it after S seconds.
- What the text shows as calls of `sub_X` can be pieces of the protector: `read --pieces DIR` writes what they do in
  place of the calls. The other way round, `read --largest N` leaves pieces with more than N blocks as calls.
- `lift` writes LLVM IR that computes what the function computes, for other tools.

### Packed programs

Unpack them first, and use the image for all steps: a file of jumps is refused with any other file than the one that
it was made from. `kevlar --dump-image` writes a driver as it is in memory at the end of a run.
`uv run unpack.py -o service.unpacked.exe service.exe` runs the stub of a packed program in an emulator; the first
lines of `unpack.py` describe it. Both write the names of the imports to `FILE.pointers.tsv` next to the image, where
deobf finds them.

### Names and types

`read` takes the names of imports from the program. The types of functions that it knows are in `deobf/program`, those of
the kernel in `kernel.h`, those of Win32 in `win32.h`, and the fields of what these get in `include`. A function of your
own that has the name of one of them is taken to be it. More comes from files:

- `--names FILE` has lines `0xRVA<TAB>NAME[<TAB>TYPE]`, for functions, globals and pointers to kernel functions. The
  type of a function is its parameters. `feedback` and `check-read` take it, too. A name that another one has, or that
  the text uses itself, gets the address behind it.

  The type of a function that finds an import, as protectors hide them behind, says what it gives: `-> kernel32!Sleep`, or
  `-> ?` if that depends on its arguments. `resolve`, `go` and the others then do not look into it, which can take most of
  their time, and `read` writes a call of what it gives as `Sleep(…)`. Give `resolve` the file, too: what it finds goes by it.
  Where the address is kept in a global, `read` leaves out what looks it up, encodes and decodes it, and writes
  `import_3000(…)`. A line for that global, `0x3000<TAB>kernel32!Sleep`, makes it `Sleep(…)`.
- `--structs FILE` has C structures with the offsets of their fields, like `../kevlar/src/nt/ntoskrnl_struct.h`.
  `--as FIELD=STRUCT` says which one a field without a type points to.
- `--guesses FILE` has names that you, or a model, made up from the text. They change nothing else, and are listed
  above it. [`guesses.py`](deobf/reading/guesses.py) describes the lines.

## Runs of KEVLAR

A run in KEVLAR knows where jumps went and what calls returned, and can write that down, for a driver or a program:

```sh
kevlar --timeout 600 --record "0x1400 0xffffff0 jumps" --scenario events.txt --out run driver.sys
deobf go --run run driver.sys 0x1400
```

`kevlar --record` starts when a thread gets to `0x1400`, and as nothing is at `0xffffff0`, goes on until the thread
ends. If `go` leaves jumps open, it writes such options into `record.conf`, for `kevlar --config`.

`go` first follows the code to where the run went, before it asks the solver for where else, and compares all other
jumps with it. For a function that `resolve` does not get into, that is the fastest way. What no run went to stays
unknown. A call through a pointer that always went to one function outside gets its name. If the run was recorded
without `jumps`, calls also return in the check of the text what they returned there, which gets large functions much
further than made-up values. `check-read --places driver.sys` prints the options for that.

The steps for the same are `feedback --ran run`, `check-jumps compare` and `check-read --recorded run`.

## What can be relied on

A file of jumps says for each jump on what its targets rest (`"basis"`), from the strongest:

| Basis | What shows that there are no other targets |
| --- | --- |
| `proven` | a solver: no other value is possible |
| `lifted` | LLVM: there is no other in the lift of the whole function, as far as its code was known |
| `presumed` | a search of `points`, which found no value that leads elsewhere, or what follows from such branches |
| `read` | `read` makes no other of the function, with all that it takes for granted |
| `tried` | all values tried of what the address is computed from lead there |
| `ran` | nothing: a run went there |
| `varied` | nothing: a run of the function by itself went there, from made-up values that the program may never have |

- **`lift`** computes what the function computes, or stops. It goes by the first three, and checks what is presumed,
  and all others, where the code relies on them. A check that fails calls `@presumption_failed`, `@assumption_failed`
  or `@jump_unresolved`. `--trusted` leaves the checks out, and lists them. `--own-frame` and `--lend-frame` assume
  more, as `--help` says. Even a proof [assumes a few things](DESIGN.md#what-a-proof-assumes).
- **`read`** goes by all, and takes more that is likely for granted, to be short. The first lines of its output say
  what that was in this function, and whether code can be missing. In the code, `// deobf: assume[KIND]` is in front of
  the lines, or behind the call, that rest on an assumption; `--assumed FILE` lists each case. All comments that start
  with `deobf:` are generated. The output is no proof, and not meant to be compiled. Read the first lines, then run
  `check-read`.

### Checks

| Command | What it compares |
| --- | --- |
| `check-read` | what `read` wrote with the function, both run from the same made-up values: calls, their arguments, results, memory. It compares the C that `read` prints, and the IR that this is made from. `--only text` or `--only ir` leaves out the other, to look for a mistake |
| `check-jumps compare` | the jumps with a run of KEVLAR, or of `trace`, which runs functions by themselves |
| `check-lift` | each block of a lift with the instructions |
| `check-frame` | a lift with `--own-frame` with one without; `check-frame --trusted` one that goes by the calling convention with one that does not |

A check says nothing of code that it did not get to, so look at how many blocks ran, which `check-read` prints. To
judge what `points` presumed, `origins` lists where the conditions of these branches come from.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | done: nothing is left open, and nothing differs |
| 1 | a check found a difference |
| 2 | bad input, or something that is needed is missing |
| 3 | incomplete: jumps are left open, a limit was reached, or a part failed. The output can be used |
| 4 | nothing could be checked |
| 70 | a mistake in deobf itself |
| 130, 143 | ended by Ctrl-C or SIGTERM: what was found is written, if it is of use without the rest |

A second Ctrl-C ends a command at once, and leaves the output file as it was. All limits but the budget of `go` are of
processor time, so that results depend little on what else the machine does; for one by the clock, use
`timeout 600 deobf ...`. A question that takes about as long as its limit can be answered in one run and not in the
next: then the heading of a text lists one thing more, or less, that was only tried.

## Cache

What took long is kept in `~/.cache/deobf` (`$DEOBF_CACHE`), up to 2 GB, and used again by all commands: a second run
of the same command takes seconds, but `check-read` as a command of its own runs the function each time. The last line
of a command says what came from there. An entry is only used for the same program, options and code of deobf, so there
is no need to clear it. `deobf cache` lists what is there, `deobf cache clear` removes it, and
`deobf --no-cache COMMAND` does without.
What the solver gave up is kept, too, and on a busy machine that is more than otherwise: `read` asks again after
`deobf cache clear questions` and `deobf cache clear read`.

## Known limits

- Only x64. Code that changes itself is not followed: unpack it first.
- What only an exception handler runs (`__except`) is not found, nor shown.
- `resolve` can find targets that never occur, so a text can have code that never runs.
- A jump stays open if its target depends on values from further back than six blocks, and neither `feedback` nor a
  run shows it.
- Where the code does not say how far the index of an array on the stack goes, the heading of `read` names the
  variables that it may come to, or says that it may come to what is below. A store can be missing in the text then.
- `lift` and `read` leave out blocks with instructions that Triton does not know, or that need a call and have an
  operand in memory, such as `vmread [rax], rcx`. They say where.
- `points` takes no number beyond its range for one that code compares with. `likely` covers the usual exceptions
  only.
- `check-read` does not run callees: in some runs they write made-up values to the locals that they or calls before
  them get, and never to other memory. Nor does it check the tests of hashes that `read` takes to fail: with made-up
  values they do. It says which functions it cannot compile or run.

How it works, and why, is in [DESIGN.md](DESIGN.md); how to test a change, in
[CONTRIBUTING.md](../CONTRIBUTING.md#deobf).
