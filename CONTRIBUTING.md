# Changing KEVLAR and deobf

## Rules

- **Nothing about samples goes into git**: no names of drivers, vendors or products, no RVAs, hashes or measurements
  of them, neither in code and tests nor in commit messages. The samples and what is derived from them stay outside.
  Only `deobf/samples/samples.json` has some: the hashes of the files, and RVAs of the functions that the baseline and
  the benchmark are made of.
- **KEVLAR stays generic.** A driver that needs something gets it because Windows has it, not because that driver
  asks. There is no scenario data, process id or address of a certain driver in `kevlar/src` or in the tests.
- **Nothing fails silently.** Where KEVLAR differs from Windows, it reports a gap (`Gaps::Report`). The goal is that
  drivers and programs run without any. What did not go as the user asked is a problem (`Problems::Report`). Outputs
  that lack something say so.
- **Each fix gets a test** that fails without it.
- **Each fact has one place**: options are in `--help`, file formats in the header that defines them, and the
  documents link there. `kevlar/tests/docs.py` compares what it can.

## Commits

Conventional Commits without a scope: `fix: a run waits until its last program ended`. Lower case, no period at the
end, at most 72 characters; the reasons go into the body. The subject says `deobf` if it is about deobf. One subject
for each commit, and a linear history: rebase, do not merge.

## KEVLAR

### Building and testing

```sh
cmake -S kevlar -B build -G Ninja
cmake --build build
ctest --test-dir build -j 8 --output-on-failure
ctest --test-dir build -R driver.probes
cmake --build build --target lint
```

`cmake -N -LH build` lists the options with `KEVLAR_` in front, such as `KEVLAR_WERROR` (warnings are errors) and
`KEVLAR_BUILD_TESTS`. The build is for the processor that it runs on (`KEVLAR_ARCH`).

| Tests | What they are |
| --- | --- |
| `unit.*` | `kevlar/tests/unit`: parts of KEVLAR, with GoogleTest |
| `driver.*`, `program.*` | small drivers and programs in `kevlar/tests/drivers` and `kevlar/tests/programs`, compiled for Windows and run |
| `run.*` | `kevlar/tests/runs.sh`: runs that end in other ways, exit codes, output directories, the examples of the documents |
| `run.recordings` | that deobf reads what KEVLAR records |
| `run.docs` | that options, paths and lists in the documents are right |
| `lint.*` | formatting and comments |

### Layout

| Directory | Contents |
| --- | --- |
| `kevlar/src/app` | options, output directory, scenarios, summary |
| `kevlar/src/base` | log, `events.jsonl`, JSON, problems |
| `kevlar/src/engine` | the emulator: processor state, hooks, memory, threads, exceptions, coverage, recordings |
| `kevlar/src/env` | what the guest finds: processes, files, registry, modules, structures, devices |
| `kevlar/src/exports` | the table of handlers by name, and exported variables |
| `kevlar/src/kernel` | the handlers for kernel functions, by component (`ke`, `mm`, `io`, ...), and callbacks |
| `kevlar/src/nt` | types and status codes of the Windows kernel |
| `kevlar/src/pe` | PE images |
| `kevlar/src/user` | programs: processes, DLLs, and the Win32 functions that need the system |
| `kevlar/src/win32` | the Win32 functions that handlers use themselves, on POSIX |
| `kevlar/tools` | `kevlar-provenance`, the comparison of runs, the check of comments |
| `kevlar/cmake` | dependencies, lint, and [patches for Unicorn](kevlar/cmake/patches/README.md) |

### Adding a kernel function

Write a handler in the file below `kevlar/src/kernel` that fits, and register it at the end of that file:

```cpp
static NTSTATUS h_KeExample(PULONG Value) {
    auto HostValue = UcPtr(Value); // arguments are guest addresses
    if (!HostValue) return STATUS_INVALID_PARAMETER;
    *HostValue = 42;
    return STATUS_SUCCESS;
}

void Kernel::RegisterKeMisc() {
    AddHandler("KeExample", h_KeExample);
    // ...
}
```

- A name can have one handler; KEVLAR does not start if there are two. The function of a new file is declared in
  `kevlar/src/kernel/handlers.h` and called in `kevlar/src/kernel/handlers.cpp`.
- A parameter that the handler ignores has to be reported as a gap, or its name goes into a comment, `ULONG /*Tag*/`,
  where ignoring it makes no difference. It does not compile otherwise.
- Handlers run on the thread that made the call. `UnicornEmu::CallGuest()` calls back into the driver, and
  `UnicornEmu::RaiseFromHandler()` raises an exception in it.
- A handler that waits does so with `GuestClock::WaitUntil()`. Otherwise the guest's time stands still for all, until
  a problem of the run names the handler.
- `wchar_t` has two bytes, as on Windows. The wide character functions of the C library do not work with that:
  `kevlar/src/win32` has others.
- To test it, call it in a driver in `kevlar/tests/drivers`, and add its name to `ntoskrnl.def` there.

### Code style

- `clang-format` (18 or later) formats the code. Tables whose layout has a meaning are between `// clang-format off:
  <reason>` and `// clang-format on`.
- `clang-tidy` checks names and more: PascalCase as in the Windows kernel, private members end in `_`, constants begin
  with `k`, a handler is `h_` and the function's name. `// NOLINT(check): reason` makes an exception.
- Comments say what the code cannot: why it is so, what Windows does, which case it is. They are sentences. Each
  header begins with one that says what is in it. There is no TODO and no code in comments.
  `kevlar/tools/lint_comments.py` checks this.
- `nt_define.h` and `ntoskrnl_struct.h` in `kevlar/src/nt` are copies of Windows headers, and stay as they are.

## deobf

[`deobf/DESIGN.md`](deobf/DESIGN.md) says what the parts are, and what they rest on. The commands are for `deobf/`,
once it is [set up](deobf/README.md#setup); without `mise`, take `.venv/bin/python` for `python`.

| Command | What it does |
| --- | --- |
| `mise run build` | builds what deobf has in C and C++ (`native/`); the next four begin with that |
| `mise run test` | the tests, without samples |
| `mise run test:thorough` | also those that take long and find next to nothing more |
| `mise run texts` | says which texts of `read` are not as the last time, for the small functions of the samples, and runs them |
| `mise run baseline` | compares what deobf finds in the samples with the accepted baseline |
| `python tests/obfuscate.py --seeds 20-29` | obfuscates the functions of `tests/programs.c` as the protector does, and checks what deobf makes of them: about a minute for two seeds. For a mistake, it names the fewest transforms that show it |
| `python tests/shrink.py PROGRAM JUMPS RVA -o DIR` | cuts a function down to the few instructions that show a mistake of `read` |
| `python tests/speed.py record -o FILE` | measures how much work deobf has with some functions of the samples |

Try a change on something small first, and on everything once, at the end:

1. **A program of a few instructions** that shows the mistake. To resolve, read and check it takes about a second.
   Write it with `support.Program`, as the tests do, or have `tests/shrink.py` make it from a function of the samples.
   It becomes the test of the change.
2. **The test files of what you change**, and the few functions of the samples that it is about. For a change of
   `read`, `mise run texts` has a quarter of the work of the baseline. It keeps each text that changes next to the one
   before, in `texts/` beside the samples. Run it before the change, too, so that it has something to compare with.
3. **All of it, once the change is done**: `mise run test:thorough` and `mise run baseline`. They find what the small
   programs miss, so do not leave them out. But they take minutes on all processors, and most changes show in two
   functions of the samples or fewer: they are no way to find out whether an idea works.

Keep the cache for all of these, also for copies of the code: with an empty one, a few functions take minutes.

- `tests/test_mechanisms.py` has a small function for each thing that deobf has to get right, `tests/test_read.py` the
  same for `read`, and `tests/test_instructions.py` the forms of instructions. A test for a known mistake is marked
  `wrong`, and fails once the mistake is gone.
- `DEOBF_CODE=DIR python -m pytest tests/test_read.py` runs tests against another copy of the code, such as a worktree
  of the commit before. A test for a mistake has to fail there. With much older code, a file of tests can fail as a
  whole, if it names something that was not there yet.
- Nobody knows the truth about the samples, so the baseline compares two versions. What is lost counts as a failure
  until somebody says why it is right: `python tests/baseline.py accept --reason "..." samples/quick.json`. The
  samples are private; [`deobf/samples/README.md`](deobf/samples/README.md) says which files they are.
- What takes long is kept between runs, and is found by a hash of the code that makes it: see
  [Cache](deobf/DESIGN.md#cache) before you add an import.
