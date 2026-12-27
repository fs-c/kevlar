# For coding agents

KEVLAR (C++, `kevlar/`) emulates Windows drivers and programs; deobf (Python, `deobf/`) reads obfuscated functions.
[README](README.md) says what they are for, [CONTRIBUTING](CONTRIBUTING.md) how the code is laid out and which rules
hold for code, commits and tests: read that before you change anything.

## Commands

| Command, in the top directory | Takes |
| --- | --- |
| `cmake -S kevlar -B build -G Ninja && cmake --build build` | minutes at first, then seconds |
| `ctest --test-dir build -j 8 --output-on-failure` | seconds |
| `cmake --build build --target lint` | a minute |
| `cd deobf && mise run test` | a minute |
| `cd deobf && mise run test:thorough`, `mise run baseline` | minutes |

Without `mise`, from `deobf/`: `cmake -S native -B .build && cmake --build .build`, once and after each change of `deobf/native`,
then `.venv/bin/python -m pytest -q -n 8 --dist worksteal tests`. For one test, add
`-k NAME`; for one of KEVLAR's, `-R NAME` to `ctest`.

- A run of KEVLAR on a real driver can go on for ever: always give `--timeout`. The commands of deobf can take many
  minutes for a large function. Run them in the background, and with their limits.
- Try a change of deobf on a program of a few instructions first, and on all samples and tests once, when it is done:
  [how](CONTRIBUTING.md#deobf). `deobf/tests/shrink.py` makes such a program from a function that shows a mistake.
- Leave out `--out`, or give a new directory each time: a run replaces what an earlier one wrote there.
  `kevlar-out/latest` is the newest without it.
- Look at `summary.json` (`run`, `problems`, `gaps`) instead of the whole log: [outputs](kevlar/docs/output.md). The
  goal for a driver or program is [no gaps](kevlar/README.md#no-gaps-left).

## Exit codes that are no crash

- `kevlar`: 2 if a `DriverEntry` failed, 4 for problems and gaps with `--strict`: [all](kevlar/README.md#running).
- deobf: 1 if a check found a difference, 3 if jumps are left open or a limit was reached. `--help` of each command
  has all.

## Samples

- The real drivers and programs in `deobf/samples` are private, and not in git. Never copy or upload them, and never
  name them, their vendor or their RVAs in anything that goes into git.
- Never run a sample itself, also not with Wine: only in KEVLAR or with deobf, which emulate.
- What you make from them belongs into a directory that git ignores, such as `build*/`.
- Tests and examples use the small drivers in `kevlar/tests`, which are in `build/tests` once built.
