# Tools

| Path                | What it is for                                                         |
| ------------------- | ---------------------------------------------------------------------- |
| `compare_runs.py`   | what two KEVLAR runs did differently                                   |
| `lint_comments.py`  | checks comments in the sources against the code style in `README.md`   |
| `deobf/`            | obfuscated drivers: where computed jumps go, lifting to LLVM IR, and   |
|                     | checks of both                                                         |

The scripts here only need Python. `deobf/` has its own `mise.toml` for the packages its tools
need, so the project does not need them; see `deobf/README.md`.
