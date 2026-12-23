# Tools

| Path                | What it is for                                                         |
| ------------------- | ---------------------------------------------------------------------- |
| `compare_runs.py`   | what two KEVLAR runs did differently                                   |
| `lint_comments.py`  | checks comments in the sources against the code style in `README.md`   |
| `deobf/`            | obfuscated drivers: where computed jumps go and what decides them,     |
|                     | lifting to LLVM IR, and checks of both (`python -m deobf`)             |
| `unpack.py`         | unpacks a packed x64 Windows program by emulating its packer's stub    |

The scripts here only need Python, but for `unpack.py`, whose packages `uv run` installs.
`deobf/` has its own `mise.toml` for the packages its tools
need, so the project does not need them; see `deobf/README.md`.
