# Samples

Real programs that deobf is tried on. They are private and not in git: get them from somebody who has them, and put
them here. Never run one of them outside an emulator.

| File | What it is |
| --- | --- |
| `driver.sys` | a kernel driver, protected |
| `service-e.exe` | its user-mode service: the same protector, and a packer around it |
| `service-e.unpacked.exe` | made from `service-e.exe` with `unpack.py`, with the names of the imports that the program resolves when it starts in `service-e.unpacked.exe.pointers.tsv` |

`samples.json` is in git. It has the SHA-256 of each file, the functions that `tests/baseline.py` looks at, the
commands that `tests/speed.py` measures, and under `made` the command that unpacks the service. DIR in it is
`lib/um/x64` of a Windows SDK. The hash of what comes out depends on the version of the SDK, here 10.0.26100, as the
addresses in the import table are made up from its list of exports.

Three more directories are made here, and are not in git, as they come from the samples: `baselines/`, what deobf finds
in them, as `tests/baseline.py accept` leaves it, `texts/`, what `read` makes of them, as `mise run texts` leaves it,
and `speed/`, the files that the commands of `tests/speed.py` start from.

The tests in `tests/test_*.py` need none of this.
