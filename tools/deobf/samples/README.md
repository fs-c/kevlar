# Samples

Real programs that the tools are tried on. They are not in git, only their hashes are: get them
from somebody who has them, and put them here. `samples.json` lists them, with their SHA-256 and
the functions that `tests/baseline.py` looks at.

| File                     | What it is                                                              |
| ------------------------ | ----------------------------------------------------------------------- |
| `driver.sys`             | a kernel driver, protected                                              |
| `service-e.exe`          | its user-mode service: the same protector, and a packer around it       |
| `service-e.unpacked.exe` | made from `service-e.exe` with `../../unpack.py`, see below               |

`service-e.unpacked.exe` has the imports that the program resolves when it starts, with their names
in `service-e.unpacked.exe.pointers.tsv`. DIR is `lib/um/x64` of a Windows SDK (about two minutes):

```sh
uv run ../../unpack.py --until 0x6224 --exports DIR -o service-e.unpacked.exe service-e.exe
```

Its hash depends on the version of the SDK (10.0.26100 here): the addresses in the import table are
made up from the list of exports.

`baselines/` has what deobf finds in them, as `tests/baseline.py accept` leaves it. That is not in
git either, as it is derived from the samples.

The tests in `tests/test_*.py` need none of this.
