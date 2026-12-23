# Samples

Real programs that the tools are tried on. They are not in git, only their hashes are: get them
from somebody who has them, and put them here. `samples.json` lists them, with their SHA-256 and
the functions that `tests/baseline.py` looks at.

| File                     | What it is                                                              |
| ------------------------ | ----------------------------------------------------------------------- |
| `driver.sys`             | a kernel driver, protected                                              |
| `service-e.exe`          | its user-mode service: the same protector, and a packer around it       |
| `service-e.unpacked.exe` | made from `service-e.exe` with `../../unpack.py` (about two minutes)     |

`baselines/` has what deobf finds in them, as `tests/baseline.py accept` leaves it. That is not in
git either, as it is derived from the samples.

The tests in `tests/test_*.py` need none of this.
