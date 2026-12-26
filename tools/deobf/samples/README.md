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

## How far deobf gets with the service

As of 2026-12-25, at commit 6597e86 where nothing else is said. Most of deobf was developed on `driver.sys`; the service came second.

- **The same steps work.** It has the protector of the driver. The packer around it is `unpack.py`'s part.
- Of 200 functions in a survey, 177 were resolved completely within 60 seconds each, 7 kept open jumps and 16
  ran out of time. For the 184 that finished, `check-read` found 177 the same and none that differ; 5 cannot be
  compared, 2 ran out of time.
- Of the 114 entries of its own code, 97 were resolved completely at the first try. Its entry point does not finish.
- **Its main loop has a text, with few gaps** (2026-12-26, with `read --largest 0`): 1,089 blocks, 468 pieces of the protector
  as calls, 15 open jumps, none of which ran in an emulated run. The jumps of the text go where runs went; other targets can be missing.
  `check-read` found no difference in 1,800 runs that follow recordings (`--recorded`), 379 of which took too long. They came to 331 of 395 blocks,
  and as many without recordings to 216. What the pieces compute is not checked by that.
  All 105 places in it that calls returned to in an emulated run are found.

What it has that the driver does not:

- **Functions of Windows that are looked up by an encrypted name, by a call.** `feedback --read` takes a jump to the
  result for a call (since 775668b), but not of which function. The function that looks up is analysed again for each caller.
- **Prototypes**: `kernel.h` has those of the kernel, and only 1 of the service's 82 imports.
- **Recordings** of its threads come from KEVLAR's `--program` with `--record`. `feedback --ran` and `check-read --recorded` read them as those of a driver.

`baselines/` has what deobf finds in them, as `tests/baseline.py accept` leaves it. That is not in
git either, as it is derived from the samples.

The tests in `tests/test_*.py` need none of this.
