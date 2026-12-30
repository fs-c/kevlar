"""What is kept from one run to the next (store.py), and that the versions of its stages depend on all that they should."""

import ast
import importlib.metadata
import multiprocessing
import subprocess
import sys
from pathlib import Path

import pytest
from support import function

from deobf import __main__ as entry
from deobf.base import cli, store

PACKAGE = store.ROOT / "deobf"
ALL = {path: path.relative_to(store.ROOT).with_suffix("").as_posix().removesuffix("/__init__").replace("/", ".") for path in sorted(PACKAGE.rglob("*.py"))}
# What a program loads that has this module, and then all that is imported anywhere in the modules of deobf that it has.
LOADS = """
import ast, importlib, sys
importlib.import_module(sys.argv[1])
done = set()
while todo := [name for name in sys.modules if name.split(".")[0] == "deobf" and name not in done]:
    for module in map(sys.modules.get, todo):
        done.add(module.__name__)
        with open(module.__file__, encoding="utf-8") as file:
            imports = [node for node in ast.walk(ast.parse(file.read())) if isinstance(node, ast.ImportFrom)]
        exec(compile(ast.Module(imports, []), module.__file__, "exec"), vars(module))
print(*done)
"""


@pytest.mark.parametrize("name", sorted({stage.module for stage in store.STAGES.values() if stage.module} | {*entry.COMMANDS.values()}))
def test_the_version_of_a_stage_is_of_all_that_python_loads_for_it(name):
    """Also for what no stage begins with, as each command."""
    done = subprocess.run([sys.executable, "-c", LOADS, f"deobf.{name}"], cwd=store.ROOT, capture_output=True, text=True, check=True).stdout.split()
    assert sorted(done) == sorted(store.modules(name)) and set(done) <= {*ALL.values()}


def test_the_version_of_a_stage_is_of_all_packages():
    """And nothing is imported in a way that store.code() does not see."""
    others, names = set(), set()
    for node in (node for path in ALL if path.name != "__main__.py" for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))):
        if isinstance(node, ast.Import):
            others |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and not node.level:
            others.add(node.module.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            assert "*" not in {alias.name for alias in node.names}
        elif isinstance(node, ast.Name | ast.Attribute):
            names.add(node.id if isinstance(node, ast.Name) else node.attr)
    known = importlib.metadata.packages_distributions()
    assert {name for module in others - set(sys.stdlib_module_names) for name in known[module]} == set(store.PACKAGES)
    assert not names & {"import_module", "__import__"} and "deobf" not in others


CODE = {
    "deobf/__init__.py": "", "deobf/one.py": "from .low.two import f\n", "deobf/four.py": "X = 1\n",
    "deobf/low/__init__.py": "NAME = 1\n", "deobf/low/two.py": "from . import NAME\ndef f():\n    from . import three\n    return 1\n", "deobf/low/three.py": "from .. import high, one\nX = 1\n",
    "deobf/high/__init__.py": "from .five import X\n", "deobf/high/five.py": "X = 1\n", "deobf/high/six.py": "X = 1\n",
    "deobf/low/data.h": "1", "native/code.c": "1"}


@pytest.fixture
def written(tmp_path, monkeypatch):
    """Gives the version of a stage for CODE with some files changed: of those, the names without a directory."""
    monkeypatch.setattr(store, "ROOT", tmp_path)
    monkeypatch.setitem(store.STAGES, "callees", store.Stage("one"))

    def version(**changed):
        for name, text in CODE.items():
            (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / name).write_text(changed.get(Path(name).parent.name if name.endswith("__init__.py") else Path(name).stem, text), encoding="utf-8")
        store.version.cache_clear()
        return store.version("callees")

    yield version
    store.version.cache_clear()


def test_what_changes_the_version_of_a_stage(written, monkeypatch):
    same = written()
    assert store.modules("one").keys() == {"deobf", "deobf.one", "deobf.low", "deobf.low.two", "deobf.low.three", "deobf.high", "deobf.high.five"}
    commented = '"""Says."""\n\n# this\nfrom . import NAME\ndef f():\n    """What it does."""\n    from . import three\n    return 1  # one\n'
    assert written(two=commented) == same == written(four="X = 2\n") == written(six="X = 2\n")
    others = [written(one="from .low.two import f\nY = 1\n"), written(two="def f():\n    return 1\n"), written(three="X = 2\n"), written(low="NAME = 2\n"), written(high="X = 1\n"),
              written(five="X = 2\n"), written(deobf="X = 1\n"), written(data="2"), written(code="2")]
    assert len({same, *others}) == 10 and written() == same
    monkeypatch.setattr(store, "PACKAGES", store.PACKAGES[1:])
    assert written() != same


def test_a_name_becomes_a_module(written, tmp_path):
    """What is kept of a file does not say whether what it imports is one."""
    same = written()
    (tmp_path / "deobf/low/NAME.py").write_text("X = 1\n", encoding="utf-8")
    store.version.cache_clear()
    assert "deobf.low.NAME" in store.modules("one") and store.version("callees") != same


def test_a_key_tells_what_it_was_given_apart():
    assert len({store.key(*given) for given in [("callees", 1, 2), ("callees", 12), ("callees", "1", 2), ("callees", b"1", 2), ("paths", 1, 2), ("callees", 2, 1)]}) == 6
    assert store.key("callees", 1, 2) == store.key("callees", 1, 2)


def test_what_was_given_up_is_used_for_no_more_time_than_that():
    store.save("callees", "a", "after 10", budget=10)
    assert [store.load("callees", "a", budget) for budget in (5, 10, 11, None)] == ["after 10", "after 10", None, None]
    store.save("callees", "a", "after 5", budget=5)
    assert store.load("callees", "a", 5) == "after 10"
    store.save("callees", "a", "after 20", budget=20)
    assert store.load("callees", "a", 15) == "after 20"
    store.save("callees", "a", "all")
    store.save("callees", "a", "after 30", budget=30)
    assert [store.load("callees", "a", budget) for budget in (5, 100, None)] == ["all"] * 3


def test_a_result_is_made_once(monkeypatch):
    monkeypatch.setattr(store, "WORTH", 0)
    made = []
    ask = lambda *given, **how: store.result("large", given, lambda: made.append(given) or len(made), **how)
    assert [ask(1), ask(1), ask(2), ask(1)] == [1, 1, 2, 1]
    assert ask(1, fits=lambda found: found > 1) == 3 == ask(1)
    assert [ask(3, sure=lambda: False), ask(3)] == [4, 5]
    monkeypatch.setattr(store, "WORTH", 1000)
    assert [ask(4), ask(4)] == [6, 7]  # which was quick


def test_small_entries_are_kept_for_less_work(monkeypatch):
    """Most functions are read in less than a second, so each change of a step lifted them again."""
    clock, made = [0], []
    monkeypatch.setattr(store, "WORTH_SMALL", 0.02)
    monkeypatch.setattr(store, "worked", lambda: clock[0])

    def make():
        clock[0] += 0.1
        made.append(1)
        return len(made)

    assert [store.result(stage, ("a",), make) for stage in ("lifted", "lifted", "read", "read", "large", "large")] == [1, 1, 2, 2, 3, 4]


def adds(number):
    for k in range(40):
        store.save("callees", f"{number} {k}", [number, k])
        store.save("callees", "one", number)
        store.note("callees", made=1)


def test_several_processes_add_to_it(capfd):
    """Also at once where there is none yet, and with what the one that started them had open."""
    fork = multiprocessing.get_context("fork")
    for before in (0, 6):
        store.begin()
        workers = [fork.Process(target=adds, args=(before + number,)) for number in range(6)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()
        assert all(worker.exitcode == 0 for worker in workers)
        assert all(store.load("callees", f"{before + number} {k}") == [before + number, k] for number in range(6) for k in range(40))
        assert store.summary() == "callees: 240 proved in 0 s"
    assert store.database().execute("PRAGMA integrity_check").fetchone() == ("ok",) and not capfd.readouterr().err


def test_work_goes_on_without_a_cache(tmp_path, monkeypatch, capsys):
    monkeypatch.setitem(store.USED, "failed", False)
    monkeypatch.setenv("DEOBF_CACHE", str(tmp_path / "broken"))
    (tmp_path / "broken").mkdir()
    (tmp_path / "broken" / store.FILE).write_bytes(b"not a database" * 100)
    for _ in range(2):
        store.save("callees", "a", 1)
        assert store.load("callees", "a") is None and store.result("callees", ("a",), lambda: 2) == 2
    assert capsys.readouterr().err.count("is damaged, so nothing is kept") == 1
    monkeypatch.setitem(store.USED, "failed", False)
    monkeypatch.setenv("DEOBF_CACHE", str(tmp_path / "broken" / store.FILE))  # which is a file
    assert store.load("callees", "a") is None and "cannot be used" in capsys.readouterr().err


def test_a_damaged_cache_is_cleared(tmp_path, monkeypatch, capsys):
    """It ended the command that clears it with a traceback, and all that said something of it with advice that did not help."""
    path = tmp_path / "cache" / store.FILE
    for damage in lambda data: data[:4096] + b"\xff" * (len(data) - 4096), lambda data: b"not a database" * 100:
        for number in range(100):
            store.save("callees", str(number), number)
        store.shrink(store.database())
        store.OPEN.pop("connection").close()
        store.OPEN.clear()
        path.write_bytes(damage(path.read_bytes()))
        for arguments, code in ([], cli.BAD_INPUT), (["clear", "callees"], cli.BAD_INPUT), (["clear"], cli.DONE), ([], cli.DONE):
            monkeypatch.setitem(store.USED, "failed", False)
            assert store.main(arguments) == code and ("`cache clear` starts a new one" in capsys.readouterr().err) == (arguments != [] or code != cli.DONE)
        store.save("callees", "a", 1)
        assert store.load("callees", "a") == 1


def test_no_cache(monkeypatch):
    store.save("callees", "a", 1)
    monkeypatch.setitem(store.USED, "on", False)
    assert store.load("callees", "a") is None
    store.save("callees", "a", 2)
    monkeypatch.setitem(store.USED, "on", True)
    assert store.load("callees", "a") == 1


def test_the_oldest_go_first(monkeypatch):
    """By when they were used last."""
    noise = lambda number: [hash((number, k)) for k in range(20000)]
    for number in range(8):
        store.save("large", str(number), noise(number))
        store.database().execute("UPDATE entries SET used = ? WHERE key = ?", (number, str(number)))
    assert store.load("large", "0") == noise(0)  # used now
    before = store.size(store.database())
    monkeypatch.setattr(store, "LIMIT", before)
    store.save("large", "new", noise(9))
    there = [number for number in map(str, range(8)) if store.load("large", number)]
    assert there == ["0", *map(str, range(9 - len(there), 8))] and 4 <= len(there) < 7 and store.load("large", "new")
    assert store.size(store.database()) < before


def test_lifts_go_before_older_proofs(monkeypatch):
    """They are large, and each run of read uses them, so they pushed out what takes minutes to prove."""
    noise = lambda number: [hash((number, k)) for k in range(20000)]
    store.save("callees", "proof", noise(1))
    for number in range(4):
        store.save("lifted", str(number), noise(number))
    monkeypatch.setattr(store, "LIMIT", store.size(store.database()))
    store.save("callees", "new", noise(5))
    there = [number for number in map(str, range(4)) if store.load("lifted", number)]
    assert store.load("callees", "proof") and store.load("callees", "new") and there == list(map(str, range(4 - len(there), 4))) and len(there) < 4


def test_cache_command(capsys):
    store.save("callees", "a", 1, seconds=40)
    store.save("callees", "a", 1, seconds=20)  # which adds to it, as for paths
    store.save("callees", "b", 1, budget=9)
    store.save("read", "a", 1)
    assert store.main([]) == 0
    out = capsys.readouterr().out
    assert str(store.directory()) in out and "callees         2 entries" in out and "took 1.0 minutes, 1 given up" in out
    assert store.main(["clear", "callees"]) == 0
    assert store.load("callees", "a") is None and store.load("read", "a") == 1
    assert store.main(["clear"]) == 0 and store.load("read", "a") is None


def test_what_was_used_is_said(monkeypatch):
    monkeypatch.setattr(store, "WORTH", 0)
    store.begin()
    assert store.summary() == ""
    store.note("callees", kept=212)
    store.note("callees", made=9, seconds=41)
    store.result("read", (1,), lambda: 1)
    assert store.summary() == "callees: 212 kept, 9 proved in 41 s; read: made in 0 s"
    store.begin()
    store.result("read", (1,), lambda: 1)
    assert store.summary() == "read: kept"


def test_commands_say_what_they_used(program):
    p = program(function("f", "sub rsp, 0x28\n call g\n lea rdx, [rip + 1f]\n jmp rdx\n1:\n add rsp, 0x28\n ret") + function("g", "test ecx, ecx\n je 1f\n mov eax, 1\n1: ret"))

    def run(*options):
        done = subprocess.run([sys.executable, "-m", "deobf", "resolve", *options, str(p.path), f"{p.symbols['f']:x}"], cwd=PACKAGE.parent, capture_output=True, text=True, timeout=60)
        assert done.returncode == 0
        return done.stdout, done.stderr

    plain, said = run("--no-cache")
    assert not said and not store.directory().exists()
    first, again = run(), run()
    assert first == (plain, "callees: proved in 0 s\n") and again == (plain, "callees: kept\n")
    assert run("--all", "--jobs", "2")[1].splitlines()[-1] == "callees: kept"  # by each process
