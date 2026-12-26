"""What is kept from one run to the next (store.py), and that the versions of its stages depend on all that they should."""

import ast
import multiprocessing
import subprocess
import sys
from pathlib import Path

import pytest
from support import function

from deobf import cli, store

PACKAGE = Path(store.__file__).parent


def module_of(path):
    return ".".join(path.relative_to(PACKAGE).with_suffix("").parts)


def tree_of(module):
    return ast.parse(PACKAGE.joinpath(*module.split(".")).with_suffix(".py").read_text(encoding="utf-8"))


def imported(module):
    """The modules of deobf that one imports, also in a function."""
    modules, out = {module_of(path) for path in PACKAGE.rglob("*.py")}, set()
    for node in ast.walk(tree_of(module)):
        if isinstance(node, ast.ImportFrom) and (node.level or (node.module or "").split(".")[0] == "deobf"):
            at = module.split(".")[: -node.level] if node.level else []
            at += (node.module or "").split(".")[0 if node.level else 1 :] if node.module else []
            for name in ([*at, alias.name] for alias in node.names):
                out |= {".".join(part) for part in (name, at) if ".".join(part) in modules}
        elif isinstance(node, ast.Import):
            out |= {name for alias in node.names if (name := alias.name.removeprefix("deobf.")) != alias.name and name in modules}
    return out


STAGES = {name: stage for name, stage in store.STAGES.items() if stage.modules}


@pytest.mark.parametrize("name", STAGES)
def test_a_stage_declares_what_it_imports(name):
    """An import that is new belongs to `modules`, or to `apart` if it does not change what the stage gives."""
    stage = STAGES[name]
    needed = set().union(*map(imported, stage.modules))
    assert not needed - {*stage.modules, *stage.apart}, "imported, but not declared"
    assert not set(stage.apart) - needed, "declared as apart, but not imported"
    assert not set(stage.apart) & set(stage.modules) and len(set(stage.modules)) == len(stage.modules)


@pytest.mark.parametrize("name", STAGES)
def test_a_stage_declares_the_files_that_it_reads(name):
    """Those that lie beside the code: their names are in it. And what termination.py loads is built from one."""
    stage = STAGES[name]
    said = {node.value for module in stage.modules for node in ast.walk(tree_of(module)) if isinstance(node, ast.Constant) and isinstance(node.value, str)}
    data = {path for path in PACKAGE.rglob("*") if path.is_file() and path.suffix not in (".py", ".pyc")}
    declared = {(PACKAGE / file).resolve() for file in stage.files}
    assert {path for path in data if path.name in said} <= declared and all(path.is_file() for path in declared)
    assert "termination" not in stage.modules or PACKAGE.parent / "native" / "termination.c" in declared


def test_a_comment_does_not_change_the_version_of_a_stage(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "HERE", tmp_path)
    monkeypatch.setitem(store.STAGES, "callees", store.Stage(("one", "part.two"), files=("data",)))
    (tmp_path / "part").mkdir()

    def version(one="def f():\n    return 1\n", two="X = 1\n", data="1"):
        for name, text in (("one.py", one), ("part/two.py", two), ("data", data)):
            (tmp_path / name).write_text(text)
        store.version.cache_clear()
        return store.version("callees")

    try:
        same = version()
        assert version('"""Says."""\n\n# this\ndef f():\n    """What it does."""\n    return 1  # one\n') == same
        assert len({same, version("def f():\n    return 2\n"), version(two="X = 2\n"), version(data="2")}) == 4
        assert version() == same
    finally:
        store.version.cache_clear()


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
