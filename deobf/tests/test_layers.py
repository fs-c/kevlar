"""The packages of deobf are layers, so that what a module rests on is in few places, and there is no circle between them."""

import collections

from deobf.base import cli, store

LAYERS = ("base", "program", "machine", "resolving", "lifting", "running", "reading", "checking", "steps")
CODE = cli.ROOT / "deobf"
MODULES = {".".join(path.relative_to(cli.ROOT).with_suffix("").parts): path for path in sorted(CODE.rglob("*.py")) if path.name != "__init__.py" and path != CODE / "__main__.py"}


def test_each_module_is_in_a_layer():
    assert {path.parent for path in MODULES.values()} == {CODE / layer for layer in LAYERS}
    names = collections.Counter([*LAYERS, *(path.stem for path in MODULES.values())])
    assert names.total() == len(names), names.most_common(3)


def test_no_module_imports_from_a_layer_above_its_own():
    """Neither in a function, where it does not fail, but hides that two modules need each other."""
    number = {layer: n for n, layer in enumerate(LAYERS)}
    of = lambda module: number.get(module.split(".")[1], len(LAYERS))  # deobf.__main__ is above all
    found = {module: store.needs(module, store.code(module)[1]) - {"deobf"} for module in MODULES}
    assert found["deobf.reading.passes"] > {"deobf.base", "deobf.lifting.lift", "deobf.reading.sets"}
    assert not [f"{module} imports {other}" for module, others in found.items() for other in sorted(others) if of(other) > of(module)]
