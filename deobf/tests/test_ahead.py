"""What processes find ahead for the one that settles the jumps of a function: the same comes out for any number of them."""

import json

import pytest

from support import function
from deobf.resolving import analysis, points, remembered, resolve
from deobf.resolving.resolver import Resolver

LOOP = "mov ecx, {0}\n{1}: lea eax, [rax + rax * 2]\n dec ecx\n jne {1}b\n"
STEP = "lea r10, [rip + {0}f]\n lea r11, [rip + {1}f]\n test {2}, {2}\n cmove r10, r11\n jmp r10\n"
BRANCHES = "".join(f"{n}: {LOOP.format(n, n + 50)} test edx, {1 << n % 30}\n {STEP.format(n + 1, n + 2, 'r8')}" for n in range(1, 13))
MANY = f"xor eax, eax\n {BRANCHES}13: inc eax\n14: ret"


@pytest.fixture
def asked(monkeypatch):
    """What this process asked the solver for by itself, and not those that work for it."""
    found = []
    for name in "run_afresh", "run_once":
        real = getattr(Resolver, name)
        monkeypatch.setattr(Resolver, name, lambda self, *a, real=real, name=name, **k: (found.append((name, a[0])), real(self, *a, **k))[1])
    return found


def test_the_same_is_found_for_any_number_of_processes(program, monkeypatch, asked):
    p, out, numbers = program(function("f", MANY)), [], []
    monkeypatch.setattr(remembered.store, "WORTH", 1e9)  # nothing is taken from the time before
    for jobs in 1, 3:
        asked.clear()
        file = resolve.resolve(p.image, [p.symbols["f"]], jobs=jobs).file
        file.save(path := p.directory / f"{jobs}.json")
        out.append({k: v for k, v in json.loads(path.read_text()).items() if k != "made"})
        numbers.append(len(asked))
    assert out[0] == out[1] and len(file.blocks) > 20
    assert numbers[1] < numbers[0] / 2, numbers


def test_what_presumptions_leave_is_the_same_too(program, monkeypatch, asked):
    p = program(function("f", MANY))
    monkeypatch.setattr(remembered.store, "WORTH", 1e9)
    file, out, numbers = resolve.resolve(p.image, [p.symbols["f"]]).file, [], []
    branches = [leader for leader, block in file.blocks.items() if block.kind == "branch"]
    for jobs in 1, 3:
        r = analysis.resolver_of(p.image, file)
        remembered.by(r)
        r.jobs, new = jobs, file.copy()
        r.partial.update({leader: targets for (leader, _), (targets, _) in r.results.items() if targets})
        r.results.update({point: (targets, "partial") for point, (targets, _) in r.results.items() if targets})
        new.presumed = {branches[0]: {"keep": file.blocks[branches[0]].next[1]}}
        asked.clear()
        points.settle_presumed(r, new)
        out.append(new.settled)
        numbers.append(sum(name == "run_afresh" for name, _ in asked))
    assert out[0] == out[1] and len(out[0]) > 5 and numbers[1] < numbers[0] / 4, numbers


def test_what_may_never_be_reached_is_not_found(program):
    """Processes look at both sides of a branch before it is known that it always goes the same way."""
    branches = "".join(f"{n}: cmp edx, {n}\n je {n + 1}f\n inc eax\n" for n in range(1, 20))
    p = program(function("f", f"xor ecx, ecx\n je 1f\nother: xor ecx, ecx\n jmp rcx\n {branches}20: ret"))
    out = []
    for jobs in 1, 2:
        r = Resolver(p.image, 500)
        remembered.by(r)
        r.jobs = jobs
        r.explore([p.symbols["f"]])
        out.append((sorted(r.blocks), r.results, r.sides, r.facts, r.unsolved, r.by_convention, r.given_up))
    assert out[0] == out[1] and p.symbols["other"] not in r.blocks and p.symbols["other"] in r.looked
