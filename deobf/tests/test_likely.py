"""What `likely` finds: numbers that code compares with, for which a presumed branch goes the other way."""

import json

from support import function

from deobf.steps import likely

BOTH = """mov eax, ecx
 cmp eax, 0xc0000004
site: je .Lerror
 mov eax, 1
 ret
.Lerror: mov eax, 2
 ret"""


def presume(p, name, inputs, target, leaders):
    """The file of jumps of a function as points writes it that takes its branch not to go to where it jumps."""
    data = p.resolve(name)
    block = next(b for b in data["analysis"]["blocks"] if b[2] == p.symbols["site"])
    never, keep = (max(block[3]), min(block[3]))
    data["presumed"] = {hex(block[2]): {"leaders": [hex(l) for l in leaders or [block[0]]], "kind": "branch", "never": never, "keep": keep, "inputs": inputs, "target": hex(target), "searched": "|v| < 2^24"}}
    del data["settled"]  # as before it was kept by block
    data["presumed_blocks"], data["one_way"][hex(block[2])] = {hex(l): keep for l in leaders or [block[0]]}, keep
    path = p.directory / "presumed.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_an_error_code_that_was_not_searched_for(program, capsys):
    """Of a function that asks again while it gets STATUS_INFO_LENGTH_MISMATCH: none of the numbers below 2^24 is that."""
    p = program(function("f", BOTH))
    path, out = presume(p, "f", ["rcx"], 0x123456789ABCDEF0, None), p.directory / "out.json"
    assert likely.main(["-o", str(out), str(p.path), str(path)]) == 0 and likely.main([str(p.path), str(path)]) == 1
    assert "rcx = 0xc0000004" in capsys.readouterr().out
    data = json.loads(out.read_text(encoding="utf-8"))
    assert not data.get("presumed") and not data.get("presumed_blocks") and hex(p.symbols["site"]) not in data["one_way"]


def test_a_number_that_only_the_hash_or_a_file_has(program):
    p = program(function("f", BOTH.replace("0xc0000004", "0x1234567")))
    path, values = presume(p, "f", ["rcx"], 0x99999999999, None), p.directory / "values.h"
    assert likely.main([str(p.path), str(path)]) == 0
    values.write_text("case 0x01234567: return 1;\n", encoding="utf-8")
    assert likely.main(["--values", str(values), str(p.path), str(path)]) == 1
    assert likely.main([str(p.path), str(presume(p, "f", ["rcx"], 0x1234567, None))]) == 1


def test_a_slot_of_the_stack_and_two_inputs_that_are_the_same(program):
    p = program(function("f", BOTH.replace("mov eax, ecx", "mov rax, [rsp + 0x28]")))
    assert likely.main([str(p.path), str(presume(p, "f", ["[rsp+0x28]"], 0, None))]) == 1
    p = program(function("f", BOTH.replace("mov eax, ecx", "mov rax, [rsp + 0x28]").replace("cmp eax, 0xc0000004", "cmp rax, rdx")))
    assert likely.main([str(p.path), str(presume(p, "f", ["rdx", "[rsp+0x28]"], 0, None))]) == 1
