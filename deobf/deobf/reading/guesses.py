"""Names that somebody, or a model, made up from reading what `read` printed. They change nothing but
names, and the output says which they are.

A line of the file is `FUNCTION<TAB>NAME<TAB>NEW NAME<TAB>STATEMENT<TAB>REASON`: the RVA of the
function, or * for a global in all of them; the name that `read` gave; and a line of its output that
the name is in and that the guess goes by. As the numbers in names like v8 change with the tool, a
guess only counts while that line is still there, with that name in it.
"""

import re
from typing import NamedTuple

from .notes import MARK

WORD = re.compile(r"[A-Za-z_]\w*")


class Guess(NamedTuple):
    function: int | None
    name: str
    new: str
    statement: str
    reason: str


def load(text):
    out = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = [field.strip() for field in line.split("\t")]
        if len(fields) != 5 or not all(WORD.fullmatch(name) for name in fields[1:3]):
            raise ValueError(f"line {number} is not FUNCTION, NAME, NEW NAME, STATEMENT, REASON with tabs between them: {line}")
        out.append(Guess(None if fields[0] == "*" else int(fields[0], 16), *fields[1:]))
    return out


def apply(text, entry, guesses):
    """(the text with the names that still apply, comments that list them, why others do not)"""
    lines, taken = {" ".join(line.split(f"  {MARK}")[0].split()) for line in text.splitlines()}, set(WORD.findall(text))
    names, said, why = {}, [], []
    for guess in guesses:
        if guess.function not in (None, entry):
            continue
        if guess.name not in taken:
            if guess.function is not None:
                why.append(f"{guess.name} -> {guess.new}: there is no {guess.name}")
        elif guess.statement and (" ".join(guess.statement.split()) not in lines or guess.name not in WORD.findall(guess.statement)):
            why.append(f"{guess.name} -> {guess.new}: `{guess.statement}` is not there")
        elif guess.new in taken or guess.new in names.values() or guess.name in names:
            why.append(f"{guess.name} -> {guess.new}: one of the names is taken")
        else:
            names[guess.name] = guess.new
            said.append(f"{MARK}   {guess.new} (was {guess.name}): {guess.reason}")
    text = WORD.sub(lambda m: names.get(m[0], m[0]), text)
    return text, "".join(f"{line}\n" for line in [f"{MARK} guessed names, from --guesses FILE, with what is said there of each", *said]) if said else "", why
