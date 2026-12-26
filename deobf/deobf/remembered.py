"""What summaries.py proves of callees, kept in .build/ from one run to the next, for read.py,
feedback.py and points.py: that takes most of the time, and depends on nothing but the program and the code that proves it.
"""

import hashlib
import json
import re
from pathlib import Path

from .summaries import Summaries

HERE = Path(__file__).parent
KEPT_IN = HERE.parent / ".build"
YES_OR_NO = ("preserves", "own frame")  # (whether it is so, why not)
NUMBER = "on stack"
GIVEN_UP = "given up"  # after so many seconds of work


def sources(module="summaries"):
    """The files of a module and of those that it imports."""
    found, todo = set(), [module]
    while todo:
        path = HERE / f"{todo.pop()}.py"
        if path.exists() and path not in found:
            found.add(path)
            text = path.read_text(encoding="utf-8")
            todo += re.findall(r"^\s*from \.(\w+) import", text, re.M)
            todo += [name.split(" as ")[0].strip() for names in re.findall(r"^\s*from \. import (.*)", text, re.M) for name in names.split(",")]
    return sorted(found)


class Remembered(Summaries):
    def __init__(self, image, timeout=60, presume=None, given_up=None, directory=KEPT_IN, patience=None):
        super().__init__(image, timeout, presume, given_up)
        # What is given up later changes no answer that is kept: only an answer that came in time is.
        key = hashlib.sha256(repr((image.identity, timeout, presume, sorted(self.given_up))).encode())
        for path in sources():
            key.update(path.read_bytes())
        self.file, self.answers, self.inside = directory / f"summaries-{key.hexdigest()[:16]}.jsonl", {}, 0
        if self.file.exists():
            for line in self.file.read_text(encoding="utf-8").splitlines():
                try:
                    question, rva, answer, assumed = json.loads(line)
                except ValueError:  # another process is just writing it
                    continue
                self.answers[question, rva] = answer
                if question == GIVEN_UP and patience and answer >= patience:
                    self.given_up.add(rva)
                if assumed:
                    self.assumed.add(rva)
        self.patience = patience

    @classmethod
    def by(cls, resolver):
        """For a resolver that goes on with a file, with its own limits: each round would else prove the same again."""
        resolver.summaries = cls(resolver.image, resolver.timeout, resolver.presume, resolver.given_up, patience=resolver.callee_patience)

    def ask(self, question, rva, prove):
        """What is known of a callee. Only what is asked from outside is kept: while a callee is looked at,
        what those that it calls get for an answer depends on where that started."""
        if self.inside or rva in self.given_up:
            return prove(rva)
        if (question, rva) not in self.answers:
            self.inside += 1
            try:
                found = prove(rva)
            finally:
                self.inside -= 1
            if rva in self.given_up:
                self.keep(GIVEN_UP, rva, self.patience)
                return found
            if self.failed:  # this may rest on what failed, and the next time that may not
                return found
            answer = found if question in (*YES_OR_NO, NUMBER) else [sorted(found[0]), found[1]] if question == "preserved" else found and [sorted(names) for names in found]
            self.keep(question, rva, answer)
        answer = self.answers[question, rva]
        if question in YES_OR_NO:
            return tuple(answer)
        if question == NUMBER:
            return answer
        return (frozenset(answer[0]), answer[1]) if question == "preserved" else answer and tuple(map(frozenset, answer))

    def keep(self, question, rva, answer):
        self.answers[question, rva] = answer
        self.file.parent.mkdir(exist_ok=True)
        with open(self.file, "a", encoding="utf-8") as file:  # one write, so that others do not get in between
            file.write(json.dumps([question, rva, answer, rva in self.assumed]) + "\n")

    def preserves(self, rva):
        return self.ask("preserves", rva, super().preserves)

    def writes_only_own_frame(self, rva):
        return self.ask("own frame", rva, super().writes_only_own_frame)

    def preserved(self, rva):
        return self.ask("preserved", rva, super().preserved)

    def reads(self, rva):
        return self.ask("reads", rva, super().reads)

    def on_stack(self, rva):
        return self.ask(NUMBER, rva, super().on_stack)
