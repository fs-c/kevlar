#!/usr/bin/env python3
"""Checks the comments in KEVLAR's C and C++ sources against the rules in CONTRIBUTING.md ("Code style").

Usage: lint_comments.py [ROOT]

ROOT defaults to the directory above this script. Files listed in ROOT/.clang-format-ignore are
skipped. Prints one line per violation (file:line: message [rule]) and exits with 1 if there was
any.
"""

import fnmatch
import re
import sys
from pathlib import Path

SOURCE_DIRS = ("src", "tests")
EXTENSIONS = (".h", ".c", ".cpp")

MARKER = re.compile(r"\b(TODO|FIXME|XXX|HACK)\b", re.IGNORECASE)
REGISTER = re.compile(r"^(r[a-d]x|r[sd]i|r[sb]p|r(8|9|1[0-5])[dwb]?|e[a-d]x|e[sd]i|e[sb]p|[a-d][lh]|[sd]il|[sb]pl|xmm\d{1,2})$", re.IGNORECASE)
# A statement or a brace that ends the comment, and something that only code has before it.
CODE = re.compile(r"(^\s*(if|for|while|return|switch)\b.*|[=(].*)[;{}]\s*$")


def comments(text):
    """Yields (line, kind, body) for every comment, skipping string and character literals.

    kind is "line" or "block"; body is the text after // or between /* and */, and for block
    comments that span lines, line is the line they start on and body contains newlines.
    """
    i, line, n = 0, 1, len(text)
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            yield line, "line", text[i + 2:end]
            i = end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end
            body = text[i + 2:end]
            yield line, "block", body
            line += body.count("\n")
            i = end + 2
        elif c == "R" and text.startswith('R"', i) and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            open_paren = text.find("(", i + 2)
            delimiter = ")" + text[i + 2:open_paren] + '"'
            end = text.find(delimiter, open_paren)
            end = n if end < 0 else end + len(delimiter)
            line += text.count("\n", i, end)
            i = end
        elif c in "\"'":
            # A ' between digits separates them (1'000'000) and starts no literal.
            if c == "'" and i > 0 and text[i - 1].isalnum() and i + 1 < n and text[i + 1].isalnum() and text[i - 1].isdigit():
                i += 1
                continue
            i += 1
            while i < n and text[i] != c and text[i] != "\n":
                i += 2 if text[i] == "\\" else 1
            i += 1
        else:
            i += 1


def check(path, text):
    """Returns the violations in one file as (line, message, rule)."""
    problems = []
    for line, kind, body in comments(text):
        stripped = body.strip()
        if MARKER.search(body):
            problems.append((line, "open work belongs in a Gaps::Report() or a comment that explains the limitation", "marker"))
        if kind == "block":
            if "\n" in body:
                problems.append((line, "block comments are for short annotations on one line; use //", "block"))
            continue
        if body and not body.startswith(" "):
            problems.append((line, "a space follows //", "space"))
        if REGISTER.match(stripped):
            problems.append((line, "decompiler register comment", "register"))
        elif CODE.search(stripped) and not stripped.startswith("NOLINT"):
            problems.append((line, "commented-out code", "code"))
    if path.suffix == ".h":
        for number, content in enumerate(text.splitlines(), 1):
            content = content.strip()
            if not content or content.startswith("#"):
                continue
            if not content.startswith("//"):
                problems.append((number, "a header starts with a comment that says what it contains", "header"))
            break
    return problems


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent)
    ignore_file = root / ".clang-format-ignore"
    ignored = []
    if ignore_file.exists():
        ignored = [l.strip() for l in ignore_file.read_text().splitlines() if l.strip() and not l.startswith("#")]
    count = 0
    for directory in SOURCE_DIRS:
        for path in sorted((root / directory).rglob("*")):
            relative = path.relative_to(root).as_posix()
            if path.suffix not in EXTENSIONS or any(fnmatch.fnmatch(relative, pattern) for pattern in ignored):
                continue
            for line, message, rule in check(path, path.read_text(encoding="utf-8", errors="replace")):
                print(f"{relative}:{line}: {message} [{rule}]")
                count += 1
    if count:
        print(f"{count} comment problem(s); see \"Code style\" in CONTRIBUTING.md", file=sys.stderr)
    return 1 if count else 0


if __name__ == "__main__":
    sys.exit(main())
