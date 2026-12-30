#!/usr/bin/env python3
"""Compares the documents with KEVLAR, deobf and the repository.

An option that a document names has to be in the --help of its command, a link or a path has to lead to something, and a list
of files, members, kinds, modules or directories has to have what the tools have. From the environment: KEVLAR and PROVENANCE, the programs;
BIN, the directory with the test drivers and programs; MODULES; ROOT, the repository; OUT, a directory for the outputs.

A document says which command an option belongs to by writing both: `pytest --thorough`. An option alone is one of KEVLAR, or
in the documents of deobf one that any of its commands has; there, `read --names` is short for `deobf read --names`.

Of deobf, this only loads what needs no packages, and reads the options and tools of the other commands off their code.
"""
import ast
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from fnmatch import fnmatch
from pathlib import Path

KEVLAR, PROVENANCE = os.environ["KEVLAR"], os.environ["PROVENANCE"]
ROOT, BIN, OUT = (Path(os.environ[name]).resolve() for name in ("ROOT", "BIN", "OUT"))
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "deobf"))

from deobf import __main__ as deobf  # noqa: E402
from deobf.base import cli  # noqa: E402
from deobf.program import jumps  # noqa: E402

# The documents, where * also stands for directories.
DOCUMENTS = ["[A-Z]*.md", "docs/*.md", "kevlar/*.md", "deobf/*.md"]
# How to get the help of each command whose options are checked, by the name of its file.
COMMANDS = {
    "kevlar": [KEVLAR, "--help"],
    "kevlar-provenance": [PROVENANCE],
    "compare_runs.py": [sys.executable, str(ROOT / "kevlar/tools/compare_runs.py"), "--help"],
}
# Commands that are not of this repository, and those that run the command after them.
OTHERS = {"cmake", "ctest", "mise", "pytest", "clang-format", "clang-tidy"}
RUNNERS = {"python", "python3", "sh", "uv", "run"}
# Directories in paths that are not of the repository: those of a run, of `deobf go`, of a build, of Windows, and what is made in deobf/.
ELSEWHERE = {"build", "kevlar-out", "vfs", "vreg", "image", "threads", "deobf-out", "pieces", "en-US", "lib", ".venv", "baselines", "speed", "texts", ""}
# A name with one of these endings is a file of the repository, also without a directory, but for what deobf calls by an address.
SOURCES = {".py", ".sh", ".c", ".h", ".cpp", ".cmake", ".def", ".md", ".patch", ".toml"}

mistakes = []


def mistake(where, text):
    mistakes.append(f"{where}: {text}")


def options_in(text):
    return set(re.findall(r"(?<![\w-])--[a-z][a-z0-9-]*", text))


def options_of_code(path):
    """The options that a Python program adds to its parser."""
    calls = (node for node in ast.walk(ast.parse(path.read_text())) if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "add_argument")
    return {word.value for call in calls for word in call.args if isinstance(word, ast.Constant) and word.value.startswith("--")} | {"--help"}


def module_of(command):
    return ROOT / f"deobf/deobf/{deobf.COMMANDS[command].replace('.', '/')}.py"


def help_of(command, known={}):
    """The options of a command: of one in COMMANDS, of a program of deobf by its path, or of `deobf` and `deobf COMMAND`."""
    if command in known:
        return known[command]
    if isinstance(command, Path):
        known[command] = options_of_code(command)
    elif command == "deobf":
        known[command] = {"--help", deobf.NO_CACHE}
    elif command.startswith("deobf "):
        known[command] = options_of_code(module_of(command.removeprefix("deobf "))) | {deobf.NO_CACHE}
    else:
        result = subprocess.run(COMMANDS[command], capture_output=True, text=True, timeout=60)
        known[command] = options_in(result.stdout + result.stderr) | {"--help"}
    return known[command]


class Document:
    """The parts of a Markdown file: code blocks as (line, language, lines), code spans as (line, text), links, and headings."""

    def __init__(self, path):
        self.path, self.name = path, path.relative_to(ROOT).as_posix()
        self.of_deobf = self.name.startswith("deobf/")
        self.blocks, self.spans, self.links, self.anchors, self.tables, self.rows = [], [], [], set(), {}, {}
        block, heading = None, ""
        for number, line in enumerate(path.read_text().splitlines(), 1):
            if line.startswith("```"):
                block = (number, line[3:], []) if block is None else None
                if block:
                    self.blocks.append(block)
            elif block:
                block[2].append(line)
            else:
                if line.startswith("#"):
                    heading = line.lstrip("#").strip()
                    self.anchors.add(re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-"))
                if line.startswith("|"):
                    self.rows.setdefault(heading, []).append(re.split(r"(?<!\\)\|", line)[1:-1])
                    self.tables.setdefault(heading, []).append(self.rows[heading][-1][0])
                self.spans += [(number, span) for span in re.findall(r"`([^`]+)`", line)]
                self.links += [(number, link) for link in re.findall(r"\]\(([^)]+)\)", line)]

    def first_column(self, heading):
        """The code spans in the first column of the tables below a heading."""
        return {span for cell in self.tables.get(heading, []) for span in re.findall(r"`([^`]+)`", cell)}


def command_in(words, of_deobf):
    """The command that the options among these words belong to: a key of COMMANDS, what help_of() takes for one of deobf, or its name."""
    names = [word for word in words if not word.startswith("-") and Path(word).name not in RUNNERS]
    if words[0].startswith("-"):
        return None
    name = Path(names[0]).name if names else ""
    if name == "deobf" or of_deobf and name in deobf.COMMANDS:
        command = next((word for word in names[name == "deobf":] if word in deobf.COMMANDS), None)
        return f"deobf {command}" if command else "deobf"
    program = next((path for place in (ROOT / "deobf", ROOT / "deobf/tests") if (path := place / name).suffix == ".py" and path.exists()), None)
    return program or name


def check_commands(where, text, of_deobf):
    """The options in a line of commands, or in a code span."""
    for part in re.split(r"&&|\|\||\||;", text):
        try:
            words = shlex.split(part, comments=True)
        except ValueError:
            words = part.split()
        options = [word.split("=")[0] for word in words if re.match(r"--[a-z]", word)]
        if not options:
            continue
        command = command_in(words, of_deobf)
        if command is None and of_deobf:
            known, command = set().union(*(help_of(f"deobf {name}") for name in deobf.COMMANDS)), "deobf"
        elif command in OTHERS:
            continue
        elif command is None or command in COMMANDS or isinstance(command, Path) or command.split()[:1] == ["deobf"]:
            command = command or "kevlar"
            known = help_of(command)
        else:
            mistake(where, f"which command do the options belong to: {part.strip()}")
            continue
        for option in options:
            if option not in known:
                mistake(where, f"{command.name if isinstance(command, Path) else command} has no option {option}")


def check_options(document):
    for number, text in document.spans:
        check_commands(f"{document.name}:{number}", text, document.of_deobf)
    for start, language, lines in document.blocks:
        if language == "conf":
            for number, line in enumerate(lines, start + 1):
                if line.strip() and not line.startswith("#") and "--" + line.split()[0] not in help_of("kevlar"):
                    mistake(f"{document.name}:{number}", f"kevlar has no option {line.split()[0]} for a file")
        if language != "sh":
            continue
        until = None
        for number, line in enumerate(lines, start + 1):
            if until is None:
                check_commands(f"{document.name}:{number}", line, document.of_deobf)
                here = re.search(r"<<'?(\w+)'?", line)
                until = here and here[1]
            elif line == until:
                until = None


def exists(document, path):
    """Paths are relative to the document, to the repository, to the sources of KEVLAR, or to deobf."""
    places = [document.path.parent, ROOT, ROOT / "kevlar", ROOT / "kevlar/src", ROOT / "deobf"]
    return any(any(place.glob(path)) if "*" in path else (place / path).exists() for place in places)


def check_paths(document, anchors, names):
    for number, link in document.links:
        where = f"{document.name}:{number}"
        if re.match(r"[a-z]+:", link):
            continue
        path, _, anchor = link.partition("#")
        target = (document.path.parent / path).resolve() if path else document.path
        if not target.exists():
            mistake(where, f"the link {link} leads nowhere")
        elif anchor and anchor not in anchors.get(target, {anchor}):
            mistake(where, f"there is no heading for the link {link}")
    spans = document.spans + [(number, word) for number, language, lines in document.blocks if language == "sh"
                              for line in lines for word in re.sub(r" -o \S+", "", line).split()]  # -o: a file that is made
    for number, span in spans:
        if not re.fullmatch(r"[\w.*/-]+", span) or span.startswith("-"):
            continue
        where, first = f"{document.name}:{number}", span.split("/")[0]
        if span.startswith("build/tests/"):
            if not (BIN / span.removeprefix("build/tests/")).exists():
                mistake(where, f"{span} is not built")
        elif "/" in span and not first.endswith("*"):
            if first not in ELSEWHERE and not exists(document, span):
                mistake(where, f"there is no {span}")
        elif Path(span).suffix in SOURCES and span not in names and not span.startswith("0x"):
            mistake(where, f"there is no file {span}")


def compare(where, listed, there):
    for name in sorted(listed - there):
        mistake(where, f"{name} is listed, but not there")
    for name in sorted(there - listed):
        mistake(where, f"{name} is not listed")
    if not there:
        mistake(where, "found nothing to compare the list with")


def run():
    """A run that writes each kind of file. Returns its summary."""
    shutil.rmtree(OUT, ignore_errors=True)
    command = [KEVLAR, "--modules", os.environ["MODULES"], "--out", str(OUT), "--timeout", "30", "--linger", "0", "--json", "--dump-image",
               "--modreads", "--record", "files.exe+0x1000 0xffffff0 limit=10", "--program", str(BIN / "files.exe"),
               str(BIN / "lower.sys"), str(BIN / "upper.sys")]
    result = subprocess.run(command, capture_output=True, text=True, timeout=60)
    if result.returncode:
        sys.exit(f"{result.stdout}{result.stderr}\nkevlar exited with {result.returncode}")
    return json.loads((OUT / "summary.json").read_text())


def check_lists(documents):
    output, summary = documents["kevlar/docs/output.md"], run()
    where, patterns = output.name, output.first_column("What a run writes")
    states = {pattern for pattern in patterns if pattern.endswith("/")}
    files = {next((state for state in states if f"{file}/".startswith(state)), file)
             for path in OUT.rglob("*") if (file := path.relative_to(OUT).as_posix()) in ("vfs", "vreg") or path.is_file()}
    compare(f"{where}, files", patterns - {"modreads.tsv"}, # it takes real modules to have reads of them
            {next((pattern for pattern in sorted(patterns) if fnmatch(file, pattern)), file) for file in files})
    compare(f"{where}, members of summary.json", output.first_column("summary.json"), set(summary))

    source = {path: path.read_text() for path in (ROOT / "kevlar/src").rglob("*") if path.suffix in (".cpp", ".h")}
    everything = "".join(source.values())
    compare(f"{where}, events", output.first_column("events.jsonl"), set(re.findall(r'\bEmit\("(\w+)"', everything)))
    kinds = re.search(r"enum class Kind \{(.*?)\}", source[ROOT / "kevlar/src/engine/gaps.h"], re.DOTALL)[1]
    compare(f"{where}, gaps", output.first_column("Gaps"), {kind.lower() for kind in re.findall(r"^\s*(\w+)", kinds, re.MULTILINE)})

    codes = re.search(r"enum ExitCode[^{]*\{(.*?)\}", source[ROOT / "kevlar/src/app/summary.h"], re.DOTALL)[1]
    readme = documents["kevlar/README.md"]
    compare(f"{readme.name}, exit codes", {code for cell in readme.tables.get("Running", []) for code in re.findall(r"^ (\d+) $", cell)},
            set(re.findall(r"= (\d+)", codes)))

    scenarios = documents["kevlar/docs/scenarios.md"]
    text = subprocess.run([KEVLAR, "--help", "scenario"], capture_output=True, text=True, timeout=60).stdout
    compare(f"{scenarios.name}, actions", scenarios.first_column("Scenarios"), set(re.findall(r"^  ([a-z-]+)\b", text, re.MULTILINE)))

    patches = documents["kevlar/cmake/patches/README.md"]
    compare(patches.name, patches.first_column("Patches for Unicorn"), {path.name for path in patches.path.parent.glob("*.patch")})

    layout = documents["CONTRIBUTING.md"]
    compare(f"{layout.name}, layout", {name for name in layout.first_column("Layout") if name.startswith("kevlar/src/")},
            {path.relative_to(ROOT).as_posix() for path in (ROOT / "kevlar/src").iterdir() if path.is_dir()})


def check_deobf(documents):
    readme, design = documents["deobf/README.md"], documents["deobf/DESIGN.md"]
    spans = {words[0] for _, span in readme.spans if (words := span.removeprefix("deobf ").split())}
    compare(f"{readme.name}, commands", spans & set(deobf.COMMANDS), set(deobf.COMMANDS))
    bases = re.findall(r"`(\w+)`", "".join(readme.tables.get("What can be relied on", [])))
    if bases != list(jumps.BASES):
        mistake(readme.name, f"the bases are {', '.join(jumps.BASES)}, in this order")
    codes = lambda text, end: {code for found in re.findall(rf"^ *(\d+(?:, \d+)*){end}", text, re.MULTILINE) for code in found.split(", ")}
    compare(f"{readme.name}, exit codes", codes("\n".join(readme.tables.get("Exit codes", [])), " *$"), codes(cli.EXIT_CODES, "  "))
    placed, package = set(), ""
    for first, _, modules in design.rows.get("The parts", [])[2:]:
        package = first.strip(" `") or package
        placed |= {f"{package}/{name}" for name in re.findall(r"`(\w+)`", modules)}
    compare(f"{design.name}, modules", placed,
            {path.relative_to(ROOT / "deobf/deobf").with_suffix("").as_posix() for path in (ROOT / "deobf/deobf").rglob("*.py") if not path.stem.startswith("__")})

    # What each command needs, by its calls of plugin.need(). What only some of its work needs comes after an "also".
    listed, needed = {}, {}
    for commands, tools, a_pass in readme.rows.get("Setup", [])[2:]:
        for command in re.findall(r"`([\w-]+)", commands):
            listed.setdefault(command, set()).update(re.findall(r"`(\w[\w.-]*)`", re.sub(r"also `.*?`|but for `.*?`", "", tools)), {"a pass"} if a_pass.strip() else ())
    every = re.search(r"^TOOLS = \((.*?)\)", module_of("check-lift").read_text(), re.MULTILINE)[1]
    for command in deobf.COMMANDS:
        for call in re.findall(r"plugin\.need\((.*)\)$", module_of(command).read_text(), re.MULTILINE):
            needed.setdefault(command, set()).update(re.findall(r'"([\w.-]+)"', call.replace("TOOLS", every)), {"a pass"} if re.search(r"plugin\.(SINKS|ORIGINS)", call) else ())
    compare(f"{readme.name}, what the commands need", {f"{command}: {tool}" for command, tools in listed.items() for tool in tools},
            {f"{command}: {tool}" for command, tools in needed.items() for tool in tools})


def source_files():
    """The files of the repository, without those that are built, private or hidden."""
    yield ROOT / "deobf/samples/README.md"
    for top, directories, files in os.walk(ROOT):
        directories[:] = [name for name in directories if not name.startswith((".", "build", "samples"))]
        yield from (Path(top) / name for name in files)


def main():
    files = list(source_files())
    paths = sorted(path for path in files if any(fnmatch(path.relative_to(ROOT).as_posix(), pattern) for pattern in DOCUMENTS))
    documents = {document.name: document for document in map(Document, paths)}
    anchors = {document.path: document.anchors for document in documents.values()}
    names = {path.name for path in files}
    for document in documents.values():
        check_options(document)
        check_paths(document, anchors, names)
    check_lists(documents)
    check_deobf(documents)
    for text in mistakes:
        print(text)
    print(f"{len(documents)} documents, {len(mistakes)} mistake(s)")
    return 1 if mistakes else 0


if __name__ == "__main__":
    sys.exit(main())
