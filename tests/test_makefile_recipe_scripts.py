"""A make recipe that cites a script must cite one that EXISTS.

Hit 2026-12-08 (#1361). PR #1050 added `make esim-preflight`, which runs
`python3 scripts/esim-preflight.py` — a file that existed only on an
un-merged branch. The target was broken on master for fifteen days, until
someone followed the target table in `docs/nr7101/GUIDE-CELLULAR-ROUTER.md`
and pasted it into a shell.

Two directions were already pinned: docs -> Makefile
(`test_nr7101_make_target_citations.py`: a doc that cites `make <target>`
cites a real target) and the targets themselves
(`test_makefile_exposes_the_lifecycle`). This is the third: recipe -> file.

What must be reported when the file is not there — and is (`CAUGHT`):

    python3 scripts/x.py              a plain path, under any interpreter
    @$(SCRIPTS_DIR)/x.sh              a make variable, through other variables
    ansible-playbook -i $(INVENTORY) $(PLAYBOOK)
                                      a playbook or an inventory held in a variable
    echo "see tools/x/relay.py"       the same path inside a hint
    a recipe line continued with a backslash
    $$PWD/tools/x/relay.py            the shell's $PWD: the makefile's directory

What must stay silent — and does (`QUIET`):

    $(SCRIPTS_DIR)/*.sh               a glob is not a file
    $(wildcard recipes/*/*.sh)        a make function
    $${HOME}/x.sh, $(VENV)/x.py       a shell or an environment variable
    /usr/share/x.sh                   nothing of this tree
    > dist/generated.sh               an output, not an input
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable
from pathlib import Path, PurePosixPath

import pytest

ROOT = Path(__file__).resolve().parents[1]

# `NAME = value`, also `:=`, `?=`, `+=`, with `export` / `override` in front.
ASSIGNMENT = re.compile(r"^(?:export\s+|override\s+)?([^\s:#=]+)\s*([?:+]?=)\s*(.*)$")
VARIABLE = re.compile(r"\$\(([\w.-]+)\)|\$\{([\w.-]+)\}")
# A definite path to a script, a playbook or an inventory: no wildcard, no
# variable, and relative — an absolute one is nothing of this tree.
SCRIPT = re.compile(r"^(?:\./)?(?!/)[\w./-]+\.(?:py|sh|yml|yaml)$")


def logical_lines(makefile: str) -> list[str]:
    """The lines make sees: a backslash at the end joins the next one."""
    joined: list[str] = []
    pending = ""
    for line in makefile.splitlines():
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        joined.append(pending + line)
        pending = ""
    if pending:
        joined.append(pending)
    return joined


def expand(token: str, variables: dict[str, str], depth: int = 0) -> str:
    """`$(NAME)` and `${NAME}` for the names the makefile assigns; anything
    else that looks like one — a function, a variable from the environment —
    is left as it is, so the token keeps a `$` and is not taken for a path."""
    if depth > 16 or "$" not in token:
        return token

    def one(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        if name in variables:
            return expand(variables[name], variables, depth + 1)
        return match.group(0)

    return VARIABLE.sub(one, token)


def citations(makefile: str) -> list[tuple[str, str]]:
    """(target, path) for every script a recipe cites — a definite path,
    relative to the directory the makefile is in."""
    variables: dict[str, str] = {}
    target: str | None = None
    found: set[tuple[str, str]] = set()
    for line in logical_lines(makefile):
        if line.startswith("\t"):
            if target is None:
                continue
            tokens = re.split(r"[\s;|&`'\"]+", line[1:].strip())
            # Each token with the one before it: a redirection's target is an output.
            for token, before in zip(tokens, [""] + tokens, strict=False):
                if before.lstrip("@-+") in (">", ">>") or token.startswith((">", "&>")):
                    continue
                # A variable can hold a list: one token expands to several.
                for path in expand(token, variables).split():
                    path = path[len("$$PWD/"):] if path.startswith("$$PWD/") else path
                    path = path.lstrip("@-+")
                    if SCRIPT.match(path):
                        found.add((target, path))
            continue
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        assignment = ASSIGNMENT.match(line)
        if assignment:
            name, operator, value = assignment.groups()
            if operator == "+=" and name in variables:
                variables[name] += " " + value
            elif operator != "?=" or name not in variables:
                variables[name] = value
        elif ":" in line:
            target = line.split(":", 1)[0].strip()
    return sorted(found)


def missing(makefile: str, exists: Callable[[str], bool]) -> list[tuple[str, str]]:
    """The citations whose file is not there."""
    return [(target, path) for target, path in citations(makefile) if not exists(path)]


def makefiles() -> list[Path]:
    """Every makefile in the tree, as git knows it: the top one, the recipe's,
    the roles'."""
    listed = subprocess.run(
        ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=False
    )
    if listed.returncode != 0:
        return [ROOT / "Makefile"]
    found = [
        ROOT / name
        for name in listed.stdout.split("\n")
        if name and (PurePosixPath(name).name in ("Makefile", "makefile", "GNUmakefile") or name.endswith(".mk"))
    ]
    return found or [ROOT / "Makefile"]


def test_every_script_a_make_recipe_cites_exists_in_the_tree():
    """A recipe that runs a file the tree does not have is broken for everyone
    who pastes the target into a shell — the #1361 instance, fifteen days."""
    gone = []
    for makefile in makefiles():
        # A recipe runs in the makefile's directory.
        absent = missing(makefile.read_text(), lambda path, there=makefile.parent: (there / path).is_file())
        where = makefile.relative_to(ROOT).as_posix()
        gone += [f"{where}: `{target}` runs {path}, which is not in the tree" for target, path in absent]
    assert not gone, "\n".join(gone)


def test_the_target_that_was_broken_is_in_what_the_check_reads():
    """The target of the instance, and the script it runs since #1360, named:
    the check cannot pass by never looking at that recipe. (At the time it
    was `scripts/esim-preflight.py`, a file that was never on master.)"""
    cited = citations((ROOT / "Makefile").read_text())
    assert ("esim-preflight", "tools/nadanada/nr7101-esim-gates.sh") in cited
    assert (ROOT / "tools" / "nadanada" / "nr7101-esim-gates.sh").is_file()


CAUGHT = [
    ("plain", "t:\n\tpython3 scripts/x.py\n", [("t", "scripts/x.py")]),
    ("silent-at", "t:\n\t@sh scripts/x.sh\n", [("t", "scripts/x.sh")]),
    ("variable", "SCRIPTS_DIR := scripts\nt:\n\t@$(SCRIPTS_DIR)/x.sh\n", [("t", "scripts/x.sh")]),
    (
        "through-variables",
        "SCRIPTS_DIR := scripts\nTOOLS := $(SCRIPTS_DIR)/tools\nt:\n\tpython3 $(TOOLS)/x.py\n",
        [("t", "scripts/tools/x.py")],
    ),
    (
        "braces",
        "D := scripts\nt:\n\tsh ${D}/x.sh\n",
        [("t", "scripts/x.sh")],
    ),
    (
        "playbook-and-inventory",
        "PLAYBOOK := ansible/playbooks/unit.yml\nt:\n\tansible-playbook -i ansible/inventory/unit.yml $(PLAYBOOK)\n",
        [("t", "ansible/inventory/unit.yml"), ("t", "ansible/playbooks/unit.yml")],
    ),
    ("inside-a-hint", 't:\n\t@echo "run scripts/x.py first"\n', [("t", "scripts/x.py")]),
    ("continued-line", "t:\n\tpython3 \\\n\t\tscripts/x.py\n", [("t", "scripts/x.py")]),
    ("shell-pwd", "t:\n\tpython3 $$PWD/tools/x/relay.py\n", [("t", "tools/x/relay.py")]),
    (
        "appended",
        "LIST := scripts/a.py\nLIST += scripts/b.py\nt:\n\tsh $(LIST)\n",
        [("t", "scripts/a.py"), ("t", "scripts/b.py")],
    ),
    (
        "a-later-target-inherits-the-variables",
        "A := scripts\nt:\n\t@echo hi\nu:\n\tpython3 $(A)/x.py\n",
        [("u", "scripts/x.py")],
    ),
]


@pytest.mark.parametrize("label, makefile, expected", CAUGHT, ids=[row[0] for row in CAUGHT])
def test_a_recipe_that_cites_a_file_that_is_not_there_is_reported(label, makefile, expected):
    """Every form a recipe cites a file in: with the file absent, it is reported
    under the target that cites it."""
    assert missing(makefile, lambda path: False) == expected


QUIET = [
    ("glob", "SCRIPTS_DIR := scripts\nt:\n\tsh $(SCRIPTS_DIR)/*.sh\n"),
    ("glob-deeper", "t:\n\tfor f in recipes/*/*/*.sh; do sh $$f; done\n"),
    ("make-function", "t:\n\tls $(wildcard recipes/*/*.sh) $(shell cat scripts/x.py)\n"),
    ("shell-variable", "t:\n\tsh $${HOME}/x.sh\n"),
    ("environment-variable", "t:\n\tpython3 $(VENV)/x.py\n"),
    ("absolute", "t:\n\tsh /usr/share/x.sh && python3 /tmp/x.py\n"),
    ("output", "t:\n\tgenerate > dist/generated.sh\ncollate:\n\tsort >> dist/all.py\n"),
    ("url", "t:\n\tcurl https://example.invalid/x.py\n"),
]


@pytest.mark.parametrize("label, makefile", QUIET, ids=[row[0] for row in QUIET])
def test_what_is_not_a_file_of_the_tree_stays_silent(label, makefile):
    """Nothing here is a file the recipe takes from the tree."""
    assert citations(makefile) == []


def test_a_file_that_is_there_is_not_reported():
    makefile = "t:\n\tpython3 scripts/x.py\n"
    assert missing(makefile, lambda path: path == "scripts/x.py") == []
