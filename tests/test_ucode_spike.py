"""The ucode spike's host harness, as pytest (roadmap U0.2; ADR-0017 decision 5).

``spikes/ucode/run.py`` stays where it is and is loaded from its path: one test per
entry of its ``CHECKS`` list, each run for real against libuci in a scratch tree, and
skipped when no interpreter is usable (``tests/ucode_interpreter.py`` says which one,
and makes an interpreter that does not run a failure rather than a skip). The table it
prints is the evidence quoted in ``docs/spike-ucode.md`` §4.

Two groups need no interpreter: every tracked ``.uc`` file opens with ``'use strict';``
as its first statement; and the evidence file lists exactly the harness's checks.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
from collections.abc import Callable
from pathlib import Path
from types import ModuleType

import pytest

from ucode_interpreter import Interpreter

REPO = Path(__file__).resolve().parents[1]
HARNESS = REPO / "spikes" / "ucode" / "run.py"


def _load_harness() -> ModuleType:
    spec = importlib.util.spec_from_file_location("conwrt_ucode_spike_run", HARNESS)
    assert spec is not None and spec.loader is not None, HARNESS
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


run = _load_harness()


@pytest.fixture
def interpreter_env(ucode_env: Interpreter) -> Interpreter:
    """Point the harness at the interpreter under test: it reads two module globals."""
    run.UCODE, run.LD_LIBRARY_PATH = ucode_env
    return ucode_env


def test_harness_exposes_at_least_17_checks() -> None:
    """The evidence in docs/spike-ucode.md quotes 17 checks; there may be more, never fewer."""
    names = [name for name, _ in run.CHECKS]
    assert len(names) >= 17
    assert len(set(names)) == len(names), "a check name is repeated"


def test_the_evidence_file_lists_exactly_the_harness_s_checks() -> None:
    """spikes/ucode/EVIDENCE.txt is quoted in docs/spike-ucode.md. A check added to the
    harness without regenerating it, or one renamed or removed, is red here."""
    listed = re.findall(r"^(PASS|FAIL)  (\S+)", (REPO / "spikes" / "ucode" / "EVIDENCE.txt").read_text(), re.M)
    assert [status for status, _ in listed] and all(status == "PASS" for status, _ in listed), listed
    assert [name for _, name in listed] == [name for name, _ in run.CHECKS]


@pytest.mark.parametrize("check", [name for name, _ in run.CHECKS])
def test_harness_check(check: str, interpreter_env: Interpreter) -> None:
    """One test per check, so that a failure names the check in the CI output."""
    fn: Callable[[], tuple[bool, str]] = dict(run.CHECKS)[check]
    try:
        ok, detail = fn()
    finally:
        run._cleanup()  # only the trees this process created; the harness never globs $TMPDIR
    assert ok, f"{check}: {detail}"


def _tracked_uc() -> list[str]:
    listed = subprocess.run(["git", "ls-files", "-z", "--", "*.uc"], cwd=REPO, capture_output=True, check=False)
    if listed.returncode != 0:
        return []
    return [name for name in listed.stdout.decode().split("\0") if name]


TRACKED = _tracked_uc()


def test_the_tree_has_tracked_uc_files_to_check() -> None:
    """The test below must not pass by having nothing to check."""
    assert len(TRACKED) >= 3, TRACKED


def _first_statement(source: str) -> str | None:
    """The first line that is code: past a shebang, blank lines, and // and /* */ comments.
    Code that follows a block comment on the same line counts."""
    in_block = False
    for raw in source.splitlines():
        text = raw.strip()
        while True:
            if in_block:
                end = text.find("*/")
                if end < 0:
                    break  # the rest of the line is inside the comment
                in_block = False
                text = text[end + 2 :].strip()
                continue
            if not text or text.startswith(("#!", "//")):
                break
            if text.startswith("/*"):
                in_block = True
                continue
            return text
    return None


@pytest.mark.parametrize(
    "source, expected",
    [
        ("'use strict';\nlet x = 1;\n", "'use strict';"),
        ("#!/usr/bin/env ucode\n// header\n\n'use strict';\nlet x = 1;\n", "'use strict';"),
        ("/* one\n   line */\n'use strict';\n", "'use strict';"),
        ("/* a */ 'use strict';\n", "'use strict';"),
        ("/* a */ let x = 1;\n'use strict';\n", "let x = 1;"),
        ("let x = 1;\n'use strict';\n", "let x = 1;"),  # too late: it takes effect where it is written
        ("// nothing but comments\n", None),
    ],
)
def test_first_statement_scanner(source: str, expected: str | None) -> None:
    assert _first_statement(source) == expected


@pytest.mark.parametrize("path", TRACKED or ["<git ls-files is unavailable>"])
def test_every_tracked_uc_opens_with_use_strict(path: str) -> None:
    """`'use strict'` takes effect where it is written: a function declared above it is
    not strict. So the directive is the first statement; a shebang and comments may
    precede it."""
    assert _first_statement((REPO / path).read_text()) == "'use strict';"
