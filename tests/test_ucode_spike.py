"""The ucode spike's host harness, as pytest (roadmap U0.2; ADR-0017 decision 5).

``spikes/ucode/run.py`` stays where it is and is loaded from its path: one test per
entry of its ``CHECKS`` list, each run for real against libuci in a scratch tree, and
skipped when no interpreter is usable. The table it prints is the evidence quoted in
``docs/spike-ucode.md`` §4.

Which interpreter, in order of authority:

1. ``$UCODE``, when set. It has to run: an interpreter named on purpose that does not
   is a failure, never a skip, or a broken CI job would be green with nothing run.
2. the pinned one, ``<toolchain>/prefix/bin/ucode``, once ``scripts/ucode-toolchain.sh
   build`` has made it: the interpreter OpenWrt 25.12 release images ship, and the one
   the compile gate uses. Present but not running is a failure too.
3. ``~/.local/bin/ucode``, a host build. A convenience: skipped when it does not run.

Two tests need no interpreter: every tracked ``.uc`` file opens with ``'use strict';``
as its first statement, and the harness exposes at least the 14 checks its evidence
quotes.
"""

from __future__ import annotations

import functools
import importlib.util
import os
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path
from types import ModuleType

import pytest

REPO = Path(__file__).resolve().parents[1]
HARNESS = REPO / "spikes" / "ucode" / "run.py"
TOOLCHAIN_DIR = Path(os.environ.get("CONWRT_UCODE_TOOLCHAIN_DIR") or Path.home() / ".cache/conwrt-ucode-toolchain")
HOST_LIB = str(Path.home() / ".local" / "lib")


def _load_harness() -> ModuleType:
    spec = importlib.util.spec_from_file_location("conwrt_ucode_spike_run", HARNESS)
    assert spec is not None and spec.loader is not None, HARNESS
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


run = _load_harness()

# (binary, LD_LIBRARY_PATH, UCODE_MODULE_PATH or None)
Interpreter = tuple[Path, str, str | None]


def _candidates() -> Iterator[tuple[Interpreter, str]]:
    """Each interpreter with what to do when it does not run, most authoritative first."""
    named = os.environ.get("UCODE")
    if named:
        yield (Path(named), os.environ.get("LD_LIBRARY_PATH", HOST_LIB), os.environ.get("UCODE_MODULE_PATH")), "fail"
    prefix = TOOLCHAIN_DIR / "prefix"
    yield (prefix / "bin" / "ucode", str(prefix / "lib"), str(prefix / "lib" / "ucode")), "fail-if-present"
    yield (Path.home() / ".local" / "bin" / "ucode", HOST_LIB, None), "skip"


def _runs(candidate: Interpreter) -> bool:
    binary, lib, modules = candidate
    if not os.access(binary, os.X_OK):
        return False
    env = dict(os.environ, LD_LIBRARY_PATH=lib)
    env.pop("UCODE_MODULE_PATH", None)
    if modules:
        env["UCODE_MODULE_PATH"] = modules
    try:
        probe = subprocess.run(
            [str(binary), "-e", "print(1)"], capture_output=True, text=True, env=env, timeout=30, check=False
        )
    except OSError:
        return False
    return probe.returncode == 0 and probe.stdout.strip() == "1"


@functools.lru_cache(maxsize=1)
def _interpreter() -> Interpreter | None:
    for candidate, when_broken in _candidates():
        if _runs(candidate):
            return candidate
        if when_broken == "fail" or (when_broken == "fail-if-present" and candidate[0].exists()):
            pytest.fail(
                f"{candidate[0]} does not run (LD_LIBRARY_PATH={candidate[1]}): "
                "rebuild it with scripts/ucode-toolchain.sh build, or unset UCODE",
                pytrace=False,
            )
    return None


@pytest.fixture
def interpreter_env(monkeypatch: pytest.MonkeyPatch) -> Interpreter:
    """Point the harness at the interpreter under test."""
    chosen = _interpreter()
    if chosen is None:
        pytest.skip("no usable ucode interpreter: set UCODE=..., or run scripts/ucode-toolchain.sh build")
    binary, lib, modules = chosen
    run.UCODE = binary
    run.LD_LIBRARY_PATH = lib
    if modules is None:
        monkeypatch.delenv("UCODE_MODULE_PATH", raising=False)
    else:
        monkeypatch.setenv("UCODE_MODULE_PATH", modules)
    return chosen


def test_harness_exposes_at_least_14_checks() -> None:
    """The evidence in docs/spike-ucode.md quotes 14 checks; there may be more, never fewer."""
    names = [name for name, _ in run.CHECKS]
    assert len(names) >= 14
    assert len(set(names)) == len(names), "a check name is repeated"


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
