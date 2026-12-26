"""Which ucode interpreter a test runs on, and whether it runs (ADR-0017).

In order of authority:

1. ``$UCODE``, when set. Nothing else is assumed about an interpreter that was named
   on purpose: its ``LD_LIBRARY_PATH`` is the environment's own, or none.
2. the pinned one, ``<toolchain>/prefix/bin/ucode``, once ``scripts/ucode-toolchain.sh
   build`` has made it: the interpreter OpenWrt 25.12.7 ships, and the one the compile
   gate uses.
3. ``~/.local/bin/ucode``, a host build, with its libraries in ``~/.local/lib``.

An interpreter named on purpose that does not run is a FAILURE, never a skip: a broken
CI job must not be green with nothing run. So is a pinned toolchain that is present and
does not run. The host build is a convenience, and is skipped when it does not run.
With no interpreter at all the tests that need one are skipped; the ``ucode`` CI
workflow provides one.

There is no module path to set: ucode reads no environment variable for it. A module
is found through ``-L``, through the path compiled into the interpreter, or next to the
importing file (tests/test_ucode_toolchain.py proves the first two).
"""

from __future__ import annotations

import functools
import os
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

# (binary, LD_LIBRARY_PATH)
Interpreter = tuple[Path, str]

HOST_BUILD = Path.home() / ".local" / "bin" / "ucode"
HOST_LIB = str(Path.home() / ".local" / "lib")


def toolchain_dir() -> Path:
    return Path(os.environ.get("CONWRT_UCODE_TOOLCHAIN_DIR") or Path.home() / ".cache/conwrt-ucode-toolchain")


def candidates() -> Iterator[tuple[Interpreter, str]]:
    """Each interpreter with what to do when it does not run, most authoritative first."""
    named = os.environ.get("UCODE")
    if named:
        yield (Path(named), os.environ.get("LD_LIBRARY_PATH", "")), "fail"
    prefix = toolchain_dir() / "prefix"
    yield (prefix / "bin/ucode", str(prefix / "lib")), "fail-if-present"
    yield (HOST_BUILD, HOST_LIB), "skip"


def runs(candidate: Interpreter) -> bool:
    binary, lib = candidate
    if not os.access(binary, os.X_OK):
        return False
    env = dict(os.environ, LD_LIBRARY_PATH=lib)
    env.pop("UCODE_MODULE_PATH", None)  # not read by any ucode; not inherited by accident either
    try:
        probe = subprocess.run(
            [str(binary), "-e", "print(1)"], capture_output=True, text=True, env=env, timeout=30, check=False
        )
    except OSError:
        return False
    return probe.returncode == 0 and probe.stdout.strip() == "1"


@functools.lru_cache(maxsize=1)
def resolve() -> Interpreter | None:
    """The interpreter to test on, or None when there is none that runs."""
    for candidate, when_broken in candidates():
        if runs(candidate):
            return candidate
        if when_broken == "fail" or (when_broken == "fail-if-present" and candidate[0].exists()):
            pytest.fail(
                f"{candidate[0]} does not run (LD_LIBRARY_PATH={candidate[1] or 'unset'}): "
                "rebuild it with scripts/ucode-toolchain.sh build, or unset UCODE",
                pytrace=False,
            )
    return None
