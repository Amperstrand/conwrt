"""Which ucode interpreter a test runs on, and whether it runs (ADR-0017).

In order of authority:

1. ``$UCODE``, when set.
2. the pinned one, ``<toolchain>/prefix/bin/ucode``, once ``scripts/ucode-toolchain.sh
   build`` has made it: the interpreter OpenWrt 25.12 release images ship, and the one
   the compile gate uses.
3. ``~/.local/bin/ucode``, a host build.

An interpreter named on purpose that does not run is a FAILURE, never a skip: a broken
CI job must not be green with nothing run. So is a pinned toolchain that is present and
does not run. The host build is a convenience, and is skipped when it does not run.
With no interpreter at all the tests that need one are skipped; the ``ucode`` CI
workflow provides one.
"""

from __future__ import annotations

import functools
import os
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

# (binary, LD_LIBRARY_PATH, UCODE_MODULE_PATH or None)
Interpreter = tuple[Path, str, str | None]

HOST_BUILD = Path.home() / ".local" / "bin" / "ucode"
HOST_LIB = str(Path.home() / ".local" / "lib")


def toolchain_dir() -> Path:
    return Path(os.environ.get("CONWRT_UCODE_TOOLCHAIN_DIR") or Path.home() / ".cache/conwrt-ucode-toolchain")


def candidates() -> Iterator[tuple[Interpreter, str]]:
    """Each interpreter with what to do when it does not run, most authoritative first."""
    named = os.environ.get("UCODE")
    if named:
        yield (Path(named), os.environ.get("LD_LIBRARY_PATH", HOST_LIB), os.environ.get("UCODE_MODULE_PATH")), "fail"
    prefix = toolchain_dir() / "prefix"
    yield (prefix / "bin" / "ucode", str(prefix / "lib"), str(prefix / "lib" / "ucode")), "fail-if-present"
    yield (HOST_BUILD, HOST_LIB, None), "skip"


def runs(candidate: Interpreter) -> bool:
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
def resolve() -> Interpreter | None:
    """The interpreter to test on, or None when there is none that runs."""
    for candidate, when_broken in candidates():
        if runs(candidate):
            return candidate
        if when_broken == "fail" or (when_broken == "fail-if-present" and candidate[0].exists()):
            pytest.fail(
                f"{candidate[0]} does not run (LD_LIBRARY_PATH={candidate[1]}): "
                "rebuild it with scripts/ucode-toolchain.sh build, or unset UCODE",
                pytrace=False,
            )
    return None
