"""The gates script's ``preflight`` subcommand — the ONE pre-flight surface.

conwrt#1355: the verdict module (scripts/esim/download_gate.py) is a library,
and tools/nadanada/nr7101-esim-gates.sh is the surface that calls it. These
tests pin the bridge: the subcommand execs the real module with the caller's
arguments, refuses to run where the module cannot be resolved (streamed to a
unit, which has no python3), and propagates the verdict's exit status.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
GATES = REPO / "tools" / "nadanada" / "nr7101-esim-gates.sh"


def _run(argv: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv, capture_output=True, text=True, timeout=120,
        env={k: v for k, v in os.environ.items() if k != "LPAC_HTTP"},
        **kwargs,
    )


@pytest.mark.usefixtures("no_dial_leaves")
def test_the_subcommand_execs_the_module_and_passes_arguments_through():
    """`--help` is argparse's: the module behind the subcommand answered."""
    proc = _run(["sh", str(GATES), "preflight", "--help"])

    assert proc.returncode == 0, f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
    assert "--host" in proc.stdout
    assert "--collect-cold-reset" in proc.stdout
    assert "nr7101-esim-gates.sh preflight" in proc.stdout


def test_the_verdict_exit_status_is_propagated(stubbed_dials):
    """A unit that cannot be reached is BLOCKED, and the subcommand says so.

    This test means its dials to fail: the subcommand is run as a process, so
    they cannot be mocked, and the ssh egress stub (tests/conftest.py) is
    what fails them — instantly, and counted. The gather returns unknown
    facts and the verdict fails closed: the exact propagation the
    provisioner's gate-before-spend depends on (#1394).
    """
    proc = _run(["sh", str(GATES), "preflight", "--host", "unit.invalid"])

    assert proc.returncode == 1
    assert "VERDICT: BLOCKED" in proc.stdout
    assert "do not spend an activation code" in proc.stdout
    dials = stubbed_dials()
    if dials is None:
        pytest.skip("this tier has no stub — the dials this test means to fail would go out for real")
    assert dials, "the verdict did not come from a dial that failed"
    assert all("root@unit.invalid" in dial for dial in dials), dials


@pytest.mark.usefixtures("no_dial_leaves")
def test_streamed_to_a_unit_it_refuses_instead_of_hanging():
    """`sh -s -- preflight` (the streaming form) has no checkout to resolve.

    On the unit there is no python3 and no scripts/esim — the subcommand must
    fail closed with the reason, not run something unintended.
    """
    with GATES.open("rb") as script:
        proc = subprocess.run(
            ["sh", "-s", "--", "preflight", "--host", "unit.invalid"],
            stdin=script, capture_output=True, text=True, timeout=60,
            cwd="/tmp",
        )

    assert proc.returncode == 2
    assert "host-side" in proc.stdout + proc.stderr
    assert "not found" in proc.stdout + proc.stderr
