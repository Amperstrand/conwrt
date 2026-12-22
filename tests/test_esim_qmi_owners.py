"""esim-preflight's holder scan: the gates script is streamed, unknown by default.

Host-side stubs only — the ssh on PATH records what it was given.
"""

import importlib.util
import os
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
GATES = REPO / "tools" / "nadanada" / "nr7101-esim-gates.sh"

SPEC = importlib.util.spec_from_file_location(
    "esim_preflight_cli_owners", REPO / "scripts" / "esim-preflight.py"
)
preflight = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(preflight)

# Records its stdin, prints what the test wants, exits how the test wants.
STUB_SSH = """#!/bin/sh
cat > "${SSH_STDIN_LOG}"
printf '%b' "${RSH_STDOUT:-}"
exit "${RSH_RC:-0}"
"""


def _stub_ssh(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    stub = bindir / "ssh"
    stub.write_text(STUB_SSH)
    stub.chmod(stub.stat().st_mode | 0o111)
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ['PATH']}")
    log = tmp_path / "stdin.log"
    monkeypatch.setenv("SSH_STDIN_LOG", str(log))
    return log


def test_gates_script_is_streamed_and_the_answer_returned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = _stub_ssh(tmp_path, monkeypatch)
    monkeypatch.setenv("RSH_STDOUT", r"free\n")

    assert preflight.qmi_owners("unit.invalid", str(GATES)) == "free\n"
    # the unit ran the gates we have on disk, byte for byte
    assert log.read_bytes() == GATES.read_bytes()


def test_a_failed_ssh_does_not_look_free(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stub_ssh(tmp_path, monkeypatch)
    monkeypatch.setenv("RSH_STDOUT", r"ssh: connect to host unit.invalid: No route to host\n")
    monkeypatch.setenv("RSH_RC", "255")

    answer = preflight.qmi_owners("unit.invalid", str(GATES))

    assert answer.splitlines()[:1] != ["free"]


def test_an_empty_answer_is_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stub_ssh(tmp_path, monkeypatch)
    monkeypatch.setenv("RSH_STDOUT", "")

    assert preflight.qmi_owners("unit.invalid", str(GATES)) == "unknown\nempty answer"


def test_a_missing_gates_script_is_unknown_and_nothing_is_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = _stub_ssh(tmp_path, monkeypatch)

    answer = preflight.qmi_owners("unit.invalid", str(tmp_path / "no-such-gates.sh"))

    assert answer == "unknown\nno gates script"
    assert not log.exists()
