"""`runbook.sh g3` runs uqmi only when the gates' holder scan says the device is free.

Host-side stubs only: the ssh on PATH answers from the environment and logs every
remote command it is asked to run. Nothing here reaches a router or a card, and
the stubbed card is absent at baseline, so no power command ever runs.
"""

import os
import stat
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
RUNBOOK = REPO / "scripts" / "esim" / "runbook.sh"

STUB_SSH = """#!/bin/sh
# The last argument is the remote command string.
for last; do :; done
printf '%s\\n' "$last" >> "${SSH_LOG}"
case "$last" in
  *"sh -s -- qmi_owners"*)
    cat > /dev/null
    printf '%b' "${RSH_OWNERS-free\\n}"
    exit 0
    ;;
  *"--uim-get-sim-state"*)
    echo '{"card_application_state":"absent"}'
    exit 0
    ;;
  *)
    echo "{}"
    exit 0
    ;;
esac
"""

STUB_SLEEP = """#!/bin/sh
exit 0
"""


def _g3(tmp_path: Path, owners: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, body in (("ssh", STUB_SSH), ("sleep", STUB_SLEEP)):
        stub = bindir / name
        stub.write_text(body)
        stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
    log = tmp_path / "ssh.log"

    env = dict(os.environ)
    env["PATH"] = f"{bindir}:/usr/bin:/bin"
    env["NR7101_HOST"] = "unit.invalid"
    env["SSH_LOG"] = str(log)
    env["RSH_OWNERS"] = owners
    result = subprocess.run(
        ["sh", str(RUNBOOK), "g3"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    commands = log.read_text().splitlines() if log.exists() else []
    return result, commands


def _uqmi(commands: list[str]) -> list[str]:
    return [command for command in commands if "uqmi" in command]


def test_held_device_stops_before_the_first_uqmi(tmp_path: Path) -> None:
    result, commands = _g3(tmp_path, r"held\nucode (pid 11715)\n")
    combined = result.stdout + result.stderr

    assert result.returncode != 0
    assert "ucode (pid 11715)" in combined
    assert "one reader per control device" in combined
    assert _uqmi(commands) == []


def test_unknown_scan_stops_before_the_first_uqmi(tmp_path: Path) -> None:
    result, commands = _g3(tmp_path, r"unknown\n/dev/cdc-wdm0 unreadable\n")

    assert result.returncode != 0
    assert commands == ["sh -s -- qmi_owners"]


def test_empty_answer_stops_before_the_first_uqmi(tmp_path: Path) -> None:
    result, commands = _g3(tmp_path, "")

    assert result.returncode != 0
    assert _uqmi(commands) == []


def test_free_device_is_asked_before_any_uqmi_runs(tmp_path: Path) -> None:
    """With `free` the runbook goes on to uqmi — and the scan is the first thing sent."""
    result, commands = _g3(tmp_path, r"free\n")
    combined = result.stdout + result.stderr

    assert commands[0] == "sh -s -- qmi_owners"
    assert "--uim-get-sim-state" in _uqmi(commands)[0]
    # the stubbed card is absent at baseline, so g3 stops there
    assert result.returncode != 0
    assert "card not ready at baseline" in combined
    assert not any("power-off" in c or "power-on" in c for c in commands)
