"""Behavioural test for the runbook's download status propagation.

THE BUG THIS PINS
-----------------
`cmd_download` ran:

    rsh "..." | tee /tmp/esim-download.log | tail -20

Under `set -eu` a pipeline reports the status of its LAST command, so `tail`
always returns 0. A download that died therefore exited 0 and the runbook
printed "result written to ...". On the one operation that consumes a one-time
activation code, a false success is worse than a crash: it invites a retry
against a possibly-spent code.

The same shape existed in `cmd_stage`'s version probe (`rsh ... | tail -1`).

HOW THESE TESTS DRIVE IT
------------------------
The runbook shells to the unit via `ssh`, and calls `scripts/esim-preflight.py`.
Both are replaced with stubs on PATH / at a temp path, so the real control flow
in the real script runs. No hardware, no network, no code consumed.
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
RUNBOOK = REPO / "scripts" / "esim" / "runbook.sh"

# A stub that answers whatever the runbook asks for, shaped by RSH_MODE.
STUB_SSH = """#!/bin/sh
# args: ssh -T -o BatchMode=yes -o ConnectTimeout=10 root@HOST <command...>
# The last argument is the remote command string.
for last; do :; done
case "$last" in
  *"profile download"*)
    if [ "${RSH_MODE:-ok}" = "fail" ]; then
      echo "STORE DATA -> SW 6A80"
      exit 1
    fi
    echo '{"type":"lpa","payload":{"code":0,"message":"success","data":""}}'
    exit 0
    ;;
  *" version"*)
    if [ "${RSH_MODE:-ok}" = "verfail" ]; then
      exit 1
    fi
    echo '{"type":"lpa","payload":{"code":0,"message":"success","data":"2.3.0.r50"}}'
    exit 0
    ;;
  *"ldd"*)
    echo "0"
    exit 0
    ;;
  *"LD_PRELOAD"*)
    # the runbook does: ... /bin/true; echo $?  -> expects a bare integer
    echo "0"
    exit 0
    ;;
  *boot_id*)
    echo "11111111-2222-3333-4444-555555555555"
    exit 0
    ;;
  *)
    echo "{}"
    exit 0
    ;;
esac
"""

# Preflight is replaced with a no-op success so the download path is reachable.
STUB_PREFLIGHT = """#!/bin/sh
echo "VERDICT: READY (stub)"
exit 0
"""


def _setup(tmp_path: Path) -> tuple[dict[str, str], Path]:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    ssh = bindir / "ssh"
    ssh.write_text(STUB_SSH)
    ssh.chmod(ssh.stat().st_mode | stat.S_IEXEC)

    # cmd_stage also pushes the bundle with scp; stub it as a no-op success so
    # the version probe is actually reached.
    scp = bindir / "scp"
    scp.write_text("#!/bin/sh\nexit 0\n")
    scp.chmod(scp.stat().st_mode | stat.S_IEXEC)

    # The runbook calls scripts/esim-preflight.py relative to CWD.
    scripts = tmp_path / "scripts"
    scripts.mkdir(exist_ok=True)
    pf = scripts / "esim-preflight.py"
    pf.write_text(STUB_PREFLIGHT)
    pf.chmod(pf.stat().st_mode | stat.S_IEXEC)

    env = dict(os.environ)
    env["PATH"] = f"{bindir}:/usr/bin:/bin"
    env["NR7101_HOST"] = "unit.invalid"
    env["LPAC_ROOT"] = str(tmp_path / "lpac")
    env["CODE_FILE"] = str(tmp_path / "code.txt")
    env["TMO"] = "true"  # the deadline wrapper is not what is under test
    env["SETTLE"] = "0"
    (tmp_path / "code.txt").write_text("LPA:1$test$matching\n")
    return env, bindir


def _run(tmp_path: Path, subcommand: str, mode: str = "ok") -> subprocess.CompletedProcess:
    env, _ = _setup(tmp_path)
    env["RSH_MODE"] = mode
    return subprocess.run(
        ["sh", str(RUNBOOK), subcommand],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


# ------------------------------------------------------------------ download
def test_failed_download_does_not_report_success(tmp_path: Path) -> None:
    """The regression: a non-zero remote download was swallowed by `tail`."""
    result = _run(tmp_path, "download", mode="fail")
    combined = result.stdout + result.stderr
    assert result.returncode != 0, (
        "a failed download still exited 0 — the tail-masks-status bug is back"
    )
    assert "result written to" not in combined, (
        "runbook printed the success message after a failed download"
    )
    assert "DOWNLOAD FAILED" in combined


def test_failed_download_still_writes_the_log(tmp_path: Path) -> None:
    """Losing the log would make the failure undiagnosable — which is the whole
    reason the log exists."""
    _run(tmp_path, "download", mode="fail")
    log = Path("/tmp/esim-download.log")
    assert log.exists(), "no log written on failure"
    assert "6A80" in log.read_text()


def test_successful_download_still_succeeds(tmp_path: Path) -> None:
    """The fix must not turn working downloads into failures."""
    result = _run(tmp_path, "download", mode="ok")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "result written to" in result.stdout


# --------------------------------------------------------------------- stage
def test_failed_version_probe_fails_stage(tmp_path: Path) -> None:
    """Same pipeline trap in cmd_stage: `rsh version | tail -1` reported tail's
    status, so a dead lpac looked like a successful probe."""
    result = _run(tmp_path, "stage", mode="verfail")
    combined = result.stdout + result.stderr
    assert result.returncode != 0, (
        "a failed version probe did not fail the stage — tail is masking status again"
    )
    assert "not usable" in combined or "version failed" in combined
