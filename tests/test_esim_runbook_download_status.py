"""Regressions for the paid download step in runbook.sh.

The rule: a failed download must never look like a successful one. Before this
test existed, the download ran as

    rsh "..." | tee /tmp/esim-download.log | tail -20

under `set -eu`. The pipeline's status is the status of `tail`, which is always
0, so a failed — and already code-spending — download printed "result written
to ..." and exited 0. The operator's next decision is whether to buy another
code, so a masked status here is the most expensive kind.

These tests drive the real script with a stubbed `ssh` and a stubbed
pre-flight, so they assert behaviour rather than the presence of a string.
"""
import os
import shutil
import stat
import subprocess
from pathlib import Path

RUNBOOK = Path(__file__).parents[1] / "scripts/esim/runbook.sh"


def _make_exe(path: Path, body: str) -> None:
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


def _harness(tmp_path: Path, ssh_body: str):
    """Run runbook.sh's download step with a fake ssh and a passing pre-flight."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _make_exe(bindir / "ssh", ssh_body)

    # The pre-flight is a separate artifact with its own tests; here it only has
    # to pass so the download step is reached.
    fake_scripts = tmp_path / "scripts"
    fake_scripts.mkdir()
    _make_exe(fake_scripts / "esim-preflight.py", "#!/bin/sh\nexit 0\n")

    work = tmp_path / "work"
    work.mkdir()
    (work / "scripts").symlink_to(fake_scripts)
    (work / "code.txt").write_text("LPA:1$example$MATCHING-ID\n")

    env = {
        "PATH": f"{bindir}:/usr/bin:/bin",
        "CODE_FILE": str(work / "code.txt"),
        "NR7101_HOST": "192.0.2.1",
    }
    return subprocess.run(
        ["sh", str(RUNBOOK), "download"],
        cwd=work, env=env, capture_output=True, text=True, timeout=60,
    )


def test_failed_download_exits_nonzero(tmp_path):
    """A non-zero remote status must fail the step, not print 'result written'."""
    proc = _harness(tmp_path, "#!/bin/sh\necho 'es10b_load: SW 6985'\nexit 3\n")
    assert proc.returncode != 0, (
        "a failed download returned success — the pipe is masking the status\n"
        f"stdout={proc.stdout!r}"
    )
    assert "result written to" not in proc.stdout


def test_failed_download_reports_the_real_status(tmp_path):
    """The operator must be able to see the actual rc to judge code consumption."""
    proc = _harness(tmp_path, "#!/bin/sh\necho 'es10b_load: SW 6985'\nexit 3\n")
    assert "rc=3" in proc.stdout, (
        f"the real remote status is not surfaced; stdout={proc.stdout!r}"
    )
    assert "FATAL" in proc.stdout + proc.stderr


def test_failed_download_still_keeps_full_log(tmp_path):
    """Full output must reach the log even when the step fails."""
    _harness(tmp_path, "#!/bin/sh\nfor i in $(seq 1 40); do echo \"line $i\"; done\nexit 3\n")
    log = Path("/tmp/esim-download.log")
    assert log.exists(), "no log written"
    text = log.read_text()
    assert "line 1" in text and "line 40" in text, (
        "the log must keep the whole transcript, including the first STORE DATA pair"
    )


def test_successful_download_quietly_passes(tmp_path):
    """rc=0 must not be turned into a failure by the status handling."""
    proc = _harness(tmp_path, "#!/bin/sh\necho 'profile installed'\nexit 0\n")
    assert proc.returncode == 0, f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
    assert "rc=0" in proc.stdout
