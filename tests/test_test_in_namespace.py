"""`scripts/test-in-namespace.sh` as facts, not trust (ops #737).

The runner puts the unit tier under `unshare -U -r -n` where the host allows
one, runs the tier plain on a CI runner that refuses it (GitHub's do), and —
since 2026-12-31 — refuses anywhere else, printing a container recipe: the
plain tier on a workstation is what AGENTS.md forbids, and a workstation that
refuses the namespace is not rare. The Amperstrand bench host is one
(Ubuntu 24.04, `kernel.apparmor_restrict_unprivileged_userns=1`), so `make
test` there used to do the forbidden thing, with a warning (ops #683).

Everything here is stubbed: the `unshare` the script probes is a stand-in
first on PATH that logs its argv, and the commands the script is asked to run
are `echo` and a marker file under tmp_path. No namespace is created and no
host program is reached — the exec form's body (`ip link set lo up`) is never
run: the stand-in runs the command that follows `ns-tier`.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "test-in-namespace.sh"
PROBE = "-U -r -n true"
BODY = 'ip link set lo up 2>/dev/null; exec "$@"'
LIMITS = "only the namespace closes those"


def _stand_in_unshare(tmp_path: Path, probe_rc: int) -> Path:
    """A stand-in `unshare`, first on PATH for the child: it logs its argv and
    answers the probe (`-U -r -n true`) with `probe_rc`; for the exec form
    (`-U -r -n sh -c <body> ns-tier <command...>`) it runs the command only."""
    stub = tmp_path / "stand-in" / "unshare"
    stub.parent.mkdir(exist_ok=True)
    stub.write_text(
        "#!/bin/sh\n"
        f'printf \'%s\\n\' "$*" >> "{tmp_path / "unshare.log"}"\n'
        'if [ "$1" = -U ] && [ "$2" = -r ] && [ "$3" = -n ] && [ "$4" = true ]; then\n'
        f"    exit {probe_rc}\n"
        "fi\n"
        "shift 7\n"
        'exec "$@"\n'
    )
    stub.chmod(0o755)
    return stub


def _run(args: list[str], tmp_path: Path, probe_rc: int, **env_over: str) -> subprocess.CompletedProcess[str]:
    """Run the script with the stand-in first on PATH and neither CI nor the
    opt-out set, unless the test sets one. The host-guard shims stay on PATH,
    right behind the stand-in."""
    stub = _stand_in_unshare(tmp_path, probe_rc)
    env = dict(os.environ)
    env.pop("CI", None)
    env.pop("CONWRT_TIER_PLAIN", None)
    env["PATH"] = f"{stub.parent}:{env['PATH']}"
    env.update(env_over)
    return subprocess.run([str(SCRIPT), *args], capture_output=True, text=True, env=env, timeout=60)


def _unshare_log(tmp_path: Path) -> list[str]:
    return (tmp_path / "unshare.log").read_text().splitlines()


def test_the_probe_ok_runs_the_command_under_the_namespace(tmp_path):
    proc = _run(["echo", "ran"], tmp_path, probe_rc=0)

    assert (proc.returncode, proc.stdout.splitlines(), proc.stderr) == (0, ["ran"], "")
    assert _unshare_log(tmp_path) == [
        PROBE,
        f"-U -r -n sh -c {BODY} ns-tier echo ran",
    ]


@pytest.mark.parametrize("env_over", [{"CI": "true"}, {"CONWRT_TIER_PLAIN": "1"}],
                         ids=["CI runner", "opt-out"])
def test_a_refusing_host_runs_plain_only_for_ci_or_the_opt_out(tmp_path, env_over):
    proc = _run(["echo", "ran"], tmp_path, probe_rc=1, **env_over)

    assert (proc.returncode, proc.stdout.splitlines()) == (0, ["ran"])
    assert "running PLAIN" in proc.stderr
    assert LIMITS in proc.stderr          # the limits are named, as before
    assert "NOT running" not in proc.stderr


def test_a_refusing_host_outside_ci_starts_nothing_and_says_what_to_do(tmp_path):
    marker = tmp_path / "started"
    command = [sys.executable, "-c", "import sys, pathlib; pathlib.Path(sys.argv[1]).write_text('x')", str(marker)]

    proc = _run(command, tmp_path, probe_rc=1)

    assert proc.returncode == 2, proc.stderr
    assert not marker.exists(), "the command was started although the namespace was refused"
    assert proc.stdout == ""
    assert "this is not CI: NOT running the tier plain" in proc.stderr
    assert LIMITS in proc.stderr
    assert "docker run --rm --network none" in proc.stderr     # the recipe ...
    assert "CONWRT_TIER_PLAIN=1" in proc.stderr                # ... and the way out
    assert _unshare_log(tmp_path) == [PROBE]                   # the probe alone; nothing else was asked


@pytest.mark.parametrize("env_over", [{"CONWRT_TIER_PLAIN": "yes"}, {"CI": "True"}, {"CI": "1"}],
                         ids=["opt-out not 1", "CI not lowercase true", "CI=1"])
def test_the_opt_out_and_ci_are_exact(tmp_path, env_over):
    proc = _run(["echo", "ran"], tmp_path, probe_rc=1, **env_over)

    assert (proc.returncode, proc.stdout) == (2, "")


def test_no_arguments_is_a_usage_error():
    env = dict(os.environ)
    env.pop("CI", None)
    env.pop("CONWRT_TIER_PLAIN", None)
    proc = subprocess.run([str(SCRIPT)], capture_output=True, text=True, env=env, timeout=60)

    assert proc.returncode == 2
    assert "usage:" in proc.stderr
