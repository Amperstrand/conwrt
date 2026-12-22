"""`make lint` shellchecks the scripts the Ansible roles ship.

The role scripts run on the unit as `/bin/sh`. #1339 put them in the
lint's shellcheck set after the failover daemon had carried a pattern
that shellcheck reads as an array index (SC1087) with no leg reporting
it. Nothing pinned the scope: a later edit of that recipe could take
the role scripts back out, and the gate would stay green.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SHELLCHECK: str | None = shutil.which("shellcheck")
# The lint's own filter: a role ships shell scripts next to a uCI script
# and other non-shell files, and takes what starts with an `sh` shebang.
ROLE_SCRIPTS = sorted(
    p for p in (REPO / "ansible" / "roles").glob("*/files/*")
    if p.is_file() and re.match(r"^#!.*sh\b", p.read_text(errors="replace"))
)


def test_the_roles_ship_shell_scripts():
    """The list the test below runs over is not empty by construction."""
    assert len(ROLE_SCRIPTS) >= 2
    assert not any(p.suffix == ".uc" for p in ROLE_SCRIPTS)


def test_make_lint_names_the_role_scripts():
    lint = subprocess.run(
        ["make", "-n", "lint"], cwd=REPO, capture_output=True, text=True, check=True
    ).stdout
    assert "ansible/roles/*/files/*" in lint, (
        "the scripts the roles ship dropped out of the shellcheck set; they "
        "run on the unit as /bin/sh and nothing else reads them"
    )
    # The filter the lint applies must be the one this test applies.
    assert "'^#!.*sh'" in lint


@pytest.mark.skipif(SHELLCHECK is None, reason="shellcheck not installed")
@pytest.mark.parametrize("script", [str(p.relative_to(REPO)) for p in ROLE_SCRIPTS])
def test_role_script_has_no_shellcheck_errors(script: str):
    """One row per script, so a finding names its file in the CI output."""
    assert SHELLCHECK is not None, "guarded by pytestmark"
    result = subprocess.run(
        [SHELLCHECK, "-s", "dash", "--severity=error", "--norc", "-f", "gcc", str(REPO / script)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, f"{script}: shellcheck errors:\n{result.stdout}"
