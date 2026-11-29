"""Offline guard tests for profile.self_install — the #910 hard guards.

The rendered script is executed with PATH-shimmed wget/sha256sum/
sysupgrade/logger and a sandboxed tmp root, exactly the bench-shell
pattern from the dut-heartbeat suite. No network, no hardware.
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from profile.self_install import self_install_script  # noqa: E402

BOARD = "zyxel,nr7101"
SERVER = "http://192.168.99.250:8000"
SHA = "a" * 64


def _shim(bin_dir: Path, name: str, body: str) -> None:
    p = bin_dir / name
    p.write_text("#!/bin/sh\n" + body)
    p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP)


def _run(
    tmp_path: Path,
    *,
    board_on_device: str = BOARD,
    sha_matches: bool = True,
    server_up: bool = True,
    marker_preexists: bool = False,
) -> tuple[int, bool, Path]:
    """Render + execute the script in the sandbox; returns
    (exit_code, sysupgrade_was_called, marker_path)."""
    sandbox = tmp_path / "root"
    (sandbox / "sysinfo").mkdir(parents=True)
    (sandbox / "sysinfo" / "board_name").write_text(board_on_device)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)

    if marker_preexists:
        (sandbox / ".self-install-attempted").write_text("")

    # the wget shim: /ping probe + the download, server_up gates both
    _shim(
        bin_dir,
        "wget",
        f"""
case "$*" in
  *{SERVER}/ping*) {'exit 0' if server_up else 'exit 1'};;
  *{SERVER}/sysupgrade.bin*) {'exit 0' if server_up else 'exit 1'};;
  *) exit 1;;
esac
""",
    )
    # the sha256sum shim: the echo'd line ends in the file path; the -c
    # verifies — we emulate by checking the digest string we were fed
    _shim(
        bin_dir,
        "sha256sum",
        f"""
case "$1" in
  -c)
    line=$(cat)
    case "$line" in
      {SHA}*) exit {0 if sha_matches else 1};;
      *) exit 1;;
    esac
    ;;
  *) exit 1;;
esac
""",
    )
    # the sysupgrade shim: record the call
    sysupgrade_marker = tmp_path / "sysupgrade.called"
    _shim(
        bin_dir,
        "sysupgrade",
        f"echo -n {tmp_path}/stage2.bin > {sysupgrade_marker}; exit 0",
    )
    _shim(bin_dir, "logger", "exit 0")
    _shim(bin_dir, "sleep", "exit 0")
    # the sandboxed stage2.bin the wget shim "downloaded"
    (sandbox / "stage2.bin").write_text("fake-image")

    script = self_install_script(BOARD, SERVER, SHA, tmp=str(sandbox))
    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    r = subprocess.run(
        ["/bin/sh", "-c", script], env=env, capture_output=True, text=True, timeout=60
    )
    return (
        r.returncode,
        sysupgrade_marker.exists(),
        sandbox / ".self-install-attempted",
    )


def test_happy_path_flashes(tmp_path: Path) -> None:
    code, flashed, marker = _run(tmp_path)
    assert code == 0
    assert flashed, "board match + sha match + server up => must install"
    assert marker.exists(), "the no-retry marker must be armed"


def test_board_mismatch_is_a_silent_skip(tmp_path: Path) -> None:
    # the wrong board must never flash — the brick class
    code, flashed, marker = _run(tmp_path, board_on_device="dlink,covr-x1860-a1")
    assert code == 0
    assert not flashed
    assert not marker.exists(), "a skipped board must not consume the attempt"


def test_sha_mismatch_refuses_to_flash(tmp_path: Path) -> None:
    code, flashed, _ = _run(tmp_path, sha_matches=False)
    assert code == 1
    assert not flashed, "a corrupted image must never reach sysupgrade"


def test_no_retry_marker_blocks_a_second_attempt(tmp_path: Path) -> None:
    code, flashed, marker = _run(tmp_path, marker_preexists=True)
    assert code == 0
    assert not flashed


def test_unreachable_server_is_a_bounded_skip(tmp_path: Path) -> None:
    # 30 x (2s timeout + 1s sleep) bounded — but the sleep shim makes it
    # instant; the verdict matters: skip, not hang, not flash
    code, flashed, marker = _run(tmp_path, server_up=False)
    assert code == 0
    assert not flashed
    assert marker.exists(), "the attempt was consumed (no retry this boot)"
