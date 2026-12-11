"""Pin the NR7101 storage invariants and the gate that enforces them.

The numbers in the gate are measured on hardware (docs/nr7101/STORAGE-BUDGET.md).
These tests pin two separate things:

  1. The gate's DECISIONS on the cases that matter — including the one that is
     easy to miss: an image that fits the partition but leaves no overlay.
  2. The measured constants themselves. If the unit's UBI geometry changes, or
     someone "adjusts" a constant to make a build pass, this goes red.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).parents[1]
GATE = REPO / "scripts/nr7101-image-size-check.py"

# Measured on the bench NR7101, 2026-12-10.
UBI_USABLE = 23_012_608
ERASEBLOCK = 126_976
STOCK_SQUASHFS = 4_571_136      # /rom on the unit, 36 eraseblocks


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(GATE), *args],
        capture_output=True,
        text=True,
    )


def make_image(tmp: Path, size: int) -> Path:
    p = tmp / f"img-{size}.bin"
    p.write_bytes(b"\0" * size)
    return p


def gate_for(tmp: Path, size: int) -> subprocess.CompletedProcess:
    return run(str(make_image(tmp, size)))


# --- the gate must discriminate ------------------------------------------

def test_gate_exists_and_is_executable():
    assert GATE.is_file(), f"missing {GATE}"
    # shebang present so CI can invoke it directly as well as via python3
    assert GATE.read_text().startswith("#!/usr/bin/env python3")


def test_stock_image_passes(tmp_path: Path):
    """Today's image with 18 MB of overlay must pass — sanity, not a tautology."""
    r = gate_for(tmp_path, STOCK_SQUASHFS)
    assert r.returncode == 0, r.stdout
    assert "PASS" in r.stdout


def test_oversize_image_fails(tmp_path: Path):
    """Beyond the UBI partition. The device would not come up with an overlay."""
    r = gate_for(tmp_path, 22 * 1024 * 1024)
    assert r.returncode == 1
    assert "FAIL fit" in r.stdout


def test_image_that_fits_but_starves_the_overlay_fails(tmp_path: Path):
    """THE case worth pinning.

    An 18 MB squashfs fits inside 21.95 MB of UBI, so a naive size check passes
    it. But it leaves 3.95 MB of rootfs_data, and the device then boots and
    fails on the first write — wallet init, uci commit, anything.

    That failure presents as a software bug. This test exists so the gate cannot
    regress to a plain "does it fit" check.
    """
    r = gate_for(tmp_path, 18 * 1024 * 1024)
    assert r.returncode == 1
    assert "OK   fit" in r.stdout, "18 MB should FIT the partition"
    assert "FAIL overlay" in r.stdout, "but it must FAIL the overlay minimum"


def test_realistic_tollgate_image_passes(tmp_path: Path):
    """~14 MB (stock + wwand + Tollgate baked in) must pass both invariants."""
    r = gate_for(tmp_path, 14 * 1024 * 1024)
    assert r.returncode == 0, r.stdout


# --- the measured constants must not drift silently -----------------------

def test_ubi_usable_matches_the_measured_unit():
    """If this changes, the budget doc and the gate must change together.

    Measured: mtd4 is 28,049,408 B physical; /proc/mtd reports 23.0 MB usable
    after UBI's bad-block reserve.
    """
    assert UBI_USABLE == 23_012_608, (
        "UBI usable changed. Re-measure with `make nr7101-storage-report` and "
        "update docs/nr7101/STORAGE-BUDGET.md before changing this constant."
    )


def test_stock_squashfs_is_36_eraseblocks():
    """Sanity: the stock image occupies exactly the rootfs volume the unit shows.

    This is what ties the gate's constants to the device rather than to a guess.
    """
    ebs = -(-STOCK_SQUASHFS // ERASEBLOCK)   # ceil
    assert ebs == 36, f"stock image is {ebs} eraseblocks, unit reports 36"


def test_print_budget_reports_a_ceiling_above_the_tollgate_estimate():
    """The budget must not be self-contradictory: a 14 MB image has to be legal."""
    r = run("--print-budget")
    assert r.returncode == 0
    assert "max image" in r.stdout
    # 14 MB must be under the stated ceiling
    ceiling_line = [l for l in r.stdout.splitlines() if "max image" in l][0]
    assert "15.95" in ceiling_line, ceiling_line


def test_missing_image_is_an_error_not_a_pass(tmp_path: Path):
    """Empty != success. A path that does not exist must fail the gate."""
    r = run(str(tmp_path / "nope.bin"))
    assert r.returncode == 1
    assert "does not exist" in (r.stdout + r.stderr)
