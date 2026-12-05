#!/usr/bin/env python3
"""esim-preflight — refuse to spend an activation code unless the unit is ready.

The gate logic lives in ``scripts/esim/download_gate.py`` (pure, unit-tested).
This script only COLLECTS the facts it needs, from the device over ssh, and
prints a verdict. It never contacts an SM-DP+, never sends an APDU to the
eUICC and never spends anything.

Usage::

    esim-preflight.py --host 192.168.1.1 --lpac-root /opt/converge-r3

Exit codes:
    0  reserved; readiness authorization is currently disabled
    1  a blocking gate failed — do not spend a code
    2  the harness could not gather a fact (also treated as blocking)

External G3 records cannot authorize readiness. This CLI currently fails closed.

Every check maps to a mistake that was actually made; see the module docstring
of ``download_gate`` for the catalogue.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from esim.download_gate import (  # noqa: E402
    CARD_RESET_VERBS,
    DownloadNotReady,
    evaluate_download_gate,
)


def ssh(host: str, script: str, timeout: int = 120) -> tuple[int, str]:
    """Run a shell snippet on the device. Returns (rc, combined output)."""
    proc = subprocess.run(
        [
            "ssh",
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            f"root@{host}",
            script,
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def gather(host: str, lpac_root: str, code_file: str | None) -> dict:
    """Collect every fact the gate needs. Read-only on the device."""
    env_present: dict[str, str] = {}

    # 1+2. Backend and diagnostics come from the invocation environment. The
    # script's own env is the source of truth: these must be set by whoever
    # runs the download, and they do not cross ssh, so we check them here.
    for key in (
        "LPAC_APDU",
        "LPAC_APDU_AT_HEX",
        "LPAC_APDU_DEBUG",
        "LPAC_DEBUG_ES10B",
    ):
        if os.environ.get(key):
            env_present[key] = os.environ[key]

    # 3. Bundle. Two measurements, because "the driver preloaded" is not
    # evidence: on musl, LD_PRELOAD of a MISSING file also returns 0. First prove
    # the mechanism can report a failure (positive control), then run the binary.
    lib = f"{lpac_root}/lib/lpac/lib"
    drv = f"{lpac_root}/lib/lpac/driver/driver_http_curl.so"
    binp = f"{lpac_root}/bin/lpac"
    probe = ssh(
        host,
        f"LD_PRELOAD=/nonexistent/control.so /bin/true >/dev/null 2>&1; "
        f"echo control_rc=$?; "
        f"echo ---; "
        f"LD_LIBRARY_PATH={lib} LD_PRELOAD={drv} /bin/true >/dev/null 2>&1; "
        f"echo preload_rc=$?; "
        f"echo ---; "
        f"LD_LIBRARY_PATH={lib} {binp} version 2>&1; "
        f"echo binary_rc=$?; "
        f"echo ---; "
        f"LD_LIBRARY_PATH={lib} ldd {drv} 2>&1; echo ldd_rc=$?",
    )
    # Never salvage plausible stdout from a failed SSH measurement.
    out = probe[1] if probe[0] == 0 else ""

    def _int(pat: str) -> int | None:
        matches = re.findall(pat, out, re.MULTILINE)
        return int(matches[0]) if len(matches) == 1 else None

    control_rc = _int(r"^control_rc=(\d+)$")
    preload_rc = _int(r"^preload_rc=(\d+)$")
    discriminating = control_rc is not None and control_rc != 0
    binary_rc = _int(r"^binary_rc=(\d+)$")
    binary_runs = None if binary_rc is None else binary_rc == 0
    ldd_rc = _int(r"^ldd_rc=(\d+)$")
    sonames = [] if ldd_rc == 0 else None
    if sonames is not None:
        for line in out.splitlines():
            if " not found" in line:
                sonames.append(line.split("=>")[0].strip())

    help_rc, help_text = ssh(host, "uqmi --help 2>&1")
    if help_rc != 0:
        help_text = ""

    # External G3 files are untrusted, reusable and not bound to target/boot/
    # attempt. Until an owned live measurement path exists they NEVER authorize
    # readiness, regardless of their contents or claimed timestamps.

    return {
        "env": env_present,
        "driver_preload_rc": preload_rc,
        "missing_sonames": sonames,
        "preload_is_discriminating": discriminating,
        "binary_runs": binary_runs,
        "uqmi_help": help_text,
        "sim_state_before": None,
        "sim_state_powered_off": None,
        "sim_state_after": None,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", required=True, help="device to check")
    ap.add_argument(
        "--lpac-root",
        default="/opt/converge-r3",
        help="bundle root (containing lib/lpac and bin/lpac)",
    )
    ap.add_argument(
        "--g3-state",
        default="/tmp/g3-state.json",
        help="deprecated; external state files are ignored and cannot authorize readiness",
    )
    args = ap.parse_args(argv)

    facts = gather(args.host, args.lpac_root, args.g3_state)
    report = evaluate_download_gate(**facts)

    for result in report.results:
        print(result)

    print()
    if report.ok:
        print("VERDICT: READY — all gates pass; a download may be attempted.")
        return 0

    print("VERDICT: BLOCKED — do not spend an activation code.")
    for blocker in report.blockers:
        print(f"  - {blocker.name}: {blocker.detail}")
    try:
        report.require()
    except DownloadNotReady:
        pass
    return 1


if __name__ == "__main__":
    raise SystemExit(main())