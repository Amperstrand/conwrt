#!/usr/bin/env python3
"""Collect attempt-scoped cold-reset evidence from a router.

This is the only thing that PRODUCES evidence. `verify_record()` refuses
anything it cannot bind to this unit, this boot, this attempt, and a successful
command — so a file written by hand, copied from another box, or left over from
a previous boot cannot authorize a paid download.

Every step records its own exit status. A failed query is a failed step, never
an observation: that conflation is what made an ignored ssh failure look like
"the card is absent".

Run it BEFORE a download, then pass the record to esim-preflight.py.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from esim.reset_evidence import Step, Unit, build_record  # noqa: E402

DEFAULT_RECORD = "/tmp/g3-evidence.json"


def ssh(host: str, command: str, timeout: int = 40) -> tuple[int, str]:
    """Run one command on the router. Returns the REAL status and its stdout.

    `ssh` is invoked directly (no shell pipeline) so nothing can mask the
    status of the remote command.
    """
    try:
        proc = subprocess.run(
            ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
             f"root@{host}", command],
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return 124, ""
    return proc.returncode, proc.stdout.strip()


def read_unit(host: str) -> Unit:
    """Board name and management MAC, read ON THE DEVICE.

    Both are returned by one command so a partial read cannot produce a
    half-identity that happens to match.
    """
    rc, out = ssh(host, "cat /tmp/sysinfo/board_name; cat /sys/class/net/eth0/address")
    if rc != 0:
        raise SystemExit(f"cannot read unit identity (rc={rc}) — refusing to collect")
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    if len(lines) < 2:
        raise SystemExit(f"unit identity incomplete: {out!r}")
    return Unit(board=lines[0], mac=lines[1].lower())


def read_boot_id(host: str) -> str:
    rc, out = ssh(host, "cat /proc/sys/kernel/random/boot_id")
    if rc != 0 or not out:
        raise SystemExit(f"cannot read boot id (rc={rc}) — refusing to collect")
    return out.strip()


def collect(host: str, slot: int, settle: int, record_path: Path) -> dict:
    device = "/dev/cdc-wdm0"
    query = f"uqmi -t 20000 -d {device} --uim-get-sim-state"

    unit = read_unit(host)
    boot_id = read_boot_id(host)
    attempt = uuid.uuid4().hex[:12]
    steps: list[Step] = []

    def run(name: str, command: str, timeout: int = 40) -> Step:
        rc, out = ssh(host, command, timeout=timeout)
        step = Step(name, rc, "" if name in ("power_off", "power_on") else out)
        steps.append(step)
        print(f"  {name}: rc={rc} {out[:70]}", file=sys.stderr)
        return step

    # Baseline.
    if run("baseline", query).rc != 0:
        raise SystemExit("baseline query failed — not collecting (a failed query "
                         "is not an observation)")

    if run("power_off", f"uqmi -t 20000 -d {device} --uim-power-off --uim-slot={slot}").rc != 0:
        raise SystemExit("power-off rejected")
    time.sleep(settle)

    # The card must be observably GONE. This is the whole proof.
    if run("during_off", query).rc != 0:
        raise SystemExit("powered-off query failed — cannot show the card is gone")

    if run("power_on", f"uqmi -t 20000 -d {device} --uim-power-on --uim-slot={slot}").rc != 0:
        raise SystemExit("power-on rejected")

    # Poll for readiness; the last attempt's status is what gets recorded.
    for _ in range(12):
        time.sleep(5)
        step = run("after", query)
        if step.rc == 0 and "ready" in step.out:
            break

    record = build_record(unit, boot_id, steps, attempt)
    record_path.write_text(json.dumps(record, indent=2, sort_keys=True))
    record_path.chmod(0o600)
    print(f"evidence written to {record_path} (attempt {attempt}, unit {unit.mac})")
    return record


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="192.168.1.1")
    ap.add_argument("--slot", type=int, default=1)
    ap.add_argument("--settle", type=int, default=10,
                    help="seconds between power-off and the observation")
    ap.add_argument("--record", default=DEFAULT_RECORD)
    args = ap.parse_args(argv)

    path = Path(args.record)
    path.parent.mkdir(parents=True, exist_ok=True)
    collect(args.host, args.slot, args.settle, path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
