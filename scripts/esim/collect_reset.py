#!/usr/bin/env python3
"""Collect attempt-scoped cold-reset evidence from a router.

This is the only thing that PRODUCES evidence. ``verify_record()`` (in
``esim.reset_evidence``) refuses anything it cannot bind to this unit, this
boot, this attempt, and a successful command — so a file written by hand,
copied from another box, or left over from a previous boot cannot authorize
a paid download.

Every step records its own exit status. A failed query is a failed step,
never an observation: that conflation is what made an ignored ssh failure
look like "the card is absent".

THE ONE-READER LAW (conwrt#970), paid for on 2026-12-04: uqmi and a daemon
such as wwand both open /dev/cdc-wdm0 directly, and the cdc-wdm driver hands
each reply to whichever reader reads first. A "read-only" probe next to a
running daemon is therefore not harmless — it takes its own replies AND the
daemon's, and on that day most likely left an eUICC answering SW=6A81 until
the SIM slot was toggled. So EVERY uqmi call this collector makes is
preceded by the kept gates' holder scan (``qmi_owners``, the gates script
streamed over ssh), and anything but the literal answer ``free`` stops the
collection before the call runs. There is no override. The remedy is to stop
the holder for the session (its restart armed first —
tools/nadanada/wwand-window.sh is that as one command) or, on a wwand unit,
the documented SIM slot toggle.

Run it before a download, then pass the record to the pre-flight verdict
(``sh tools/nadanada/nr7101-esim-gates.sh preflight --evidence ...``), or
let the pre-flight collect it itself with ``--collect-cold-reset``.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # scripts/, for esim.*

from esim.reset_evidence import Step, Unit, build_record  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_GATES = str(REPO_ROOT / "tools" / "nadanada" / "nr7101-esim-gates.sh")
DEFAULT_RECORD = "/tmp/g3-evidence.json"

READY_FLAT = '"card_application_state":"ready"'


def dest(host: str) -> str:
    """root@host unless the host already names a user (root@x or user@x)."""
    return host if "@" in host else f"root@{host}"


def ssh(host: str, command: str, timeout: int = 40) -> tuple[int, str]:
    """Run one command on the router. Returns the REAL status and its stdout.

    `ssh` is invoked directly (no shell pipeline) so nothing can mask the
    status of the remote command.
    """
    try:
        proc = subprocess.run(
            ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
             dest(host), command],
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return 124, ""
    return proc.returncode, proc.stdout.strip()


def qmi_owners(host: str, gates: str, timeout: int = 60) -> str:
    """The gates' ``qmi_owners`` answer, with the gates script streamed on stdin.

    One reader per QMI control device (conwrt#970): the caller looks for the
    literal answer ``free``. Anything that prevents the scan — a missing
    script, a failed ssh, an empty answer — comes back as something else,
    never ``free``. The unit runs the gates we have on disk, byte for byte:
    the holder scan is the kept gates' own, not a re-implementation.
    """
    if not Path(gates).is_file():
        return "unknown\nno gates script"
    try:
        with Path(gates).open("rb") as script:
            proc = subprocess.run(
                ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                 dest(host), "sh -s -- qmi_owners"],
                stdin=script, capture_output=True, text=True, timeout=timeout,
            )
    except subprocess.TimeoutExpired:
        return "unknown\nholder scan timed out"
    out = proc.stdout or ""
    if out:
        return out
    if proc.returncode != 0:
        why = (proc.stderr or "").strip()
        return f"unknown\nholder scan ssh exited {proc.returncode}" + (f": {why}" if why else "")
    return "unknown\nempty answer"


def qmi_free_or_die(host: str, gates: str) -> None:
    """Refuse to run uqmi unless the gates' holder scan answers ``free``.

    There is deliberately no override. Anything but ``free`` — held, a blind
    scan, an empty answer, a missing gates script — stops the caller before
    the command runs.
    """
    owners = qmi_owners(host, gates)
    if owners.splitlines()[0] == "free":
        return
    print("uqmi not run — the QMI control device is not known to be free:", file=sys.stderr)
    for line in owners.splitlines():
        print(f"    {line}", file=sys.stderr)
    raise SystemExit(
        "one reader per QMI control device (conwrt#970): two readers take each "
        "other's replies, and the eUICC answers SW=6A81 until the slot is "
        "toggled. Stop the holder for the session — its restart armed first "
        "(tools/nadanada/wwand-window.sh) — and run again. No override exists."
    )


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


def _flat(text: str) -> str:
    """uqmi pretty-prints JSON with tabs and CRs; compact before matching."""
    return re.sub(r"\s+", "", text)


def collect(
    host: str,
    slot: int = 1,
    settle: int = 10,
    record_path: str | Path = DEFAULT_RECORD,
    gates: str = DEFAULT_GATES,
    wdm_dev: str = "/dev/cdc-wdm0",
) -> dict:
    """The cold re-power, recorded as attempt-scoped evidence.

    Powers the slot down, PROVES the card is gone, powers it back, proves it
    is ready — and writes the bound record. A power-off that returns success
    while the card still answers is not a reset; the between-off-and-on
    observation is the whole proof.
    """
    unit = read_unit(host)
    boot_id = read_boot_id(host)
    attempt = uuid.uuid4().hex[:12]
    steps: list[Step] = []

    def run(name: str, args: str, timeout: int = 40) -> Step:
        # The one-reader law, in front of EVERY call, no override.
        qmi_free_or_die(host, gates)
        rc, out = ssh(host, f"uqmi -t 20000 -d {wdm_dev} {args}", timeout)
        step = Step(name, rc, "" if name in ("power_off", "power_on") else out)
        steps.append(step)
        print(f"  {name}: rc={rc} {out[:70]}", file=sys.stderr)
        return step

    def restore_power() -> None:
        """Best effort: a failure path below leaves the card POWERED OFF.

        A collector that dies between power-off and power-on leaves the next
        attempt hunting a dead card; the one corrective command is re-issued
        (holder-checked like every uqmi) and the outcome reported either way.
        """
        qmi_free_or_die(host, gates)
        rc, _ = ssh(host, f"uqmi -t 15000 -d {wdm_dev} --uim-power-on --uim-slot={slot}")
        if rc == 0:
            print(f"RECOVER: power-on re-issued on logical slot {slot} (card state not re-proven)",
                  file=sys.stderr)
        else:
            print(f"RECOVER: power-on REFUSED — run by hand: uqmi -d {wdm_dev} "
                  f"--uim-power-on --uim-slot={slot}", file=sys.stderr)

    # Baseline: the card must be READY before anything is powered off (a
    # not-ready baseline is itself the state the reset exists to clear).
    base = run("baseline", "--uim-get-sim-state")
    if base.rc != 0:
        raise SystemExit("baseline query failed — not collecting (a failed query "
                         "is not an observation)")
    if READY_FLAT not in _flat(base.out):
        raise SystemExit(f"card not ready at baseline: {base.out[:80]!r} — not collecting")

    if run("power_off", f"--uim-power-off --uim-slot={slot}").rc != 0:
        raise SystemExit("power-off rejected")

    time.sleep(settle)

    # The card must be observably GONE. This is the whole proof. The ONLY
    # reply that counts as gone is the measured no-card answer: `{}` with
    # rc=0. Everything else — a still-ready card, an empty reply, garbage —
    # is "not a reset", and reading it as gone hands a latched session to the
    # paid step. The slot is re-powered before dying either way: a collector
    # that leaves the card off turns the next attempt into a transport hunt.
    off = run("during_off", "--uim-get-sim-state")
    if off.rc != 0:
        restore_power()
        raise SystemExit("powered-off query failed — cannot show the card is gone. "
                         "The card was left POWERED OFF; see the RECOVER line above.")
    if _flat(off.out) != "{}":
        restore_power()
        raise SystemExit(f"card not observed GONE after power-off (reply: {off.out[:80]!r}) "
                         "— not a real reset; the slot was re-powered, see the RECOVER line")

    if run("power_on", f"--uim-power-on --uim-slot={slot}").rc != 0:
        restore_power()
        raise SystemExit(f"power-on rejected — the eUICC is POWERED OFF; run by hand: "
                         f"uqmi -d {wdm_dev} --uim-power-on --uim-slot={slot}")

    # Poll for readiness; the last attempt's status is what gets recorded.
    after_ready = False
    for _ in range(12):
        time.sleep(5)
        step = run("after", "--uim-get-sim-state")
        if step.rc == 0 and READY_FLAT in _flat(step.out):
            after_ready = True
            break

    record = build_record(unit, boot_id, steps, attempt)
    path = Path(record_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=2, sort_keys=True))
    path.chmod(0o600)
    print(f"evidence written to {path} (attempt {attempt}, unit {unit.mac})")
    if not after_ready:
        # The record is still written: it documents the failed reset, and the
        # verdict will refuse it (the after step is not ready). Dying loudly
        # here is for the operator; the fail-closed decision is the verdict's.
        raise SystemExit(
            f"card did not return to ready after power-on — the record at {path} "
            "documents the failure; check the card (a follow-up collection "
            "re-powers it)"
        )
    return record


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="192.168.1.1")
    ap.add_argument("--slot", type=int, default=1,
                    help="LOGICAL QMI slot (NOT the AT+QUIMSLOT physical number — "
                         "they differ on this modem; see docs/ESIM-GATE-ORDER.md)")
    ap.add_argument("--settle", type=int, default=10,
                    help="seconds between power-off and the observation")
    ap.add_argument("--record", default=DEFAULT_RECORD)
    ap.add_argument("--gates", default=DEFAULT_GATES,
                    help="the kept gates script, streamed for the holder scan")
    args = ap.parse_args(argv)

    collect(args.host, args.slot, args.settle, args.record, args.gates)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
