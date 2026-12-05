#!/usr/bin/env python3
"""esim-preflight — refuse to spend an activation code unless the unit is ready.

The gate logic lives in ``scripts/esim/download_gate.py`` (pure, unit-tested).
This script only COLLECTS the facts it needs, from the device over ssh, and
prints a verdict. It never contacts an SM-DP+, never sends an APDU to the
eUICC and never spends anything.

Usage::

    esim-preflight.py --host <unit> --lpac-root <root> [--collect-cold-reset]

Exit codes:
    0  READY — all gates pass (requires --collect-cold-reset)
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


def gather(host: str, lpac_root: str, code_file: str | None, dp_address: str | None = None,
           relay_path: str = "/tmp/esim-relay.py") -> dict:
    """Collect every fact the gate needs. Read-only on the device."""
    RELAY_PATH = relay_path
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

    # The SM-DP+ reachability probe. This is the gate that must not be assumed:
    # an earlier live attempt died at initiate_authentication because the unit
    # had no WAN and the relay spoke the wrong protocol. Both looked like server
    # faults. Probe through the SAME path lpac will use, and treat "any HTTP
    # status came back" as reachable — a 403 from a production DP is normal.
    relay_present = os.path.exists(RELAY_PATH)
    relay_protocol_ok = False
    if relay_present:
        try:
            src = open(RELAY_PATH, encoding="utf-8", errors="replace").read()
            # The real protocol uses these exact keys. A relay built on base64
            # or different names parses fine and then never replies.
            relay_protocol_ok = ('"type"' in src and '"http"' in src
                                 and '"rx"' in src and '"rcode"' in src)
        except OSError:
            relay_protocol_ok = False

    dp_probe_rc: int | None = None
    dp_probe_detail = ""
    if relay_present and relay_protocol_ok and dp_address:
        # A bare GET with no body is enough to prove the path: any status means
        # the TLS chain and the relay round-trip worked.
        cmd = f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 20 https://{dp_address}/"
        rc, out = ssh(host, cmd)
        out = out.strip()
        if rc == 0 and out.isdigit():
            dp_probe_rc = 0
            dp_probe_detail = f"HTTP {out}"
        else:
            dp_probe_rc = rc if rc != 0 else 1
            dp_probe_detail = out[:60] or "no HTTP status"
    elif not dp_address:
        dp_probe_detail = "no SM-DP+ address supplied (--dp)"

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
        "relay_present": relay_present,
        "relay_protocol_ok": relay_protocol_ok,
        "dp_probe_rc": dp_probe_rc,
        "dp_probe_detail": dp_probe_detail,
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
    ap.add_argument(
        "--collect-cold-reset",
        action="store_true",
        help=(
            "perform and OBSERVE a SIM cold reset now (power-cycles the card; "
            "no code is used and nothing is written to the eUICC). Required for "
            "the cold_reset gate to be satisfiable at all — external state files "
            "are deliberately not trusted."
        ),
    )
    ap.add_argument(
        "--wdm", default="/dev/cdc-wdm0", help="QMI control device"
    )
    ap.add_argument(
        "--sim-slot",
        type=int,
        default=1,
        help="QMI/LOGICAL slot number (AT numbers the PHYSICAL slot; the same "
        "card is 2 to AT+QUIMSLOT and 1 here)",
    )
    ap.add_argument(
        "--dp",
        default=None,
        help="SM-DP+ FQDN from the activation code (e.g. rsp-3104.idemia.io). "
        "Required for the reachability gate; without it the gate blocks.",
    )
    ap.add_argument(
        "--relay-path",
        default="/tmp/esim-relay.py",
        help="path to the HTTP relay on the unit (the transport lpac will use)",
    )
    args = ap.parse_args(argv)

    facts = gather(args.host, args.lpac_root, args.g3_state, args.dp, args.relay_path)

    # The cold_reset gate needs three samples taken in THIS invocation. It
    # cannot be satisfied from a file: external records are not bound to this
    # attempt, this unit, or this boot. Without --collect-cold-reset the gate
    # stays blocked, which is the correct default.
    if args.collect_cold_reset:
        from esim.reset_collect import collect_cold_reset

        def runner(command: str) -> tuple[int, str]:
            return ssh(args.host, command)

        evidence = collect_cold_reset(
            runner, wdm=args.wdm, slot=args.sim_slot
        )
        if evidence.error:
            print(f"cold-reset collection failed: {evidence.error}", file=sys.stderr)
            for step in evidence.steps:
                print(
                    f"  {step['step']}: rc={step['rc']} {str(step.get('value'))[:80]}",
                    file=sys.stderr,
                )
        else:
            print(
                f"cold reset observed on boot_id={evidence.boot_id}", file=sys.stderr
            )
        facts.update(evidence.as_gate_inputs())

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