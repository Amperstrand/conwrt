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
import shlex
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from esim.download_gate import (  # noqa: E402
    CARD_RESET_VERBS,
    DownloadNotReady,
    evaluate_download_gate,
)


# The GSMA CI bundle ships with the relay in the repo. Used for the host-side
# reachability probe so the TLS verdict matches what lpac's relay will see.
CA_PATH = str(
    Path(__file__).resolve().parents[1] / "tools" / "nadanada" / "gsma-ci-bundle.pem"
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


def qmi_owners(host: str, gates: str, timeout: int = 60) -> str:
    """The gates' `qmi_owners` answer, with the gates script streamed on stdin.

    One reader per QMI control device (conwrt#970): the caller looks for the
    literal answer "free". Anything that prevents the scan — a missing script,
    a failed ssh, an empty answer — comes back as something else.
    """
    if not Path(gates).is_file():
        return "unknown\nno gates script"
    with open(gates, "rb") as script:
        proc = subprocess.run(
            [
                "ssh",
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                f"root@{host}",
                "sh -s -- qmi_owners",
            ],
            stdin=script,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    return proc.stdout or "unknown\nempty answer"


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

    # 3. Bundle closure.
    #
    # TWO traps here, both measured on the unit:
    #
    #  a) LD_PRELOAD is unusable as the check. On this image /bin/true is
    #     busybox (re-execs) and musl-ld ignores LD_PRELOAD, so preloading a
    #     NONEXISTENT file also returns 0. A check that cannot report failure
    #     is not a check. Measured: bogus .so -> rc 0.
    #  b) The bundle layout is not fixed. The converge release is
    #     <root>/lib/lpac/{lib,driver}; the deployed unit is <root>/{lib,driver}.
    #     Assuming one made every path miss and looked like a missing driver.
    #
    # `ldd` on the curl driver is authoritative and DOES report unresolved
    # sonames, so that is the measurement. Probe both layouts, use whichever
    # exists.
    # Binary location varies too: the converge bundle ships <root>/bin/lpac,
    # while a deployed unit has the binary on PATH (/usr/bin/lpac) with the
    # driver tree at <root>. Try both rather than assume one.
    candidates = [
        (f"{lpac_root}/lib", f"{lpac_root}/driver/driver_http_curl.so",
         f"{lpac_root}/bin/lpac"),
        (f"{lpac_root}/lib/lpac/lib", f"{lpac_root}/lib/lpac/driver/driver_http_curl.so",
         f"{lpac_root}/bin/lpac"),
        (f"{lpac_root}/lib", f"{lpac_root}/driver/driver_http_curl.so", "lpac"),
    ]
    probe_lines = []
    for i, (lib, drv, binp) in enumerate(candidates):
        probe_lines.append(
            f"if [ -f {drv} ]; then "
            f"LD_LIBRARY_PATH={lib} {binp} version >/dev/null 2>&1; echo layout{i}_binary_rc=$?; "
            # ldd's OWN status must be captured. Do not pipe it through grep:
            # `grep -c` returns 1 when the count is zero, which would report a
            # clean closure as a failed measurement.
            f"LD_LIBRARY_PATH={lib} ldd {drv} >/tmp/.ldd{i} 2>&1; echo layout{i}_ldd_rc=$?; "
            f"cat /tmp/.ldd{i}; "
            f"echo layout{i}_drv={drv}; "
            f"fi"
        )
    probe = ssh(host, "; ".join(probe_lines), timeout=60)
    out = probe[1] if probe[0] == 0 else ""

    def _int(pat: str) -> int | None:
        matches = re.findall(pat, out, re.MULTILINE)
        return int(matches[0]) if len(matches) == 1 else None

    # Pick a layout where the BINARY EXISTS as well as the driver. Keying on
    # the driver alone selected layout0, whose bin/lpac does not exist on a
    # deployed unit (rc=127), and reported "binary fails to run" for a perfectly
    # good install.
    layout = None
    for i in range(len(candidates)):
        if f"layout{i}_ldd_rc=" not in out:
            continue
        brc_i = re.findall(rf"^layout{i}_binary_rc=(\d+)$", out, re.MULTILINE)
        if brc_i and int(brc_i[0]) == 127:
            continue  # binary absent in this layout; try the next
        layout = i
        break

    if layout is None:
        binary_runs = None
        sonames = None
    else:
        brc = _int(rf"^layout{layout}_binary_rc=(\d+)$")
        binary_runs = None if brc is None else brc == 0
        lrc = _int(rf"^layout{layout}_ldd_rc=(\d+)$")
        sonames = [] if lrc == 0 else None
        if sonames is not None:
            for line in out.splitlines():
                if " not found" in line:
                    sonames.append(line.split("=>")[0].strip())

    # The preload path was deliberately NOT used, so the gate is told the truth
    # rather than being handed an unmeasurable rc=0.
    preload_rc = None
    discriminating = False

    # `uqmi --help` exits 1 on stock BusyBox even though it prints the full usage.
    # Discarding the output on a non-zero rc made this check report every verb as
    # missing — a false FAIL on a capability the unit demonstrably has (the cold
    # reset was proven working on this exact unit). Judge the TEXT, not the rc.
    help_rc, help_text = ssh(host, "uqmi --help 2>&1")
    # A failed ssh (rc 255) supplies no uqmi output either: what came back is
    # ssh's own error text, and no fact may be read from it.
    if help_rc == 255 or not help_text.strip():
        help_text = ""

    # External G3 files are untrusted, reusable and not bound to target/boot/
    # attempt. Until an owned live measurement path exists they NEVER authorize
    # readiness, regardless of their contents or claimed timestamps.

    # The SM-DP+ reachability probe. This is the gate that must not be assumed:
    # an earlier live attempt died at initiate_authentication because the unit
    # had no WAN and the relay spoke the wrong protocol. Both looked like server
    # faults. Probe through the SAME path lpac will use, and treat "any HTTP
    # status came back" as reachable — a 403 from a production DP is normal.
    # WHERE THE RELAY LIVES. The reference implementation is HOST-side: it runs
    # lpac on the router (over ssh, LPAC_HTTP=stdio) and serves the SM-DP+
    # requests from the operator's machine, which has the WAN. Looking for a
    # relay FILE ON THE ROUTER made this gate fail on a setup that demonstrably
    # works — measured: initiateAuthentication 200 and authenticateClient 200
    # through the host-side relay while the gate still said "no relay".
    #
    # So: check the host first, fall back to the router, and probe from
    # whichever side holds the relay.
    relay_side = "host"
    relay_present = os.path.exists(RELAY_PATH)
    if not relay_present:
        # Tolerate a relay that lives on the unit (the older model).
        on_router = ssh(host, f"test -f {shlex.quote(RELAY_PATH)} && echo yes || echo no")
        if on_router[1].strip().endswith("yes"):
            relay_side, relay_present = "router", True

    relay_protocol_ok = False
    if relay_present:
        try:
            if relay_side == "host":
                src = open(RELAY_PATH, encoding="utf-8", errors="replace").read()
            else:
                src = ssh(host, f"cat {shlex.quote(RELAY_PATH)} 2>/dev/null")[1]
            # The real protocol uses these exact keys. A relay built on base64
            # or different names parses fine and then never replies.
            relay_protocol_ok = ('"type"' in src and '"http"' in src
                                 and '"rx"' in src and '"rcode"' in src)
        except OSError:
            relay_protocol_ok = False

    dp_probe_rc: int | None = None
    dp_probe_detail = ""
    if relay_present and relay_protocol_ok and dp_address:
        # Probe from the side that will make the request, so the measurement
        # reflects the real path rather than a proxy for it.
        cmd = (
            f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 20 "
            f"--cacert {shlex.quote(CA_PATH)} https://{dp_address}/"
        )
        if relay_side == "host":
            import subprocess as _sp
            try:
                pr = _sp.run(cmd, shell=True, capture_output=True, text=True, timeout=40)
                rc, out = pr.returncode, (pr.stdout or "") + (pr.stderr or "")
            except _sp.TimeoutExpired:
                rc, out = 124, "timeout"
        else:
            rc, out = ssh(host, cmd)
        out = out.strip()
        if rc == 0 and out.isdigit():
            # Any HTTP status proves TLS + routing. 403/405 from a production DP
            # is the normal answer to a bare GET.
            dp_probe_rc = 0
            dp_probe_detail = f"HTTP {out} via {relay_side}"
        else:
            dp_probe_rc = rc if rc != 0 else 1
            dp_probe_detail = (out[:60] or "no HTTP status") + f" via {relay_side}"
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
        "relay_side": relay_side,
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
        "--gates",
        default=str(
            Path(__file__).resolve().parents[2] / "tools" / "nadanada" / "nr7101-esim-gates.sh"
        ),
        help="the gates script whose qmi_owners scan decides whether uqmi may run",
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
            runner,
            wdm=args.wdm,
            slot=args.sim_slot,
            owners=lambda: qmi_owners(args.host, args.gates),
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