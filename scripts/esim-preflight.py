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
import json
import os
import re
import subprocess
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from esim.reset_evidence import Unit, verify_record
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


def looks_like_usage(text: str) -> bool:
    """True only for text that is recognisably uqmi's own synopsis.

    Deliberately narrow. A transport error message such as
    "ssh: connect to host ... port 22: Connection timed out" must not qualify,
    or a failed call could satisfy a verb check by coincidence.
    """
    if not text:
        return False
    markers = ("Usage:", "--uim-get-sim-state", "--uim-power-off")
    return all(marker in text for marker in markers)


def find_lpac_paths(host: str, lpac_root: str) -> tuple[str, str]:
    """Resolve (library dir, curl driver) on the device.

    Two layouts exist in the wild and both must work:

        release tarball:  <root>/lib/lpac/lib     <root>/lib/lpac/driver/...
        installed unit:   <root>/lib              <root>/driver/...

    Guessing one shape made a healthy unit report "dependency closure not
    measured", which is the failure mode this whole module exists to avoid:
    an instrument that reports a problem where there is none. Resolve on the
    device and fall back to the tarball shape so a genuinely missing driver is
    still measured (and still fails).
    """
    a_lib, a_drv = f"{lpac_root}/lib/lpac/lib", f"{lpac_root}/lib/lpac/driver"
    b_lib, b_drv = f"{lpac_root}/lib", f"{lpac_root}/driver"

    def exists(path: str) -> bool:
        rc, out = ssh(host, f"[ -e {path}/driver_http_curl.so ] && echo yes")
        return rc == 0 and out.strip() == "yes"

    if exists(a_drv):
        return a_lib, f"{a_drv}/driver_http_curl.so"
    if exists(b_drv):
        return b_lib, f"{b_drv}/driver_http_curl.so"
    # Neither: return the tarball shape so ldd fails loudly rather than passing.
    return a_lib, f"{a_drv}/driver_http_curl.so"


def find_lpac_binary(host: str, lpac_root: str) -> str:
    """Resolve the lpac binary on the device, or return the default candidate.

    Returns a path that exists and is executable, preferring the bundle layout
    and falling back to the installer's locations. If nothing is found the
    default is returned so the probe still measures something real and reports
    "fails to run" rather than silently passing.
    """
    candidates = (
        f"{lpac_root}/bin/lpac",
        f"{lpac_root}/usr/bin/lpac",
        "/usr/bin/esim-lpac",
        "/usr/bin/lpac",
        "/opt/pin8/lpac",
    )
    quoted = " ".join(candidates)
    rc, out = ssh(host, f"for f in {quoted}; do [ -x \"$f\" ] && echo \"$f\" && break; done")
    found = out.strip().splitlines()[0].strip() if rc == 0 and out.strip() else ""
    return found or f"{lpac_root}/bin/lpac"


def ssl_context() -> ssl.SSLContext:
    """System roots plus the GSMA private CI bundle.

    Production SM-DP+ endpoints chain to GSMA's private roots, which are in no
    public trust store. Probing with a bare system context would report the DP
    unreachable on a perfectly good path — the same false negative that made
    lpac print "HTTP transport failed".
    """
    bundle = os.environ.get(
        "GSMA_CA_BUNDLE",
        str(Path(__file__).resolve().parents[1] / "tools/nadanada/gsma-ci-bundle.pem"),
    )
    ctx = ssl.create_default_context(cafile=bundle if Path(bundle).is_file() else None)
    return ctx


def probe_dp(dp_host: str) -> bool:
    """Is the SM-DP+ answering HTTP at all?

    Any HTTP status counts — a 403/405 is proof that TLS, DNS and routing work,
    which is the only question this answers. Only a transport failure (no
    response) means the path is broken. Distinguishing those is the whole point:
    "HTTP transport failed" from lpac must never again be confused with the DP
    refusing a credential.
    """
    try:
        with urllib.request.urlopen(
            f"https://{dp_host}/", timeout=25, context=ssl_context()
        ) as resp:
            return 200 <= resp.status < 500
    except urllib.error.HTTPError:
        return True          # a real status: transport is fine
    except Exception:        # noqa: BLE001 - any failure to reach means unreachable
        return False


def gather(host: str, lpac_root: str, evidence_path: str | None,
           dp_host: str = 'rsp-3104.idemia.io') -> dict:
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
    # Layouts differ between the release tarball (usr/lib/lpac/...) and the
    # installed unit (/usr/lib/lpac/{driver,lib}). Assuming one shape produced
    # "dependency closure not measured" on a unit whose bundle is healthy, so
    # both are resolved on the device rather than guessed here.
    lib, drv = find_lpac_paths(host, lpac_root)
    # The binary is NOT always at <root>/bin/lpac: the installed units carry it
    # at /usr/bin/lpac and /usr/bin/esim-lpac, and measuring a path that does not
    # exist reports "binary fails to run" for a bundle that is perfectly healthy.
    # Resolve it on the device from the candidates, and only then measure.
    binp = find_lpac_binary(host, lpac_root)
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
    # `uqmi --help` prints its usage and exits 1. Treating "rc != 0 means no
    # output" as a rule turned a healthy binary into three false blockers
    # (verb:--uim-power-off/-on missing while both work on the wire).
    #
    # But accepting any text on a failed call would be fail-open: a transport
    # error's message could contain a verb name and pass. Accept the usage only
    # when it is recognisably uqmi's own synopsis.
    if help_rc != 0 and not looks_like_usage(help_text):
        help_text = ""

    # Cold-reset evidence is only accepted when it can be BOUND to this unit,
    # this boot, this attempt, and a set of commands that all succeeded. A file
    # that merely contains "ready/{} /ready" is exactly what the independent
    # review used to authorize a download on the wrong unit, so shape alone
    # authorizes nothing.
    evidence = read_bound_evidence(host, evidence_path)

    # The HTTP path is measured, never assumed. Two failures were spent on
    # "HTTP transport failed" being read as a network fault when the real cause
    # was that no relay existed at all — the router has no WAN until a profile
    # is installed, so the TLS leg must happen on the host.
    wan_rc, wan_out = ssh(host, "ip route | grep -c '^default' || true")
    router_has_wan = wan_rc == 0 and wan_out.strip() not in ("", "0")
    relay_declared = bool(
        os.environ.get("LPAC_RELAY") or os.environ.get("LPAC_HTTP") == "stdio"
    )
    dp_reachable = probe_dp(dp_host) if relay_declared else None

    return {
        "env": env_present,
        "driver_preload_rc": preload_rc,
        "missing_sonames": sonames,
        "preload_is_discriminating": discriminating,
        "binary_runs": binary_runs,
        "uqmi_help": help_text,
        "sim_state_before": evidence.get("before"),
        "sim_state_powered_off": evidence.get("powered_off"),
        "sim_state_after": evidence.get("after"),
        "evidence_blockers": evidence.get("blockers", []),
        "relay_declared": relay_declared,
        "dp_reachable": dp_reachable,
        "router_has_wan": router_has_wan,
    }


def read_bound_evidence(host: str, path: str) -> dict:
    """Read, then BIND, the cold-reset record. Returns payloads or blockers.

    Any failure returns None payloads so the downstream gate cannot pass, and
    the reasons are surfaced rather than swallowed.
    """
    blockers: list[str] = []
    empty = {"before": None, "powered_off": None, "after": None, "blockers": blockers}

    record_file = Path(path)
    if not record_file.is_file():
        blockers.append(f"no cold-reset evidence at {path} — run esim-collect-reset.py")
        return empty
    try:
        record = json.loads(record_file.read_text())
    except (OSError, ValueError) as exc:
        blockers.append(f"cold-reset evidence unreadable: {exc}")
        return empty

    # Identity must be measured NOW on the device, not taken from the file.
    id_rc, id_out = ssh(host, "cat /tmp/sysinfo/board_name; cat /sys/class/net/eth0/address")
    if id_rc != 0:
        blockers.append(f"cannot read unit identity (rc={id_rc}); evidence cannot be bound")
        return empty
    parts = [line.strip() for line in id_out.splitlines() if line.strip()]
    if len(parts) < 2:
        blockers.append("unit identity incomplete; evidence cannot be bound")
        return empty
    unit = Unit(board=parts[0], mac=parts[1].lower())

    boot_rc, boot_out = ssh(host, "cat /proc/sys/kernel/random/boot_id")
    boot_id = boot_out.strip() if boot_rc == 0 else ""

    verdict = verify_record(record, unit, boot_id)
    if not verdict.ok:
        blockers.extend(verdict.reasons)
        return empty

    steps = {s["name"]: s for s in record.get("steps", []) if isinstance(s, dict)}
    return {
        "before": steps.get("baseline", {}).get("out"),
        "powered_off": steps.get("during_off", {}).get("out"),
        "after": steps.get("after", {}).get("out"),
        "blockers": blockers,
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
        "--dp",
        default="rsp-3104.idemia.io",
        help="SM-DP+ host used for the HTTP reachability probe",
    )
    ap.add_argument(
        "--evidence",
        default="/tmp/g3-evidence.json",
        help="cold-reset record produced by esim-collect-reset.py (bound to unit/boot/attempt)",
    )
    args = ap.parse_args(argv)

    facts = gather(args.host, args.lpac_root, args.evidence, args.dp)
    # Read, do NOT remove: popping the blockers here made the gate see an empty
    # list and pass while simultaneously printing "no cold-reset evidence" — a
    # fail-open introduced by the reporting code itself.
    for blocker in facts.get("evidence_blockers") or []:
        print(f"  evidence: {blocker}", file=sys.stderr)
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