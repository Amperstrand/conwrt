#!/usr/bin/env python3
"""lpac http-stdio relay for the NR7101 (RG502Q-EA).

Based on Amperstrand's `tools/nadanada/esim-http-relay/relay.py`, which defines
the protocol this speaks:

    request   {"type":"http","payload":{"url":..., "tx":<hex>,
                                        "headers":["K: V", ...]}}
    response  {"type":"http","payload":{"rcode":<int>, "rx":<hex>}}

Why a relay at all: the router has no WAN until a profile is installed, and its
own curl driver cannot complete a production SM-DP+ handshake. The APDU path
stays local and fast on the modem; the HTTPS leg happens here.

Two departures from the original, both deliberate:

* **The activation code is never an argv.** The original quotes every argument
  onto the remote command line, which puts the code in this process's argv and
  in the remote shell's. Here the sentinel `@@CODE@@` is substituted by the
  REMOTE shell from a 0600 file, so the code never appears in either.
* **The SM-DP+ is pinned by SPKI** in addition to CA verification. A relay that
  trusts the network defeats the point of relaying over TLS at all.

usage: lpac-relay.py -- <lpac args...>   (use @@CODE@@ for the activation code)
"""
from __future__ import annotations

import json
import os
import shlex
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CA_BUNDLE = os.environ.get("GSMA_CA_BUNDLE", str(REPO / "tools/nadanada/gsma-ci-bundle.pem"))

ROUTER = os.environ.get("NR7101_HOST", "root@192.168.1.1")
CODE_FILE = os.environ.get("NR7101_CODE_FILE", "/tmp/nd-act.txt")
AT_DEVICE = os.environ.get("NR7101_AT_DEVICE", "/dev/ttyUSB2")

# SPKI SHA-256 pins. A host not listed here is refused, not trusted.
PINS = {
    "rsp-3104.idemia.io": "9nsU/MYatMNCFsy1aHRmHKz54MLcHlbtsEkXII7qwq4=",
}


def ssl_context() -> ssl.SSLContext:
    """System roots plus the GSMA private CI bundle.

    Production SM-DP+ endpoints chain to GSMA's private roots, which are in no
    public trust store. Without them every handshake dies with "self-signed
    certificate in certificate chain".
    """
    ctx = ssl.create_default_context(cafile=CA_BUNDLE if Path(CA_BUNDLE).is_file() else None)
    return ctx


def _der_tlv(buf: bytes, i: int) -> tuple[int, int]:
    """Return (value_start, value_len) for the TLV at offset i."""
    i += 1  # tag
    length = buf[i]
    i += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[i:i + n], "big")
        i += n
    return i, length


def spki_pin(der_cert: bytes) -> str:
    """base64(SHA-256(SubjectPublicKeyInfo)) for a DER certificate."""
    import base64
    import hashlib

    start, _ = _der_tlv(der_cert, 0)          # Certificate SEQUENCE
    tbs_start, _ = _der_tlv(der_cert, start)   # TBSCertificate SEQUENCE
    j = tbs_start
    for _ in range(6):                         # version..subject
        vs, ln = _der_tlv(der_cert, j)
        j = vs + ln
    spki_start, ln = _der_tlv(der_cert, j)
    return base64.b64encode(hashlib.sha256(der_cert[j:spki_start + ln]).digest()).decode()


def verify_host(host: str) -> None:
    if host not in PINS:
        raise SystemExit(f"[relay] no SPKI pin for {host} — refusing to relay")
    import socket

    ctx = ssl_context()
    with socket.create_connection((host, 443), timeout=20) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            if not der:
                raise SystemExit(f"[relay] no certificate presented by {host}")
            got = spki_pin(der)
    if got != PINS[host]:
        raise SystemExit(f"[relay] SPKI pin MISMATCH for {host}: {got}")


def relay_request(payload: dict) -> dict:
    url = payload["url"]
    tx_hex = payload.get("tx") or ""
    headers = payload.get("headers") or []

    data = bytes.fromhex(tx_hex) if tx_hex else None
    req = urllib.request.Request(url, data=data, method="POST" if data else "GET")
    for h in headers:
        name, _, value = h.partition(":")
        if name.strip().lower() in ("host", "content-length"):
            continue
        req.add_header(name.strip(), value.strip())

    host = urllib.parse.urlparse(url).hostname or ""
    try:
        with urllib.request.urlopen(req, context=ssl_context(), timeout=60) as resp:
            body, rcode = resp.read(), resp.status
    except urllib.error.HTTPError as exc:
        body, rcode = exc.read(), exc.code
    except Exception as exc:  # noqa: BLE001 — reported to lpac as a failure
        print(f"[relay] HTTP ERROR {host}: {exc}", file=sys.stderr, flush=True)
        body, rcode = b"", -1

    print(f"[relay] {host}{urllib.parse.urlparse(url).path} -> {rcode} ({len(body)}B)",
          file=sys.stderr, flush=True)
    return {"type": "http", "payload": {"rcode": rcode, "rx": body.hex()}}


def remote_command(args: list[str]) -> str:
    quoted = []
    for arg in args:
        if arg == "@@CODE@@":
            # Substituted by the REMOTE shell from a 0600 file, so the code never
            # reaches this argv, the remote command line, or a transcript.
            quoted.append('"$(cat %s)"' % shlex.quote(CODE_FILE))
        else:
            quoted.append(shlex.quote(arg))

    env = (
        f"export LPAC_APDU=at_csim LPAC_APDU_AT_HEX=UPPER "
        f"LPAC_APDU_AT_DEVICE={AT_DEVICE} LPAC_HTTP=stdio"
    )
    for var in ("LPAC_APDU_AT_TIMEOUT_MS", "LPAC_DEBUG_ES10B", "LPAC_APDU_DEBUG"):
        if os.environ.get(var):
            env += f" {var}={os.environ[var]}"
    return env + " ; exec lpac " + " ".join(quoted)


def main(argv: list[str]) -> int:
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2

    ssh = ["ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes", ROUTER,
           remote_command(argv)]
    proc = subprocess.Popen(ssh, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, bufsize=1)
    assert proc.stdin is not None and proc.stdout is not None

    verified: set[str] = set()
    for line in proc.stdout:
        line = line.rstrip()
        if line:
            print(f"[lpac] {line}", flush=True)
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if msg.get("type") != "http":
            continue

        payload = msg["payload"]
        host = urllib.parse.urlparse(payload["url"]).hostname or ""
        if host not in verified:
            verify_host(host)   # fail closed before any bytes leave this host
            verified.add(host)

        proc.stdin.write(json.dumps(relay_request(payload)) + "\n")
        proc.stdin.flush()

    proc.wait()
    print(f"[relay] lpac exited rc={proc.returncode}", file=sys.stderr, flush=True)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
