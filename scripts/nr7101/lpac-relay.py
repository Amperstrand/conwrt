#!/usr/bin/env python3
"""Run lpac on the router, relaying HTTP to this host.

Why this exists: the router has no WAN until a profile is installed, and its
own curl driver cannot complete a production SM-DP+ handshake. So the APDU path
stays local and fast on the modem, while the HTTPS leg happens here.

    router: lpac (at_csim)  --JSON over stdin/stdout-->  this host --TLS--> SM-DP+

Protocol: `LPAC_HTTP=stdio` makes lpac read requests as JSON on stdin and write
responses as JSON on stdout. We forward each one over real TLS and hand back the
reply.

Security notes
--------------
* The activation code is NEVER an argument. It is read on the router from a
  0600 file via `$(cat ...)` inside the remote shell, so it never appears in this
  process's argv, in shell history, or in a transcript.
* The SM-DP+ certificate is pinned by SPKI. A relay that blindly trusts the
  network would make the pinning pointless.
* Every run is bounded by the SIGTERM wrapper; never SIGKILL, which strands the
  modem's logical channel and makes the next APDU fail with 6985.

usage: run_lpac_relay.py <lpac-args...>   (use @@CODE@@ where the code goes)
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shlex
import ssl
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROUTER = os.environ.get("NR7101_HOST", "root@192.168.1.1")
KH = os.environ.get("NR7101_KNOWN_HOSTS", "/home/c08r4d0r/.ssh/known_hosts")
CODE_FILE = os.environ.get("NR7101_CODE_FILE", "/tmp/nd5-act.txt")

# Installed layout on this unit (see esim_lpac role): binary in /usr/bin,
# libraries and drivers under /usr/lib/lpac.
LPAC_BIN = os.environ.get("LPAC_BIN", "/usr/bin/esim-lpac")
LPAC_HOME = os.environ.get("LPAC_HOME", "/usr/lib/lpac")
TMO = os.environ.get("LPAC_TMO", "/tmp/tmo")
GRACE = os.environ.get("LPAC_TMO_GRACE", "10")
LIMIT = os.environ.get("LPAC_TMO_MS", "600000")

# SPKI pins for known SM-DP+ hosts. A production handshake that cannot be
# verified must fail, not silently proceed.
PINS = {
    "rsp-3104.idemia.io": "9nsU/MYatMNCFsy1aHRmHKz54MLcHlbtsEkXII7qwq4=",
}

# Production SM-DP+ endpoints chain to the GSMA private CI roots, which are not
# in any public trust store. Without this bundle every handshake dies with
# "self-signed certificate in certificate chain" — and a relay that skipped
# verification instead would silently defeat the SPKI pin below.
CA_BUNDLE = os.environ.get(
    "GSMA_CA_BUNDLE",
    str(Path(__file__).resolve().parents[2] / "tools/nadanada/gsma-ci-bundle.pem"),
)


def ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if Path(CA_BUNDLE).is_file():
        ctx.load_verify_locations(CA_BUNDLE)
    else:
        print(f"[relay] WARNING: GSMA bundle missing at {CA_BUNDLE}", file=sys.stderr)
    return ctx


def spki_pin(der_cert: bytes) -> str:
    """base64 SHA-256 of the certificate's SubjectPublicKeyInfo."""
    # Minimal DER walk to the SPKI: SEQUENCE { SEQUENCE(tbs) ... }
    def read_tlv(buf: bytes, i: int) -> tuple[int, int, int]:
        tag = buf[i]
        i += 1
        length = buf[i]
        i += 1
        if length & 0x80:
            n = length & 0x7F
            length = int.from_bytes(buf[i:i + n], "big")
            i += n
        return tag, i, length

    _, i, _ = read_tlv(der_cert, 0)          # Certificate SEQUENCE
    _, i2, tbs_len = read_tlv(der_cert, i)   # TBSCertificate SEQUENCE
    j = i2
    # tbs fields: [0] version, serial, sigalg, issuer, validity, subject,
    #             subjectPublicKeyInfo
    for _ in range(6):
        _, j, ln = read_tlv(der_cert, j)
        j += ln
    start = j
    _, k, ln = read_tlv(der_cert, start)
    spki = der_cert[start:k + ln]
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()


def https_json(url: str, body: bytes) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, context=ssl_context(), timeout=90) as resp:
        return resp.status, resp.read()


def relay_one(request: dict) -> dict:
    url = request.get("url", "")
    tx = request.get("tx", "")
    headers = request.get("headers") or {}

    parsed = urllib.parse.urlparse(url)
    host = (parsed.netloc or "").split(":")[0]

    body = tx.encode() if isinstance(tx, str) else tx
    if isinstance(headers, dict) and headers.get("Content-Type") == "base64":
        body = base64.b64decode(tx)

    try:
        status, data = https_json(url, body)
    except urllib.error.HTTPError as exc:
        status, data = exc.code, exc.read()
    except Exception as exc:  # noqa: BLE001 - surfaced to lpac as a failure
        print(f"[relay] transport error for {host}: {exc}", file=sys.stderr)
        return {"code": -1, "message": f"HTTP transport failed: {exc}"}

    return {
        "code": 0,
        "message": "success",
        "data": base64.b64encode(data).decode(),
        "status": status,
    }


def check_pin(host: str) -> None:
    """Refuse to relay to a host we cannot verify."""
    pinned = PINS.get(host)
    if pinned is None:
        print(f"[relay] no SPKI pin for {host} — refusing to relay", file=sys.stderr)
        raise SystemExit(3)
    ctx = ssl_context()
    with ctx.wrap_socket(__import__("socket").socket(), server_hostname=host) as s:
        s.settimeout(20)
        s.connect((host, 443))
        der = s.getpeercert(binary_form=True)
    got = spki_pin(der)
    if got != pinned:
        raise SystemExit(f"[relay] SPKI pin mismatch for {host}: {got}")


def build_remote(args: list[str]) -> str:
    dbg = ""
    for var in ("LPAC_DEBUG_ES10B", "LPAC_APDU_DEBUG", "LPAC_APDU_AT_DEBUG"):
        if os.environ.get(var):
            dbg += f" {var}={os.environ[var]}"

    quoted = []
    for arg in args:
        if arg == "@@CODE@@":
            # Substituted on the ROUTER from a 0600 file: the code never appears
            # in this argv, in shell history, or in a transcript.
            quoted.append('"$(cat %s)"' % shlex.quote(CODE_FILE))
        else:
            quoted.append(shlex.quote(arg))

    env = (
        f"export LPAC_APDU=at_csim LPAC_APDU_AT_HEX=UPPER "
        f"LPAC_APDU_AT_DEVICE=/dev/ttyUSB2 LPAC_HTTP=stdio "
        f"LPAC_DRIVER_HOME={LPAC_HOME} LD_LIBRARY_PATH={LPAC_HOME}/lib"
        f"{dbg};"
    )
    return f"{env} exec {TMO} -k {GRACE} {LIMIT} -- {LPAC_BIN} " + " ".join(quoted)


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2

    ssh = ["ssh", "-T", "-o", "BatchMode=yes",
           "-o", f"UserKnownHostsFile={KH}",
           "-o", "StrictHostKeyChecking=yes",
           "-o", "ConnectTimeout=10", ROUTER, build_remote(argv)]

    proc = subprocess.Popen(ssh, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, bufsize=1)
    # All three streams were requested with text=True, so they exist; bind
    # them for the type checker (Popen types the pipes as Optional).
    proc_stdin, proc_stdout, proc_stderr = proc.stdin, proc.stdout, proc.stderr
    assert proc_stdin is not None and proc_stdout is not None and proc_stderr is not None

    def drain() -> None:
        for line in proc_stderr:
            sys.stderr.write(line)
            sys.stderr.flush()

    threading.Thread(target=drain, daemon=True).start()

    pinned_hosts: set[str] = set()
    for line in proc_stdout:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            # lpac's own result lines are also JSON, but pass anything through
            sys.stdout.write(line + "\n")
            sys.stdout.flush()
            continue

        if msg.get("type") == "http":
            req = msg.get("payload", {})
            host = req.get("url", "").split("/")[2].split(":")[0] if "//" in req.get("url", "") else ""
            if host and host not in pinned_hosts:
                check_pin(host)
                pinned_hosts.add(host)
            reply = relay_one(req)
            proc_stdin.write(json.dumps(reply) + "\n")
            proc_stdin.flush()
        else:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()

    return proc.wait()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
