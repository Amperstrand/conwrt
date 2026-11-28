#!/usr/bin/env python3
"""Run lpac on the router with HTTP relayed to this host.

Router has no WAN; its AT port is fast and local. So:
  - APDU stays local on the router (LPAC_APDU=at, /dev/ttyUSB2)
  - HTTP is relayed: lpac writes JSON to stdout, we do HTTPS here, write back

Wires up:  ssh 'router lpac ...' <-> this relay <-> internet

usage: run_lpac_relay.py <lpac-args...>
"""
import os
import json
import base64
import hashlib
import http.client
import shlex
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.request

KH = os.environ.get("LPAC_RELAY_KNOWN_HOSTS", os.path.expanduser("~/.ssh/known_hosts"))
AT_DEVICE = os.environ.get("LPAC_RELAY_AT_DEVICE", "/dev/ttyUSB2")
ROUTER = os.environ["LPAC_RELAY_ROUTER"]   # e.g. root@<router-lan-ip>

SSH = ["ssh", "-T", "-o", "BatchMode=yes", "-o", f"UserKnownHostsFile={KH}",
       "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8", ROUTER]


# SPKI pins come from a local file, never committed. One "host pin" per line.
# A pin is the base64 sha256 of the peer's SubjectPublicKeyInfo; derive it with:
#   openssl s_client -connect HOST:443 -servername HOST </dev/null 2>/dev/null \
#     | openssl x509 -outform der | openssl x509 -inform der -pubkey -noout \
#     | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
PINS_FILE = os.environ.get("LPAC_RELAY_PINS", "lpac-relay-pins.txt")


def _load_pins(path):
    pins = {}
    try:
        with open(path) as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                host, _, pin = line.partition(" ")
                if host and pin:
                    pins[host.strip()] = pin.strip()
    except FileNotFoundError:
        pass
    return pins


PINS = _load_pins(PINS_FILE)
HTTP_LOG = os.environ.get("LPAC_RELAY_LOG", "http-exchange.log")


def _spki_sha256(der):
    """SPKI digest of a DER cert via openssl (avoids a cryptography dependency)."""
    p = subprocess.run(["openssl", "x509", "-inform", "der", "-pubkey", "-noout"],
                       input=der, capture_output=True)
    if p.returncode != 0:
        raise RuntimeError("openssl could not parse peer certificate")
    p2 = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "der"],
                        input=p.stdout, capture_output=True)
    if p2.returncode != 0:
        raise RuntimeError("openssl could not derive SPKI")
    return base64.b64encode(hashlib.sha256(p2.stdout).digest()).decode()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS with a pinned SPKI, for RSPs behind a GSMA-private CA.

    The SM-DP+ presents `GSM Association - RSP2 Root CI1` and sends no
    intermediate, so ordinary CA verification cannot succeed. lpac's own curl
    driver responds by disabling verification entirely
    (CURLOPT_SSL_VERIFYPEER=0); this relay instead pins the exact public key,
    which is stricter than a public CA check for a single known host.
    """

    def connect(self):
        pin = PINS.get(self.host)
        if pin is not None:
            # Private-CA host: skip CA chain validation (it cannot succeed) and
            # substitute an exact SPKI pin, which is stricter for one known host.
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self.sock = ctx.wrap_socket(socket.create_connection(
                (self.host, self.port), self.timeout), server_hostname=self.host)
            der = self.sock.getpeercert(binary_form=True)
            got = _spki_sha256(der)
            if got != pin:
                self.sock.close()
                raise ssl.SSLError(
                    f"SPKI pin mismatch for {self.host}: expected {pin}, got {got}")
            return
        super().connect()


def _https(url, body, headers):
    from urllib.parse import urlparse
    u = urlparse(url)
    if u.scheme != "https":
        raise ValueError("relay only speaks https")
    conn = _PinnedHTTPSConnection(u.hostname, u.port or 443, timeout=120)
    path = u.path + (("?" + u.query) if u.query else "")
    conn.request("POST" if body else "GET", path, body=body or None, headers=headers)
    r = conn.getresponse()
    return r.status, r.read()


def do_http(payload):
    url = payload.get("url")
    tx_hex = payload.get("tx") or ""
    headers = payload.get("headers") or []
    body = bytes.fromhex(tx_hex) if tx_hex else b""

    hdrs = {}
    for h in headers:
        if ":" in h:
            k, v = h.split(":", 1)
            hdrs[k.strip()] = v.strip()
    if body and not any(k.lower() == "content-type" for k in hdrs):
        hdrs["Content-Type"] = "application/json"

    try:
        rcode, rx = _https(url, body, hdrs)
    except Exception as e:
        print(f"[relay] error {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        rx, rcode = b"", 500

    print(f"[relay] {url} -> {rcode} ({len(rx)}B)", file=sys.stderr, flush=True)
    # Persist every exchange so a refusal can be read instead of guessed at.
    try:
        import time as _t
        with open(HTTP_LOG, "a") as fh:
            fh.write(f"=== {_t.strftime('%Y-%m-%dT%H:%M:%S')} {url} -> {rcode}\n")
            fh.write(f"req({len(body)}B): {body[:2000].decode('utf-8','replace')}\n")
            fh.write(f"rsp({len(rx)}B): {rx.decode('utf-8','replace')}\n\n")
    except Exception as e:
        print(f"[relay] log error {e}", file=sys.stderr, flush=True)
    return {"type": "http", "payload": {"rcode": rcode, "rx": rx.hex()}}


def main():
    args = sys.argv[1:]
    # Ensure the port is in blocking-read mode first: lpac v2.3.0's at_expect()
    # spins forever if fgets() returns NULL (VMIN=0 non-blocking reads).
    # MUST run in the SAME ssh session as lpac: setting termios in a separate
    # session and letting it close leaves the port back in cooked mode, which
    # makes lpac's AT+CCHO fail with "Device missing AT+CCHO support".
    # ...

    # IMPORTANT: shell-quote every argument. Activation codes contain '$'
    # (LPA:1$host$matchingId), which the remote shell would otherwise expand as
    # a variable — silently turning 'LPA:1$rsp.example.com$TOKEN' into
    # 'LPA:1.example.com-TOKEN' and producing a bogus "activation_code: invalid".
    # Forward the ES10B diagnostic switch into the remote export line: env vars
    # set here do NOT propagate through ssh, so without this lpac on the router
    # never sees LPAC_DEBUG_ES10B and the hex dump silently never fires.
    dbg = ""
    for _v in ("LPAC_DEBUG_ES10B", "LIBEUICC_DEBUG_APDU", "AT_DEBUG", "LPAC_CUSTOM_ES10X_MSS"):
        if os.environ.get(_v):
            dbg += " %s=%s" % (_v, os.environ[_v])
    # Keep the activation code out of every argv: the sentinel is substituted by
    # the REMOTE shell from a 0600 file, so the code never appears on this
    # process's command line, in bash history, or in the session transcript.
    CODE_FILE = os.environ.get("LPAC_RELAY_CODE_FILE", "")  # empty = pass args as-is
    quoted = []
    for a in args:
        if a == "@@CODE@@" and CODE_FILE:
            quoted.append('"$(cat %s)"' % CODE_FILE)
        else:
            quoted.append(shlex.quote(a))
    remote = (
        "/usr/bin/ttymode %s 115200 1 >/dev/null 2>&1; " % AT_DEVICE
        + "export LPAC_APDU=at LPAC_APDU_AT_DEVICE=%s LPAC_HTTP=stdio" % AT_DEVICE
        + dbg
        + "; "
        + "exec /usr/bin/lpac "
        + " ".join(quoted)
    )
    p = subprocess.Popen(SSH + [remote], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)

    # All three pipes are requested explicitly above, so they are never None;
    # bind them once and assert so the type checker agrees.
    assert p.stdin is not None and p.stdout is not None and p.stderr is not None
    p_in, p_out, p_err = p.stdin, p.stdout, p.stderr

    # Drain stderr on a thread: the router's stderr carries lpac's diagnostics
    # (AT_DEBUG, ES10B_RX), and piping it without draining would deadlock once
    # the pipe buffer fills.
    import threading

    def _drain(stream):
        for ln in stream:
            sys.stderr.write(ln)
        sys.stderr.flush()

    _t = threading.Thread(target=_drain, args=(p_err,), daemon=True)
    _t.start()

    for line in p_out:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            print(line, flush=True)          # normal lpac result line
            continue
        if msg.get("type") == "http":
            rep = do_http(msg.get("payload") or {})
            p_in.write(json.dumps(rep) + "\n")
            p_in.flush()
        else:
            print(json.dumps(msg), flush=True)   # progress/lpa results
    p.wait()
    _t.join(timeout=10)   # let buffered stderr finish before we exit
    return p.returncode


if __name__ == "__main__":
    sys.exit(main())
