#!/usr/bin/env python3
"""lpac http-stdio relay (generic): relay.py -- <lpac args...>
Runs lpac ON the router (at_csim) and serves its SM-DP+ HTTP requests locally.

Where this runs / when it can't:
  - Host-side by design: a unit with no installed profile has no WAN, so SM-DP+
    HTTP/TLS must terminate on a host that has WAN. Running relay.py on the
    router itself cannot reach the SM-DP+.
  - Wrong-side failure: `es9p_initiate_authentication: HTTP transport failed`
    reads like a server bug, but is a prerequisite / wrong-side (or TLS/routing)
    fault before BPP creation.
  - Two free proofs to run before spending an activation code:
      1. Bare GET to the SM-DP+ from the relay host (e.g. `make esim-dp-reach`):
         any HTTP status passes (403/405 is normal); a TLS error or timeout does not.
      2. Full pre-BPP exchange with a bogus matching ID (e.g. `make esim-bogus-proof`)
         that must end in `Refused`.
  - Stdio wire protocol (one JSON line each way):
    `{"type":"http","payload":{"url","tx","headers"}} -> {"type":"http","payload":{"rcode","rx"}}`
    so a relay that parses but never replies is distinguishable from one on the wrong side.
  - SSH host key note: the router hop passes `StrictHostKeyChecking=no` (not changed
    here; keep this in mind before pointing it at a shared L2).
  - SPKI pins (folded from the felixfelix relay work, #1355): a host in the PINS
    table is verified against its pin on first use — a mismatch stops the relay
    before any ES9+ bytes leave this host. An unpinned host is refused when
    NADANADA_RELAY_REQUIRE_PIN=1 and warned about otherwise.
  - The `@@CODE@@` argument sentinel: substituted by the REMOTE shell from a 0600
    file (NADANADA_CODE_FILE, default /tmp/nadanada-code.txt), so the
    activation-code credential never appears in an argv, a command line, or a
    transcript. Stage the file over ssh's stdin before the download.

Host variables: NADANADA_ROUTER (ssh destination), NADANADA_AT_DEVICE (the router-side
AT port), NADANADA_CA_BUNDLE (PEM for the SM-DP+ TLS check), NADANADA_RELAY_STOP_BEFORE
(an ES9+ function the relay answers itself instead of sending it to the SM-DP+),
NADANADA_RELAY_REQUIRE_PIN (refuse unpinned SM-DP+ hosts), NADANADA_CODE_FILE (the
remote file `@@CODE@@` becomes). The lpac variables in PASSTHROUGH_ENV are forwarded
to the router only when set on this host."""
import os, re, subprocess, json, sys, urllib.request, urllib.parse, ssl
import base64, hashlib, socket, shlex

CTX = os.environ.get(
    "NADANADA_CA_BUNDLE",
    str(__import__("pathlib").Path(__file__).resolve().parent.parent / "gsma-ci-bundle.pem"),
)
SSH = ["ssh", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=no",
       os.environ.get("NADANADA_ROUTER", "root@192.168.1.1")]
# lpac variables forwarded to the router only when set on the relay host: the at_csim
# per-AT-command deadline and the diagnostic switches. Unset means not sent, so the
# router's lpac keeps its own defaults. What each switch prints (lpac at the r3 release
# commit and later):
#   LPAC_APDU_AT_DEBUG   every AT line sent and received (AT_DEBUG_TX / AT_DEBUG_RX, on
#                        stderr) — the only switch that shows the MANAGE CHANNEL exchange
#   LPAC_APDU_DEBUG      APDUs as hex, once a card session is up (never that exchange)
#   LPAC_HTTP_DEBUG      the SM-DP+ requests and responses
#   LPAC_DEBUG_ES10B     the card's raw replies during a download
PASSTHROUGH_ENV = ("LPAC_APDU_AT_TIMEOUT_MS", "LPAC_APDU_AT_DEBUG", "LPAC_APDU_DEBUG", "LPAC_HTTP_DEBUG",
                   "LPAC_DEBUG_ES10B")
# every word joins ONE remote shell command line: a value outside this set would be
# split or interpreted there
FORWARDED_VALUE = re.compile(r"^[A-Za-z0-9_./:-]+$")
# NADANADA_RELAY_STOP_BEFORE=<ES9+ function>: that one request is answered on the unit's stdin
# with an injected failure and is never sent to the SM-DP+. With getBoundProfilePackage this makes
# `profile download` an order-liveness check: authenticateClient still reaches the SM-DP+ (a
# spent order is refused there, 8.2.6/3.8) and an alive one stops before a package is issued.
# Everything before the stop IS sent — this is not a dry run of those steps.
STOP_NAME = re.compile(r"^[A-Za-z]+$")


def forwarded(name, value):
    """NAME=value as one word of the remote command line."""
    if not FORWARDED_VALUE.match(value):
        print(f"relay: refusing to forward {name}={value!r}: the remote shell would interpret it",
              file=sys.stderr, flush=True)
        sys.exit(1)
    return f"{name}={value}"


def remote_env(environ):
    """The VAR=value words that precede lpac on the router's command line."""
    env = ["LPAC_APDU=at_csim", "LPAC_APDU_AT_HEX=UPPER",
           forwarded("LPAC_APDU_AT_DEVICE", environ.get("NADANADA_AT_DEVICE", "/dev/ttyUSB2")),
           "LPAC_HTTP=stdio"]
    for name in PASSTHROUGH_ENV:
        value = environ.get(name)
        if value:
            env.append(forwarded(name, value))
    return env


# The activation-code sentinel and the file the remote shell substitutes it
# from. See quote_args.
CODE_SENTINEL = "@@CODE@@"
CODE_FILE = os.environ.get("NADANADA_CODE_FILE", "/tmp/nadanada-code.txt")

# SPKI SHA-256 pins for the production SM-DP+ endpoints this relay has carried
# live traffic for (folded from the felixfelix relay work, #1355). A pinned
# host is verified on first use; a mismatch stops the relay before any ES9+
# bytes leave this host. A host NOT in the table is refused when
# NADANADA_RELAY_REQUIRE_PIN=1 (the provisioner sets this) and warned about
# otherwise — CA verification alone is weaker than a pin, and the relay should
# say so rather than imply one happened.
PINS = {
    "rsp-3104.idemia.io": "9nsU/MYatMNCFsy1aHRmHKz54MLcHlbtsEkXII7qwq4=",
}


def _der_tlv(buf: bytes, i: int) -> tuple[int, int]:
    """(value_start, value_len) for the DER TLV at offset i."""
    i += 1  # tag
    length = buf[i]
    i += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[i:i + n], "big")
        i += n
    return i, length


def spki_pin(der_cert: bytes) -> str:
    """base64(SHA-256(SubjectPublicKeyInfo)) for a DER certificate.

    Minimal DER walk: the SPKI is the 7th TLV of the certificate (version,
    serial, sigalg, issuer, validity, subject, subjectPublicKeyInfo).
    """
    start, _ = _der_tlv(der_cert, 0)            # Certificate SEQUENCE
    tbs_start, _ = _der_tlv(der_cert, start)    # TBSCertificate SEQUENCE
    j = tbs_start
    for _ in range(6):
        vs, ln = _der_tlv(der_cert, j)
        j = vs + ln
    spki_start, ln = _der_tlv(der_cert, j)
    return base64.b64encode(hashlib.sha256(der_cert[j:spki_start + ln]).digest()).decode()


def verify_host(host: str) -> None:
    """Pin check on first use, before any request is relayed.

    A pinned host must present the pinned SPKI (the CA chain is verified by
    the same handshake); an unpinned host is refused when pins are required
    and warned about otherwise. Fails closed: no verification, no bytes.
    """
    if host not in PINS:
        if os.environ.get("NADANADA_RELAY_REQUIRE_PIN") == "1":
            print(f"relay: no SPKI pin for {host} and pins are required (NADANADA_RELAY_REQUIRE_PIN=1) — refusing to relay",
                  file=sys.stderr, flush=True)
            sys.exit(3)
        print(f"relay: WARNING: no SPKI pin for {host} — relaying on CA verification alone",
              file=sys.stderr, flush=True)
        return
    ctx = ssl.create_default_context(cafile=CTX)
    with socket.create_connection((host, 443), timeout=20) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            if not der:
                print(f"relay: no certificate presented by {host}", file=sys.stderr, flush=True)
                sys.exit(3)
            got = spki_pin(der)
    if got != PINS[host]:
        print(f"relay: SPKI pin MISMATCH for {host}: {got} != {PINS[host]}", file=sys.stderr, flush=True)
        sys.exit(3)


def quote_args(args):
    """The lpac arguments, each one word to the remote shell whatever they contain.

    The one exception is the ``@@CODE@@`` sentinel (folded from the felixfelix
    relay work, #1355): the activation-code credential — the matching ID is
    what spends the order — is substituted by the REMOTE shell from a 0600
    file, so it never appears in this process's argv, in the remote command
    line, or in a transcript. Stage it first over ssh's stdin:

        printf '%s' "$MATCH" | ssh root@unit "cat > /tmp/nadanada-code.txt && chmod 600 /tmp/nadanada-code.txt"

    NADANADA_CODE_FILE names the file (default /tmp/nadanada-code.txt).
    """
    words = []
    for a in args:
        if a == CODE_SENTINEL:
            words.append('"$(cat %s)"' % shlex.quote(CODE_FILE))
        else:
            words.append("'" + a.replace("'", "'\\''") + "'")
    return " ".join(words)


def remote_cmd(args, environ):
    """ssh's argv: the connection options and destination, then the router's one command line."""
    return SSH + [" ".join(remote_env(environ)) + f" lpac {quote_args(args)}"]


def stop_before(environ):
    """The ES9+ function to stop before, or None. Anything but a function name is refused:
    the value is compared with the URL's last path element and echoed in the injected body."""
    name = environ.get("NADANADA_RELAY_STOP_BEFORE")
    if not name:
        return None
    if not STOP_NAME.match(name):
        print(f"relay: refusing NADANADA_RELAY_STOP_BEFORE={name!r}: not an ES9+ function name",
              file=sys.stderr, flush=True)
        sys.exit(2)
    return name


def stop_reply(name):
    """What the unit gets instead of the SM-DP+'s answer: an ES9+ failure that names the relay,
    so it cannot be mistaken for the server's verdict in lpac's output."""
    return json.dumps({"header": {"functionExecutionStatus": {
        "status": "Failed",
        "statusCodeData": {"subjectCode": "0.0", "reasonCode": "0.0",
                           "message": f"stopped by the relay before {name} (NADANADA_RELAY_STOP_BEFORE)"},
    }}}).encode()


def main():
    args = sys.argv[1:]
    if args and args[0] == "--":
        args = args[1:]
    if not args:
        print("usage: relay.py -- <lpac args, e.g. 'notification process -a'>", flush=True)
        sys.exit(2)
    stop = stop_before(os.environ)
    cmd = remote_cmd(args, os.environ)
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, bufsize=1)
    assert p.stdin is not None and p.stdout is not None
    print(f"[relay] lpac {' '.join(args)}", flush=True)
    verified: set[str] = set()
    for line in p.stdout:
        line = line.rstrip()
        if line:
            print(f"[lpac] {line}", flush=True)
        try:
            j = json.loads(line)
        except Exception:
            continue
        if not isinstance(j, dict) or j.get("type") != "http":
            continue
        pl = j["payload"]
        url, tx_hex = pl["url"], pl.get("tx") or ""
        headers = pl.get("headers") or []
        # Pin check on first use of a host, before any request — stopped or
        # not — is relayed: the SPKI pin must hold before bytes move.
        host = urllib.parse.urlparse(url).hostname or ""
        if host and host not in verified:
            verify_host(host)
            verified.add(host)
        if stop and url.rsplit("/", 1)[-1] == stop:
            body, rcode = stop_reply(stop), 200
            print(f"[relay] {url} -> not sent: stopped before {stop}", flush=True)
        else:
            data = bytes.fromhex(tx_hex) if tx_hex else None
            req = urllib.request.Request(url, data=data, method="POST" if data else "GET")
            for h in headers:
                k, _, v = h.partition(":")
                if k.strip().lower() in ("host", "content-length"):
                    continue
                req.add_header(k.strip(), v.strip())
            ctx = ssl.create_default_context(cafile=CTX)
            try:
                r = urllib.request.urlopen(req, context=ctx, timeout=30)
                body, rcode = r.read(), r.status
            except urllib.error.HTTPError as e:
                body, rcode = e.read(), e.code
            except Exception as e:
                print(f"[relay] HTTP ERROR {url}: {e}", flush=True)
                body, rcode = b"", -1
            print(f"[relay] {url} -> {rcode} ({len(body)}B)", flush=True)
        resp = {"type": "http", "payload": {"rcode": rcode, "rx": body.hex()}}
        p.stdin.write(json.dumps(resp) + "\n")
        p.stdin.flush()
    p.wait()
    print(f"[relay] lpac exited rc={p.returncode}", flush=True)
    sys.exit(p.returncode)


if __name__ == "__main__":
    main()
