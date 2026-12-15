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

Host variables: NADANADA_ROUTER (ssh destination), NADANADA_AT_DEVICE (the router-side
AT port), NADANADA_CA_BUNDLE (PEM for the SM-DP+ TLS check), NADANADA_RELAY_STOP_BEFORE
(an ES9+ function the relay answers itself instead of sending it to the SM-DP+). The lpac
variables in PASSTHROUGH_ENV are forwarded to the router only when set on this host."""
import os, re, subprocess, json, sys, urllib.request, ssl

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


def quote_args(args):
    """The lpac arguments, each one word to the remote shell whatever they contain."""
    return " ".join("'" + a.replace("'", "'\\''") + "'" for a in args)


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
