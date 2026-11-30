#!/usr/bin/env python3
"""lpac http-stdio relay (generic): relay.py -- <lpac args...>
Runs lpac ON the router (at_csim) and serves its SM-DP+ HTTP requests locally."""
import os, subprocess, json, sys, urllib.request, ssl

CTX = os.environ.get(
    "NADANADA_CA_BUNDLE",
    str(__import__("pathlib").Path(__file__).resolve().parent.parent / "gsma-ci-bundle.pem"),
)
SSH = ["ssh", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=no",
       os.environ.get("NADANADA_ROUTER", "root@192.168.1.1")]
args = sys.argv[1:]
if args and args[0] == "--":
    args = args[1:]
if not args:
    print("usage: relay.py -- <lpac args, e.g. 'notification process -a'>", flush=True)
    sys.exit(2)
quoted = " ".join("'" + a.replace("'", "'\\''") + "'" for a in args)
env = ["LPAC_APDU=at_csim", "LPAC_APDU_AT_HEX=UPPER",
       "LPAC_APDU_AT_DEVICE=" + os.environ.get("NADANADA_AT_DEVICE", "/dev/ttyUSB2"), "LPAC_HTTP=stdio"]
# pass through the at_csim per-APDU deadline override when set on the relay host
if os.environ.get("LPAC_APDU_AT_TIMEOUT_MS"):
    env.append("LPAC_APDU_AT_TIMEOUT_MS=" + os.environ["LPAC_APDU_AT_TIMEOUT_MS"])
cmd = SSH + [" ".join(env) + f" lpac {quoted}"]
p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                     stderr=subprocess.STDOUT, text=True, bufsize=1)
print(f"[relay] lpac {' '.join(args)}", flush=True)
for line in p.stdout:
    line = line.rstrip()
    if line:
        print(f"[lpac] {line}", flush=True)
    try:
        j = json.loads(line)
    except Exception:
        continue
    if j.get("type") != "http":
        continue
    pl = j["payload"]
    url, tx_hex = pl["url"], pl.get("tx") or ""
    headers = pl.get("headers") or []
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
    resp = {"type": "http", "payload": {"rcode": rcode, "rx": body.hex()}}
    p.stdin.write(json.dumps(resp) + "\n")
    p.stdin.flush()
    print(f"[relay] {url} -> {rcode} ({len(body)}B)", flush=True)
p.wait()
print(f"[relay] lpac exited rc={p.returncode}", flush=True)
