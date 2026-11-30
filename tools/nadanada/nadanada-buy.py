#!/usr/bin/env python3
"""nadanada-buy.py — create a nadanada eSIM purchase, render the Lightning
invoice (QR + bolt11), poll for payment, and extract the activation code.

API decoded from nadanada's own published OpenAPI (https://nadanada.me/api/v2/openapi.json):
  POST /api/v2/esim/purchase  {bundleName, slug, paymentMethod: "lightning"}
      -> {checkoutId, paymentHash, paymentRequest (bolt11), price, expiresAt}
  POST /api/v2/esim/complete  {checkoutId}
      -> {iccid, installationDetails: {qrCode: "LPA:1$...", manualCode: ...}}

Usage: nadanada-buy.py [--bundle fixed_1GB_7D_NO] [--slug norway] [--timeout-min 90]
       (creates the invoice, prints the QR + bolt11, polls until paid or timeout,
        then saves the activation code into the evidence dir and prints the
        ready-to-run provisioning command)
"""
import json, os, sys, time, subprocess, datetime, pathlib, urllib.request

BASE = "https://nadanada.me/api/v2"
EVIDIR = pathlib.Path(os.environ.get("NADANADA_EVIDIR", "nadanada-buy"))
UA = {"User-Agent": "Mozilla/5.0", "Content-Type": "application/json"}


def api(method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method,
                                 data=json.dumps(body).encode() if body else None,
                                 headers=UA)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try: return json.loads(e.read())
        except Exception: return {"success": False, "error": f"HTTP {e.code}"}


def log(msg):
    print(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def render_qr(bolt11):
    """QR in-terminal (ANSIUTF8) + PNG saved next to the evidence."""
    EVIDIR.mkdir(parents=True, exist_ok=True)
    png = EVIDIR / "invoice-qr.png"
    try:
        subprocess.run(["qrencode", "-o", str(png), "-s", "10", bolt11], check=True)
    except Exception as e:
        log(f"(png qr failed: {e})")
    print("\n================ SCANNABLE LIGHTNING QR ================", flush=True)
    try:
        subprocess.run(["qrencode", "-t", "ANSIUTF8", "-m", "2", bolt11], check=True)
    except Exception as e:
        log(f"(terminal qr failed: {e}) — use the PNG: {png}")
    print("=======================================================\n", flush=True)


def main():
    args = sys.argv[1:]
    bundle = "fixed_1GB_7D_NO"
    slug = "norway"
    timeout_min = 90
    i = 0
    while i < len(args):
        if args[i] == "--bundle": bundle = args[i+1]; i += 2
        elif args[i] == "--slug": slug = args[i+1]; i += 2
        elif args[i] == "--timeout-min": timeout_min = int(args[i+1]); i += 2
        else: i += 1

    log(f"creating purchase: bundle={bundle} slug={slug} payment=lightning")
    r = api("POST", "/esim/purchase", {"bundleName": bundle, "slug": slug,
                                       "paymentMethod": "lightning"})
    if not r.get("success"):
        log(f"purchase FAILED: {json.dumps(r)[:300]}"); sys.exit(1)
    d = r["data"]
    checkout_id, bolt11 = d["checkoutId"], d["paymentRequest"]
    EVIDIR.mkdir(parents=True, exist_ok=True)
    (EVIDIR / "purchase.json").write_text(json.dumps(r, indent=1))
    log(f"checkoutId: {checkout_id}")
    log(f"price: ${d.get('price')} (original ${d.get('originalPrice')})")
    log(f"paymentHash: {d.get('paymentHash')}")
    log(f"expiresAt: {d.get('expiresAt')}")
    (EVIDIR / "invoice-bolt11.txt").write_text(bolt11 + "\n")

    print(f"\nBOLT11 INVOICE (copy-paste into any Lightning wallet):\n{bolt11}\n")
    render_qr(bolt11)
    log(f"artifacts: {EVIDIR}/invoice-qr.png + invoice-bolt11.txt + purchase.json")
    log(f"polling for payment (every 20s, up to {timeout_min} min) — Ctrl-C is safe; "
        f"re-run complete manually with checkoutId {checkout_id}")

    deadline = time.time() + timeout_min * 60
    n = 0
    while time.time() < deadline:
        time.sleep(20)
        n += 1
        c = api("POST", "/esim/complete", {"checkoutId": checkout_id})
        if c.get("success"):
            cd = c.get("data", {})
            (EVIDIR / "purchase-complete.json").write_text(json.dumps(c, indent=1))
            inst = cd.get("installationDetails", {})
            qr_code = inst.get("qrCode", "")
            manual = inst.get("manualCode", "")
            print("\n" + "=" * 60)
            log("PAID + FULFILLED!")
            log(f"iccid: {cd.get('iccid')}")
            log(f"orderReference: {cd.get('orderReference')}")
            print(f"\nACTIVATION CODE (qrCode):\n{qr_code}")
            if manual: print(f"\nMANUAL CODE:\n{manual}")
            (EVIDIR / "activation-code.txt").write_text(
                f"{qr_code}\n# manual: {manual}\n# iccid: {cd.get('iccid')}\n")
            print("=" * 60)
            if qr_code:
                print(f"\nNEXT (Path L — lpac direct, Felix's flow, tests the 4 PR candidates):")
                print(f"  ~/src/conwrt-bench/tools/nadanada-provision-lpac.sh '{qr_code}'")
                print(f"or Path E (the SGP.32 eIM chain):")
                print(f"  ~/src/conwrt-bench/tools/nadanada-provision.sh '{qr_code}'")
            return 0
        if n % 15 == 0:
            log(f"still unpaid ({n} polls) — status: {json.dumps(c)[:140]}")
    log("timeout waiting for payment — the checkoutId remains valid; "
        "retry: POST /api/v2/esim/complete with the saved checkoutId")
    return 2


if __name__ == "__main__":
    sys.exit(main())
