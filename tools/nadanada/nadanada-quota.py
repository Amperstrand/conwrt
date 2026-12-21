#!/usr/bin/env python3
"""nadanada-quota.py — the data-line watcher for the purchased eSIM line.

Checks quota + bundle state + expiry (the 1GB/7d bundle's countdown from
install) and exits monitoring-friendly:
  0  healthy
  1  low quota (< LOW_QUOTA_PCT, default 20%)
  2  expiring soon (< EXPIRY_WARN_H hours, default 48h)
  3  line dead / bundle inactive / API failure (with distinct stderr)

Usage:
  nadanada-quota.py --iccid <iccid>            # one-shot check
  nadanada-quota.py --iccid <iccid> --json     # machine-readable line

The ICCID is a unit-level datum: pass it explicitly or via
NADANADA_ESIM_ICCID (the registry/UCI hold the value — never hardcode it
in scripts or tests).
"""
import json, re, sys, time, datetime, urllib.request, argparse

BASE = "https://nadanada.me/api/v2"


def bundle_validity_days(bundle_name):
    """esimc_1GB_7D_NO_V2 -> 7; esimc_5GB_30D_NO -> 30. The hardcoded-7
    footgun silently broke on any top-up with a different validity window."""
    m = re.search(r"(\d+)D(?:_|$)", bundle_name or "")
    return int(m.group(1)) if m else 7


def fetch(iccid):
    req = urllib.request.Request(f"{BASE}/esim/{iccid}",
                                 headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iccid", default=None)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--low-quota-pct", type=float, default=20.0)
    ap.add_argument("--expiry-warn-h", type=float, default=48.0)
    args = ap.parse_args()

    iccid = args.iccid or __import__("os").environ.get("NADANADA_ESIM_ICCID")
    if not iccid:
        print("no --iccid and no NADANADA_ESIM_ICCID", file=sys.stderr)
        return 3

    try:
        d = fetch(iccid)["data"]
    except Exception as e:
        print(f"API failure: {e}", file=sys.stderr)
        return 3

    u = d.get("usageSummary", {})
    b = (d.get("bundles") or [{}])[0]
    installed_ms = d.get("firstInstalledDateTime")
    if not (u and b):
        print("unexpected API shape", file=sys.stderr)
        return 3

    bname = b.get("name", "")
    validity_days = bundle_validity_days(bname)
    used = u.get("totalUsedQuantity", 0)
    total = u.get("totalInitialQuantity", 0) or 1
    pct = u.get("usagePercent", used * 100.0 / total)
    active = b.get("active", False)

    expiry = None
    hours_left = None
    if installed_ms:
        expiry = datetime.datetime.fromtimestamp(
            installed_ms / 1000, datetime.timezone.utc) + datetime.timedelta(days=validity_days)
        hours_left = (expiry - datetime.datetime.now(datetime.timezone.utc)).total_seconds() / 3600

    rc = 0
    why = []
    if not active:
        rc, why = 3, why + ["bundle not active"]
    if pct >= 100:
        rc, why = 3, why + ["quota exhausted"]
    elif pct >= 100 - args.low_quota_pct:
        rc, why = max(rc, 1), why + [f"low quota {pct:.1f}%"]
    if hours_left is not None and hours_left <= 0:
        rc, why = 3, why + ["expired"]
    elif hours_left is not None and hours_left <= args.expiry_warn_h:
        rc, why = max(rc, 2), why + [f"expires in {hours_left:.0f}h"]

    line = {
        "iccid": iccid, "profileStatus": d.get("profileStatus"),
        "bundleActive": active, "bundleName": bname,
        "validityDays": validity_days,
        "usedMB": round(used / 1e6, 1), "totalMB": round(total / 1e6, 1),
        "remainingMB": round((total - used) / 1e6, 1), "usedPct": pct,
        "expiry": expiry.isoformat() if expiry else None,        "hoursLeft": round(hours_left, 1) if hours_left is not None else None,
        "rc": rc, "state": why or ["healthy"],
    }
    print(json.dumps(line) if args.json else
          f"{iccid}: {'ACTIVE' if active else 'INACTIVE'} | "
          f"{line['usedMB']}/{line['totalMB']} MB used ({pct:.1f}%) | "
          f"remaining {line['remainingMB']} MB | "
          f"expires {line['expiry'] or '?'} ({line['hoursLeft'] or '?'}h) | "
          f"{' '.join(line['state'])}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
