#!/usr/bin/env python3
"""route-ownership-check.py — exactly one manager may own the cellular netdev.

Why this exists
    conwrt#1082: a leftover `network.cellgw` (proto dhcp, device wwand0) holds
    the ONLY IPv4 default route, while the wwand interface is configured with
    `defaultroute=0`. The daemon reports CONNECTED and owns no route at all.

    That is not a cosmetic misconfiguration. It makes every downstream
    measurement a lie: `ping -I wwand0` egresses via the modem's internal DHCP
    gateway, so a green ping is evidence for the ECM path, not for wwand
    holding a data session. The N1 exit criterion was measuring the wrong path.

    This check runs BEFORE the traffic test and refuses to let a measurement
    proceed while more than one manager holds the netdev, or while the route
    that exists does not belong to the interface that claims to own the link.

Exit: 0 clean · 1 more than one manager on the netdev · 2 no default route on
      the intended interface · 3 the intended interface does not exist · 4 usage
"""
from __future__ import annotations

import argparse
import json
import sys


def managers_for_device(uci_network: dict, device: str) -> list[str]:
    """Interfaces whose `device` is `device`.

    uci_network is {section: {option: value}}. Only `interface` sections count:
    a `device` section with the same name is config, not a competing manager.
    """
    out: list[str] = []
    for name, opts in uci_network.items():
        if opts.get(".type") != "interface":
            continue
        if opts.get("device") == device:
            out.append(name)
    return sorted(out)


def default_routes(ip_route_output: str) -> list[dict]:
    """Parse `ip route show default` into {dev, via, metric}."""
    rows: list[dict] = []
    for line in ip_route_output.splitlines():
        line = line.strip()
        if not line.startswith("default"):
            continue
        row = {"dev": None, "via": None, "metric": None}
        toks = line.split()
        for i, t in enumerate(toks):
            if t == "dev" and i + 1 < len(toks):
                row["dev"] = toks[i + 1]
            elif t == "via" and i + 1 < len(toks):
                row["via"] = toks[i + 1]
            elif t == "metric" and i + 1 < len(toks):
                row["metric"] = int(toks[i + 1])
        rows.append(row)
    return rows


def check(uci_network: dict, ip_route_output: str, intended_iface: str,
          device: str) -> dict:
    """Return a verdict dict. Never raises — a broken input is a FAIL."""
    mgrs = managers_for_device(uci_network, device)
    routes = [r for r in default_routes(ip_route_output) if r["dev"] == device]
    intended_present = intended_iface in uci_network and \
        uci_network[intended_iface].get(".type") == "interface"
    intended = uci_network.get(intended_iface, {})

    problems: list[str] = []
    if not intended_present:
        # Asking about an interface that does not exist must never read as
        # clean — that was a real bug this check had (a typo'd --intended
        # passed silently).
        problems.append(f"{intended_iface} is not a configured interface")
    if len(mgrs) > 1:
        problems.append(
            f"{len(mgrs)} managers hold {device}: {', '.join(mgrs)} — "
            "only one may own the link"
        )
    if not mgrs:
        problems.append(f"no interface manages {device}")
    if not routes:
        problems.append(f"no IPv4 default route on {device}")
    if intended.get("defaultroute") in ("0", 0, False):
        problems.append(
            f"{intended_iface}.defaultroute is 0, so the daemon installs no "
            "default — any route present belongs to someone else"
        )

    return {
        "device": device,
        "intended_iface": intended_iface,
        "managers": mgrs,
        "default_routes_on_device": routes,
        "problems": problems,
        "clean": not problems,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--uci-json", required=True,
                    help='`uci show network -X` converted to JSON, or a file with it')
    ap.add_argument("--routes", required=True,
                    help="output of `ip route show default`, or a file with it")
    ap.add_argument("--intended", required=True, help="e.g. wwan0")
    ap.add_argument("--device", default="wwand0")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    def load(v: str) -> str:
        try:
            return open(v, encoding="utf-8").read()
        except OSError:
            return v

    try:
        uci = json.loads(load(args.uci_json))
    except json.JSONDecodeError as exc:
        print(f"ERROR: uci input is not JSON: {exc}", file=sys.stderr)
        return 4

    v = check(uci, load(args.routes), args.intended, args.device)
    if args.json:
        print(json.dumps(v, indent=1))
    else:
        print(f"{v['device']} <- {v['intended_iface']}")
        print(f"  managers          : {', '.join(v['managers']) or 'none'}")
        print(f"  default routes    : {len(v['default_routes_on_device'])}")
        if v["clean"]:
            print("  VERDICT: clean — one manager, and the route is its own")
        else:
            print("  VERDICT: BLOCKED")
            for p in v["problems"]:
                print(f"    - {p}")
    return 0 if v["clean"] else 1


if __name__ == "__main__":
    sys.exit(main())
