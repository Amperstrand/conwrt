#!/usr/bin/env python3
"""Offline config/route and optional netifd ownership observation screen.

UCI plus a kernel default cannot identify its writer. Netifd evidence can
pass this screen, but never establishes full deployment or traffic proof.
"""
from __future__ import annotations

import argparse
import json
import ipaddress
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


def netifd_owner(status_dump: object, intended_iface: str = "wwan0",
                 device: str = "wwand0") -> list[str]:
    """Validate a decoded `ubus call network.interface dump` snapshot.

    Empty means netifd reports sole ownership, not that the snapshot is fresh,
    processes agree, traffic works, or deployment/reboot gates have passed.
    Down interfaces claiming the device are conservatively competing owners.
    Unknown ubus fields are allowed; malformed evidence is never ignored.
    """
    if not isinstance(status_dump, dict) or not isinstance(status_dump.get("interface"), list):
        return ["netifd dump must contain an interface array"]
    problems: list[str] = []
    seen: set[str] = set()
    canonical = []
    for index, row in enumerate(status_dump["interface"]):
        if not isinstance(row, dict):
            problems.append(f"netifd interface[{index}] is not an object")
            continue
        name = row.get("interface")
        if not isinstance(name, str) or not name.strip():
            problems.append(f"netifd interface[{index}] has no valid interface name")
            continue
        if name in seen:
            problems.append(f"netifd duplicate interface: {name}")
        seen.add(name)
        if type(row.get("up")) is not bool:
            problems.append(f"netifd {name}: up must be a boolean")
        if not isinstance(row.get("proto"), str) or not row["proto"]:
            problems.append(f"netifd {name}: missing or malformed proto")
        for field in ("device", "l3_device"):
            if field in row and (not isinstance(row[field], str) or not row[field]):
                problems.append(f"netifd {name}: malformed {field}")
        if name != intended_iface and (row.get("device") == device or row.get("l3_device") == device):
            problems.append(f"netifd competing interface {name} holds {device}")
        if name == intended_iface:
            canonical.append(row)
        # Validate all supplied route arrays, including irrelevant interfaces:
        # a malformed snapshot cannot establish absence of competitors.
        routes = row.get("route", [])
        if not isinstance(routes, list):
            problems.append(f"netifd {name}: route must be an array")
            continue
        for route in routes:
            try:
                if not isinstance(route, dict) or not isinstance(route.get("target"), str):
                    raise ValueError
                target = ipaddress.ip_address(route["target"])
                mask = route.get("mask")
                if type(mask) is not int or not 0 <= mask <= target.max_prefixlen:
                    raise ValueError
                if "nexthop" in route:
                    hop = route["nexthop"]
                    if not isinstance(hop, str) or ipaddress.ip_address(hop).version != target.version:
                        raise ValueError
            except ValueError:
                problems.append(f"netifd {name}: malformed route evidence")
    if len(canonical) != 1:
        problems.append(f"netifd requires exactly one {intended_iface} status")
        return problems
    owner = canonical[0]
    if owner.get("up") is not True:
        problems.append(f"netifd {intended_iface} is not up")
    if owner.get("proto") != "wwand":
        problems.append(f"netifd {intended_iface} proto must be wwand")
    if owner.get("l3_device") != device or ("device" in owner and owner["device"] != device):
        problems.append(f"netifd {intended_iface} must own {device}")
    routes = owner.get("route")
    if not isinstance(routes, list) or not any(
        isinstance(route, dict) and route.get("target") == "0.0.0.0"
        and type(route.get("mask")) is int and route["mask"] == 0
        for route in routes
    ):
        problems.append(f"netifd {intended_iface} has no attributable IPv4 default route")
    return problems


def check(uci_network: dict, ip_route_output: str, intended_iface: str,
          device: str, netifd_status: object = None) -> dict:
    """Screen saved inputs; clean is NOT full runtime/traffic qualification."""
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
            "default — a route present alone cannot establish its owner"
        )

    if mgrs != [intended_iface] or intended.get("proto") != "wwand":
        problems.append("intended interface must be the sole configured wwand manager")
    config_clean = not problems
    observed = False
    if netifd_status is None:
        problems.append("runtime ownership unverified: collect netifd status, wwand context/PDP "
                        "and process/route evidence before qualifying traffic")
    else:
        runtime_problems = netifd_owner(netifd_status, intended_iface, device)
        observed = not runtime_problems
        problems.extend(runtime_problems)
    return {
        "config_clean": config_clean,
        "netifd_owner_observed": observed,
        "runtime_owner_verified": False,
        "traffic_qualified": False,
        "evidence_scope": "Offline configuration/kernel-route consistency and optional "
                          "netifd observation only; not full deploy or traffic proof. "
                          "Freshness, wwand PDP/context, process holders, matching routes, "
                          "management recovery, reboot and funded traffic remain unverified.",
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
    ap.add_argument("--netifd-json", help="saved ubus network.interface dump JSON, or a file; "
                    "observation only, not deploy/traffic proof")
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

    netifd = None
    if args.netifd_json is not None:
        try:
            netifd = json.loads(load(args.netifd_json))
        except json.JSONDecodeError as exc:
            print(f"ERROR: netifd input is not JSON: {exc}", file=sys.stderr)
            return 4
    v = check(uci, load(args.routes), args.intended, args.device, netifd_status=netifd)
    if args.json:
        print(json.dumps(v, indent=1))
    else:
        print(f"{v['device']} <- {v['intended_iface']}")
        print(f"  managers          : {', '.join(v['managers']) or 'none'}")
        print(f"  default routes    : {len(v['default_routes_on_device'])}")
        if v["clean"]:
            print("  VERDICT: configuration consistent; netifd ownership observed")
            print(f"  Scope: {v['evidence_scope']}")
        else:
            print("  VERDICT: BLOCKED")
            for p in v["problems"]:
                print(f"    - {p}")
    return 0 if v["clean"] else 1


if __name__ == "__main__":
    sys.exit(main())
