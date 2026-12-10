#!/usr/bin/env python3
"""plan-nr7101-route-owner.py — compute the exact config transition for #1082.

Read-only. Emits the uci operations that move a unit from "several managers hold
the cellular netdev" to "exactly one, and it owns the default route". Printing
the plan does not apply it. Automatic apply is withheld until backup,
rollback and live persistence verification are proven.

The drift this fixes, read live from the bench unit 2026-12-10:

    cellgw    dev=wwand0   proto=dhcp   defaultroute=1   <- stale, hand-made
    cellular  dev=usb0     proto=dhcp   defaultroute=1   <- device does not exist
    wwan0     dev=wwand0   proto=wwand  defaultroute=0   <- the real manager

and the firewall zone lists both stale names, so the zone keeps referring to
interfaces that either conflict with wwand or point at nothing.
"""
from __future__ import annotations

import argparse
import json
import sys

CANONICAL_IFACE = "wwan0"
CANONICAL_DEVICE = "wwand0"
CANONICAL_PROTO = "wwand"


def plan(network: dict, zone_networks: list[str],
         iface: str = CANONICAL_IFACE, device: str = CANONICAL_DEVICE) -> dict:
    """Return {delete:[sections], set:[(section,option,value)], zone_remove:[names]}.

    Pure: no I/O, so the plan is testable and the apply path has nothing to
    decide on its own.
    """
    deletes: list[str] = []
    sets: list[tuple[str, str, str]] = []

    cur = network.get(iface, {})
    if (iface != CANONICAL_IFACE or device != CANONICAL_DEVICE
            or cur.get(".type") != "interface"
            or cur.get("proto") != CANONICAL_PROTO
            or cur.get("device") != device):
        raise ValueError("canonical wwan0 must be an interface with proto wwand, device wwand0")

    # Names AND shapes identify the two known legacy sections, not device
    # absence: a disconnected STA, VLAN or tunnel is still valid config.
    legacy = {"cellgw": "wwand0", "cellular": "usb0"}
    for name, opts in network.items():
        if name == iface:
            continue
        if name in legacy:
            if (opts.get(".type") != "interface" or opts.get("proto") != "dhcp"
                    or opts.get("device") != legacy[name]):
                raise ValueError(f"unrecognized legacy section {name}; manual review required")
            deletes.append(name)
        elif opts.get(".type") == "interface" and (
                opts.get("device") == device or opts.get("ifname") == device):
            raise ValueError(f"unknown competing interface {name}; refusing automatic deletion")

    if cur.get("defaultroute") not in ("1", 1, True):
        sets.append((iface, "defaultroute", "1"))

    # 4. Drop the deleted names from the WAN zone so the zone stops naming
    #    interfaces that no longer exist.
    zone_remove = [n for n in zone_networks if n in deletes]

    return {
        "delete": sorted(deletes),
        "set": sets,
        "zone_remove": zone_remove,
        "clean": not deletes and not sets,
    }


def render_commands(result: dict, zone: str) -> list[str]:
    """Render a reviewed plan, not an apply transaction or runtime guarantee."""
    import re
    if not re.fullmatch(r"(?:[A-Za-z0-9_]+|@zone\[[0-9]+\])", zone):
        raise ValueError("invalid firewall zone section")
    if result["clean"]:
        return []
    out: list[str] = []
    for name in result["delete"]:
        out.append(f"uci delete network.{name}")
    for section, option, value in result["set"]:
        out.append(f"uci set network.{section}.{option}='{value}'")
    if result["zone_remove"]:
        # Rebuild the zone network list without the removed names. One
        # `del_list` per removed name — the earlier single-line form joined
        # them into an unparseable command.
        for n in result["zone_remove"]:
            out.append(f"uci del_list firewall.{zone}.network='{n}'")
    out.append("uci commit network")
    if result["zone_remove"]:
        out.append("uci commit firewall")
    return out


def wan_zone(firewall: dict) -> tuple[str, list[str]]:
    """Resolve exactly one named WAN zone; ambiguous snapshots are unsafe."""
    zones = [(key, value) for key, value in firewall.items()
             if value.get(".type") == "zone" and value.get("name") == "wan"]
    if len(zones) != 1:
        raise ValueError("expected exactly one firewall zone named wan")
    key, value = zones[0]
    networks = value.get("network", [])
    if isinstance(networks, str):
        networks = networks.split()
    if not isinstance(networks, list) or not all(isinstance(n, str) for n in networks):
        raise ValueError("invalid zone network list")
    return key, networks


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--network-json", required=True,
                    help="`uci show network` as JSON, or a path to it")
    ap.add_argument("--zone-networks",
                    help="space-separated, e.g. 'wan wan6 cellular wwan wwan0'")
    ap.add_argument("--zone-section",
                    help="verified WAN zone section; never assume its index")
    ap.add_argument("--firewall-json", help="firewall snapshot; resolves zone by name")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    try:
        raw = open(args.network_json, encoding="utf-8").read()
    except OSError:
        raw = args.network_json
    try:
        network = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"ERROR: network input is not JSON: {exc}", file=sys.stderr)
        return 4

    try:
        if args.firewall_json:
            with open(args.firewall_json, encoding="utf-8") as source:
                args.zone_section, zone = wan_zone(json.load(source))
        elif args.zone_section and args.zone_networks is not None:
            zone = args.zone_networks.replace("'", "").split()
        else:
            raise ValueError("provide --firewall-json or explicit verified zone section and networks")
        r = plan(network, zone)
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 4
    r["_zone_all"] = zone

    if args.json:
        print(json.dumps(r, indent=1))
    else:
        print(f"canonical: {CANONICAL_IFACE} on {CANONICAL_DEVICE} ({CANONICAL_PROTO})")
        print(f"  delete      : {', '.join(r['delete']) or 'nothing'}")
        print(f"  set         : {r['set'] or 'nothing'}")
        print(f"  zone remove : {', '.join(r['zone_remove']) or 'nothing'}")
        print(f"  {'CLEAN — no change needed' if r['clean'] else 'CHANGES NEEDED'}")
        if not r["clean"]:
            print("\ncommands:")
            for c in render_commands(r, args.zone_section):
                print("  " + c)
    return 0 if r["clean"] else 1


if __name__ == "__main__":
    sys.exit(main())
