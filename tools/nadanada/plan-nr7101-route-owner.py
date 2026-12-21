#!/usr/bin/env python3
"""plan-nr7101-route-owner.py — compute the exact config transition for #1082.

Read-only. Emits the uci operations that move a unit from "several managers hold
the cellular netdev" to "exactly one, and it owns the default route". Printing
the plan (rather than mutating) is deliberate: the same function backs the
dry run and the apply, so what is reviewed is what is executed.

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

    # 1. Any OTHER interface section that claims the same device is a competing
    #    manager and must go. This is the #1082 class.
    for name, opts in network.items():
        if opts.get(".type") != "interface" or name == iface:
            continue
        if opts.get("device") == device:
            deletes.append(name)

    # 2. An interface whose device does not exist cannot be a manager; it is
    #    dead config that the firewall zone still references.
    #    The caller passes existence via opts["_device_exists"] when known.
    for name, opts in network.items():
        if opts.get(".type") != "interface" or name == iface:
            continue
        if opts.get("_device_exists") is False and opts.get("proto") in (
            "dhcp", "dhcpv6", "static", "none"
        ):
            if name not in deletes:
                deletes.append(name)

    # 3. The canonical interface must own the default route.
    cur = network.get(iface, {})
    if cur.get("defaultroute") in ("0", 0, False, None):
        sets.append((iface, "defaultroute", "1"))
    if cur.get("proto") != CANONICAL_PROTO:
        # Not silently rewritten: a wrong proto is a different failure and the
        # caller should look, not have it fixed underneath them.
        pass

    # 4. Drop the deleted names from the WAN zone so the zone stops naming
    #    interfaces that no longer exist.
    zone_remove = [n for n in zone_networks if n in deletes]

    return {
        "delete": sorted(deletes),
        "set": sets,
        "zone_remove": zone_remove,
        "clean": not deletes and not sets,
    }


def render_commands(result: dict) -> list[str]:
    """uci commands implementing the plan, in an order that cannot wedge.

    Deletes come first so the competing DHCP client is gone before the
    canonical interface is told to install a default — otherwise both write a
    default and the winner is whichever netifd processes last.
    """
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
            out.append(f"uci del_list firewall.@zone[1].network='{n}'")
    out.append("uci commit network")
    if result["zone_remove"]:
        out.append("uci commit firewall")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--network-json", required=True,
                    help="`uci show network` as JSON, or a path to it")
    ap.add_argument("--zone-networks", required=True,
                    help="space-separated, e.g. 'wan wan6 cellular wwan wwan0'")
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

    zone = args.zone_networks.replace("'", "").split()
    r = plan(network, zone)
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
            for c in render_commands(r):
                print("  " + c)
    return 0 if r["clean"] else 1


if __name__ == "__main__":
    sys.exit(main())
