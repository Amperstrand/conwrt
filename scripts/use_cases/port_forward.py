"""port-forward — DNAT a WAN port to a LAN service.

This is the router-side half of the ingress product: a stable public port on
the router forwards to one LAN host and port. It is a plain OpenWrt firewall
redirect, declared as structured UCI ops so the shell and ubus renderers stay
in sync.
"""
from __future__ import annotations

import ipaddress
from typing import Any

from profile.ops import (
    Comment,
    Op,
    ServiceAction,
    ShellCommand,
    UciCommit,
    UciSet,
    render_shell,
)

from . import ParamDef, UseCase, register


def _resolve_params(params: dict[str, Any]) -> dict[str, Any]:
    if "public_port" not in params:
        raise ValueError("public_port is required")
    if "target_ip" not in params:
        raise ValueError("target_ip is required")

    proto = str(params.get("proto", "tcp")).lower()
    if proto not in ("tcp", "udp"):
        raise ValueError("proto must be tcp or udp")

    public_port = int(params["public_port"])
    if not 1 <= public_port <= 65535:
        raise ValueError("public_port must be between 1 and 65535")

    target_port = int(params.get("target_port", 0) or public_port)
    if not 1 <= target_port <= 65535:
        raise ValueError("target_port must be between 1 and 65535")

    target_ip = str(params["target_ip"]).strip()
    if not target_ip:
        raise ValueError("target_ip must not be empty")
    try:
        address = ipaddress.ip_address(target_ip)
    except ValueError as exc:
        raise ValueError(f"target_ip must be an IP address: {target_ip}") from exc
    if address.version != 4:
        raise ValueError("target_ip must be IPv4 for this preset")

    name = str(params.get("name", f"Port-Forward-{public_port}")).strip()
    if not name:
        raise ValueError("name must not be empty")

    src = str(params.get("src", "wan")).strip() or "wan"
    dest = str(params.get("dest", "lan")).strip() or "lan"
    family = str(params.get("family", "ipv4")).lower()
    if family not in ("ipv4", "any"):
        raise ValueError("family must be ipv4 or any")

    return {
        "proto": proto,
        "public_port": public_port,
        "target_ip": target_ip,
        "target_port": target_port,
        "name": name,
        "src": src,
        "dest": dest,
        "family": family,
        "section": f"pf_{proto}_{public_port}",
    }


def _build_port_forward_ops(params: dict[str, Any]) -> list[Op]:
    r = _resolve_params(params)
    section = r["section"]
    summary = (
        f"{r['proto']}/{r['public_port']} -> "
        f"{r['target_ip']}:{r['target_port']}"
    )

    return [
        Comment(text=f"--- Port forward {summary} ---"),
        ShellCommand(command=f"uci set firewall.{section}=redirect"),
        UciSet(
            config="firewall",
            section=section,
            values={
                "name": r["name"],
                "src": r["src"],
                "dest": r["dest"],
                "proto": r["proto"],
                "src_dport": str(r["public_port"]),
                "dest_ip": r["target_ip"],
                "dest_port": str(r["target_port"]),
                "target": "DNAT",
                "family": r["family"],
                "enabled": "1",
            },
        ),
        UciCommit(config="firewall"),
        ServiceAction(name="firewall", action="reload"),
        ShellCommand(command=f'echo "Port forward {summary} configured"'),
    ]


register(UseCase(
    name="port-forward",
    description="DNAT a WAN port to a LAN service",
    packages=[],
    packages_remove=[],
    params={
        "proto": ParamDef(type=str, default="tcp", choices=("tcp", "udp"),
                          description="TCP or UDP"),
        "public_port": ParamDef(type=int, required=True, min_value=1,
                                max_value=65535,
                                description="Public WAN port"),
        "target_ip": ParamDef(type=str, required=True, allow_empty=False,
                              description="LAN target IPv4 address"),
        "target_port": ParamDef(type=int, default=0, min_value=0,
                                max_value=65535,
                                description="Target port (0 = same as public)"),
        "name": ParamDef(type=str, default="Port-Forward",
                         description="Human-readable firewall rule name"),
        "src": ParamDef(type=str, default="wan",
                        description="Source firewall zone"),
        "dest": ParamDef(type=str, default="lan",
                         description="Destination firewall zone"),
        "family": ParamDef(type=str, default="ipv4", choices=("ipv4", "any"),
                           description="Address family"),
    },
    build_configure=lambda p: render_shell(_build_port_forward_ops(p)),
    build_configure_ops=_build_port_forward_ops,
    test_status="tested",
    tested_notes="structured ops tests; no hardware apply",
    configure_via="ssh",
))
