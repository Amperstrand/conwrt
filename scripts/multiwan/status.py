"""Backend status/diagnostic collection and parsing for multi-WAN."""
from __future__ import annotations

import json
import re
from typing import Any

from .model import backend_config, backend_service

_SECTION_RE = re.compile(r"^###([A-Z0-9_]+)###$", re.MULTILINE)
_IFACE_RE = re.compile(
    r"^\s*interface\s+(\S+)(?:\s+\((\w+)\))?\s+is\s+(\S+)\s+and\s+tracking\s+is\s+(\S+)"
)
_ONLINE_RE = re.compile(r"\(online\s+(\d+h:\d+m:\d+s),\s*uptime\s+(\d+h:\d+m:\d+s)\)")
_POLICY_HEAD_RE = re.compile(r"^Current\s+(ipv4|ipv6)\s+(policies|strategies):\s*$")
_POLICY_NAME_RE = re.compile(r"^([A-Za-z0-9_]+):\s*$")
_POLICY_MEMBER_RE = re.compile(r"^\s+(\S+)(?:\s+\((\d+)%\))?\s*$")


def remote_status_script(backend: str) -> str:
    """Shell snippet that gathers raw diagnostics on an OpenWrt router."""
    service = backend_service(backend)
    config = backend_config(backend)
    binary = "mwan4" if backend == "mwan4" else "mwan3"
    return f"""set +e
printf '###SERVICE###\\n'
/etc/init.d/{service} running 2>&1; echo "rc=$?"
printf '###STATUS###\\n'
{binary} status 2>&1
printf '###TABLES###\\n'
nft list tables 2>&1
printf '###IPTABLES###\\n'
iptables -t mangle -S 2>&1 | head -80
printf '###IPRULES###\\n'
ip rule show 2>&1
printf '###PROCS###\\n'
ps w 2>/dev/null | grep -E '[m]wan[34]' || ps 2>/dev/null | grep -E '[m]wan[34]' || true
printf '###CONFIG###\\n'
uci show {config} 2>&1
printf '###STATE###\\n'
ls -l /etc/conwrt/multiwan 2>&1
echo '--backend--'
cat /etc/conwrt/multiwan/backend 2>/dev/null
echo '--config--'
cat /etc/conwrt/multiwan/config.json 2>/dev/null
printf '###RELEASE###\\n'
cat /etc/openwrt_release 2>&1
"""


def split_sections(text: str) -> dict[str, str]:
    """Split marker-delimited remote output into a section dict."""
    sections: dict[str, str] = {}
    matches = list(_SECTION_RE.finditer(text))
    for idx, match in enumerate(matches):
        name = match.group(1)
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
        sections[name] = text[start:end].strip("\n")
    return sections


def parse_backend_status(text: str) -> dict[str, Any]:
    """Parse ``mwan3 status`` / ``mwan4 status`` human output."""
    interfaces: dict[str, dict[str, Any]] = {}
    policies: dict[str, dict[str, Any]] = {"ipv4": {}, "ipv6": {}}
    rules: dict[str, list[str]] = {"ipv4": [], "ipv6": []}
    mode: str | None = None
    current_family = "ipv4"
    current_policy: str | None = None

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if line.startswith("Interface status:"):
            mode = "interfaces"
            current_policy = None
            continue
        if line.startswith("Current "):
            head = _POLICY_HEAD_RE.match(line)
            if head:
                mode = "policies"
                current_family = head.group(1)
                current_policy = None
                continue
            # dl12345/mwan3 prints "Current policies:" (IPv4 only).
            if line.strip() in ("Current policies:", "Current strategies:"):
                mode = "policies"
                current_family = "ipv4"
                current_policy = None
                continue
        if line.startswith("Directly connected"):
            mode = "connected"
            current_policy = None
            continue
        if line.startswith("Active ipv4 user rules:") or line.strip() == "Active user rules:":
            mode = "rules"
            current_family = "ipv4"
            continue
        if line.startswith("Active ipv6 user rules:"):
            mode = "rules"
            current_family = "ipv6"
            continue
        if not line.strip():
            current_policy = None
            continue

        if mode == "interfaces":
            match = _IFACE_RE.match(line)
            if not match:
                continue
            name, family, status, tracking = match.groups()
            key = name if family is None else f"{name}:{family}"
            detail = line[match.end():].strip()
            online_match = _ONLINE_RE.search(detail)
            interfaces[key] = {
                "name": name,
                "family": family,
                "status": status,
                "tracking": tracking,
                "online": online_match.group(1) if online_match else None,
                "uptime": online_match.group(2) if online_match else None,
                "detail": detail,
            }
        elif mode == "policies":
            pname = _POLICY_NAME_RE.match(line)
            if pname:
                current_policy = pname.group(1)
                policies[current_family][current_policy] = {"members": []}
                continue
            if current_policy:
                member = _POLICY_MEMBER_RE.match(line)
                if member:
                    policies[current_family][current_policy]["members"].append({
                        "uplink": member.group(1),
                        "weight_percent": int(member.group(2)) if member.group(2) else None,
                    })
        elif mode == "rules":
            if line.strip():
                rules[current_family].append(line.strip())

    return {"interfaces": interfaces, "policies": policies, "rules": rules}


def parse_state_section(text: str) -> dict[str, Any]:
    """Extract the conwrt state files from the remote STATE section."""
    backend = None
    config_json = None
    if "--backend--" in text:
        tail = text.split("--backend--", 1)[1]
        if "--config--" in tail:
            backend_part, config_part = tail.split("--config--", 1)
            backend = backend_part.strip() or None
            config_text = config_part.strip()
            if config_text:
                try:
                    config_json = json.loads(config_text)
                except json.JSONDecodeError:
                    config_json = None
    return {"backend": backend, "config": config_json}


def diagnose(backend: str, raw: str) -> dict[str, Any]:
    """Build a machine-readable diagnostic report from remote raw output."""
    sections = split_sections(raw)
    parsed = parse_backend_status(sections.get("STATUS", ""))
    state = parse_state_section(sections.get("STATE", ""))
    service_section = sections.get("SERVICE", "")
    service_rc_match = re.search(r"rc=(\d+)", service_section)
    service_running = bool(service_rc_match and service_rc_match.group(1) == "0")
    if service_rc_match is None:
        service_running = "rc=0" in service_section or service_section.strip().endswith("0")

    tables = sections.get("TABLES", "")
    iptables = sections.get("IPTABLES", "")
    procs = [line.strip() for line in sections.get("PROCS", "").splitlines() if line.strip()]
    warnings: list[str] = []

    if not service_running:
        warnings.append(f"{backend_service(backend)} service is not running")
    if not parsed["interfaces"]:
        warnings.append("no mwan interface status parsed")
    elif not any(i["status"] == "online" for i in parsed["interfaces"].values()):
        warnings.append("no uplink is online")
    if backend == "mwan4":
        if "inet fw4" not in tables and "mwan4_" not in iptables and "mwan4_" not in tables:
            warnings.append("mwan4 nftables chains not visible in inet fw4")
    elif backend == "mwan3-nft":
        if "inet mwan3" not in tables:
            warnings.append("dl12345/mwan3 table inet mwan3 not present")
    else:
        if "ip mangle" not in tables and "mwan3" not in iptables:
            warnings.append("mwan3 iptables-nft mangle rules not present")
    if state["backend"] and state["backend"] != backend:
        warnings.append(
            f"state records backend {state['backend']!r}, expected {backend!r}"
        )
    config = state.get("config") or {}
    configured = [u.get("name") for u in config.get("uplinks", []) if isinstance(u, dict)]
    seen_names = {i["name"] for i in parsed["interfaces"].values()}
    missing = [name for name in configured if name not in seen_names]
    if configured and missing:
        warnings.append(
            "configured uplink(s) missing from status: "
            + ", ".join(str(name) for name in missing)
        )

    return {
        "backend": backend,
        "service_running": service_running,
        "healthy": not warnings,
        "warnings": warnings,
        "interfaces": parsed["interfaces"],
        "policies": parsed["policies"],
        "rules": parsed["rules"],
        "state_backend": state["backend"],
        "state_config": state["config"],
        "nft_tables": [line.strip() for line in tables.splitlines() if line.strip()],
        "processes": procs,
        "raw": {
            "service": sections.get("SERVICE", ""),
            "tables": tables,
            "iptables": iptables,
            "iprules": sections.get("IPRULES", ""),
            "procs": sections.get("PROCS", ""),
            "release": sections.get("RELEASE", ""),
        },
    }
