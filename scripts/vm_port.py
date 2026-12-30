"""Port claiming for VM fixtures on shared multi-agent hosts.

AGENTS.md "Multi-Agent Coordination": ports are claimed, not assumed —
fixtures take their host port from an env var so a colliding session can
shift, and fail fast (naming the holder) instead of cascading errors.
"""
from __future__ import annotations

import ipaddress
import os
import shlex
import socket
import subprocess


def port_from_env(var: str, default: int) -> int:
    value = os.environ.get(var, "").strip()
    if not value:
        return default
    try:
        port = int(value)
    except ValueError as exc:
        raise RuntimeError(f"{var}={value!r} is not a port number") from exc
    if not 1 <= port <= 65535:
        raise RuntimeError(f"{var}={value!r} is out of range")
    return port


def bind_from_env(var: str, default: str) -> str:
    """The IPv4 address a fixture binds a host forward on, from an env var.

    Loopback by default: a fixture's own clients reach the host as 127.0.0.1
    (a guest, as 10.0.2.2), and on a shared build host every other address is
    somebody's. A run that needs the forward from off-host says so explicitly
    — `{var}=0.0.0.0` — never by default."""
    value = os.environ.get(var, "").strip()
    if not value:
        return default
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise RuntimeError(
            f"{var}={value!r} is not an IP address (127.0.0.1, or 0.0.0.0 for every interface)"
        ) from None
    if address.version != 4:
        raise RuntimeError(f"{var}={value!r} is not an IPv4 address — the fixture's clients use 127.0.0.1")
    return value


def port_bound(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(1.0)
        return s.connect_ex((host, port)) == 0


def holder_hint(port: int) -> str:
    """Best-effort `ss -tlnp` line for whoever listens on *port*."""
    try:
        r = subprocess.run(
            ["ss", "-tlnp"], capture_output=True, text=True, timeout=5, check=False,
        )
    except (FileNotFoundError, OSError):
        return "(ss unavailable)"
    for line in r.stdout.splitlines():
        fields = line.split()
        if len(fields) >= 4 and f":{port}" in fields[3]:
            return line.strip()
    return "(no listener found in ss output — race?)"


def require_free(port: int, host: str, env_var: str, what: str) -> None:
    """Raise with an actionable message when *port* is already claimed.

    The message names the env var to shift this fixture to another port and
    points at the session ledger — on a multi-agent host the holder is very
    often a sibling session's VM.
    """
    if not port_bound(port, host):
        return
    raise RuntimeError(
        f"{what}: host port {port} is already in use.\n"
        f"  holder: {holder_hint(port)}\n"
        f"  On a shared host this is usually another session's VM — check "
        f"data/active-sessions.jsonl, or shift this fixture by setting "
        f"{env_var}={shlex.quote(str(port + 1))} (or any free port)."
    )
