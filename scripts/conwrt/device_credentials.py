"""Random root-password issuance with a local-only recovery record.

Blank root passwords are the recovery primitive for never-adopted bench
units (rom-audit gate in bench_adopt.py) — but on any device that also
runs system-auth services (uhttpd/LuCI on :80/:443/:8080) a blank root
password is a remote-root hole. This module gives conwrt one policy:

- devices conwrt CONFIGURES get a blank-password audit; blanks are
  replaced with a random password (never removing an existing one)
- every issued password is appended to data/device-credentials.jsonl
  (gitignored via the data/* rule) keyed by the unit's most stable MAC
  (`mac_probe`) so it can be recovered
- flash/ASU builds with no --password get a random one baked in

Lockout safety: setting a password only ever ADDS an auth method —
installed SSH keys keep working, so a recorded password cannot lock
us out.
"""
from __future__ import annotations

import json
import os
import secrets
import string
from datetime import datetime, timezone
from pathlib import Path
from typing import IO

_CHARSET = string.ascii_letters + string.digits
_LENGTH = 16


def generate(length: int = _LENGTH) -> str:
    return "".join(secrets.choice(_CHARSET) for _ in range(length))


def credentials_path() -> Path:
    return Path(os.environ.get("CONWRT_CREDENTIALS_FILE", "data/device-credentials.jsonl"))


def record(
    password: str,
    mac: str = "",
    model: str = "",
    ip: str = "",
    source: str = "",
    path: Path | None = None,
) -> Path:
    target = path or credentials_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mac": mac,
        "model": model,
        "ip": ip,
        "source": source,
        "root_password": password,
    }
    line = json.dumps(entry, sort_keys=True) + "\n"
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line.encode())
    finally:
        os.close(fd)
    mode = target.stat().st_mode & 0o777
    if mode & 0o077:
        target.chmod(0o600)
    return target


def blank_password_probe() -> str:
    """SSH command printing root's shadow field ('' means blank/no password)."""
    return "awk -F: '$1==\"root\" {print $2}' /etc/shadow"


def is_blank(shadow_field: str) -> bool:
    return shadow_field.strip() == ""


def set_password_cmd(password: str) -> str:
    return "printf '%s\\n%s\\n' '{pw}' '{pw}' | passwd root".format(pw=password)


# One decision place for "which address identifies this unit" (#1029). POSIX sh,
# BusyBox ash and dash alike, run after a cd into the netfs root; reads only.
_RANDOM_FLAG = "random"
_NET_ROOT = "/sys/class/net"
_MAC_PROBE = (
    # la: locally administered, the U/L bit is the second hex digit (2/6/a/e)
    "la() { case \"$1\" in ?[26aeae]:*) return 0 ;; esac; return 1; }\n"
    "usable() { case \"$1\" in ''|00:00:00:00:00:00) return 1 ;; esac; return 0; }\n"
    "up() { [ \"$(( $(cat \"$1/flags\" 2>/dev/null || echo 0) & 1 ))\" = 1 ]; }\n"
    # candidates, most preferred first
    "cands() {\n"
    "  for i in lan lan[0-9]* ethernet ethernet[0-9]*; do\n"
    "    [ -f \"$i/address\" ] && echo \"$i\"\n"
    "  done\n"
    "  for i in br-lan br-* *; do\n"
    "    [ -d \"$i/bridge\" ] && [ -f \"$i/address\" ] && up \"$i\" && echo \"$i\"\n"
    "  done\n"
    "  for i in *; do\n"
    "    [ -f \"$i/address\" ] && up \"$i\" && grep -q '^DEVTYPE=vlan$' \"$i/uevent\" 2>/dev/null && echo \"$i\"\n"
    "  done\n"
    "  [ -f eth0/address ] && echo eth0\n"
    "  for i in *; do\n"
    "    [ -f \"$i/address\" ] && [ \"$(cat \"$i/type\" 2>/dev/null)\" = 1 ] && echo \"$i\"\n"
    "  done\n"
    "  true\n"
    "}\n"
    # a vendor address anywhere beats a random one
    "for i in $(cands); do\n"
    "  m=$(cat \"$i/address\")\n"
    "  usable \"$m\" || continue\n"
    "  la \"$m\" && continue\n"
    "  echo \"$i\" >&2\n"
    "  echo \"$m\"\n"
    "  exit 0\n"
    "done\n"
    # last resort: every address is locally administered — say so
    "for i in $(cands); do\n"
    "  m=$(cat \"$i/address\")\n"
    "  usable \"$m\" || continue\n"
    "  echo \"$i\" >&2\n"
    "  echo \"$m random $i\"\n"
    "  exit 0\n"
    "done\n"
    "exit 0\n"
)


def mac_probe(net_root: str = _NET_ROOT) -> str:
    """SSH command printing the address that keeps identifying the unit across reboots.

    Chosen by stability, not by name order (#1029): the labelled LAN port
    (``lan``, ``lan1..``, ``ethernet`` — the device-tree label names the
    interface), then a bridge or VLAN that is up, then ``eth0``, then any other
    ethernet device. A locally administered address (U/L bit set: what a DSA
    CPU conduit port such as ``eth0`` gets anew on every boot) never outranks a
    vendor address and is used only when the unit has nothing else.

    stdout is the bare address, or ``<address> random <iface>`` for that last
    resort; the interface the address came from is printed on stderr. Read it
    with ``parse_mac_probe``. Read-only; POSIX sh (BusyBox ash).
    """
    return f"cd '{net_root}' 2>/dev/null || exit 0\n" + _MAC_PROBE


def parse_mac_probe(out: str) -> tuple[str, str]:
    """``(mac, warning)`` from mac_probe() output.

    ``warning`` is '' for a vendor (globally unique, reboot-stable) address.
    When the unit offered only a locally administered address the address is
    still returned — it is all the unit has — with a warning that it may be
    random: it must not become the key of a credential record.
    """
    fields = out.split()
    if not fields:
        return "", ""
    mac = fields[0]
    if _RANDOM_FLAG not in fields[1:]:
        return mac, ""
    iface = fields[-1] if len(fields) > 2 else "?"
    return mac, (f"no stable MAC on this unit: only a locally administered address on "
                 f"{iface} ({mac}) — it may be random on DSA boards and change on every "
                 f"reboot; not using it as the record key")
