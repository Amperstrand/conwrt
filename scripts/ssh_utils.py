from __future__ import annotations

import os
import subprocess
from collections.abc import Sequence

# OpenWrt Dropbear reads authorized_keys from this path, NOT ~/.ssh/authorized_keys.
# conwrt must use this path for all post-flash SSH key installation on OpenWrt.
DROPBEAR_AUTH_KEYS_PATH = "/etc/dropbear/authorized_keys"

# SSH options needed when connecting from openssh-client to a Dropbear server
# that may lack modern host key algorithms (Dropbear 2025.89 on some targets).
# See: docs/gotchas.md "OpenWrt Dropbear SSH Quirks — Algorithm Negotiation"
DROPBEAR_SSH_OPTIONS: list[str] = [
    "-o", "HostKeyAlgorithms=+ssh-rsa,ssh-ed25519",
    "-o", "KexAlgorithms=+curve25519-sha256,diffie-hellman-group14-sha256",
    "-o", "Ciphers=+aes128-ctr,aes256-ctr",
]


def _resolved_port(port: int | None) -> int | None:
    """Explicit port wins; else CONWRT_SSH_PORT (set by `configure --port`
    so every nested ssh/scp call reaches a venue on a shifted port without
    threading a parameter through the whole apply stack)."""
    if port is not None:
        return port
    env_port = os.environ.get("CONWRT_SSH_PORT", "").strip()
    if env_port.isdigit() and 1 <= int(env_port) <= 65535:
        return int(env_port)
    return None


def ssh_cmd(
    ip: str,
    command: str | Sequence[str],
    key: str | None = None,
    connect_timeout: int = 10,
    dropbear_target: bool = False,
    port: int | None = None,
    user: str = "root",
) -> list[str]:
    cmd: list[str] = [
        "ssh",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={connect_timeout}",
        "-o", "PasswordAuthentication=no",
    ]
    if dropbear_target:
        cmd.extend(DROPBEAR_SSH_OPTIONS)
    resolved = _resolved_port(port)
    if resolved is not None:
        cmd += ["-p", str(resolved)]
    if key:
        cmd += ["-i", key]
    cmd.append(f"{user}@{ip}")
    if isinstance(command, str):
        cmd.append(command)
    else:
        cmd.extend(command)
    return cmd


def scp_cmd(
    ip: str,
    src: str,
    dst: str,
    key: str | None = None,
    connect_timeout: int = 10,
    dropbear_target: bool = False,
    port: int | None = None,
) -> list[str]:
    cmd: list[str] = [
        "scp",
        "-O",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={connect_timeout}",
    ]
    if dropbear_target:
        cmd.extend(DROPBEAR_SSH_OPTIONS)
    resolved = _resolved_port(port)
    if resolved is not None:
        cmd += ["-P", str(resolved)]
    if key:
        cmd += ["-i", key]
    cmd += [src, dst]
    return cmd


def run_ssh(ip, command, key=None, connect_timeout=10, timeout=30, user="root",
            **kwargs):
    """Run SSH command and return subprocess.CompletedProcess.

    ``user`` defaults to root (the netboot rescue shell and every OpenWrt
    target). Raspberry Pi OS / Ubuntu images use ``pi`` / ``ubuntu``; pass
    ``user=`` rather than embedding it in ``ip``.
    """
    ssh_options = kwargs.pop("ssh_options", None)
    dropbear_target = kwargs.pop("dropbear_target", False)
    cmd = ssh_cmd(ip, command, key=key, connect_timeout=connect_timeout,
                  dropbear_target=dropbear_target, user=user)
    if ssh_options:
        cmd[1:1] = list(ssh_options)
    return subprocess.run(
        cmd,
        capture_output=True, text=True, timeout=timeout, check=False, **kwargs,
    )


def check_ssh(ip: str, connect_timeout: int = 3, sentinel: str = "SSH_OK") -> bool:
    try:
        r = run_ssh(ip, f"echo {sentinel}", connect_timeout=connect_timeout,
                     timeout=connect_timeout + 5)
        return r.returncode == 0 and sentinel in r.stdout
    except (subprocess.SubprocessError, OSError):
        return False


def _read_boot_state(device_ip: str, install_processes: Sequence[str] = ()) -> tuple[str, bool | None]:
    """The boot id at *device_ip* and whether one of *install_processes* still
    runs there, read over ONE SSH invocation.

    Returns ``(boot_id, running)``. ``boot_id`` is "" when it cannot be read.
    ``running`` is None when the process list cannot be read or no process
    was named: no evidence either way.
    """
    command = "cat /proc/sys/kernel/random/boot_id"
    names = [name for name in install_processes
             if name and name[0].isalnum() and name.replace("-", "").replace("_", "").isalnum()]
    if names:
        # Each process is looked for as a whole word, written `[s]ysupgrade`
        # so that the shell running this very command does not match itself.
        patterns = " ".join(f"-e '[{name[0]}]{name[1:]}'" for name in names)
        command += (
            '; if P=$(ps w 2>/dev/null || ps 2>/dev/null) && [ -n "$P" ]; '
            'then echo "$P" | grep -w -q ' + patterns + '; echo "INSTALL=$?"; '
            'else echo "INSTALL=unknown"; fi'
        )
    try:
        r = run_ssh(device_ip, command, connect_timeout=3, timeout=8)
    except (subprocess.SubprocessError, OSError):
        return "", None
    if r.returncode != 0:
        return "", None
    lines = (r.stdout or "").splitlines()
    boot_id = lines[0].strip() if lines and not lines[0].startswith("INSTALL=") else ""
    verdict = next((line for line in lines if line.startswith("INSTALL=")), "")
    return boot_id, {"INSTALL=0": True, "INSTALL=1": False}.get(verdict)


def _read_boot_id(device_ip: str) -> str:
    """Boot id of the system running at *device_ip*; "" when it cannot be read.

    Reaches the unit the way ``check_ssh`` does (same options, no key), so
    a unit that answers the reachability probe answers this one too.
    """
    return _read_boot_state(device_ip)[0]
