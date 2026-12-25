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


def _scp_host(target: str) -> str:
    """The host of a bench target, a bare v6 (with or without %zone) bracketed."""
    if ":" in target and not (target.startswith("[") and target.endswith("]")):
        return f"[{target}]"
    return target


def scp_user_at(target: str, user: str = "root") -> str:
    """The scp-safe user@host form for a bench target.

    Accepts: a bare v4 address, a bare v6 (with or without %zone),
    an already-prefixed user@host, or a user@[bracketed-v6].
    v6 colons must be bracketed for scp (they read as the host:path
    separator otherwise). ssh is the other way round: it takes the address
    bare and does not parse brackets (OpenSSH 9.6: ``ssh root@[::1]`` is
    "Could not resolve hostname [::1]"), so an ssh target must NOT come
    through here.
    """
    if "@" in target:
        user, target = target.split("@", 1)
    return f"{user}@{_scp_host(target)}"


def _scp_reads_a_unit(operand: str) -> bool:
    """scp's own test for a remote operand: ``colon()`` in OpenSSH's misc.c.

    A leading colon is part of a file name. A ``[``, at the start or right
    behind an ``@``, puts the scan in bracket mode: from there only ``]:``
    ends the unit. A ``/`` first makes it a file name.
    """
    if operand.startswith(":"):
        return False
    bracket = operand.startswith("[")
    for i, char in enumerate(operand):
        if char == "@" and operand[i + 1 : i + 2] == "[":
            bracket = True
        if char == "]" and operand[i + 1 : i + 2] == ":" and bracket:
            return True
        if char == ":" and not bracket:
            return True
        if char == "/":
            return False
    return False


def scp_operand(ip: str, remote_path: str, user: str | None = "root") -> str:
    """``[user@]ip:remote_path``: the one place that writes the unit into scp.

    ``user=None`` writes no user: ssh takes the login from ssh_config or from
    the local account. An address that is empty, or one scp would not read as
    a unit (a path, or a ``[`` that closes on nothing), is refused here, before
    anything runs: ``scp -O a b`` with two local names copies a file on this
    host and exits 0 (conwrt#1086). So is a path on the unit that is blank
    (scp would copy into the unit's home directory) or that scp would read
    as a unit itself, ``root@unit:/x`` (it would put the file under that
    literal name): a name on the unit with a colon in it needs ``./`` in
    front. The rule itself was read at OpenSSH V_9_6_P1 and re-checked
    against the scp 9.6p1 binary with a fake ssh (tests/test_scp_cmd_calls.py
    keeps the copy it was checked with).
    """
    if not isinstance(ip, str) or not ip.strip():
        raise ValueError(
            f"scp: the address of the unit is empty, so {remote_path!r} would be a file on this host"
        )
    if isinstance(remote_path, os.PathLike):
        remote_path = os.fspath(remote_path)
    if not isinstance(remote_path, str):
        # ``None`` would upload to a file literally called None, and exit 0.
        raise ValueError(f"scp: the path on the unit is {remote_path!r}, not a string")
    if not remote_path.strip():
        raise ValueError("scp: the path on the unit is blank, so scp would copy into the unit's home directory")
    if _scp_reads_a_unit(remote_path):
        raise ValueError(
            f"scp would read {remote_path!r} as a unit: it is written like [user@]unit:path. "
            "Give the path on the unit alone; a name with a colon in it needs ./ in front"
        )
    host = _scp_host(ip) if user is None else scp_user_at(ip, user)
    operand = f"{host}:{remote_path}"
    if operand.startswith("-"):
        raise ValueError(f"scp would read {operand!r} as an option, not as the unit")
    if not _scp_reads_a_unit(operand):
        raise ValueError(f"scp would read {operand!r} as a file on this host, not as the unit's")
    return operand


def scp_cmd(
    ip: str,
    local: str | Sequence[str],
    remote: str,
    *,
    from_remote: bool = False,
    key: str | None = None,
    connect_timeout: int = 10,
    dropbear_target: bool = False,
    port: int | None = None,
    options: Sequence[str] | None = None,
    prefix: Sequence[str] = (),
    user: str | None = "root",
) -> list[str]:
    """``scp`` between this host and ``remote``, a path on the unit at ``ip``.

    The unit is named here, from ``ip``: ``local`` and ``remote`` are plain
    paths, and ``local`` copies to ``remote``, or from it with
    ``from_remote``. ``local`` may be several paths for one upload.

    ``options`` is everything between ``scp`` and the operands. None is the
    legacy protocol with the bench-standard options; a site whose own order
    is pinned passes its list, ``-O`` first. ``prefix`` is what runs scp
    (``sshpass -p <password>``). ``user`` is the login on the unit; None
    lets ssh choose it.

    Nothing is given to scp that it would read as something else: see
    ``_scp_locals``. Each refusal names the copy scp would have made instead.
    """
    operand = scp_operand(ip, remote, user)
    if options is None:
        options = [
            "-O",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "BatchMode=yes",
            "-o", f"ConnectTimeout={connect_timeout}",
        ]
        if dropbear_target:
            options.extend(DROPBEAR_SSH_OPTIONS)
        resolved = _resolved_port(port)
        if resolved is not None:
            options += ["-P", str(resolved)]
        if key:
            options += ["-i", key]
    here = _scp_locals(local, from_remote)
    return [*prefix, "scp", *options, *([operand, *here] if from_remote else [*here, operand])]


def _scp_locals(local: str | Sequence[str], from_remote: bool) -> list[str]:
    """``local`` as a list of paths: one path, or several for one upload.

    Each path is checked against the same rule scp applies to it, because
    a path scp reads as something else still exits 0:

    - none at all, or an empty one: with one operand left, scp would copy
      the unit's file to this host, the other way round;
    - starting with ``-``: scp takes it for an option, and one operand is left;
    - read as ``[user@]unit:path`` (``a:b.bin``): scp would copy from one unit
      to another, and this host would see nothing of it;
    - several paths for a download: scp would copy the earlier ones into the
      last.
    """
    if isinstance(local, (str, os.PathLike)):
        local = [local]
    try:
        given = list(local)
    except TypeError as error:
        raise TypeError(f"scp: local is one path or a list of paths, not {type(local).__name__}") from error
    here = []
    for path in given:
        if not isinstance(path, (str, os.PathLike)):
            raise TypeError(f"scp: a path given to copy is {path!r}, not a string")
        if not isinstance(os.fspath(path), str):
            raise TypeError(f"scp: a path given to copy is {path!r}, not a string")
        here.append(os.fspath(path))
    if not here:
        raise ValueError("scp: nothing is given to copy, so scp would copy the unit's file to this host")
    if from_remote and len(here) > 1:
        raise ValueError(
            "scp: a download takes one path on this host; given several, scp would copy the earlier ones into the last"
        )
    for path in here:
        if not path.strip():
            raise ValueError(f"scp: a path given to copy is blank: {here!r}")
        if path.startswith("-"):
            raise ValueError(
                f"scp would read {path!r} as an option, and with one operand left copy the unit's file to this host"
            )
        if _scp_reads_a_unit(path):
            raise ValueError(
                f"scp would read {path!r} as a unit, so the copy would not touch this host; "
                "a file on this host needs its full path, or ./ in front"
            )
    return here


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
