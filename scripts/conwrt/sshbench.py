"""sshbench — the shared bench-SSH helper (#895's recommended seed).

THE CLASS (paid for three times in one week): DUT host keys regenerate on
every flash/initramfs boot, so any ssh/scp without
``StrictHostKeyChecking=no`` + ``UserKnownHostsFile=/dev/null`` fails
silently in BatchMode ('Host key verification failed' otherwise). The
zone-scoped IPv6 form adds the scp bracket trap: scp treats a bare-v6
colon as its host:path separator, so ``fe80::…%iface`` must go to scp as
``[fe80::…%iface]`` — but plain ssh must NOT get brackets.

THE POLICY (from the issue itself, per the campaign lessons): migrate
callers FILE-BY-FILE as each tool is next touched — this helper is the
seed shape only, NOT a mass-sweep mandate. The three live fixes
(#881/#893/#894) are its provenance.

Usage:
    from conwrt.sshbench import SSH_OPTS, ssh_cmd, scp_target, scp_cmd

    subprocess.run(ssh_cmd("root", "fe80::4ec5:…%enp2s0.1005", "uname -a"), …)
    subprocess.run(scp_cmd("root", "fe80::…%enp2s0.1005", local, "/tmp/x"), …)
"""
from __future__ import annotations

from typing import Optional, Sequence

# The bench-standard DUT options (the #881 shape, verbatim from the live fix):
SSH_OPTS: list[str] = [
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "ConnectTimeout=10",
]


def _join_user(user: Optional[str], host: str) -> str:
    """The #893 root@-double-prefix guard: never concatenate two user@ parts."""
    if user is None or "@" in host:
        return host
    return f"{user}@{host}"


def ssh_target(user: Optional[str], host: str) -> str:
    """The ssh destination (NO brackets — ssh parses bare zone-scoped v6 fine)."""
    return _join_user(user, host)


def scp_target(user: Optional[str], host: str) -> str:
    """The scp destination: bare-v6 (contains ':') needs the bracket form."""
    joined = _join_user(user, host)
    if ":" in joined and not joined.startswith("["):
        # keep any user@ prefix outside the brackets
        if "@" in joined:
            user_part, _, host_part = joined.partition("@")
            return f"{user_part}@[{host_part}]"
        return f"[{joined}]"
    return joined


def ssh_cmd(user: Optional[str], host: str, remote_cmd: Optional[str] = None,
            extra_opts: Sequence[str] = ()) -> list[str]:
    """A ready ssh command line with the DUT opts baked in."""
    cmd = ["ssh", *SSH_OPTS, *extra_opts, ssh_target(user, host)]
    if remote_cmd is not None:
        cmd.append(remote_cmd)
    return cmd


def scp_cmd(user: Optional[str], host: str, source: str, dest: str,
            legacy_protocol: bool = True, extra_opts: Sequence[str] = ()) -> list[str]:
    """A ready scp command line. legacy_protocol=True adds -O (OpenWrt dropbear
    has no sftp-server — plain scp fails with 'Connection closed'; observed
    live in the offline-package flows)."""
    cmd = ["scp"]
    if legacy_protocol:
        cmd.append("-O")
    cmd += [*SSH_OPTS, *extra_opts, source, f"{scp_target(user, host)}:{dest}"]
    return cmd
