"""sshbench — the bench-standard SSH/SCP shapes for DUT-facing commands.

The class (issue #895): any ssh/scp against a bench DUT without
StrictHostKeyChecking=no + UserKnownHostsFile=/dev/null fails against a
freshly flashed unit — host keys regenerate on every initramfs boot. In
BatchMode it fails silently; with scp it dies to "Host key verification
failed". Fixed live four times now (#881, #893, #894 — each instance
bit a session before being found).

Migrate file-by-file as each tool is next touched (issue #895's
recommendation): these are shared hot files, and a mass sweep is a
coordination attack. This module is the shared destination.

The v6 scp bracket rule (#894): scp treats bare-v6 colons as its
host:path separator ("Could not resolve hostname fe80") — v6 targets
need brackets for scp but stay bare for ssh.
"""
from __future__ import annotations

# scp_user_at lives in ssh_utils: the scp helpers there build every remote
# operand through it, and ssh_utils must not import this package back.
from ssh_utils import scp_user_at as scp_user_at

BENCH_SSH_OPTS: tuple[str, ...] = (
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
)


def ssh_opts(timeout: int = 10, batch: bool = False) -> list[str]:
    """Bench-standard ssh options for DUT-facing commands.

    timeout: ConnectTimeout (DUTs can be mid-boot; keep it short and
    let the caller retry, rather than long-blocking a probe loop).
    batch: add BatchMode=yes for key-only probes (the silent-failure
    mode makes missing host-key opts WORSE here, not safer — a fresh
    unit's regenerated key fails strict verification instantly).
    """
    opts = [*BENCH_SSH_OPTS, "-o", f"ConnectTimeout={timeout}"]
    if batch:
        opts.append("-o")
        opts.append("BatchMode=yes")
    return opts

