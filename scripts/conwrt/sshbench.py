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


def scp_user_at(target: str, user: str = "root") -> str:
    """The scp-safe user@host form for a bench target.

    Accepts: a bare v4 address, a bare v6 (with or without %zone),
    an already-prefixed user@host, or a user@[bracketed-v6].
    v6 colons must be bracketed for scp (they read as the host:path
    separator otherwise); ssh wants the same bracketed form, so this
    is safe to feed either binary.
    """
    if "@" in target:
        user, host = target.split("@", 1)
    else:
        host = target
    if ":" in host and not (host.startswith("[") and host.endswith("]")):
        host = f"[{host}]"
    return f"{user}@{host}"
