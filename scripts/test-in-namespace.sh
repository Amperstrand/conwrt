#!/bin/sh
# Run a command — the unit tier's pytest — under an unprivileged user + network
# namespace where this host allows one, and plain where it does not.
#
# The unit tier's host guard (tests/host_guard.py; AGENTS.md, "The Unit Tier
# Never Changes the Host") refuses what it can see. It cannot see a child that
# names a program by absolute path, brings its own PATH, or runs `sh <file>`
# — only the namespace closes those. So the tier runs inside one wherever
# `unshare -U -r -n` works (one harmless probe: `unshare -U -r -n true`), and
# where it does not — a CI runner that refuses it — it runs plain, and says so
# here, with the limits named.
#
# Inside the namespace: uid 0 mapped to this user alone (0 <uid> 1), no host
# network, `sudo` cannot initialise, the system's paths are read-only for us;
# `lo` is brought up inside it (the tier's loopback tests expect it). Nothing
# of the host's interfaces, addresses or routes is touched.
#
# Usage: scripts/test-in-namespace.sh <command> [args...]    (make test)
set -u

if [ "$#" -eq 0 ]; then
    echo "usage: $0 <command> [args...]" >&2
    exit 2
fi

if unshare -U -r -n true 2>/dev/null; then
    exec unshare -U -r -n sh -c 'ip link set lo up 2>/dev/null; exec "$@"' ns-tier "$@"
fi

echo "conwrt: no user + network namespace on this host (unshare -U -r -n refused): running PLAIN." >&2
echo "conwrt: the unit tier's host guard is on (tests/host_guard.py), but it cannot see a child that names a" >&2
echo "conwrt: program by absolute path, brings its own PATH, or runs 'sh <file>' — only the namespace closes those." >&2
echo "conwrt: AGENTS.md, \"The Unit Tier Never Changes the Host\": the whole tier, plain, is not run on a workstation." >&2
exec "$@"
