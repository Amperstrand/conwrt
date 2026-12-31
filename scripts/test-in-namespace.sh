#!/bin/sh
# Run a command — the unit tier's pytest — under an unprivileged user + network
# namespace where this host allows one, and plain where it does not.
#
# The unit tier's host guard (tests/host_guard.py; AGENTS.md, "The Unit Tier
# Never Changes the Host") refuses what it can see. It cannot see a child that
# names a program by absolute path, brings its own PATH, or runs `sh <file>`
# — only the namespace closes those. So the tier runs inside one wherever
# `unshare -U -r -n` works (one harmless probe: `unshare -U -r -n true`). Where
# it does not, a CI runner (CI=true) runs the tier plain, as it always has, and
# says so here with the limits named. Anywhere else the script REFUSES (exit 2)
# and prints a container recipe instead: the plain tier on a workstation is what
# AGENTS.md forbids, and a workstation that refuses the namespace is not rare —
# Ubuntu 24.04 with kernel.apparmor_restrict_unprivileged_userns=1 is one (the
# Amperstrand bench host; ops #683 / #737). CONWRT_TIER_PLAIN=1 is the opt-out:
# the plain tier anyway, on the operator's own account.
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

say_limits() {
    echo "conwrt: the unit tier's host guard is on (tests/host_guard.py), but it cannot see a child that names a" >&2
    echo "conwrt: program by absolute path, brings its own PATH, or runs 'sh <file>' — only the namespace closes those." >&2
    echo "conwrt: AGENTS.md, \"The Unit Tier Never Changes the Host\": the whole tier, plain, is not run on a workstation." >&2
}

if [ "${CI:-}" = "true" ] || [ "${CONWRT_TIER_PLAIN:-}" = "1" ]; then
    echo "conwrt: no user + network namespace on this host (unshare -U -r -n refused): running PLAIN." >&2
    say_limits
    exec "$@"
fi

echo "conwrt: no user + network namespace on this host (unshare -U -r -n refused), and this is not CI: NOT running the tier plain." >&2
say_limits
cat >&2 <<'EOF'
conwrt: run it in a container with no network and its own /tmp instead (AGENTS.md, "Run the whole tier under the namespace on a workstation"):
conwrt:   docker run --rm --network none -u "$(id -u):$(id -g)" --tmpfs /tmp:exec,size=1g,mode=1777 \
conwrt:     -e HOME=/home/$USER -v "$PWD:/w" -w /w <image> sh -c 'export PATH=/w/.venv/bin:$PATH; make test'
conwrt:   <image>: the host's own distribution and python (a venv built on the host carries both in its paths),
conwrt:           plus git jq curl ca-certificates nodejs npm openssh-client sshpass busybox binutils make iproute2
conwrt: or, on your own account, CONWRT_TIER_PLAIN=1 (CONWRT_TIER_PLAIN=1 make test) runs the tier plain here.
EOF
exit 2
