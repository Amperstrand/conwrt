"""End-to-end failover (network namespaces, no hardware): decision -> kernel -> client.

Two suites already exist and neither covers this seam:

* ``tests/test_nr7101_failover_daemon.py`` runs the REAL daemon against stub
  ``uci``/``ubus``/``ping`` — it measures the *decision*, with the kernel and
  the probe stubbed out;
* ``tests/test_nr7101_failover_dataplane.py`` runs the REAL netfilter/iproute
  objects, with the *selection* written by the test instead of by the daemon.

So "the daemon noticed the leg died and the LAN kept working" was still an
assumption: nobody had run the shipped selector against a real kernel and then
looked for the packet at the far end. That is the seam conwrt#1232/#1297 need
closed, and it is what this file does:

```
   ns C (client)      ns R (the unit)                 ns W (the world)
  10.60.0.2/24 --Cc-- Rc 10.60.0.1/24
                      Ra 10.61.0.2/30 ---- veth ---- Aa 10.61.0.1/30
                      Rb 10.62.0.2/30 ---- veth ---- Ab 10.62.0.1/30
                      lo 10.99.0.1/32 (the sink: "internet-equivalent")
                      tables 100/101 (pbr_wwan / pbr_phonewan), ip rule fwmark
                      chain legfwd:    oifname <dev> counter   (the role's)
                      chain prerouting: iifname "Rc" meta mark set <mark>
```

Inside ns R the SHIPPED daemon runs unmodified (``--once``). Only the OpenWrt
pieces it needs are stubbed — ``uci``, ``ubus``, ``jsonfilter``, ``logger`` and
``/etc/init.d/pbr`` — while ``ip``, ``nft``, ``ping`` and ``sh`` are the real
binaries. The stub pbr init is the seam under test: it reads the selection the
daemon just committed to the stub uci db and rewrites the REAL mark rule in ns
R's prerouting chain, exactly as pbr rebuilds its ``goto pbr_mark_*`` when
``pbr.<policy>.interface`` changes. Nothing else connects the decision to the
packets.

What each phase asserts:

1. FORWARD — both legs carrying: the primary leg's counter moves, the
   secondary's stays at zero, and a real UDP socket in ns W counts the
   datagrams;
2. FAILOVER — the primary veth is brought down (a real kernel link-down punishes
   the probe: the route is purged, ``ping -I`` fails, netifd's ``up`` goes
   false), one daemon tick runs, and the SECONDARY leg's counter then moves
   while the primary's stops — with the world still receiving;
3. FAILBACK — the primary is restored, one tick runs, traffic moves back, the
   world keeps receiving;
4. NEGATIVE CONTROL — the same outage with ``NRF_PBR_INIT`` pointed at a no-op:
   the daemon still decides (the stub uci db says ``wwan0``) but the kernel mark
   never moves, so the world's receipt count must NOT advance. Delete that
   control and the gate is decoration; the test is written so it goes red
   instead (see ``docs/nr7101/FAILOVER-PBR.md``).

What this does NOT prove: that either leg has internet. Every address here is
RFC1918 or TEST-NET-adjacent lab space inside throwaway namespaces. The
internet question is the node's, and ``tasks/verify.yml`` on the unit is still
what answers it.

Not part of the unit tier (marked ``integration``). Run directly:

    pytest tests/test_nr7101_failover_netns_e2e.py -v

Requires: Linux, iproute2, nft, iputils ``ping``, ``unshare``, passwordless
``sudo -n``. Run as a normal user, not root.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

REPO = Path(__file__).parents[1]
DAEMON = REPO / "ansible/roles/nr7101_failover/files/nr7101-failover"
ROLE_TASKS = REPO / "ansible/roles/nr7101_failover/tasks/main.yml"

PYTHON = "/usr/bin/python3"

# The role's live objects, by the names `tasks/main.yml` writes them.
NFT_TABLE = "nr7101_failover"
NFT_CHAIN = "legfwd"
NFT_PREROUTING = "prerouting"

# Legs, in the role's preference order (defaults/main.yml): STA first.
LEG_A, DEV_A, PEER_A, GW_A, R_A = "wwan", "Ra", "Aa", "10.61.0.1", "10.61.0.2"
LEG_B, DEV_B, PEER_B, GW_B, R_B = "phonewan", "Rb", "Ab", "10.62.0.1", "10.62.0.2"
NET_A, NET_B = "10.61.0.0/30", "10.62.0.0/30"
MARK_A, MARK_B = 0x010000, 0x020000
# Numeric FIB tables. The daemon asks for them BY NAME (`ip route show table
# pbr_<leg>`), which is why the daemon runs inside a private mount namespace
# carrying its own /etc/iproute2/rt_tables — see Topology.daemon_once.
TABLE_A, TABLE_B = 100, 101

POLICY = "nr7101_lan"
LAN_DEV, LAN_PEER = "Rc", "Cc"
LAN_R, LAN_C, LAN_NET = "10.60.0.1", "10.60.0.2", "10.60.0.0/24"
SINK, SINK_PORT = "10.99.0.1", 9999
# Datagrams per phase. The final receipt assertion is derived from this, not
# from a second hard-coded number.
BURST = 8
FAILCLOSED_METRIC = 42760

pytestmark = [
    pytest.mark.integration,
    # The probes (sudo, iproute2) run in the fixture — when a test is about to
    # run, never at import, which happens for every run, `--collect-only` and
    # `-m "not integration"` included (tests/conftest.py::passwordless_sudo;
    # tests/test_host_guard.py fails a module that probes at import again).
    pytest.mark.usefixtures("passwordless_sudo"),
    # Same trap as #1033: as root this test would run every time and prove
    # nothing about the path a normal user takes.
    pytest.mark.skipif(
        hasattr(os, "geteuid") and os.geteuid() == 0,
        reason="run as a normal user; the fixture sudo's for every namespaced command",
    ),
]


def _sh(*cmd: str, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)


def _run(*cmd: str, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    r = _sh(*cmd, timeout=timeout)
    assert r.returncode == 0, f"failed: {' '.join(cmd)}\nrc={r.returncode}\n{r.stdout}\n{r.stderr}"
    return r


def _ns(ns: str, *cmd: str, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return _run("sudo", "ip", "netns", "exec", ns, *cmd, timeout=timeout)


def _write_exec(path: Path, body: str) -> None:
    path.write_text(body)
    path.chmod(0o755)


# --- the OpenWrt surface the daemon needs, and nothing more -------------------
# Shapes copied from tests/test_nr7101_failover_daemon.py. `ip`, `nft`, `ping`
# and `sh` are deliberately NOT provided here: they must be the real binaries,
# or the counters and the probes are fiction.

STUB_UCI = r"""#!/bin/sh
# get / set / commit over a flat key=value file.
[ "${1:-}" = "-q" ] && { QUIET=1; shift; } || QUIET=0
cmd="${1:-}"; shift || true
db="$UCI_DB"
getv() { sed -n "s/^$1=//p" "$db" 2>/dev/null | tail -1; }
case "$cmd" in
  get)
    v="$(getv "$1")"
    if [ -z "$v" ]; then
      [ "$QUIET" = 1 ] || echo "uci: Entry not found" >&2
      exit 1
    fi
    printf '%s\n' "$v" ;;
  set)
    k="${1%%=*}"; v="${1#*=}"
    { grep -v "^$k=" "$db" 2>/dev/null || true; } > "$db.tmp"
    printf '%s=%s\n' "$k" "$v" >> "$db.tmp"
    mv "$db.tmp" "$db" ;;
  commit) : ;;
  show) sed -n 'p' "$db" ;;
  *) exit 1 ;;
esac
"""

STUB_UBUS = r"""#!/bin/sh
# `ubus call network.interface.<leg> status`: only the fields the daemon reads.
# `up` is read from the REAL kernel link state, so breaking a leg is ONE action
# (ip link set <dev> down) rather than two things that can disagree.
[ "${1:-}" = "call" ] || exit 1
obj="$2"
case "$obj" in network.interface.*) ;; *) exit 1 ;; esac
leg="${obj#network.interface.}"
dev=""
[ -f "$STUB/dev.$leg" ] && dev="$(cat "$STUB/dev.$leg")"
gw=""
[ -f "$STUB/gw.$leg" ] && gw="$(cat "$STUB/gw.$leg")"
up=false
if [ -n "$dev" ]; then
  flags="$(ip -o link show dev "$dev" 2>/dev/null | sed -n 's/.*<\([^>]*\)>.*/\1/p')"
  case ",$flags," in *,UP,*) up=true ;; esac
fi
printf '{"up":%s,"l3_device":"%s","route":[{"target":"0.0.0.0","mask":0,"nexthop":"%s"}]}\n' \
  "$up" "$dev" "$gw"
"""

STUB_JSONFILTER = r"""#!/bin/sh
in="$(cat)"
case "${2:-}" in
  @.up) printf '%s\n' "$in" | sed -n 's/.*"up":\(true\|false\).*/\1/p' ;;
  @.l3_device) printf '%s\n' "$in" | sed -n 's/.*"l3_device":"\([^"]*\)".*/\1/p' ;;
  @.route\[0\].nexthop) printf '%s\n' "$in" | sed -n 's/.*"nexthop":"\([^"]*\)".*/\1/p' ;;
  *) exit 1 ;;
esac
"""

# THE SEAM. pbr rebuilds its `iifname <lan> goto pbr_mark_0x…` rule when
# `pbr.<policy>.interface` changes; this does the same against the real kernel:
# read the selection the daemon just committed, and rewrite the mark rule in
# ns R. Nothing else connects the decision to the packet counters.
STUB_PBR_INIT = r"""#!/bin/sh
# $1 = reload | restart, as /etc/init.d/pbr takes them.
verdict="${1:-unknown}"
printf '%s\n' "$verdict" >> "$STUB/pbr.calls"
leg="$(uci -q get "pbr.${POLICY}.interface" 2>/dev/null)"
mark="$(sed -n "s/^${leg} //p" "$STUB/marks" 2>/dev/null | head -1)"
if [ -z "$mark" ]; then
  echo "pbr-init: no mark declared for leg '${leg}'" >&2
  exit 1
fi
nft flush chain inet nr7101_failover prerouting 2>/dev/null || exit 1
nft add rule inet nr7101_failover prerouting iifname "Rc" meta mark set "$mark" || exit 1
printf '%s %s\n' "$verdict" "$mark" >> "$STUB/applied"
exit 0
"""

# The negative control: a pbr init that records the call and applies NOTHING.
# The daemon's uci write never reaches nft, which is the one failure this test
# exists to catch — a selection that is announced but not carried.
STUB_PBR_INIT_NOOP = r"""#!/bin/sh
printf '%s\n' "${1:-unknown}" >> "$STUB/pbr.calls"
exit 0
"""

LISTENER = r"""import pathlib, socket, sys
port, out = int(sys.argv[1]), pathlib.Path(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", port))
out.write_text("0" + chr(10))
n = 0
while True:
    s.recvfrom(2048)
    n += 1
    out.write_text(str(n) + chr(10))
"""

SENDER = r"""import socket, sys, time
dst, port, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(count):
    s.sendto(b"x" * 32, (dst, port))
    time.sleep(0.02)
"""


class Topology:
    """A three-namespace router carrying the role's real ruleset and objects."""

    def __init__(self, tmp_path: Path, pbr_init_body: str) -> None:
        tag = uuid.uuid4().hex[:6]
        self.r, self.w, self.c = (f"nrf{tag}{s}" for s in "rwc")
        self.tmp = tmp_path
        self.sink: subprocess.Popen[str] | None = None
        self.received_file = tmp_path / "received"
        self.ready_file = tmp_path / "listener-ready"

        self.stub = tmp_path / "stub"
        self.stub.mkdir()
        for name, body in (
            ("uci", STUB_UCI),
            ("ubus", STUB_UBUS),
            ("jsonfilter", STUB_JSONFILTER),
            ("logger", "#!/bin/sh\nexit 0\n"),
            ("pbr-init", pbr_init_body),
        ):
            _write_exec(self.stub / name, body)

        self.uci_db = tmp_path / "uci.db"
        self.uci_db.write_text(
            "nr7101_failover.main.enabled=1\n"
            "nr7101_failover.main.interval=1\n"
            f"nr7101_failover.main.probe_target={SINK}\n"
            "nr7101_failover.main.probe_count=1\n"
            f"nr7101_failover.main.pbr_policy={POLICY}\n"
            f"nr7101_failover.main.leg={LEG_A} {LEG_B}\n"
            f"pbr.{POLICY}.interface={LEG_A}\n"
            f"pbr.config.uplink_interface={LEG_A}\n"
        )
        (self.stub / "marks").write_text(f"{LEG_A} 0x{MARK_A:06x}\n{LEG_B} 0x{MARK_B:06x}\n")
        (self.stub / f"dev.{LEG_A}").write_text(DEV_A)
        (self.stub / f"dev.{LEG_B}").write_text(DEV_B)
        (self.stub / f"gw.{LEG_A}").write_text(GW_A)
        (self.stub / f"gw.{LEG_B}").write_text(GW_B)

        # The daemon resolves `table pbr_<leg>` BY NAME. /etc/iproute2/rt_tables
        # is read-only on the host, so the daemon runs inside a private mount
        # namespace with this file bound over it. The tables themselves live in
        # the router netns, so they are visible to the test numerically.
        self.rt_tables = tmp_path / "rt_tables"
        self.rt_tables.write_text(f"{TABLE_A}\tpbr_{LEG_A}\n{TABLE_B}\tpbr_{LEG_B}\n")

        self.lock = tmp_path / "daemon.lock"
        self.state = tmp_path / "daemon.state"
        # Receipts already delivered by the primer. Every counted phase measures
        # its own delta, and the run's total is compared against this baseline
        # rather than against a literal (conwrt#1443).
        self.primed = 0
        # How long the primer may spend losing the neighbour-resolution race
        # before it declares the path not known-good. An attribute, not a
        # literal, so `test_a_primer_that_never_reaches_the_world_fails_loudly`
        # can assert the failure in seconds instead of twenty.
        self.prime_deadline = 20.0

    # -- lifecycle ---------------------------------------------------------
    def build(self) -> None:
        for ns in (self.r, self.w, self.c):
            _run("sudo", "ip", "netns", "add", ns)

        for dev, peer, ns in (
            (DEV_A, PEER_A, self.w),
            (DEV_B, PEER_B, self.w),
            (LAN_DEV, LAN_PEER, self.c),
        ):
            _run("sudo", "ip", "link", "add", dev, "type", "veth", "peer", "name", peer)
            _run("sudo", "ip", "link", "set", peer, "netns", ns)
            _run("sudo", "ip", "link", "set", dev, "netns", self.r)

        # Distinct /30 per leg: "which leg did this leave by" is unambiguous,
        # and a connected route pins each probe to its own device.
        _ns(self.w, "ip", "addr", "add", f"{GW_A}/30", "dev", PEER_A)
        _ns(self.w, "ip", "addr", "add", f"{GW_B}/30", "dev", PEER_B)
        # Bring the leg links up BEFORE any `via` route is installed: on a DOWN
        # device `ip route add ... via <peer>` fails with "Nexthop has invalid
        # gateway", not with a link error, so a build that adds routes first
        # dies at the topology rather than at the thing it meant to measure.
        for ns, dev in ((self.w, PEER_A), (self.w, PEER_B), (self.c, LAN_PEER)):
            _ns(ns, "ip", "link", "set", dev, "up")
        # One world namespace owns the sink, but both peers need an explicit
        # route to it. A /32 on lo alone makes the main table prefer Ra's
        # lower-metric default for replies to an Rb-originated ping/UDP flow,
        # which is not an independent second leg.
        _ns(self.w, "ip", "addr", "add", f"{SINK}/32", "dev", "lo")
        _ns(self.w, "ip", "route", "add", f"{SINK}/32", "via", R_A, "dev", PEER_A,
            "src", GW_A, "table", str(TABLE_A))
        _ns(self.w, "ip", "route", "add", f"{SINK}/32", "via", R_B, "dev", PEER_B,
            "src", GW_B, "table", str(TABLE_B))
        _ns(self.w, "ip", "rule", "add", "from", GW_A, "lookup", str(TABLE_A), "priority", "100")
        _ns(self.w, "ip", "rule", "add", "from", GW_B, "lookup", str(TABLE_B), "priority", "101")
        _ns(self.r, "ip", "addr", "add", f"{R_A}/30", "dev", DEV_A)
        _ns(self.r, "ip", "addr", "add", f"{R_B}/30", "dev", DEV_B)
        _ns(self.r, "ip", "addr", "add", f"{LAN_R}/24", "dev", LAN_DEV)
        _ns(self.c, "ip", "addr", "add", f"{LAN_C}/24", "dev", LAN_PEER)

        for ns in (self.r, self.w, self.c):
            _ns(ns, "ip", "link", "set", "lo", "up")
            # Reverse-path filtering off on EVERY interface, not just
            # all/default. The effective value is max(all, <iface>), and inside a
            # fresh netns `<iface>` can still be 1 while all=0 — measured here:
            # Ab read 1, so packets that arrived on the secondary leg were
            # dropped at the input hook (nft input counter stayed put) even
            # though the router sent them, and the test failed with
            # "delivery STOPPED" for a reason that had nothing to do with the
            # selector. The dataplane suite documents the same host-dependent
            # trap.
            _ns(ns, "sh", "-c",
                "for f in /proc/sys/net/ipv4/conf/*/rp_filter; do printf 0 > \"$f\"; done")
        for dev in (DEV_A, DEV_B, LAN_DEV):
            _ns(self.r, "ip", "link", "set", dev, "up")
        for ns, dev in ((self.w, PEER_A), (self.w, PEER_B), (self.c, LAN_PEER)):
            _ns(ns, "ip", "link", "set", dev, "up")

        _ns(self.r, "sh", "-c", "printf 1 > /proc/sys/net/ipv4/ip_forward")
        _ns(self.c, "ip", "route", "add", "default", "via", LAN_R, "dev", LAN_PEER)
        # A route back to the LAN through BOTH legs, so a delivered packet is
        # never dropped on ingress for lack of a return path.
        _ns(self.w, "ip", "route", "add", LAN_NET, "via", R_A, "dev", PEER_A)
        _ns(self.w, "ip", "route", "add", LAN_NET, "via", R_B, "dev", PEER_B,
            "metric", "100")

        # Main-table defaults, the role's preference order (metrics 20/30).
        _ns(self.r, "ip", "route", "add", "default", "via", GW_A, "dev", DEV_A, "metric", "20")
        _ns(self.r, "ip", "route", "add", "default", "via", GW_B, "dev", DEV_B, "metric", "30")

        # pbr's per-leg tables and the mark rules that select them.
        _ns(self.r, "ip", "route", "add", "default", "via", GW_A, "dev", DEV_A, "table", str(TABLE_A))
        _ns(self.r, "ip", "route", "add", "default", "via", GW_B, "dev", DEV_B, "table", str(TABLE_B))
        _ns(self.r, "ip", "rule", "add", "fwmark", f"0x{MARK_A:06x}/0x{MARK_A:06x}",
            "lookup", str(TABLE_A), "priority", "100")
        _ns(self.r, "ip", "rule", "add", "fwmark", f"0x{MARK_B:06x}/0x{MARK_B:06x}",
            "lookup", str(TABLE_B), "priority", "101")

        # The role's shipped ruleset, verbatim (tasks/main.yml, "Install the
        # per-leg forward counters").
        _ns(self.r, "nft", "add", "table", "inet", NFT_TABLE)
        _ns(self.r, "nft", "add", "chain", "inet", NFT_TABLE, NFT_CHAIN,
            "{ type filter hook forward priority 0; policy accept; }")
        for name, dev in ((LEG_A, DEV_A), (LEG_B, DEV_B)):
            _ns(self.r, "nft", "add", "rule", "inet", NFT_TABLE, NFT_CHAIN,
                "oifname", f'"{dev}"', "counter", "comment", f'"nr7101-leg-{name}"')
        # The pbr prerouting rule, in the state pbr leaves it after applying the
        # policy's current interface: mark = the leg the uci db already names.
        _ns(self.r, "nft", "add", "chain", "inet", NFT_TABLE, NFT_PREROUTING,
            "{ type filter hook prerouting priority mangle; policy accept; }")
        _ns(self.r, "nft", "add", "rule", "inet", NFT_TABLE, NFT_PREROUTING,
            "iifname", f'"{LAN_DEV}"', "meta", "mark", "set", f"0x{MARK_A:06x}")

    def start_sink(self) -> None:
        script = self.tmp / "listener.py"
        script.write_text(LISTENER)
        self.received_file.write_text("0\n")
        self.sink = subprocess.Popen(
            ["sudo", "ip", "netns", "exec", self.w, PYTHON, str(script),
             str(SINK_PORT), str(self.received_file)],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        )
        deadline = time.time() + 15
        bound = False
        while time.time() < deadline:
            if self.received_file.read_text().strip() == "0":
                bound = True
                break
            if self.sink.poll() is not None:
                raise AssertionError(
                    "the UDP sink in ns W never bound: "
                    + (self.sink.stderr.read() if self.sink.stderr else "")
                )
            time.sleep(0.05)
        if not bound:  # pragma: no cover
            raise AssertionError(f"UDP sink in ns W never bound {SINK_PORT}")
        self.prime_path()

    def prime_path(self) -> None:
        """Resolve the path once, before any phase counts a datagram.

        conwrt#1443: the first burst on a COLD topology loses a datagram to
        neighbour resolution — `ip neigh` at the moment of the miss shows the
        return-path entry in DELAY on one side and freshly REACHABLE on the
        other, while the router's forward counter had already counted all four.
        The loss is therefore *after* the thing the gate measures, and it hit a
        forward phase about 1 run in 5.

        Priming does not loosen anything: the primer must be SEEN to arrive and
        its receipt becomes the baseline; every phase below still demands all of
        its own datagrams. What it removes is a red on setup noise.

        It retries because the very first datagram is the one that finds the
        neighbour entry unresolved — sending once would make the primer itself
        the loser of the race it exists to lose harmlessly. The retry budget is
        bounded: an unresolvable path fails here, loudly, instead of being
        retried until something green falls out.
        """
        deadline = time.time() + self.prime_deadline
        start = self.received()
        attempts = 0
        while time.time() < deadline:
            attempts += 1
            self.send(1)
            if self.wait_for_receipts(start + 1, timeout=2.0) >= start + 1:
                self.primed = self.received()
                return
        raise AssertionError(
            f"the primer never reached the world in {attempts} attempts: the path is "
            "not known-good, so no phase below could prove anything"
        )

    def close(self) -> None:
        if self.sink is not None:
            self.sink.kill()
            self.sink.wait(timeout=10)
        # The table would die with the netns, but remove it explicitly: a
        # leftover table on the host is the one thing that outlives a failure.
        _sh("sudo", "ip", "netns", "exec", self.r, "nft", "delete", "table", "inet", NFT_TABLE)
        for ns in (self.r, self.w, self.c):
            _sh("sudo", "ip", "netns", "del", ns)

    # -- the daemon, against a real kernel ---------------------------------
    def daemon_once(self, pbr_init: str | None = None) -> subprocess.CompletedProcess[str]:
        """Run the SHIPPED daemon `--once` inside ns R.

        `unshare -m` + a private bind mount of rt_tables is what lets the real
        `ip route show table pbr_<leg>` work on a host that cannot be made to
        carry those names globally. Nothing else about the run is synthesised:
        the daemon's own `ip`, `nft`, `ping` and `sh` are the real binaries.
        """
        init = str(self.stub / "pbr-init") if pbr_init is None else pbr_init
        env = {
            "PATH": f"{self.stub}:/usr/sbin:/usr/bin:/sbin:/bin",
            "UCI_DB": str(self.uci_db),
            "STUB": str(self.stub),
            "POLICY": POLICY,
            "NRF_CONF": "nr7101_failover",
            "NRF_STATE": str(self.state),
            "NRF_LOCK": str(self.lock),
            "NRF_PBR_INIT": init,
        }
        assigns = " ".join(f"{k}={shlex.quote(v)}" for k, v in env.items())
        inner = (
            f"mount --bind {shlex.quote(str(self.rt_tables))} /etc/iproute2/rt_tables && "
            f"exec env {assigns} /bin/sh {shlex.quote(str(DAEMON))} --once"
        )
        return _sh(
            "sudo", "ip", "netns", "exec", self.r,
            "unshare", "-m", "--propagation", "private", "/bin/sh", "-c", inner,
            timeout=120,
        )

    # -- observation -------------------------------------------------------
    def policy_interface(self) -> str:
        for line in self.uci_db.read_text().splitlines():
            if line.startswith(f"pbr.{POLICY}.interface="):
                return line.split("=", 1)[1].strip()
        return ""

    def state_file(self) -> str:
        return self.state.read_text() if self.state.exists() else ""

    def kernel_mark(self) -> int:
        """The mark the kernel actually applies to LAN traffic."""
        out = _ns(self.r, "nft", "list", "chain", "inet", NFT_TABLE, NFT_PREROUTING).stdout
        m = re.search(r"meta mark set (0x[0-9a-fA-F]+)", out)
        assert m, f"no mark rule in the prerouting chain:\n{out}"
        return int(m.group(1), 16)

    def counters(self) -> dict[str, int]:
        out = _ns(self.r, "nft", "list", "chain", "inet", NFT_TABLE, NFT_CHAIN).stdout
        got = {}
        for name, dev in ((LEG_A, DEV_A), (LEG_B, DEV_B)):
            m = re.search(rf'oifname "{dev}" counter packets (\d+)', out)
            assert m, f"no counter rule for {dev} in\n{out}"
            got[name] = int(m.group(1))
        return got

    def table_view(self, table: int) -> str:
        return _ns(self.r, "ip", "route", "show", "table", str(table)).stdout

    # -- traffic -----------------------------------------------------------
    def send(self, count: int) -> None:
        script = self.tmp / "sender.py"
        script.write_text(SENDER)
        _ns(self.c, PYTHON, str(script), SINK, str(SINK_PORT), str(count), timeout=120)

    def received(self) -> int:
        text = self.received_file.read_text().strip()
        return int(text) if text else 0

    def wait_for_receipts(self, want: int, timeout: float = 5.0) -> int:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.received() >= want:
                return self.received()
            time.sleep(0.05)
        return self.received()

    # -- the fault ---------------------------------------------------------
    def break_primary(self) -> None:
        """Take the primary leg's path away for real, and prove the kernel agreed.

        A downed veth is what netifd sees on a lost bearer: the link flags lose
        UP, the kernel purges the routes through it (including the pbr table's
        default), and `ping -I Ra` can no longer leave. Nothing here deletes a
        route the kernel would have kept, so the probe failure below is real.
        """
        _ns(self.r, "ip", "link", "set", DEV_A, "down")
        assert "default via" not in self.table_view(TABLE_A), (
            "the kernel kept a route through a downed device; the outage would "
            "not be real:\n" + self.table_view(TABLE_A)
        )

    def restore_primary(self) -> None:
        _ns(self.r, "ip", "link", "set", DEV_A, "up")
        _ns(self.r, "ip", "route", "replace", "default", "via", GW_A, "dev", DEV_A, "metric", "20")
        _ns(self.r, "ip", "route", "replace", "default", "via", GW_A, "dev", DEV_A,
            "table", str(TABLE_A))


def _needs_netns_tools() -> None:
    """The rest of what this module needs, asked when a test is about to run."""
    missing = [tool for tool in ("nft", "ping", "unshare") if not shutil.which(tool)]
    if missing or not os.path.exists(PYTHON):
        pytest.skip(f"needs nft, ping, unshare and {PYTHON} (missing: {', '.join(missing) or PYTHON})")


@pytest.fixture()
def topo(tmp_path: Path):
    _needs_netns_tools()
    t = Topology(tmp_path, STUB_PBR_INIT)
    t.build()
    try:
        t.start_sink()
        yield t
    finally:
        t.close()


@pytest.fixture()
def topo_frozen_init(tmp_path: Path):
    """Same topology, but the pbr seam is a no-op: the mark can never move."""
    _needs_netns_tools()
    t = Topology(tmp_path, STUB_PBR_INIT_NOOP)
    t.build()
    try:
        t.start_sink()
        yield t
    finally:
        t.close()


def _delta(before: dict[str, int], after: dict[str, int]) -> dict[str, int]:
    return {k: after[k] - before[k] for k in after}


# --- what the harness must not stub ------------------------------------------


def test_the_harness_does_not_stub_the_kernel(tmp_path):
    """Guard the whole point: `ip`, `nft`, `ping` and `sh` must be the real ones.

    A stub `ping` (which the daemon suite legitimately uses) turns the health
    probe into a file read, and a stub `nft` turns the counter into a string.
    Both would leave this suite green while proving nothing, so the stub dir is
    required to hold only the OpenWrt surface the daemon needs.
    """
    t = Topology(tmp_path, STUB_PBR_INIT)
    names = {p.name for p in t.stub.iterdir() if p.is_file()}
    assert {"uci", "ubus", "jsonfilter", "logger", "pbr-init"} <= names, names
    for forbidden in ("ip", "nft", "ping", "sh", "sleep", "flock"):
        assert forbidden not in names, f"the harness stubs `{forbidden}`; the test would be fiction"


# --- the end-to-end gate -----------------------------------------------------


def test_a_primer_that_never_reaches_the_world_fails_loudly(topo):
    """The primer is a gate, not a warm-up: if the far end stops receiving, the run stops.

    conwrt#1443 made every counted phase start from a path the primer has seen
    work. That is only honest if a primer that never sees a receipt FAILS —
    otherwise it would quietly set a baseline of zero and the phases would be
    back to flaking on setup noise, which is the defect it was added to remove.
    So the far end is stopped for real: the primer must raise, name the path as
    not known-good, and leave the baseline alone.
    """
    assert topo.primed >= 1, "the fixture's sink did not prime the path"
    baseline = topo.primed
    # Take the far end's address away for real: the packets still leave by the
    # marked leg, nothing answers, and receipt counting cannot move.
    _ns(topo.w, "ip", "addr", "del", f"{SINK}/32", "dev", "lo")
    topo.prime_deadline = 1.0
    with pytest.raises(AssertionError, match="the primer never reached the world"):
        topo.prime_path()
    assert topo.primed == baseline, "a primer that never arrived moved the baseline"


def test_failover_moves_real_client_traffic_and_keeps_the_world_receiving(topo, tmp_path):
    """FORWARD -> FAILOVER -> FAILBACK, with receipts required at every step.

    Each phase asserts three independent things: the daemon's decision (its
    uci write), the kernel's mark, and the packets (per-leg counter + a real
    socket in ns W). A green run therefore means the selection reached the
    dataplane and a client kept being served across the switch.
    """
    # -- 1. FORWARD: the primary carries, and the world receives --------------
    assert topo.kernel_mark() == MARK_A
    before_ctr = topo.counters()
    before_rx = topo.received()
    topo.send(BURST)
    rx = topo.wait_for_receipts(before_rx + BURST)
    ctr = topo.counters()

    assert rx == before_rx + BURST, (
        f"the world did not receive the client's datagrams: {before_rx} -> {rx}"
    )
    assert _delta(before_ctr, ctr) == {LEG_A: 8, LEG_B: 0}, (
        "the primary leg did not carry the client's traffic alone: "
        f"{_delta(before_ctr, ctr)}"
    )

    # -- 2. FAILOVER: break the primary for real, then ONE daemon tick --------
    topo.break_primary()
    # The probe must genuinely fail, or the daemon is being asked a question it
    # cannot get wrong.
    probe = _sh("sudo", "ip", "netns", "exec", topo.r, "ping", "-c", "1", "-W", "1",
                "-I", DEV_A, SINK)
    assert probe.returncode != 0, (
        "the broken leg still answered its probe; the outage is not real: "
        + probe.stdout + probe.stderr
    )

    res = topo.daemon_once()
    assert res.returncode == 0, (
        "the daemon did not select a leg while one was still carrying:\n"
        + res.stdout + res.stderr
    )
    assert topo.policy_interface() == LEG_B, (
        "the daemon left the policy on the broken leg: " + topo.policy_interface()
    )
    assert "active=" + LEG_B in topo.state_file(), topo.state_file()
    assert topo.kernel_mark() == MARK_B, (
        "the daemon's selection never reached the kernel: the mark is "
        f"0x{topo.kernel_mark():06x}, expected 0x{MARK_B:06x}. pbr was 'reloaded' "
        "and nothing changed, which is exactly the failure this test exists for."
    )

    before_ctr, before_rx = topo.counters(), topo.received()
    topo.send(BURST)
    rx = topo.wait_for_receipts(before_rx + BURST)
    after_ctr = topo.counters()
    assert rx == before_rx + BURST, (
        "internet-equivalent delivery STOPPED across the failover: "
        f"{before_rx} -> {rx}"
    )
    assert _delta(before_ctr, after_ctr) == {LEG_A: 0, LEG_B: 8}, (
        "traffic did not follow the selection to the secondary leg: "
        f"{_delta(before_ctr, after_ctr)}"
    )

    # -- 3. FAILBACK: restore the primary, one tick, traffic moves back ------
    topo.restore_primary()
    res = topo.daemon_once()
    assert res.returncode == 0, res.stdout + res.stderr
    assert topo.policy_interface() == LEG_A, (
        "the daemon did not fail back to the restored primary: "
        + topo.policy_interface()
    )
    assert topo.kernel_mark() == MARK_A, (
        f"the failback mark is 0x{topo.kernel_mark():06x}, expected 0x{MARK_A:06x}"
    )

    before_ctr, before_rx = topo.counters(), topo.received()
    topo.send(BURST)
    rx = topo.wait_for_receipts(before_rx + BURST)
    after_ctr = topo.counters()
    assert rx == before_rx + BURST, (
        f"delivery stopped across the failback: {before_rx} -> {rx}"
    )
    assert _delta(before_ctr, after_ctr) == {LEG_A: 8, LEG_B: 0}, (
        "traffic did not move back to the restored primary: "
        f"{_delta(before_ctr, after_ctr)}"
    )

    # The receipt count is the counter's witness: every datagram the test sent
    # was received. If the counter moved but the world did not receive, the
    # counter would be measuring something else. (This is the total across the
    # three counted phases, derived from BURST rather than written twice — an
    # earlier form of this line asserted `before_rx + 16` on a phase that sends
    # 8. It is measured from the PRIMED baseline, because the primer's datagram
    # is not one of the phases: comparing to a literal would only be true on a
    # cold path, i.e. only while the flake was possible, conwrt#1443.)
    assert topo.received() - topo.primed == 3 * BURST, (
        topo.received() - topo.primed
    )


def test_a_selection_that_never_reaches_nft_leaves_the_world_silent(topo_frozen_init, tmp_path):
    """NEGATIVE CONTROL. Delete this and the gate above is decoration.

    Same outage, same daemon, same tick — but ``NRF_PBR_INIT`` points at a pbr
    init that applies nothing. The daemon still DECIDES (its uci write says
    ``wwan0``), so this is not a test of the decision: it is the assertion that
    the decision alone delivers no packet. The mark stays on the dead leg, the
    dead leg's table holds only the fail-closed backstop, and the world's
    receipt count must not advance by a single datagram.

    A suite where this passes does not need the positive test to be honest —
    which is why the mutation "make the pbr init a no-op during the forward
    phase" turns the test above red, and the mutation "let the frozen init
    apply the change" turns THIS one red.
    """
    topo = topo_frozen_init

    # The forward phase is real, so the traffic path is known-good before the
    # control: same ruleset, same mark, same receipts.
    assert topo.kernel_mark() == MARK_A
    before_rx = topo.received()
    topo.send(4)
    assert topo.wait_for_receipts(before_rx + 4) == before_rx + 4, (
        "the control's own forward phase did not deliver; it would prove nothing"
    )

    topo.break_primary()
    res = topo.daemon_once()
    assert res.returncode == 0, res.stdout + res.stderr

    # The daemon DID decide. The seam is what is frozen.
    assert topo.policy_interface() == LEG_B, (
        "the daemon did not even decide; this control would then be measuring "
        "the decision instead of the application: " + topo.policy_interface()
    )
    assert (topo.stub / "pbr.calls").exists(), "the daemon never called the pbr init"
    assert topo.kernel_mark() == MARK_A, (
        "the frozen pbr init changed the mark anyway; it is not a control: "
        f"0x{topo.kernel_mark():06x}"
    )
    # The fail-closed backstop is what the marked packet now meets: the kernel
    # purged the real default with the link, exactly as netifd would.
    assert "unreachable default" in topo.table_view(TABLE_A), topo.table_view(TABLE_A)

    before_ctr, before_rx = topo.counters(), topo.received()
    topo.send(BURST)
    time.sleep(1.0)          # a slow, generous outage window
    after_ctr, after_rx = topo.counters(), topo.received()

    assert after_rx - before_rx == 0, (
        "the world received datagrams while the applied selection was frozen on "
        f"a dead leg: {before_rx} -> {after_rx}. Either the control is not a "
        "control, or something other than the pbr init is moving the mark."
    )
    assert _delta(before_ctr, after_ctr) == {LEG_A: 0, LEG_B: 0}, (
        "a forward counter moved during the frozen window: "
        f"{_delta(before_ctr, after_ctr)}"
    )
