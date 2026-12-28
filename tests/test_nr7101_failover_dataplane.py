"""nr7101_failover dataplane (network namespaces, no hardware).

The role's per-leg evidence is a **forward counter** (`inet nr7101_failover
legfwd`, one `oifname <device> counter` per leg) and a **pbr policy** that marks
LAN traffic into a per-leg table. Both are netfilter/iproute objects, and until
this file nothing executed them: the daemon tests stub `uci`/`ubus`/`ping`, and
the role tests read YAML. So "the counter moved" was an assertion about a rule
nobody had run, and the node-side gate that reads it needs a unit with two
healthy legs (conwrt#1232).

This runs the real objects against a real kernel:

```
   ns C (LAN client)      ns R (the unit)                ns A / ns B (legs)
   10.60.0.2/24  --Rc--  Rc 10.60.0.1/24                  Aa 10.61.0.1/24
                         Ra 10.61.0.2/24 ----- veth ----- Bb 10.62.0.1/24
                         Rb 10.62.0.2/24
                         tables 100/101, `ip rule fwmark ... lookup`
                         chain legfwd: oifname <dev> counter
                         chain prerouting: iifname Rc meta mark set <mark>
```

The sink address `10.99.0.1/32` exists on `lo` in **both** legs, so the packet is
delivered to a real UDP socket in whichever leg the policy chose. That is what
makes the test able to go red in both directions: if rewriting the policy did
not move the mark, the receipt count in the second leg stays at zero.

What this does NOT prove: that either leg has internet. That is the node's
question and needs the unit.

Not part of the unit tier (marked ``integration``). Run directly:

    pytest tests/test_nr7101_failover_dataplane.py -v

Requires: Linux, iproute2, nft, passwordless ``sudo -n``. Everything lives in
throwaway namespaces; the host's network is untouched and teardown removes them.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

TABLE = "inet nr7101_failover"
CHAIN = "legfwd"
LEG_A_NAME, LEG_A_DEV = "wwan", "Ra"
LEG_B_NAME, LEG_B_DEV = "phonewan", "Rb"
MARK_A = 0x010000
MARK_B = 0x020000
MARK_EMPTY = 0x030000
SINK = "10.99.0.1"
SINK_PORT = 9999
TABLE_A, TABLE_B, TABLE_EMPTY = 100, 101, 102

pytestmark = [
    pytest.mark.integration,
    # The probes (sudo, nft) run in the fixture — when a test is about to run,
    # never at import, which happens for every run (tests/conftest.py::passwordless_sudo).
    pytest.mark.usefixtures("passwordless_sudo"),
    # Same trap as #1033: as root this test ran every time and proved nothing
    # about the path a normal user takes. Namespaces need sudo anyway.
    pytest.mark.skipif(
        hasattr(os, "geteuid") and os.geteuid() == 0,
        reason="run as a normal user; the fixture sudo's for every namespaced command",
    ),
]


def _needs_nft():
    """Asked when a test is about to run (the `topo` fixture), not at import."""
    if not shutil.which("nft"):
        pytest.skip("needs nft (isolated netns)")


def _sh(*cmd: str, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)


def _run(*cmd: str, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    r = _sh(*cmd, timeout=timeout)
    assert r.returncode == 0, f"failed: {' '.join(cmd)}\nrc={r.returncode}\n{r.stdout}\n{r.stderr}"
    return r


def _ns(ns: str, *cmd: str, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return _run("sudo", "ip", "netns", "exec", ns, *cmd, timeout=timeout)


LISTENER = r"""import socket, sys, pathlib
port, out, want = int(sys.argv[1]), pathlib.Path(sys.argv[2]), int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", port))
out.write_text("0" + chr(10))
n = 0
while n < want:
    s.recvfrom(2048)
    n += 1
    out.write_text(str(n) + chr(10))
"""

SENDER = r"""import socket, sys, time
dst, port, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(count):
    s.sendto(b"x" * 32, (dst, port))
    time.sleep(0.01)
"""


class Topology:
    """A three-namespace router with the role's real netfilter/iproute objects."""

    def __init__(self, tmp_path: Path) -> None:
        tag = uuid.uuid4().hex[:6]
        self.r, self.a, self.b, self.c = (f"nrf{tag}{s}" for s in "rabc")
        self.tmp = tmp_path
        self.listeners: list[subprocess.Popen[str]] = []
        self.ready: dict[str, Path] = {}

    # -- lifecycle ---------------------------------------------------------
    def build(self) -> None:
        for ns in (self.r, self.a, self.b, self.c):
            _run("sudo", "ip", "netns", "add", ns)

        for dev, peer, ns in (
            (LEG_A_DEV, "Aa", self.a),
            (LEG_B_DEV, "Bb", self.b),
            ("Rc", "Cc", self.c),
        ):
            _run("sudo", "ip", "link", "add", dev, "type", "veth", "peer", "name", peer)
            _run("sudo", "ip", "link", "set", peer, "netns", ns)
            _run("sudo", "ip", "link", "set", dev, "netns", self.r)

        _ns(self.a, "ip", "addr", "add", "10.61.0.1/24", "dev", "Aa")
        _ns(self.b, "ip", "addr", "add", "10.62.0.1/24", "dev", "Bb")
        _ns(self.c, "ip", "addr", "add", "10.60.0.2/24", "dev", "Cc")
        _ns(self.r, "ip", "addr", "add", "10.61.0.2/24", "dev", LEG_A_DEV)
        _ns(self.r, "ip", "addr", "add", "10.62.0.2/24", "dev", LEG_B_DEV)
        _ns(self.r, "ip", "addr", "add", "10.60.0.1/24", "dev", "Rc")

        for ns in (self.r, self.a, self.b, self.c):
            _ns(ns, "ip", "link", "set", "lo", "up")
        for dev in (LEG_A_DEV, LEG_B_DEV, "Rc"):
            _ns(self.r, "ip", "link", "set", dev, "up")
        for ns, dev in ((self.a, "Aa"), (self.b, "Bb"), (self.c, "Cc")):
            _ns(ns, "ip", "link", "set", dev, "up")

        _ns(self.r, "sysctl", "-qw", "net.ipv4.ip_forward=1")
        _ns(self.c, "ip", "route", "add", "default", "via", "10.60.0.1", "dev", "Cc")

        # The sink lives in BOTH legs: whichever leg the policy picks, a real
        # socket there receives the packet. That is the receipt proof.
        for ns in (self.a, self.b):
            _ns(ns, "ip", "addr", "add", f"{SINK}/32", "dev", "lo")
        # A return route to the LAN, so the kernel's reverse-path check does not
        # drop the delivered packet before it reaches the socket (strict
        # rp_filter is 1 on some hosts and 2 on others; both need a route back).
        _ns(self.a, "ip", "route", "add", "10.60.0.0/24", "via", "10.61.0.1", "dev", "Aa")
        _ns(self.b, "ip", "route", "add", "10.60.0.0/24", "via", "10.62.0.1", "dev", "Bb")

        # Per-leg tables, exactly the shape pbr builds from netifd's gateway.
        _ns(self.r, "ip", "route", "add", "default", "via", "10.61.0.1", "dev", LEG_A_DEV, "table", str(TABLE_A))
        _ns(self.r, "ip", "route", "add", "default", "via", "10.62.0.1", "dev", LEG_B_DEV, "table", str(TABLE_B))
        _ns(self.r, "ip", "rule", "add", "fwmark", f"0x{MARK_A:06x}/0x{MARK_A:06x}", "lookup", str(TABLE_A), "priority", "100")
        _ns(self.r, "ip", "rule", "add", "fwmark", f"0x{MARK_B:06x}/0x{MARK_B:06x}", "lookup", str(TABLE_B), "priority", "101")
        _ns(self.r, "ip", "rule", "add", "fwmark", f"0x{MARK_EMPTY:06x}/0x{MARK_EMPTY:06x}", "lookup", str(TABLE_EMPTY), "priority", "99")

        # The role's ruleset, verbatim: same table, same chain, same comments.
        _ns(self.r, "nft", "add", "table", "inet", "nr7101_failover")
        _ns(self.r, "nft", "add", "chain", "inet", "nr7101_failover", CHAIN, "{ type filter hook forward priority 0; policy accept; }")
        for name, dev in ((LEG_A_NAME, LEG_A_DEV), (LEG_B_NAME, LEG_B_DEV)):
            _ns(self.r, "nft", "add", "rule", "inet", "nr7101_failover", CHAIN,
                "oifname", f'"{dev}"', "counter", "comment", f'"nr7101-leg-{name}"')
        _ns(self.r, "nft", "add", "chain", "inet", "nr7101_failover", "prerouting",
            "{ type filter hook prerouting priority mangle; policy accept; }")

    def close(self) -> None:
        for proc in self.listeners:
            proc.kill()
            proc.wait(timeout=5)
        for ns in (self.r, self.a, self.b, self.c):
            _sh("sudo", "ip", "netns", "del", ns)

    # -- the policy under test --------------------------------------------
    def select(self, mark: int) -> None:
        """Rewrite the marked policy — what pbr does when the selection moves.

        pbr rebuilds its prerouting rule when `pbr.<policy>.interface` changes,
        so a selection move is exactly this: flush and re-add with another mark.
        """
        _ns(self.r, "nft", "flush", "chain", "inet", "nr7101_failover", "prerouting")
        _ns(self.r, "nft", "add", "rule", "inet", "nr7101_failover", "prerouting",
            "iifname", '"Rc"', "meta", "mark", "set", f"0x{mark:06x}")

    def counters(self) -> dict[str, int]:
        out = _ns(self.r, "nft", "list", "chain", "inet", "nr7101_failover", CHAIN).stdout
        got = {}
        for name, dev in ((LEG_A_NAME, LEG_A_DEV), (LEG_B_NAME, LEG_B_DEV)):
            m = re.search(rf'oifname "{dev}" counter packets (\d+)', out)
            assert m, f"no counter rule for {dev} in\n{out}"
            got[name] = int(m.group(1))
        return got

    # -- traffic -----------------------------------------------------------
    def start_sinks(self, want: int = 1000) -> None:
        script = self.tmp / "listener.py"
        script.write_text(LISTENER)
        for ns in (self.a, self.b):
            out = self.tmp / f"received-{ns}"
            out.write_text("")
            proc = subprocess.Popen(
                ["sudo", "ip", "netns", "exec", ns, "python3", str(script), str(SINK_PORT), str(out), str(want)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True,
            )
            self.listeners.append(proc)
            self.ready[ns] = out
        deadline = time.time() + 15
        for ns, out in self.ready.items():
            while time.time() < deadline:
                if out.read_text().strip() == "0":
                    break
                time.sleep(0.05)
            else:  # pragma: no cover - a listener that never binds is a broken fixture
                raise AssertionError(f"UDP sink in {ns} never bound {SINK_PORT}")

    def send(self, count: int) -> None:
        script = self.tmp / "sender.py"
        script.write_text(SENDER)
        _ns(self.c, "python3", str(script), SINK, str(SINK_PORT), str(count), timeout=60)

    def received(self) -> dict[str, int]:
        out = {}
        for ns, path in self.ready.items():
            text = path.read_text().strip()
            out[ns] = int(text) if text else 0
        return out

    def wait_for_receipts(self, ns: str, want: int, timeout: float = 5.0) -> int:
        deadline = time.time() + timeout
        while time.time() < deadline:
            got = self.received()[ns]
            if got >= want:
                return got
            time.sleep(0.05)
        return self.received()[ns]


@pytest.fixture()
def topo(tmp_path: Path):
    _needs_nft()
    t = Topology(tmp_path)
    t.build()
    try:
        t.start_sinks()
        yield t
    finally:
        t.close()


def _delta(before: dict[str, int], after: dict[str, int]) -> dict[str, int]:
    return {k: after[k] - before[k] for k in after}


def test_the_forward_counter_attributes_packets_to_the_egress_leg(topo):
    """The measurement the node gate reads: one leg's counter moves, the other's does not."""
    topo.select(MARK_A)
    before = topo.counters()
    topo.send(8)
    got = topo.wait_for_receipts(topo.a, 8)
    after = topo.counters()

    assert got == 8, "the packet did not reach the leg's own socket"
    assert _delta(before, after) == {LEG_A_NAME: 8, LEG_B_NAME: 0}
    # And the rule text is the role's, not something the test invented.
    listing = _ns(topo.r, "nft", "list", "chain", "inet", "nr7101_failover", CHAIN).stdout
    assert f'comment "nr7101-leg-{LEG_A_NAME}"' in listing
    assert f'comment "nr7101-leg-{LEG_B_NAME}"' in listing


def test_moving_the_policy_moves_the_packets_in_both_directions(topo):
    """A -> B -> A, with receipts and counters required each time.

    This is the assertion that can go red in both directions: a policy rewrite
    that did not reach the dataplane leaves the second leg's counter and socket
    at zero, and leaves the first leg's counter climbing.
    """
    topo.select(MARK_A)
    topo.send(6)
    assert topo.wait_for_receipts(topo.a, 6) == 6
    ctr = topo.counters()
    assert ctr[LEG_A_NAME] == 6 and ctr[LEG_B_NAME] == 0

    topo.select(MARK_B)
    topo.send(6)
    assert topo.wait_for_receipts(topo.b, 6) == 6, "traffic did not follow the policy to the second leg"
    ctr2 = topo.counters()
    assert _delta(ctr, ctr2) == {LEG_A_NAME: 0, LEG_B_NAME: 6}
    assert topo.received()[topo.a] == 6, "the first leg kept receiving after the move"

    topo.select(MARK_A)
    topo.send(6)
    assert topo.wait_for_receipts(topo.a, 12) == 12, "traffic did not move back to the first leg"
    ctr3 = topo.counters()
    assert _delta(ctr2, ctr3) == {LEG_A_NAME: 6, LEG_B_NAME: 0}
    assert topo.received()[topo.b] == 6, "the second leg kept receiving after the move back"


def test_an_empty_policy_table_falls_through_to_main_and_leaks(topo):
    """Pins the kernel behaviour that makes route ownership mandatory (conwrt#1082).

    A rule whose table has no route for the destination does NOT drop the
    packet: the lookup continues to the next rule, and `main` answers. This is
    how a leg with "unknown gateway" steered LAN traffic out of the *metered*
    device while the policy named the STA one. The test asserts the leak
    happens, so a future rework cannot silently assume an empty table is a
    blackhole.
    """
    # A main-table default that a leak would have to use.
    _ns(topo.r, "ip", "route", "add", "default", "via", "10.61.0.1", "dev", LEG_A_DEV)
    topo.select(MARK_EMPTY)  # table 102 exists but is empty
    before = topo.counters()
    topo.send(5)
    assert topo.wait_for_receipts(topo.a, 5) == 5, "expected the documented leak to main"
    assert _delta(before, topo.counters()) == {LEG_A_NAME: 5, LEG_B_NAME: 0}


def test_an_unreachable_backstop_in_the_policy_table_stops_the_leak(topo):
    """The role's fix for the leak above: a real terminal route, not an absent one."""
    _ns(topo.r, "ip", "route", "add", "default", "via", "10.61.0.1", "dev", LEG_A_DEV)
    _ns(topo.r, "ip", "route", "add", "unreachable", "default", "table", str(TABLE_EMPTY),
        "metric", "4278198271")
    topo.select(MARK_EMPTY)
    before = topo.counters()
    topo.send(5)
    time.sleep(0.5)
    assert topo.received()[topo.a] == 0, "a marked packet escaped through main despite the backstop"
    assert _delta(before, topo.counters()) == {LEG_A_NAME: 0, LEG_B_NAME: 0}


def test_the_kernel_rejects_a_chain_named_fwd(topo):
    """Pins the measured defect: `fwd` is a reserved token, `legfwd` is not.

    The first live converge died after pbr had already been rewritten, because
    nft 1.1.6 refuses `add chain ... fwd '...'` and quoting does not help. Both
    halves are asserted so this test cannot pass by having no nft at all.
    """
    bad = _sh("sudo", "ip", "netns", "exec", topo.r, "nft", "add", "chain",
              "inet", "nr7101_failover", "fwd",
              "{ type filter hook forward priority 10; policy accept; }")
    assert bad.returncode != 0
    assert "unexpected fwd" in (bad.stderr + bad.stdout)

    good = _ns(topo.r, "nft", "list", "chain", "inet", "nr7101_failover", CHAIN)
    assert good.returncode == 0 and CHAIN in good.stdout
