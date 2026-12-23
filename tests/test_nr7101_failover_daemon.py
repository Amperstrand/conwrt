"""Behavioural regressions for the uplink selector — no hardware required.

`tests/test_nr7101_failover_role.py` checks the *shape* of the role. This file
executes the real `/usr/bin/nr7101-failover` against stub `uci`, `ubus`,
`jsonfilter` and `ping`, so the selection state machine is measured rather than
described.

Why this is worth the stubs: the whole reason the daemon exists is that link
state lies. On this unit the spent cellular bundle stays `up`, keeps its
address, answers its gateway and carries nothing. A selector that keys off
`up`, or off a ping that does not leave by the leg under test, passes every
textual test and still blackholes the unit. These tests make that mistake fail
on the controller.
"""
import os
import pathlib
import stat
import subprocess
import textwrap
import time

REPO = pathlib.Path(__file__).parents[1]
DAEMON = REPO / "ansible/roles/nr7101_failover/files/nr7101-failover"

POLICY = "nr7101_lan"

STUB_UCI = r"""#!/bin/sh
# Minimal uci: get / set / add_list / commit over a flat key=value file.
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
  add_list)
    k="${1%%=*}"; v="${1#*=}"
    old="$(getv "$k")"
    { grep -v "^$k=" "$db" 2>/dev/null || true; } > "$db.tmp"
    printf '%s=%s\n' "$k" "${old:+$old }$v" >> "$db.tmp"
    mv "$db.tmp" "$db" ;;
  commit) : ;;
  show) sed -n 'p' "$db" ;;
  *) exit 1 ;;
esac
"""

STUB_UBUS = r"""#!/bin/sh
# ubus call network.interface.<leg> status -> the fields the daemon reads.
# `.route[0].nexthop` is the leg's own gateway (the reach probe's target).
[ "${1:-}" = "call" ] || exit 1
obj="$2"
leg="${obj#network.interface.}"
u=false
[ -f "$STUB/up.$leg" ] && [ "$(cat "$STUB/up.$leg")" = "1" ] && u=true
d=""
[ -f "$STUB/dev.$leg" ] && d="$(cat "$STUB/dev.$leg")"
gw=""
[ -f "$STUB/gw.$leg" ] && gw="$(cat "$STUB/gw.$leg")"
printf '{"up":%s,"l3_device":"%s","route":[{"target":"0.0.0.0","mask":0,"nexthop":"%s"}]}\n' \
  "$u" "$d" "$gw"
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

STUB_PING = r"""#!/bin/sh
# Exit status comes from $STUB/ping.<iface>.<target>, falling back to
# $STUB/ping.<iface>. Keying on the TARGET is what lets a test express the
# spent-SIM shape: gateway answers, internet does not, same device.
dev=""; target=""
while [ $# -gt 0 ]; do
  case "$1" in
    -I) dev="$2"; shift 2 ;;
    -c|-W|-w) shift 2 ;;
    -*) shift ;;
    *) target="$1"; shift ;;
  esac
done
f="$STUB/ping.$dev.$target"
[ -f "$f" ] || f="$STUB/ping.$dev"
[ -f "$f" ] || { printf '%s\n' "$dev $target" >> "$STUB/ping.invocations"; exit 1; }
printf '%s\n' "$dev $target" >> "$STUB/ping.invocations"
exit "$(cat "$f")"
"""

STUB_PBR_INIT = r"""#!/bin/sh
printf '%s\n' "$1" >> "$STUB/pbr.calls"
exit 0
"""

STUB_IP = r"""#!/bin/sh
# Two lookups are modelled, and the difference between them is the defect:
#
#   ip route get <target> oif <dev>   CONSTRAINS the lookup to <dev>, so it
#       succeeds whenever that device has ANY route — measured 2026-12-21 on a
#       NIC whose only route was 192.168.98.0/24 and which had zero defaults:
#       it answered `dev <nic>`. This branch therefore answers "yes" for the
#       device it was asked about, exactly like the kernel, so a daemon that
#       decided ownership this way looks healthy on a leg with no default path.
#
#   ip route show table pbr_<leg>     the leg's OWN table, which is what a
#       marked pbr packet actually looks up. One route per line.
#
# Table state is a file per table ($STUB/table.<name>) so a test can express
# the measured leak shape: rule present, table EMPTY, main default metered.
[ "${1:-}" = "route" ] || exit 1
cmd="${2:-}"
shift 2 || true
case "$cmd" in
  get)
    oif=""
    while [ $# -gt 0 ]; do
      case "$1" in
        oif) oif="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    if [ -n "$oif" ]; then
      # The constrained form: the answer is the device you named. An override
      # file can name another device, which is the "probe left elsewhere" shape.
      dev="$oif"
      [ -f "$STUB/egress.$oif" ] && dev="$(cat "$STUB/egress.$oif")"
      printf '1.1.1.1 via 10.0.0.1 dev %s src 10.0.0.2 uid 0\n' "$dev"
      exit 0
    fi
    [ -f "$STUB/main.route" ] && { cat "$STUB/main.route"; exit 0; }
    exit 1 ;;
  show)
    # $1 = table, $2 = <name>
    [ "${1:-}" = "table" ] || exit 1
    t="${2:-}"
    [ -n "$t" ] || exit 1
    [ -f "$STUB/table.$t" ] && cat "$STUB/table.$t"
    exit 0 ;;
  replace|del)
    kind="${1:-}"; shift || true
    t=""; m=""
    while [ $# -gt 0 ]; do
      case "$1" in
        table) t="$2"; shift 2 ;;
        metric) m="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    [ -n "$t" ] || exit 1
    printf '%s %s %s\n' "$cmd" "$kind" "$t" >> "$STUB/ip.mutations"
    # Model the kernel, not a single-line file: routes to the same prefix with
    # DIFFERENT metrics coexist, and the lowest metric wins. A fail-closed
    # backstop at metric 42760 therefore sits UNDER a real default instead of
    # overwriting it — collapsing the table to one line would hide exactly the
    # property the guard relies on.
    f="$STUB/table.$t"
    touch "$f"
    awk -v kind="$kind" -v metric="${m:-0}" -v drop="$([ "$cmd" = del ] && echo 1 || echo 0)" '
      $1 == kind && $2 == "default" && $3 == "metric" && $4 == metric {
        if (drop) next
        next
      }
      { print }
    ' "$f" > "$f.tmp"
    if [ "$cmd" = replace ]; then
      # BusyBox ip prints a trailing space after the metric; a fixture without
      # it hides a `$`-anchored grep that never matches on the unit.
      printf '%s default metric %s \n' "$kind" "${m:-0}" >> "$f.tmp"
    fi
    mv "$f.tmp" "$f"
    exit 0 ;;
  *) exit 1 ;;
esac
"""


def _write_exec(path: pathlib.Path, body: str) -> None:
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def _harness(tmp_path: pathlib.Path) -> dict:
    """Create the stub world and return the env + a mutable config handle."""
    stub = tmp_path / "stub"
    stub.mkdir()
    for name, body in (
        ("uci", STUB_UCI),
        ("ubus", STUB_UBUS),
        ("jsonfilter", STUB_JSONFILTER),
        ("ping", STUB_PING),
        ("logger", "#!/bin/sh\nexit 0\n"),
        ("sleep", "#!/bin/sh\nexit 0\n"),
        ("pbr-init", STUB_PBR_INIT),
        ("ip", STUB_IP),
    ):
        _write_exec(stub / name, body)

    db = tmp_path / "uci.db"
    db.touch()
    state = tmp_path / "state"
    env = {
        **os.environ,
        "PATH": f"{stub}:{os.environ['PATH']}",
        "UCI_DB": str(db),
        "STUB": str(stub),
        "NRF_STATE": str(state),
        "NRF_LOCK": str(tmp_path / "lock"),
        "NRF_PBR_INIT": str(stub / "pbr-init"),
    }

    def uci(*args: str) -> None:
        subprocess.run([str(stub / "uci"), *args], env=env, check=True)

    uci("set", "nr7101_failover.main.enabled=1")
    uci("set", "nr7101_failover.main.interval=15")
    uci("set", "nr7101_failover.main.probe_target=1.1.1.1")
    uci("set", "nr7101_failover.main.probe_count=1")
    uci("set", f"nr7101_failover.main.pbr_policy={POLICY}")
    uci("add_list", "nr7101_failover.main.leg=wwan")
    uci("add_list", "nr7101_failover.main.leg=wwan0")
    uci("set", f"pbr.{POLICY}.interface=wwan")
    uci("set", "pbr.config.uplink_interface=wwan")

    return {
        "env": env, "stub": stub, "db": db, "uci": uci,
        "set": lambda k, v: uci("set", f"{k}={v}"),
        "value": lambda k: subprocess.run(
            [str(stub / "uci"), "-q", "get", k], env=env,
            capture_output=True, text=True,
        ).stdout.strip(),
        "calls": lambda: (
            (stub / "pbr.calls").read_text().split() if (stub / "pbr.calls").exists() else []
        ),
    }


def _leg(
    h: dict,
    name: str,
    *,
    up: bool,
    dev: str,
    probe_ok: bool,
    reach_ok: bool | None = None,
    gateway: str = "10.0.0.1",
    own_route: bool = True,
    route_dev: str | None = None,
) -> None:
    """Declare one leg's observed state.

    ``probe_ok`` is the NET level (the probe target answers through the device).
    ``reach_ok`` is the REACH level (the leg's own gateway answers). They are
    separate on purpose: the spent cellular bundle is reach=yes, healthy=no,
    and any selector that collapses the two blackholes the unit.

    ``own_route``/``route_dev`` describe the leg's OWN routing table
    (``pbr_<leg>``), which is what a marked pbr packet actually looks up. The
    default is the ordinary case — an up leg whose table carries a default out
    of its own device. ``own_route=False`` expresses the measured defect shape:
    a device with NO default route anywhere, whose only route is its local
    /24. ``route_dev`` expresses a leg whose table's default leaves by ANOTHER
    device.
    """
    stub = h["stub"]
    (stub / f"up.{name}").write_text("1" if up else "0")
    (stub / f"dev.{name}").write_text(dev)
    (stub / f"gw.{name}").write_text(gateway)
    (stub / f"ping.{dev}.1.1.1.1").write_text("0" if probe_ok else "1")
    reach = probe_ok if reach_ok is None else reach_ok
    (stub / f"ping.{dev}.{gateway}").write_text("0" if reach else "1")
    if not own_route:
        # Measured 2026-12-21 on a NIC whose only route was 192.168.98.0/24 and
        # which had zero default routes: no default exists to send the probe
        # out of, so this leg cannot own the egress.
        (stub / f"table.pbr_{name}").write_text(
            f"192.168.98.0/24 dev {dev} proto kernel scope link src 192.168.98.201\n"
        )
    elif route_dev and route_dev != dev:
        (stub / f"table.pbr_{name}").write_text(
            f"default via 10.0.0.1 dev {route_dev}\n"
        )
    elif gateway in ("", P2P_NEXTHOP):
        # A p2p bearer installs a scope-link default with no `via`.
        (stub / f"table.pbr_{name}").write_text(
            f"default dev {dev} proto static scope link metric 30\n"
        )
    else:
        (stub / f"table.pbr_{name}").write_text(f"default via {gateway} dev {dev}\n")


def _run(h: dict, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["sh", str(DAEMON), *args], env=h["env"], capture_output=True, text=True,
        timeout=60,
    )


# --- the two halves of "healthy" -----------------------------------------


def test_prefers_the_first_healthy_leg_and_does_not_touch_pbr(tmp_path):
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=True)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=True)

    res = _run(h, "--once")

    assert res.returncode == 0, res.stdout + res.stderr
    assert h["value"](f"pbr.{POLICY}.interface") == "wwan"
    assert h["calls"]() == [], "a converged unit must not reload pbr every tick"


def test_moves_the_policy_when_the_preferred_leg_stops_carrying_packets(tmp_path):
    """The spent-SIM shape: netifd still says up, the gateway still answers,
    and the probe through the leg fails. Link state must not win."""
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=True)

    res = _run(h, "--once")

    assert res.returncode == 0, res.stdout + res.stderr
    assert h["value"](f"pbr.{POLICY}.interface") == "wwan0"
    assert h["value"]("pbr.config.uplink_interface") == "wwan0", (
        "pbr only accepts a policy interface it knows as an uplink"
    )
    assert h["calls"]() == ["reload"]


def test_requires_netifd_up_even_when_the_probe_passes(tmp_path):
    """The inverse lie: a probe can pass through a device netifd has not
    configured, and pbr would then have no route for it."""
    h = _harness(tmp_path)
    _leg(h, "wwan", up=False, dev="phy0-sta0", probe_ok=True)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=True)

    res = _run(h, "--once")

    assert res.returncode == 0, res.stdout + res.stderr
    assert h["value"](f"pbr.{POLICY}.interface") == "wwan0"


def test_leaves_the_selection_alone_when_no_leg_is_healthy(tmp_path):
    """Two dead legs must not look like a working failover."""
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=False)

    res = _run(h, "--once")

    assert res.returncode == 1, "no healthy leg must be reported, not hidden"
    assert h["value"](f"pbr.{POLICY}.interface") == "wwan", "selection was moved to a dead leg"
    assert h["calls"]() == []


def test_switch_is_idempotent_after_the_move(tmp_path):
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=True)

    _run(h, "--once")
    first = h["calls"]()
    _run(h, "--once")

    assert first == ["reload"]
    assert h["calls"]() == ["reload"], "a second tick must not reload pbr again"


def test_status_is_read_only(tmp_path):
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=True)

    res = _run(h, "--status")

    assert res.returncode == 0
    assert "leg=wwan " in res.stdout and "healthy=no" in res.stdout
    assert "leg=wwan0 " in res.stdout and "healthy=yes" in res.stdout
    assert h["value"](f"pbr.{POLICY}.interface") == "wwan", "--status mutated the policy"
    assert h["calls"]() == []


# --- reach is not net: the spent-bundle shape ------------------------------
#
# Measured on this unit 2026-12-10: `ping -I wwand0 192.168.225.1` is 2/2 at
# 3.2 ms and `ping -I wwand0 1.1.1.1` is 100% loss. Both facts are true at the
# same time, so a selector with one health bit cannot express this unit and the
# bit it keeps is the wrong one.


def test_a_gateway_answering_leg_is_not_reported_healthy(tmp_path):
    h = _harness(tmp_path)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=False, reach_ok=True,
         gateway="192.168.225.1")

    res = _run(h, "--status")

    assert "leg=wwan0 " in res.stdout
    assert "reach=yes" in res.stdout
    assert "healthy=no" in res.stdout, (
        "a leg whose gateway answers but whose probe target does not must never "
        "be reported as internet-capable"
    )


def test_prefers_a_net_leg_over_a_merely_reachable_one(tmp_path):
    """The preferred leg answers its gateway and nothing else; the fallback has
    internet. Internet must win, whatever the preference order says."""
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=False, reach_ok=True)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=True)

    res = _run(h, "--once")

    assert res.returncode == 0, res.stdout + res.stderr
    assert h["value"](f"pbr.{POLICY}.interface") == "wwan0"
    state = (tmp_path / "state").read_text()
    assert "active=wwan0" in state and "mode=net" in state


def test_falls_back_to_a_reachable_leg_when_nothing_reaches_the_internet(tmp_path):
    """Two lines, neither carrying internet. Freezing the selection on the leg
    that is DOWN would be worse than a degraded selection that still answers its
    gateway and keeps the next probe alive — but it must be labelled reach."""
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=False, reach_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=False, reach_ok=True,
         gateway="192.168.225.1")

    res = _run(h, "--once")

    assert res.returncode == 0, res.stdout + res.stderr
    assert h["value"](f"pbr.{POLICY}.interface") == "wwan0"
    assert "mode=reach" in _run(h, "--status").stdout, (
        "a degraded selection must say so; calling it healthy is the defect"
    )


def test_a_leg_that_is_up_but_unreachable_is_never_selected(tmp_path):
    """netifd up with no gateway answer is not a leg, it is a cable."""
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=False, reach_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=False, reach_ok=False)

    res = _run(h, "--once")

    assert res.returncode == 1
    assert h["value"](f"pbr.{POLICY}.interface") == "wwan"
    assert h["calls"]() == []


def test_reach_probe_source_is_the_leg_device_not_the_main_table(tmp_path):
    """The probe must be pinned to the leg. A bare `ping <gw>` resolves through
    whatever default the main table holds, which on this unit is the OTHER leg —
    the same mistake that made `ping -I wwand0 1.1.1.1` look meaningful in N1."""
    script = DAEMON.read_text()
    assert 'leg_gateway' in script
    assert "@.route[0].nexthop" in script, (
        "the reach target must come from the leg's own netifd route"
    )
    assert 'ping -c "$COUNT" -W 2 -I "$_dev" "$_gw"' in script


# --- point-to-point legs: reach is UNDEFINED, not a ping to 0.0.0.0 ---------

P2P_NEXTHOP = "0.0.0.0"


def test_p2p_leg_with_no_first_hop_is_never_probed_at_0_0_0_0(tmp_path):
    """Measured live 2026-12-10 on the bench unit:
        default dev wwand0 proto static scope link metric 30   (no `via`)
        ubus network.interface.wwan0 -> route[0].nexthop 0.0.0.0

    wwand0 is a point-to-point bearer, so it has no first hop. Before this test
    the daemon used the nexthop verbatim and issued `ping -I wwand0 0.0.0.0`;
    a "reach" verdict on that is meaningless either way. Reach must be reported
    as undefined — and a p2p leg that DOES carry packets must still be selected
    at the net level.
    """
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=False, reach_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=True,
         gateway=P2P_NEXTHOP)

    res = _run(h, "--status")

    assert res.returncode == 0, res.stdout + res.stderr
    line = [l for l in res.stdout.splitlines() if l.startswith("leg=wwan0 ")][0]
    assert "up=yes" in line, line
    assert "healthy=yes" in line, line
    assert "reach=no" in line, (
        "a p2p leg has no first hop; reach must be undefined, not a probe at "
        f"0.0.0.0. Got: {line}"
    )
    invocations = (h["stub"] / "ping.invocations").read_text().splitlines()
    for dev, target in (l.split() for l in invocations):
        assert not (dev == "wwand0" and target == P2P_NEXTHOP), (
            "the daemon issued a reach probe at the unspecified address: "
            f"{invocations}"
        )


def test_p2p_reach_leg_is_not_selected_as_a_degraded_reach_winner(tmp_path):
    """A `reach` selection is only legitimate when a real first hop answered.
    A p2p leg whose net probe fails must not be promoted to `mode=reach` on the
    strength of a probe that never had a destination."""
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=False, reach_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=False,
         gateway=P2P_NEXTHOP)

    res = _run(h, "--once")

    assert res.returncode == 1, res.stdout + res.stderr
    assert h["value"](f"pbr.{POLICY}.interface") == "wwan"
    assert h["calls"]() == []


def test_status_says_why_a_selected_p2p_leg_has_no_reach(tmp_path):
    """The degraded state must be legible: an operator reading --status on this
    unit needs to know `reach=no` means "no first hop", not "gateway down".
    The default harness config already declares both legs and selects `wwan`;
    here the p2p leg is the SELECTED one and still up."""
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=True)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=True,
         gateway=P2P_NEXTHOP)
    h["set"](f"pbr.{POLICY}.interface", "wwan0")

    res = _run(h, "--status")

    assert res.returncode == 0, res.stdout + res.stderr
    assert "selected=wwan0" in res.stdout, res.stdout
    assert "reach-undefined-p2p" in res.stdout, res.stdout


# --- the last rung: LINK, and only when the policy leg is GONE --------------
#
# Measured on the unit 2026-12-14: `ifdown wwan` makes netifd report the
# interface down and removes its default route, while the cellular leg stays
# `up` with no first hop and no entitlement. With `reach` as the last rung the
# selector leaves the policy pointing at an interface that no longer exists —
# a guaranteed blackhole — and a both-directions gate can never observe a move,
# which is exactly the "gate that cannot go red" shape this project forbids.
#
# LINK is a third, GATED rung: netifd says up, the device exists, and the kernel
# would send the probe out of it. It is selected ONLY when the leg the policy
# already names is not up. A leg that is merely unhealthy is still not a reason
# to move LAN traffic off a leg that is still standing — with a one-packet probe
# that would flap the whole LAN onto a dead line.

P2P_NEXTHOP = "0.0.0.0"


def test_a_down_policy_leg_hands_over_to_the_link_that_is_still_standing(tmp_path):
    h = _harness(tmp_path)
    _leg(h, "wwan", up=False, dev="phy0-sta0", probe_ok=False, reach_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=False, gateway=P2P_NEXTHOP)

    res = _run(h, "--once")

    assert res.returncode == 0, res.stdout + res.stderr
    assert h["value"](f"pbr.{POLICY}.interface") == "wwan0"
    state = (tmp_path / "state").read_text()
    assert "active=wwan0" in state
    assert "mode=link" in state, (
        "a link-only selection is not internet; it must be recorded as such"
    )


def test_link_level_never_displaces_a_leg_that_is_still_up(tmp_path):
    """The old contract, restated at the new rung: 'up but not carrying' is not
    a reason to move. Only a policy leg that is DOWN is."""
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=False, reach_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=False, gateway=P2P_NEXTHOP)

    res = _run(h, "--once")

    assert res.returncode == 1, res.stdout + res.stderr
    assert h["value"](f"pbr.{POLICY}.interface") == "wwan"
    assert h["calls"]() == [], "pbr was reloaded for a leg that changes nothing"


def test_reach_outranks_link(tmp_path):
    h = _harness(tmp_path)
    _leg(h, "wwan", up=False, dev="phy0-sta0", probe_ok=False, reach_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=False, reach_ok=True,
         gateway="192.168.225.1")

    res = _run(h, "--once")

    assert res.returncode == 0, res.stdout + res.stderr
    assert "mode=reach" in _run(h, "--status").stdout, (
        "a leg whose own gateway answers is stronger evidence than a bare link"
    )


def test_a_link_selection_is_reported_as_degraded_not_as_internet(tmp_path):
    h = _harness(tmp_path)
    _leg(h, "wwan", up=False, dev="phy0-sta0", probe_ok=False, reach_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=False, gateway=P2P_NEXTHOP)
    _run(h, "--once")

    out = _run(h, "--status").stdout

    assert "mode=link" in out, out
    line = [l for l in out.splitlines() if l.startswith("leg=wwan0 ")][0]
    assert "healthy=no" in line, (
        "a link-only leg must never read as healthy — that is the spent-bundle "
        f"shape this daemon exists to catch. Got: {line}"
    )
    assert "link=yes" in line, line


def test_a_down_leg_is_never_selected_at_link_level(tmp_path):
    h = _harness(tmp_path)
    _leg(h, "wwan", up=False, dev="phy0-sta0", probe_ok=False, reach_ok=False)
    _leg(h, "wwan0", up=False, dev="wwand0", probe_ok=False, gateway=P2P_NEXTHOP)

    res = _run(h, "--once")

    assert res.returncode == 1
    assert h["calls"]() == []
    assert h["value"](f"pbr.{POLICY}.interface") == "wwan"


# --- egress ownership: `healthy=yes` must mean THIS leg carried the packet ---
#
# `ping -I <dev>` does not by itself prove the egress: iputils binds the device
# for TX while BusyBox may read a device name as a hostname, and WHICH BINARY
# SHIPS ON THE UNIT IS UNESTABLISHED — so the daemon relies on neither and asks
# the kernel separately. With a default route in the main table pointing at
# another leg, a probe "through" the STA leg can leave via the cellular line and
# report healthy=yes — the exact substitution that makes failover a lie.
#
# The kernel's answer (`ip route get <t> oif <dev>`) is a ROUTE lookup, not an
# observation of the packet: `egress=own` means "the kernel would choose this
# device", which narrows healthy=yes without proving the passing probe used it.
# That is the measured contract these tests pin — see the daemon's leg_healthy
# comment for the packet-level gap (counter delta / conntrack) left open.

def _egress(h: dict, dev: str, actual: str) -> None:
    """Declare what the kernel really uses for a probe aimed at `dev`.

    Ownership is decided from the leg's OWN table, so this rewrites the
    `default` in `pbr_<leg>` to name `actual`. That is the same fact the old
    `egress.<dev>` file expressed through the constrained lookup: the leg's
    device is `dev`, but its default route leaves by `actual`.
    """
    stub = h["stub"]
    (stub / f"egress.{dev}").write_text(actual)
    for path in stub.glob("dev.*"):
        if path.read_text().strip() != dev:
            continue
        leg = path.name.split(".", 1)[1]
        (stub / f"table.pbr_{leg}").write_text(f"default via 10.0.0.1 dev {actual}\n")


def test_healthy_requires_the_probe_to_leave_by_the_leg_under_test(tmp_path):
    """A probe that passes through ANOTHER device is evidence about that
    device. Reporting it as this leg's health is how a blackhole gets a green
    status."""
    h = _harness(tmp_path)
    h["set"]("nr7101_failover.main.leg", "wwan")
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=True)
    _egress(h, "phy0-sta0", "wwand0")   # kernel sends it out the other leg

    res = _run(h, "--status")

    assert res.returncode == 0, res.stdout + res.stderr
    line = [l for l in res.stdout.splitlines() if l.startswith("leg=wwan ")][0]
    assert "healthy=no" in line, (
        "a probe that left by wwand0 proves nothing about phy0-sta0: " + line
    )
    assert "egress=other" in line, line


def test_healthy_yes_requires_own_egress_and_a_passing_probe(tmp_path):
    h = _harness(tmp_path)
    h["set"]("nr7101_failover.main.leg", "wwan")
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=True)
    _egress(h, "phy0-sta0", "phy0-sta0")

    res = _run(h, "--status")

    line = [l for l in res.stdout.splitlines() if l.startswith("leg=wwan ")][0]
    assert "healthy=yes" in line, line
    assert "egress=own" in line, line


def test_p2p_leg_reports_the_reach_undefined_marker_on_the_status_line(tmp_path):
    """`reach=no` alone is indistinguishable from "gateway down". A p2p leg is a
    third state (no first hop exists), and the two-path gate has to tell them
    apart to accept a healthy p2p leg without weakening itself."""
    h = _harness(tmp_path)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=True, gateway=P2P_NEXTHOP)
    _egress(h, "wwand0", "wwand0")

    res = _run(h, "--status")

    line = [l for l in res.stdout.splitlines() if l.startswith("leg=wwan0 ")][0]
    assert "p2p=yes" in line, line
    assert "healthy=yes" in line and "egress=own" in line, line


def test_a_non_p2p_leg_is_not_marked_p2p(tmp_path):
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=True, gateway="10.2.0.1")
    _egress(h, "phy0-sta0", "phy0-sta0")

    res = _run(h, "--status")

    line = [l for l in res.stdout.splitlines() if l.startswith("leg=wwan ")][0]
    assert "p2p=no" in line, line


# --- egress ownership must not be a tautology -------------------------------
#
# `ip route get <target> oif <dev>` CONSTRAINS the lookup to <dev>: it succeeds
# whenever that device has ANY route at all. Measured on this host 2026-12-21 on
# a NIC whose only route was 192.168.98.0/24 and which had zero default routes:
#
#   $ ip route get 1.1.1.1 oif enx6c6e07xxxxxx
#   1.1.1.1 dev enx6c6e07xxxxxx src 192.168.98.201 uid 1000
#
# So `egress=own` — and verify.yml's "the restored leg owns the egress" — were
# true for a device with no default path, which is not evidence of anything.
# Ownership must be decided from the leg's OWN table, the one a marked pbr
# packet actually looks up (`ip route show table pbr_<leg>`).


def test_a_leg_with_no_default_route_does_not_own_the_egress(tmp_path):
    """The measured shape: up, a /24, zero defaults. Not healthy, not own."""
    h = _harness(tmp_path)
    h["set"]("nr7101_failover.main.leg", "wwan")
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=True, own_route=False)

    res = _run(h, "--status")

    assert res.returncode == 0, res.stdout + res.stderr
    line = [l for l in res.stdout.splitlines() if l.startswith("leg=wwan ")][0]
    assert "egress=own" not in line, (
        "a device with no default route was reported as owning the egress: "
        "`ip route get <t> oif <dev>` constrains the lookup, so it always "
        "agrees. Got: " + line
    )
    assert "egress=other" in line, line
    assert "healthy=no" in line, (
        "a leg with no default path cannot be healthy on the strength of a "
        "probe that had no route to leave by. Got: " + line
    )


def test_a_leg_whose_own_table_leaves_by_another_device_does_not_own_the_egress(tmp_path):
    """The leg's table exists but its default names someone else's device."""
    h = _harness(tmp_path)
    h["set"]("nr7101_failover.main.leg", "wwan")
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=True,
         route_dev="wwand0")

    res = _run(h, "--status")

    line = [l for l in res.stdout.splitlines() if l.startswith("leg=wwan ")][0]
    assert "egress=other" in line, (
        "the leg's own table routes the probe out of wwand0: " + line
    )
    assert "healthy=no" in line, line


def test_a_leg_with_a_real_default_in_its_own_table_owns_the_egress(tmp_path):
    """The negative control: the ownership check must still say yes.

    Without this, a check that always answered "not own" would pass the two
    tests above and break every healthy selection.
    """
    h = _harness(tmp_path)
    h["set"]("nr7101_failover.main.leg", "wwan")
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=True, gateway="10.2.0.1")

    res = _run(h, "--status")

    line = [l for l in res.stdout.splitlines() if l.startswith("leg=wwan ")][0]
    assert "egress=own" in line, line
    assert "healthy=yes" in line, line


def test_egress_ownership_is_not_decided_by_a_constrained_route_lookup(tmp_path):
    """Textual pin against the regression, because the stub must model both.

    `ip route get <t> oif <dev>` may not be the evidence for ownership: it is
    the question "what would you do if I forced you out of <dev>", not "what
    would you do".
    """
    script = DAEMON.read_text()
    egress = script.split("leg_egress_is_own()", 1)[1].split("\n}", 1)[0]
    assert "oif" not in egress, (
        "leg_egress_is_own still forces the lookup out of the device it is "
        "asking about, which makes it a tautology: " + egress
    )
    assert "route show table" in egress or "route get" in egress, egress


# --- SIGTERM must stop the daemon (measured 2026-12-21) ---------------------
#
# The daemon trapped TERM with `trap 'rm -f "$LOCK"' EXIT INT TERM`: the shell
# runs a trap only between commands, and the loop body's `sleep "$INTERVAL"`
# was not interrupted, so after `kill -TERM` the process was still alive at
# t=60 s while the lock file had been removed at t~15 s. That is worse than not
# trapping at all: a second instance is admitted (no lock) while the first one
# is still ticking, and the dying instance's `rm -f` can delete the NEW
# instance's lock file.
#
# These tests start the SHIPPED daemon with NRF_* overrides pointing at a temp
# dir and a real (short) sleep, because the trap's interaction with `sleep` is
# the defect.

def _loop_harness(tmp_path: pathlib.Path, interval: int = 1) -> dict:
    """A stub world for the LOOP, with a real `sleep`.

    The tick harness stubs `sleep` out to keep its runs fast; here the sleep is
    the thing under test (a trap only runs between commands, so an interrupted
    sleep is what a prompt stop depends on).
    """
    h = _harness(tmp_path)
    stub = h["stub"]
    (stub / "sleep").unlink()          # fall through to the real sleep
    h["uci"]("set", f"nr7101_failover.main.interval={interval}")
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=True)
    h["lock"] = tmp_path / "lock"
    h["interval"] = interval
    return h


def _start_loop(h: dict) -> subprocess.Popen:
    proc = subprocess.Popen(
        ["sh", str(DAEMON), "--loop"], env=h["env"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    deadline = time.time() + 10
    while time.time() < deadline:
        if h["lock"].exists():
            return proc
        if proc.poll() is not None:
            raise AssertionError("the loop exited before taking its lock: "
                                 + (proc.stdout.read() if proc.stdout else ""))
        time.sleep(0.05)
    proc.kill()
    raise AssertionError("the loop never took its lock")


def test_sigterm_stops_the_daemon_within_one_interval(tmp_path):
    """A service that cannot be stopped is a service procd must SIGKILL."""
    h = _loop_harness(tmp_path)
    proc = _start_loop(h)

    proc.terminate()                       # SIGTERM, as procd sends
    try:
        proc.wait(timeout=h["interval"] + 5)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise AssertionError(
            "the daemon was still running {}s after SIGTERM: the trap removed "
            "the lock but the loop never exited".format(h["interval"] + 5)
        ) from None
    assert proc.returncode is not None
    assert not h["lock"].exists(), (
        "a stopped daemon left its lock behind; the next start is refused by a "
        "pid that is gone"
    )


def test_a_dying_instance_does_not_delete_a_new_instances_lock(tmp_path):
    """The measured window: lock gone at t~15 s while the process lived to 60 s.

    With the old trap, a second instance takes the freed lock, and the dying
    first instance then `rm -f`s it on the way out — leaving two live daemons
    and no lock at all.
    """
    h = _loop_harness(tmp_path)
    proc = _start_loop(h)

    other = subprocess.Popen(["sleep", "30"])   # stands in for the new instance
    try:
        h["lock"].write_text(f"{other.pid}\n")
        proc.terminate()
        proc.wait(timeout=h["interval"] + 5)

        assert h["lock"].exists(), (
            "the dying instance deleted a lock it no longer owned"
        )
        assert h["lock"].read_text().strip() == str(other.pid)
    finally:
        other.kill()
        if proc.poll() is None:
            proc.kill()      # a failed wait must not leave the daemon looping
        proc.wait()


def test_the_stop_flag_is_a_loop_condition_not_a_bare_rm(tmp_path):
    """Textual pin: the trap sets a flag the loop tests, and rm is guarded.

    Without this the next refactor can restore `trap 'rm -f "$LOCK"'` and the
    behavioural tests above would still pass on a fast host.
    """
    script = DAEMON.read_text()
    assert 'trap \'rm -f "$LOCK"\' EXIT INT TERM' not in script, (
        "the trap still only removes the lock; the loop keeps running"
    )
    assert "NRF_STOP" in script or "stop=1" in script, (
        "there is no stop flag for the trap to set"
    )
    assert "lock_owned_by_me" in script or "kill -0" in script, (
        "the lock removal must be guarded by ownership"
    )


# --- B1/B2 scope: what the daemon can and cannot re-admit on its own -------
#
# The reviewer's B1/B2 concern is that the metered guard lives only in the role:
# the daemon has no `metered` concept, so any later write to `main.leg` would
# re-admit the paid leg. That is true, and it is a statement about a PRIVILEGED
# CONFIG CHANGE, not about the default config. These two tests pin the actual
# contract, so a future change that breaks it goes red:
#
#   * with the role's filtered leg list (the default, allow_metered_lan=false),
#     the daemon never probes, never selects and never reloads pbr for a
#     metered leg — even when that leg is healthy;
#   * with no healthy leg it leaves the policy alone (no all-down action), so
#     management access survives an outage.


def test_daemon_never_selects_a_leg_outside_the_configured_list(tmp_path):
    """The eligible list IS the policy. A metered leg absent from `main.leg` is
    invisible to the daemon even when it is the only healthy one."""
    h = _harness(tmp_path)
    h["set"]("nr7101_failover.main.leg", "wwan")
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=True)   # healthy, unlisted

    res = _run(h, "--once")

    assert res.returncode == 1, "no listed leg is healthy; selection must not move"
    assert h["value"](f"pbr.{POLICY}.interface") == "wwan"
    assert h["value"]("pbr.config.uplink_interface") == "wwan"
    assert h["calls"]() == [], "pbr was reloaded for an ineligible leg"
    inv = (h["stub"] / "ping.invocations")
    if inv.exists():
        assert not [l for l in inv.read_text().splitlines() if l.endswith("wwand0")] \
            and "wwand0" not in inv.read_text(), (
                "the daemon probed a leg the operator excluded"
            )


def test_no_healthy_leg_never_tears_anything_down(tmp_path):
    """An outage must not cost management access: no pbr reload, no policy
    rewrite, no interface action. The last known policy stays in place."""
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=False)

    res = _run(h, "--once")

    assert res.returncode == 1
    assert h["calls"]() == []
    assert h["value"](f"pbr.{POLICY}.interface") == "wwan"


# --- the empty-table leak -------------------------------------------------
#
# Measured on the unit 2026-12-11: pbr_wwan existed as a NAME but had no
# routes, while ip rule 29999 still sent mark 0x20000 there. The lookup did
# not match an empty table, so the packet fell through to MAIN — whose default
# is the metered cellular leg — and `ip route get 1.1.1.1 mark 0x20000` named
# wwand0. The pbr_mark_0x020000 counter had 35,306 packets / 4.5 MB on it.
# "No healthy leg, leave the selection alone" is therefore not enough: it
# preserves a silent paid path. The daemon must fail the lookup CLOSED.

def _table(h: dict, name: str, body: str) -> None:
    (h["stub"] / f"table.{name}").write_text(body)


def _mutations(h: dict) -> list[str]:
    path = h["stub"] / "ip.mutations"
    return path.read_text().splitlines() if path.exists() else []


def test_empty_policy_table_is_failed_closed_instead_of_leaking_to_main(tmp_path):
    """The policy leg is down; its table is EMPTY; and there is NO other leg to
    hand over to. The mark must not fall through to the main table (which is the
    metered leg on this unit).

    The all-down case is the one that still needs the backstop: when another leg
    is merely linked, the daemon hands the policy over instead (see the LINK
    rung), and the empty table belongs to an interface nobody points at any
    more.
    """
    h = _harness(tmp_path)
    _leg(h, "wwan", up=False, dev="phy0-sta0", probe_ok=False, reach_ok=False)
    _leg(h, "wwan0", up=False, dev="wwand0", probe_ok=False, reach_ok=False)
    _table(h, "pbr_wwan", "")          # the measured shape: name, no route

    res = _run(h, "--once")

    assert res.returncode == 1
    assert "unreachable default" in (h["stub"] / "table.pbr_wwan").read_text(), (
        "an empty pbr table would fall through to main and leak to the metered leg"
    )
    assert _mutations(h) == ["replace unreachable pbr_wwan"], _mutations(h)


def test_a_real_default_keeps_carrying_while_the_backstop_sits_under_it(tmp_path):
    """A line that still has a route keeps it: the backstop is installed at a
    much higher metric, so the real default still wins the lookup and a blocked
    probe target cannot blackhole a working uplink."""
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=False)
    real = "default via 10.2.0.1 dev phy0-sta0\n"
    _table(h, "pbr_wwan", real)

    res = _run(h, "--once")

    table = (h["stub"] / "table.pbr_wwan").read_text()
    assert res.returncode == 1
    assert real in table, "the real default must not be replaced by the blackhole"
    assert "unreachable default metric 42760" in table, (
        "the backstop has to be in place BEFORE the route it guards disappears"
    )
    assert _mutations(h) == ["replace unreachable pbr_wwan"], _mutations(h)


def test_the_backstop_is_installed_while_the_leg_is_still_healthy(tmp_path):
    """Measured on the unit 2026-12-14: with the guard installed only when
    nothing was healthy, `ifdown wwan` emptied pbr_wwan at t=2s and the daemon's
    tick was at t=8s. For six seconds `ip route get 1.1.1.1 mark 0x20000` named
    the metered cellular leg and a LAN client's ping was answered through it.

    netifd removes the real default on a leg-down event and does not tell this
    daemon, so no tick can be early enough. The backstop must already exist."""
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=True)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=True)
    _table(h, "pbr_wwan", "default via 10.2.0.1 dev phy0-sta0\n")

    res = _run(h, "--once")

    assert res.returncode == 0, res.stdout + res.stderr
    assert "unreachable default metric 42760" in (
        h["stub"] / "table.pbr_wwan"
    ).read_text(), "a healthy leg still needs its backstop: the next failure is silent"
    assert _mutations(h) == ["replace unreachable pbr_wwan"], _mutations(h)


def test_a_backstop_with_busybox_trailing_space_is_not_reinstalled_every_tick(tmp_path):
    """Measured on the unit 2026-12-15: `ip route show table pbr_wwan` prints
    `unreachable default metric 42760 ` WITH a trailing space. The anchored
    `42760$` grep never matched, so the daemon re-ran `ip route replace` and
    re-logged 'has no fail-closed backstop' on every 15 s tick forever.

    The mutation counter is the tell: replacing an identical route is invisible
    in `ip route show`, only repeated writes and log spam show it.
    """
    h = _harness(tmp_path)
    _leg(h, "wwan", up=False, dev="phy0-sta0", probe_ok=False, reach_ok=False)
    _leg(h, "wwan0", up=False, dev="wwand0", probe_ok=False, reach_ok=False)
    _table(h, "pbr_wwan", "")

    _run(h, "--once")
    assert _mutations(h) == ["replace unreachable pbr_wwan"], _mutations(h)
    _run(h, "--once")
    assert _mutations(h) == ["replace unreachable pbr_wwan"], (
        "a second tick re-installed an already-present backstop: "
        + repr(_mutations(h))
    )


# --- the state file is the daemon's memory, not the node's truth (conwrt#1211)
#
# Measured live 2026-12-15 on 192.168.1.1:
#   /var/run/nr7101-failover.state -> active=wwan0 / mode=link
#   uci -q get pbr.nr7101_lan.interface -> wwan
# The metered leg had been dropped from the policy by a converge, and the state
# file was never rewritten because the daemon only writes it on a tick. So
# `--status` printed `selected=wwan` AND `state=active=wwan0 mode=link`: two
# different active legs in one screen, and a mode describing a leg the policy no
# longer names. `selected=` is read live from the policy; `state=` must never
# contradict it.


def test_status_reports_a_disagreeing_state_file_as_stale(tmp_path):
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=True)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=False, gateway=P2P_NEXTHOP)
    (tmp_path / "state").write_text("active=wwan0\nmode=link\n")

    res = _run(h, "--status")

    assert res.returncode == 0, res.stdout + res.stderr
    out = res.stdout
    assert "selected=wwan" in out, out
    assert "state=stale(active=wwan0, live=wwan)" in out, (
        "the state file names a leg the policy does not: it must be reported as "
        "stale, never printed as the active leg. Got:\n" + out
    )
    assert "mode=stale" in out, out
    for line in out.splitlines():
        assert not line.startswith("state=active="), (
            "an agreeing-looking `state=active=wwan0 ...` line is the defect: "
            + line
        )
        assert "mode=link" not in line, (
            "mode=link describes a leg the policy no longer names: " + line
        )


def test_status_prints_the_state_file_when_it_agrees_with_the_selection(tmp_path):
    """The negative control: agreement must keep the full state line, so the
    stale marker is not just a permanent decoration on every unit."""
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=True)
    (tmp_path / "state").write_text("active=wwan\nmode=net\n")

    res = _run(h, "--status")

    assert res.returncode == 0, res.stdout + res.stderr
    out = res.stdout
    assert "state=active=wwan mode=net" in out, out
    assert "mode=net" in out, out
    assert "stale" not in out, out


def test_status_calls_the_state_stale_when_the_policy_names_no_leg(tmp_path):
    """A policy with no interface is not agreement with any recorded leg."""
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=True)
    h["set"]("pbr.config.uplink_interface", "wwan")
    h["set"](f"pbr.{POLICY}.interface", "")
    (tmp_path / "state").write_text("active=wwan\nmode=net\n")

    res = _run(h, "--status")

    assert "state=stale(active=wwan, live=none)" in res.stdout, res.stdout
    assert "mode=stale" in res.stdout, res.stdout


def test_the_backstop_survives_recovery_and_never_replaces_the_real_default(tmp_path):
    """A route injected during an outage must not outlive it AS THE ONLY ROUTE.

    The backstop itself is permanent by design (see the daemon's table_guard
    comment: netifd removes the real default on a leg-down event without telling
    this daemon, so the guard has to already be there). What must NOT survive is
    the blackhole being the only line in the table: once pbr rebuilds the table
    with a real default, that default wins the lookup and the backstop sits
    beneath it at a higher metric.
    """
    h = _harness(tmp_path)
    _leg(h, "wwan", up=False, dev="phy0-sta0", probe_ok=False, reach_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=False, reach_ok=False)
    _table(h, "pbr_wwan", "")
    _run(h, "--once")
    assert "unreachable default" in (h["stub"] / "table.pbr_wwan").read_text()

    # The leg comes back and pbr rebuilds its table with a real default.
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=True, gateway="10.2.0.1")
    _table(h, "pbr_wwan", "default via 10.2.0.1 dev phy0-sta0\n")

    res = _run(h, "--once")

    assert res.returncode == 0, res.stdout + res.stderr
    table = (h["stub"] / "table.pbr_wwan").read_text()
    assert "default via 10.2.0.1 dev phy0-sta0" in table
    assert table.splitlines()[0].startswith("default via"), (
        "the real default must be the winning route, not the blackhole: " + table
    )


# --- the record must not outlive the selection it describes (conwrt#1218) --
#
# conwrt#1211 made `--status` SAY when the state file disagrees with the live
# policy, and made the converge delete the file when it moves the interface.
# That covers a converge; it does not cover the state this unit has actually
# been in: no eligible leg at all, for days. tick()'s no-selection branch
# returned 1 without touching the file, so the record kept its active= and its
# mode= for as long as the outage lasted:
#
#   /var/run/nr7101-failover.state   active=wwan0   mode=link
#   uci get pbr.nr7101_lan.interface wwan
#
# — a leg the policy no longer names, claiming a level, on a node that had not
# selected anything for 6,200 consecutive ticks in 26 h. `--status` printed
# `state=stale(active=wwan0, live=wwan)` and `mode=stale` on every read of that
# window, which is indistinguishable from the one-tick transient the marker was
# meant to be. The no-selection branch therefore reconciles the record too:
# active = the live policy leg, mode = unknown (no level was asserted). With no
# policy leg at all, the file is removed rather than written with `active=`.


def _state(tmp_path: pathlib.Path) -> str:
    return (tmp_path / "state").read_text()


def test_a_disagreeing_record_is_reconciled_on_a_no_selection_tick(tmp_path):
    """The measured shape: the record names a leg the policy no longer has and
    no leg is healthy. Leaving the selection alone is right; leaving the RECORD
    alone is not — it must stop naming a leg nobody selected."""
    h = _harness(tmp_path)
    h["set"](f"pbr.{POLICY}.interface", "wwan0")
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=False, reach_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=False, reach_ok=False)
    (tmp_path / "state").write_text("active=wwan\nmode=link\n")

    res = _run(h, "--once")

    assert res.returncode == 1, "no healthy leg must still be reported, not hidden"
    assert h["value"](f"pbr.{POLICY}.interface") == "wwan0", (
        "the reconciliation must not move the policy"
    )
    assert h["calls"]() == []
    assert _state(tmp_path) == "active=wwan0\nmode=unknown\n", (
        "a no-selection tick must reconcile the record to the live policy leg "
        "and to mode=unknown; got: " + repr(_state(tmp_path))
    )


def test_a_dead_leg_loses_its_net_claim_on_a_no_selection_tick(tmp_path):
    """Even an AGREEING record is stale in its mode: the leg the policy names
    has just stopped carrying, and `mode=net` is a claim about this tick's
    health that no selection is asserting."""
    h = _harness(tmp_path)
    h["set"](f"pbr.{POLICY}.interface", "wwan0")
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=False, reach_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=False, reach_ok=False)
    (tmp_path / "state").write_text("active=wwan0\nmode=net\n")

    res = _run(h, "--once")

    assert res.returncode == 1, res.stdout + res.stderr
    state = _state(tmp_path)
    assert "active=wwan0" in state, state
    for level in ("net", "reach", "link"):
        assert f"mode={level}" not in state, (
            f"a leg that is not being selected this tick still claims mode={level}: "
            + repr(state)
        )


def test_a_policy_with_no_leg_removes_the_record_instead_of_writing_an_empty_active(tmp_path):
    """`active=` with nothing after it is not a record of a selection: it is a
    line that makes `--status` print an empty active leg. With no policy
    interface the file has nothing true to say, so it goes away."""
    h = _harness(tmp_path)
    h["set"](f"pbr.{POLICY}.interface", "")
    _leg(h, "wwan", up=False, dev="phy0-sta0", probe_ok=False, reach_ok=False)
    _leg(h, "wwan0", up=False, dev="wwand0", probe_ok=False, reach_ok=False)
    (tmp_path / "state").write_text("active=wwan\nmode=net\n")

    res = _run(h, "--once")

    assert res.returncode == 1, res.stdout + res.stderr
    assert not (tmp_path / "state").exists(), (
        "an unset policy leg must remove the record; got: "
        + repr(_state(tmp_path))
    )


def test_a_selecting_tick_still_records_the_real_level(tmp_path):
    """The negative control for the reconciler: the selecting path must keep
    recording the leg it actually picked and the level it picked it at. A
    reconciler that stamped mode=unknown over a fresh `net` selection would make
    the record permanently useless."""
    h = _harness(tmp_path)
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=False, reach_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=True)

    res = _run(h, "--once")

    assert res.returncode == 0, res.stdout + res.stderr
    assert h["value"](f"pbr.{POLICY}.interface") == "wwan0"
    assert _state(tmp_path) == "active=wwan0\nmode=net\n", (
        "a selecting tick must still name the picked leg and its level; got: "
        + repr(_state(tmp_path))
    )


def test_a_link_selection_is_held_across_ticks_instead_of_degrading_to_unknown(tmp_path):
    """conwrt#1226: `mode=link` must not be overwritten by the next tick.

    Measured on 192.168.1.1 on 2026-12-16: `ifdown wwan` moved the policy to
    `wwan0` and recorded mode=link; 40 s later the SAME selection read
    mode=unknown, because the link rung asked "is the policy's leg up?" about
    the leg it had just moved TO and fell into the no-selection branch. A
    steady-state LINK fallback must keep naming its own level.
    """
    h = _harness(tmp_path)
    _leg(h, "wwan", up=False, dev="phy0-sta0", probe_ok=False, reach_ok=False)
    _leg(h, "wwan0", up=True, dev="wwand0", probe_ok=False, gateway=P2P_NEXTHOP)

    first = _run(h, "--once")
    assert first.returncode == 0, first.stdout + first.stderr
    assert h["value"](f"pbr.{POLICY}.interface") == "wwan0"
    assert (tmp_path / "state").read_text() == "active=wwan0\nmode=link\n"

    second = _run(h, "--once")
    assert second.returncode == 0, second.stdout + second.stderr
    assert (tmp_path / "state").read_text() == "active=wwan0\nmode=link\n", (
        "the held LINK selection degraded to unknown on the next tick"
    )
    assert h["calls"]() == ["reload"], "a held selection must not reload pbr every tick"


def test_a_multipath_default_is_not_the_legs_own_egress(tmp_path):
    """#1329 item 6: `default nexthop ... dev A ... nexthop ... dev B`
    satisfies the dev match for A, but the table sends marked traffic out of
    EVERY named device — a probe out of A is not evidence about a path this
    leg owns, so the leg must not report egress=own (and healthy stays no
    even with a passing probe)."""
    h = _harness(tmp_path)
    h["set"]("nr7101_failover.main.leg", "wwan")
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=True)
    # The multipath default names this leg's device as ONE of the two
    # nexthop devices.
    (h["stub"] / "table.pbr_wwan").write_text(
        "default nexthop via 10.0.0.1 dev phy0-sta0 weight 1 "
        "nexthop via 10.0.1.1 dev wwand0 weight 1\n"
    )

    res = _run(h, "--status")

    assert res.returncode == 0, res.stdout + res.stderr
    line = [l for l in res.stdout.splitlines() if l.startswith("leg=wwan ")][0]
    assert "egress=own" not in line, (
        "a multipath default shares the egress with another device: " + line
    )
    assert "healthy=no" in line, (
        "a probe out of a shared egress is not this leg's own health: " + line
    )


def test_a_single_nexthop_default_still_counts_as_own(tmp_path):
    """The tightening must not over-fire: a one-nexthop default out of the
    leg's own device is the ordinary `via` case with different spelling."""
    h = _harness(tmp_path)
    h["set"]("nr7101_failover.main.leg", "wwan")
    _leg(h, "wwan", up=True, dev="phy0-sta0", probe_ok=True)
    (h["stub"] / "table.pbr_wwan").write_text(
        "default scope link nexthop dev phy0-sta0\n"
    )

    res = _run(h, "--status")

    assert res.returncode == 0, res.stdout + res.stderr
    line = [l for l in res.stdout.splitlines() if l.startswith("leg=wwan ")][0]
    assert "egress=own" in line, line
    assert "healthy=yes" in line, line
