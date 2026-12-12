"""Physical NR7101 checks for the phone-uplink and SIM-lending lanes.

These run against a REAL unit over SSH. They exist because everything that broke
on 2026-12-11 broke only on hardware: a config-only test would have passed while
the uplink was dead.

    NR7101_HOST=192.0.2.10 pytest tests/live/test_nr7101_hw.py -m hardware -v

Every test is read-only unless its name says otherwise. No test here enables UIM
Remote, changes the radio, or writes UCI — those are operator decisions, and a
test suite that flips them is a suite nobody dares run twice.

Set NR7101_EXPECT_SSID to assert which network the STA should be on. Without it
the association tests still run but do not pin the SSID.
"""

from __future__ import annotations

import os
import re
import subprocess

import pytest

HOST = os.environ.get("NR7101_HOST", "")
MODEM = os.environ.get("NR7101_MODEM", "")
EXPECT_SSID = os.environ.get("NR7101_EXPECT_SSID", "")
SSH_OPTS = [
    "-o", "BatchMode=yes",
    "-o", "StrictHostKeyChecking=yes",
    "-o", "ConnectTimeout=10",
]

# The repo's existing marker for a unit on the bench. Declared in pyproject.toml;
# it keeps these out of the default run, which must never need hardware.
pytestmark = pytest.mark.hardware


def _skip_unless_host() -> None:
    if not HOST:
        pytest.skip("NR7101_HOST not set — physical tests need a unit on the bench")


def sh(cmd: str) -> subprocess.CompletedProcess:
    """Run one read-only command on the unit."""
    _skip_unless_host()
    return subprocess.run(
        ["ssh", *SSH_OPTS, f"root@{HOST}", cmd],
        capture_output=True, text=True, timeout=120,
    )


def out(cmd: str) -> str:
    r = sh(cmd)
    assert r.returncode == 0, f"command failed: {cmd}\n{r.stderr}"
    return r.stdout


@pytest.fixture(scope="module")
def unit() -> str:
    _skip_unless_host()
    r = sh("cat /tmp/sysinfo/board_name")
    assert r.returncode == 0, f"cannot reach {HOST}: {r.stderr}"
    return r.stdout.strip()


# ---- identity -------------------------------------------------------------


def test_the_unit_is_an_nr7101(unit: str) -> None:
    """Never run a hardware suite against an unknown specimen.

    A wrong-unit run is how a bench lane destroys another lane's work.
    """
    assert unit == "zyxel,nr7101", f"not an NR7101: {unit!r}"


# ---- the radio is single-role, and must stay that way ---------------------


def test_no_access_point_is_enabled_on_the_client_radio() -> None:
    """An enabled AP and a working STA cannot share one PHY on one channel.

    This is the fault that made the uplink "keep reverting": the AP config came
    back on every radio reload and tore the STA down. If this test fails, expect
    the association test below to be flaky for a reason that looks unrelated.
    """
    script = (
        'for s in $(uci show wireless | sed -n "s/^wireless\\.\\([a-z0-9_]*\\)=wifi-iface/\\1/p"); do '
        'if [ "$(uci -q get wireless.$s.mode)" = "ap" ] && [ "$(uci -q get wireless.$s.disabled)" != "1" ]; then '
        'echo "AP_ON:$s"; fi; done'
    )
    result = out(script)
    assert "AP_ON" not in result, (
        "an AP is enabled on a radio claimed by the client leg: " + result
    )


def test_the_radio_offers_managed_mode() -> None:
    """A client interface needs `managed`. Some images lose it in a band change."""
    modes = out("iw phy phy0 info | sed -n '/Supported interface modes/,/^$/p'")
    assert "managed" in modes


# ---- package management ---------------------------------------------------


def test_apk_can_solve() -> None:
    """One unsatisfiable world entry makes apk refuse EVERY install.

    Measured 2026-12-11: an orphaned `tollgate-wrt` pin blocked all package
    management, and the error blamed the package being added.
    """
    r = sh("apk list --installed >/dev/null 2>&1")
    assert r.returncode == 0, "apk cannot solve — run `make phone-uplink-world HOST=...`"


def test_no_unsatisfiable_world_entry() -> None:
    """One unsatisfiable world entry blocks every apk install.

    This asks apk ONCE for its installable set and compares, rather than running
    `apk search` per entry: 146 round trips over SSH blew a 60 s budget the first
    time I wrote it, which made the test fail for a reason unrelated to apk.
    """
    script = (
        'apk search --quiet 2>/dev/null | sort -u > /tmp/.hw-installable; '
        'sed -n "s/^\\([^<>~= ][^<>~= ]*\\).*/\\1/p" /etc/apk/world | sort -u > /tmp/.hw-world; '
        'comm -23 /tmp/.hw-world /tmp/.hw-installable | tr "\\n" " "; echo; '
        'rm -f /tmp/.hw-installable /tmp/.hw-world'
    )
    result = out(script).strip()
    assert not result, f"unsatisfiable world entries: {result}"


# ---- the uplink itself ----------------------------------------------------


def test_the_client_leg_is_associated() -> None:
    link = out("iw dev phy0-sta0 link 2>/dev/null || true")
    assert "Not connected" not in link, f"STA is not associated:\n{link}"
    assert "Connected to" in link, link


def test_the_client_leg_is_on_the_expected_network() -> None:
    if not EXPECT_SSID:
        pytest.skip("set NR7101_EXPECT_SSID to assert which network to join")
    link = out("iw dev phy0-sta0 link 2>/dev/null || true")
    m = re.search(r"SSID:\s*(\S+)", link)
    assert m, f"no SSID in link output:\n{link}"
    assert m.group(1) == EXPECT_SSID, f"joined {m.group(1)!r}, expected {EXPECT_SSID!r}"


def test_the_client_leg_has_an_address() -> None:
    addr = out("ip -4 addr show dev phy0-sta0 2>/dev/null | sed -n 's/.*inet \\([0-9.]*\\).*/\\1/p'")
    assert addr.strip(), "no IPv4 address on the client leg"


def test_the_client_leg_owns_the_default_route_ahead_of_cellular() -> None:
    """The phone leg must win on metric, or 'connected' means nothing.

    A leg with an address and no default route is the failure mode this project
    has hit repeatedly; an address alone is not a path.
    """
    routes = out("ip route show default")
    lines = [ln for ln in routes.splitlines() if "phy0-sta0" in ln]
    assert lines, f"no default route via the client leg:\n{routes}"
    m = re.search(r"metric (\d+)", lines[0])
    assert m, lines[0]
    assert int(m.group(1)) < 30, (
        "the client leg must beat the metered cellular leg (metric 30), "
        f"got {m.group(1)} in: {lines[0]}"
    )


def test_traffic_actually_flows_through_the_client_leg() -> None:
    """Association plus a lease is not proof. Only a round trip is.

    Bounded to two packets on purpose: this runs against a phone hotspot whose
    data may be metered, and a suite that moves real volume is a suite that costs
    the operator money every time it runs.
    """
    r = sh("ping -I phy0-sta0 -c 2 -W 3 1.1.1.1 2>&1 | tail -2")
    assert "0% packet loss" in r.stdout, f"no traffic through the client leg:\n{r.stdout}"


# ---- SIM lending ----------------------------------------------------------


def test_the_remote_sim_tooling_is_present() -> None:
    r = sh("command -v wwandctl >/dev/null 2>&1 && command -v rsim-card >/dev/null 2>&1")
    assert r.returncode == 0, "wwandctl or rsim-card missing"


def test_the_modem_is_on_slot_one() -> None:
    """A remote card may only be offered while the modem is on physical slot 1.

    On slot 2 this modem powers a remote card down 7 s after the first SELECT,
    permanently. Offering one there destroys the session, so the suite refuses
    to pretend the lend is safe.
    """
    slots = out("wwandctl slots 2>&1 || true")
    assert "slot 1" in slots, f"cannot read slots:\n{slots}"
    assert "present" in slots, f"no card reported in slot 1:\n{slots}"


def _modem() -> str:
    """The modem section this unit actually uses.

    Hardcoding `wwmodem0` was wrong here: the RG502Q on this board is
    `wwmodem_auto` (wwand names it from the USB path). A hardware test that
    assumes a section name fails for a reason unrelated to what it is testing.
    """
    if MODEM:
        return MODEM
    names = out('uci show network | sed -n "s/^network\\.\\([a-z0-9_]*\\)=wwand_modem/\\1/p"')
    found = [n for n in names.split() if n]
    assert found, "no wwand_modem section on the unit"
    return found[0]


def test_uim_remote_state_is_reported_not_assumed() -> None:
    """Read the gate. Whether it is on decides if a lend can work at all.

    This test does NOT require it to be on: switching it on writes an EFS item
    and resets the modem, which is an operator decision. It only requires that
    the state is readable, so the suite can never claim a lend is possible
    without having looked.
    """
    r = sh(f"wwandctl rsim {_modem()} switch 2>&1 || true")
    assert "UIM Remote" in r.stdout, f"cannot read the UIM Remote switch:\n{r.stdout}"


def test_the_lan_still_advertises_nothing_extra() -> None:
    """Adding an uplink must never make the LAN start handing out addresses.

    Measured baseline on this unit: DHCPv4 from a single-address pool, RA/DHCPv6/
    NDP all disabled. A phone uplink that quietly widened this would be a silent
    behavioural change to the operator's network.
    """
    script = (
        'echo "$(uci -q get dhcp.lan.ra)|$(uci -q get dhcp.lan.dhcpv6)|$(uci -q get dhcp.lan.ndp)"'
    )
    state = out(script).strip()
    assert state == "disabled|disabled|disabled", (
        f"LAN IPv6 advertisement changed: {state!r} (expected all disabled)"
    )
