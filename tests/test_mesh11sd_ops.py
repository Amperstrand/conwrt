"""mesh11sd use-case tests.

Pins the option set and order the WS-AP3915i runs were verified with
(commit BEFORE the daemon restart), the one-line 802.11k/v/r staging loop
and its transport behaviour, the cross-field param gates, and the wiring
between the op builder and the registry entry.
"""
from __future__ import annotations

import hashlib
import importlib
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

use_cases = importlib.import_module("use_cases")
mesh11sd = importlib.import_module("use_cases.mesh11sd")
profile = importlib.import_module("profile")
render = importlib.import_module("profile.render")
config = importlib.import_module("config")
test_vpn_provider_transport = importlib.import_module("test_vpn_provider_transport")

from profile.ops import render_shell  # noqa: E402

UC = use_cases.registry()["mesh11sd"]

BASE = {"mesh_id": "testmesh", "key": "meshpass123"}
# The configuration the bench runs on the WS-AP3915i used (2026-12-05).
HW = {
    "mesh_id": "benchmesh-t1",
    "mesh_key": "benchmeshkey",
    "ssid": "nw-bench-test",
    "encryption": "3",
    "key": "benchpass123",
    "mesh_band": "2g",
    "portal_channel": "11",
    "portal_detect": "0",
    "country": "NO",
    "fast_roaming": "1",
}
LAN_NOTE = [
    "# A one-armed portal (static gateway on the LAN) must let the LAN follow its link.",
    "# By default netifd keeps a static LAN up through link loss, and on OpenWrt 25.12",
    "# the default route then does not survive the br-lan bounce mesh11sd does at every start.",
    "# Uncommitted network changes are dropped first, as mesh11sd does when it starts.",
]
LAN_KEEP_UP_NOTE = [
    "# By default netifd keeps a static LAN up through link loss. A one-armed portal (static",
    "# gateway on the LAN) then loses its default route at the br-lan bounce mesh11sd does at",
    "# every start: lan_follows_link=1 avoids that.",
    LAN_NOTE[3],
]
LAN_FOLLOWS_LINK_BLOCK = [
    'if [ -n "$(uci -q get network.lan.gateway)" ]; then',
    "\tuci -q revert network 2>/dev/null || true",
    "\tuci set network.lan.force_link='0'",
    '\t[ "$(uci -q get network.lan.force_link)" = 0 ] && uci commit network',
    "fi",
]
LAN_KEEP_UP_BLOCK = [
    "if uci -q get network.lan.force_link >/dev/null 2>&1; then",
    "\tuci -q revert network 2>/dev/null || true",
    "\tuci -q delete network.lan.force_link",
    "\tuci commit network",
    "fi",
]
# Auto-detect mode probes network.wan.device for an upstream gateway; with no
# wan the probe matches every neighbour, so a wan-less node becomes a portal.
WAN_PROBE_NOTE = [
    "# mesh11sd's portal auto-detection looks for a gateway neighbour on network.wan.device.",
    "# With no wan the name is empty and the probe matches every neighbour on every interface,",
    "# so the node takes its own management station for an upstream gateway and becomes a",
    "# second portal. A wan that never comes up keeps the probe quiet.",
    "# Uncommitted network changes are dropped first; an existing wan section is left alone.",
]
WAN_PROBE_BLOCK = [
    "if ! uci -q get network.wan >/dev/null 2>&1; then",
    "\tuci -q revert network 2>/dev/null || true",
    "\tuci set network.wan=interface",
    "\tuci set network.wan.device='stub-wan'",
    "\tuci set network.wan.proto='none'",
    "\tuci set network.wan.auto='0'",
    '\t[ "$(uci -q get network.wan.device)" = stub-wan ] && uci commit network',
    "fi",
]
WAN_CALLS = [
    "revert network",
    "set network.wan=interface",
    "set network.wan.device=stub-wan",
    "set network.wan.proto=none",
    "set network.wan.auto=0",
    "commit network",
]
# A bridge with no ports is deleted when the last wifi interface leaves it:
# the block sets bridge_empty on the bridge network.lan uses.
LAN_BRIDGE_NOTE = [
    "# The mesh and gate wifi interfaces join the lan bridge at run time. A bridge with no",
    "# configured ports is deleted when the last of them is torn down, and after a `wifi` reload",
    "# the interfaces come back on random subsets of it, or not at all: bridge_empty keeps it.",
    "# Only the bridge network.lan uses is touched, and only when it has no ports.",
    "# Uncommitted network changes are dropped first, as mesh11sd does when it starts.",
]
LAN_BRIDGE_BLOCK = [
    "dev=$(uci -q get network.lan.device || true)",
    'if [ -n "$dev" ]; then',
    "\tuci -q revert network 2>/dev/null || true",
    "\tfor s in $(uci -q show network 2>/dev/null | sed -n 's/^network\\.\\([^.]*\\)\\.type=.bridge.$/\\1/p'); do",
    '\t\t[ "$(uci -q get network.$s.name)" = "$dev" ] || continue',
    '\t\t[ -z "$(uci -q get network.$s.ports)" ] || continue',
    '\t\t[ "$(uci -q get network.$s.bridge_empty)" = 1 ] && continue',
    "\t\tuci set network.$s.bridge_empty='1'",
    '\t\t[ "$(uci -q get network.$s.bridge_empty)" = 1 ] && uci commit network '
    '&& echo "mesh11sd: bridge_empty=\'1\' set on the lan bridge ($dev): a bridge with no ports '
    'stays in place when the wifi interfaces are torn down"',
    "\tdone",
    "fi",
]
# mesh11sd 7.3.1 misses its own ULA when the kernel suppresses a leading zero
# in it; the known build gets a one-line fix, first thing in the script.
FIX_NOTE = ["# " + line for line in mesh11sd._DAEMON_ULA_FIX_NOTE]
FIX_BLOCK = mesh11sd._daemon_ula_fix_block().splitlines()
# the same build's stall rule reboots a node whose mesh vif was merely
# replaced; the ULA-fixed build gets that fix, right after the ULA fix
STALL_NOTE = ["# " + line for line in mesh11sd._DAEMON_STALL_FIX_NOTE]
STALL_BLOCK = mesh11sd._daemon_stall_fix_block().splitlines()
HEAD = FIX_NOTE + FIX_BLOCK + STALL_NOTE + STALL_BLOCK
DEFAULT_LINES = [
    "# --- Mesh11sd 802.11s mesh ---",
    *HEAD,
    *LAN_NOTE,
    *LAN_FOLLOWS_LINK_BLOCK,
    *WAN_PROBE_NOTE,
    *WAN_PROBE_BLOCK,
    *LAN_BRIDGE_NOTE,
    *LAN_BRIDGE_BLOCK,
    "uci set mesh11sd.setup.auto_mesh_id='testmesh'",
    "uci set mesh11sd.setup.auto_mesh_band='2g'",
    "uci set mesh11sd.setup.mesh_gate_base_ssid='MeshNet'",
    "uci set mesh11sd.setup.mesh_gate_encryption='1'",
    "uci set mesh11sd.setup.mesh_gate_key='meshpass123'",
    "uci set mesh11sd.setup.auto_config='1'",
    "uci set mesh11sd.setup.ssid_suffix_enable='0'",
    "uci set mesh11sd.setup.vtun_enable='0'",
    "uci set mesh11sd.setup.portal_detect='1'",
    "uci set mesh11sd.setup.portal_use_default_ipv4='1'",
    "uci commit mesh11sd",
    "/etc/init.d/mesh11sd enable",
    "/etc/init.d/mesh11sd restart",
    "echo 'Mesh11sd configured: mesh_id=testmesh ssid=MeshNet'",
]
KEEP_FLAG_LINE = DEFAULT_LINES.index("uci set mesh11sd.setup.portal_use_default_ipv4='1'")
HW_ORDER = [
    "auto_mesh_id",
    "auto_mesh_key",
    "auto_mesh_band",
    "portal_channel",
    "mesh_gate_base_ssid",
    "mesh_gate_encryption",
    "mesh_gate_key",
    "auto_config",
    "ssid_suffix_enable",
    "vtun_enable",
    "portal_detect",
    "country",
    "portal_use_default_ipv4",
]
KV_OPTIONS = (
    "ieee80211k",
    "rrm_neighbor_report",
    "rrm_beacon_report",
    "ieee80211v",
    "bss_transition",
)
# What the stub-uci test sees staged on one PSK gate (ssid MeshNet -> 71e4).
STAGED_PER_GATE = {
    **dict.fromkeys(KV_OPTIONS, "1"),
    "ieee80211r": "1",
    "mobility_domain": "71e4",
    "ft_over_ds": "1",
    "ft_psk_generate_local": "1",
}
SHELLS = [("/bin/sh", "-n"), ("busybox", "sh", "-n")]


def _lines(params: dict[str, Any]) -> list[str]:
    return render_shell(mesh11sd._build_mesh11sd_ops({**BASE, **params})).splitlines()


def _script(params: dict[str, Any]) -> str:
    return "\n".join(_lines(params)) + "\n"


def _roaming_line(params: dict[str, Any]) -> str:
    return _lines({"fast_roaming": "1", **params})[1 + len(HEAD)]


def _syntax_ok(shell: tuple[str, ...], script: str) -> bool:
    return subprocess.run(shell, input=script, capture_output=True, text=True).returncode == 0


# -- option set and order ------------------------------------------------------


def test_defaults_render_exactly():
    assert _lines({}) == DEFAULT_LINES


def test_optional_options_stay_absent_unless_set():
    lines = _lines({"encryption": "4", "key": ""})
    for option in ("mesh_gate_key", "auto_mesh_key", "portal_channel", "country"):
        assert not any(option in line for line in lines)
    assert "uci commit wireless" not in lines
    assert not any(line.startswith("for s in") for line in lines)


def test_option_order_is_commit_then_restart():
    lines = _lines(HW)
    staged = [line.split(".", 2)[2].split("=")[0]
              for line in lines if line.startswith("uci set mesh11sd.setup.")]
    assert staged == HW_ORDER
    commit = lines.index("uci commit mesh11sd")
    assert all(line in lines[:commit] for line in lines if line.startswith("uci set mesh11sd."))
    assert lines[commit + 1:] == [
        "/etc/init.d/mesh11sd enable",
        "/etc/init.d/mesh11sd restart",
        "echo 'Mesh11sd configured: mesh_id=benchmesh-t1 ssid=nw-bench-test'",
    ]


def test_roaming_is_staged_and_committed_before_the_daemon_options():
    lines = _lines(HW)
    o = 1 + len(HEAD)  # after the header and the daemon fix
    assert lines[o].startswith("for s in $(")
    assert lines[o + 1] == "uci commit wireless"
    # then the force_link block and the lan bridge, before anything the daemon's start reverts
    at = o + 2
    assert lines[at:at + len(LAN_NOTE) + len(LAN_FOLLOWS_LINK_BLOCK)] == LAN_NOTE + LAN_FOLLOWS_LINK_BLOCK
    at += len(LAN_NOTE) + len(LAN_FOLLOWS_LINK_BLOCK)
    assert lines[at:at + len(LAN_BRIDGE_NOTE) + len(LAN_BRIDGE_BLOCK)] == LAN_BRIDGE_NOTE + LAN_BRIDGE_BLOCK
    assert lines[at + len(LAN_BRIDGE_NOTE) + len(LAN_BRIDGE_BLOCK)] == "uci set mesh11sd.setup.auto_mesh_id='benchmesh-t1'"
    keep_up = _lines({"lan_follows_link": "0"})
    assert keep_up[o:o + len(LAN_KEEP_UP_NOTE) + len(LAN_KEEP_UP_BLOCK)] == LAN_KEEP_UP_NOTE + LAN_KEEP_UP_BLOCK


@pytest.mark.parametrize("flag", ["0", "1"])
def test_keep_lan_ipv4_is_always_explicit(flag: str):
    # A re-apply must be able to turn the flag back off: the option is
    # emitted in place instead of being omitted at its default.
    lines = _lines({"keep_lan_ipv4": flag})
    assert lines[KEEP_FLAG_LINE] == f"uci set mesh11sd.setup.portal_use_default_ipv4='{flag}'"
    assert lines[:KEEP_FLAG_LINE] == DEFAULT_LINES[:KEEP_FLAG_LINE]
    assert lines[KEEP_FLAG_LINE + 1:] == DEFAULT_LINES[KEEP_FLAG_LINE + 1:]


def test_use_case_never_touches_the_node_address():
    # The node address is conwrt's lan_ip. Setting it here would move the
    # management address under the SSH session running this script, so the
    # only network options this use case writes are force_link, the wan
    # placeholder and bridge_empty, each in its own block.
    for line in _lines(HW) + _lines({}) + _lines({"lan_follows_link": "0"}):
        assert "network.lan.ipaddr" not in line
        assert "network.lan.gateway=" not in line and "network.lan.proto" not in line
        if line.strip().startswith("uci ") and "network." in line:
            assert line in LAN_FOLLOWS_LINK_BLOCK + LAN_KEEP_UP_BLOCK + WAN_PROBE_BLOCK + LAN_BRIDGE_BLOCK


# -- 802.11k/v/r staging loop --------------------------------------------------


@pytest.mark.parametrize("encryption", ["1", "2"])
def test_ft_for_sae_gates_leaves_key_holder_keys_to_netifd(encryption: str):
    line = _roaming_line({"encryption": encryption})
    for opt in (*KV_OPTIONS, "ieee80211r", "ft_over_ds"):
        assert f"uci set wireless.$s.{opt}='1'; " in line
    assert "uci set wireless.$s.mobility_domain='71e4'; " in line
    assert "ft_psk_generate_local" not in line


def test_ft_for_psk2_gate_generates_keys_locally():
    line = _roaming_line({"encryption": "3", "ssid": "nw-bench-test"})
    for opt in KV_OPTIONS:
        assert f"uci set wireless.$s.{opt}='1'; " in line
    assert "uci set wireless.$s.ieee80211r='1'; " in line
    assert "uci set wireless.$s.mobility_domain='2401'; " in line
    assert "uci set wireless.$s.ft_over_ds='1'; " in line
    assert "uci set wireless.$s.ft_psk_generate_local='1'; " in line


@pytest.mark.parametrize("encryption", ["0", "4"])
def test_open_and_owe_gates_get_kv_only(encryption: str):
    line = _roaming_line({"encryption": encryption})
    for opt in KV_OPTIONS:
        assert f"uci set wireless.$s.{opt}='1'; " in line
    assert "ieee80211r" not in line
    assert "mobility_domain" not in line
    assert "ft_" not in line


@pytest.mark.parametrize(
    "ssid, expected",
    [("a", "cd20"), ("b", "cae9"), ("MeshNet", "71e4"), ("BenchMesh", "8fb2"), ("", "1cd9")],
)
def test_mobility_domain_is_a_stable_16_bit_fold(ssid: str, expected: str):
    assert mesh11sd._mobility_domain(ssid) == expected


@pytest.mark.parametrize("encryption", ["0", "1", "2", "3", "4"])
@pytest.mark.parametrize("shell", SHELLS)
def test_roaming_script_is_one_line_and_valid_shell(encryption: str, shell: tuple[str, ...]):
    script = _script({"fast_roaming": "1", "encryption": encryption})
    roaming = [line for line in script.splitlines() if line.startswith("for s in ")]
    assert len(roaming) == 1
    assert roaming[0].rstrip().endswith("done")
    assert _syntax_ok(shell, script)


def test_step_rides_verbatim_under_set_e_through_the_real_transport():
    # The force_link block is multi-line control flow in either setting, so
    # the transport sends the whole step verbatim under `set -e` (never
    # &&-joined: a split block or loop is an ash syntax error).
    for params in (HW, {}, {"lan_follows_link": "0"}, {"keep_lan_bridge": "0"}):
        cmd, payload = test_vpn_provider_transport._captured_payload(_script(params))
        assert "sh -s" in cmd
        lines = payload.splitlines()
        assert lines[0] == "set -e"
        assert lines[1] == "# --- Mesh11sd 802.11s mesh ---"
        assert lines[2:2 + len(HEAD)] == HEAD  # the daemon fix rides verbatim, first
        assert "do &&" not in payload and "then &&" not in payload
        assert lines[-3:] == ["/etc/init.d/mesh11sd enable", "/etc/init.d/mesh11sd restart",
                              f"echo 'Mesh11sd configured: mesh_id={params.get('mesh_id', 'testmesh')} "
                              f"ssid={params.get('ssid', 'MeshNet')}'"]
        keep_up = params.get("lan_follows_link") == "0"
        block, note = (LAN_KEEP_UP_BLOCK, LAN_KEEP_UP_NOTE) if keep_up else (LAN_FOLLOWS_LINK_BLOCK, LAN_NOTE)
        at = lines.index(block[0])
        assert lines[at - len(note):at] == note
        assert lines[at:at + len(block)] == block
        after = at + len(block)
        if params.get("portal_detect", "1") == "1":
            assert lines[after:after + len(WAN_PROBE_NOTE) + len(WAN_PROBE_BLOCK)] == WAN_PROBE_NOTE + WAN_PROBE_BLOCK
            after += len(WAN_PROBE_NOTE) + len(WAN_PROBE_BLOCK)
        else:
            assert not any("network.wan" in line for line in lines)
        if params.get("keep_lan_bridge", "1") == "1":
            assert lines[after:after + len(LAN_BRIDGE_NOTE) + len(LAN_BRIDGE_BLOCK)] == LAN_BRIDGE_NOTE + LAN_BRIDGE_BLOCK
            after += len(LAN_BRIDGE_NOTE) + len(LAN_BRIDGE_BLOCK)
        else:
            assert not any("bridge_empty" in line for line in lines)
        assert lines[after] == f"uci set mesh11sd.setup.auto_mesh_id='{params.get('mesh_id', 'testmesh')}'"
        for shell in SHELLS:
            assert _syntax_ok(shell, payload)
    lines = test_vpn_provider_transport._captured_payload(_script(HW))[1].splitlines()
    o = 2 + len(HEAD)
    assert lines[o].startswith("for s in $(uci -q show wireless 2>/dev/null ")
    assert lines[o + 1] == "uci commit wireless"
    assert lines[o + 2:o + 2 + len(LAN_NOTE)] == LAN_NOTE  # after the roaming line and its commit


def _run_lan_block(tmp_path: Path, follow: str, gateway: str,
                   readback: str = "0") -> tuple[int, list[str], str]:
    """Run one real block under `set -e` with a stub uci, the way the
    transport delivers it. `uci -q get network.lan.gateway` answers from
    `gateway`, `uci -q get network.lan.force_link` from `readback` (empty =
    the option does not exist); every other uci call is logged. Returns
    (exit status, logged uci calls, stderr)."""
    log = tmp_path / "uci.log"
    stub = tmp_path / "uci"
    stub.write_text(
        "#!/bin/sh\n"
        '[ "$1" = "-q" ] && shift\n'
        'case "$1" in\n'
        '  get) case "$2" in\n'
        '    network.lan.gateway) [ -n "$STUB_GATEWAY" ] && echo "$STUB_GATEWAY"; exit $? ;;\n'
        '    *) [ -n "$STUB_READBACK" ] && echo "$STUB_READBACK"; exit $? ;;\n'
        '  esac ;;\n'
        '  *) printf \'%s\\n\' "$*" >> "$UCI_LOG" ;;\n'
        "esac\n"
    )
    stub.chmod(0o755)
    block = "\n".join(LAN_KEEP_UP_BLOCK if follow == "0" else LAN_FOLLOWS_LINK_BLOCK)
    r = subprocess.run(
        ["busybox", "sh", "-c", "set -e\n" + block],
        env={"PATH": f"{tmp_path}:/usr/bin:/bin", "UCI_LOG": str(log),
             "STUB_GATEWAY": gateway, "STUB_READBACK": readback},
        capture_output=True, text=True, check=False,
    )
    calls = log.read_text().splitlines() if log.exists() else []
    return r.returncode, calls, r.stderr


@pytest.mark.parametrize(
    "follow, gateway, readback, status, calls",
    [
        # the commit takes this option only: staging is dropped first, and
        # gated on the value readback (AGENTS.md)
        ("1", "192.0.2.1", "0", 0,
         ["revert network", "set network.lan.force_link=0", "commit network"]),
        # no static gateway on the LAN: not a one-armed portal, nothing to do
        ("1", "", "0", 0, []),
        # a readback that disagrees: nothing committed, the step fails
        ("1", "192.0.2.1", "1", 1, ["revert network", "set network.lan.force_link=0"]),
        # 0 = netifd's default again, so a re-apply can turn the option off
        ("0", "192.0.2.1", "0", 0,
         ["revert network", "delete network.lan.force_link", "commit network"]),
        # ...and touches nothing where the option never was
        ("0", "192.0.2.1", "", 0, []),
    ],
)
def test_force_link_block_commits_only_its_own_option(
    tmp_path: Path, follow: str, gateway: str, readback: str, status: int, calls: list[str],
):
    assert _run_lan_block(tmp_path, follow, gateway, readback)[:2] == (status, calls)


def _run_wan_probe_block(tmp_path: Path, wan: str, readback: str) -> tuple[int, list[str], str]:
    """Run the wan placeholder block under `set -e` with a stub uci, the way
    the transport delivers it. `uci -q get network.wan` answers from `wan`
    (empty = the unit has no wan section) and `uci -q get network.wan.device`
    from `readback`; every other uci call is logged."""
    log = tmp_path / "uci.log"
    stub = tmp_path / "uci"
    stub.write_text(
        "#!/bin/sh\n"
        '[ "$1" = "-q" ] && shift\n'
        'case "$1" in\n'
        '  get) case "$2" in\n'
        '    network.wan) [ -n "$STUB_WAN" ] && echo "$STUB_WAN"; exit $? ;;\n'
        '    network.wan.device) [ -n "$STUB_READBACK" ] && echo "$STUB_READBACK"; exit $? ;;\n'
        '  esac ;;\n'
        '  *) printf \'%s\\n\' "$*" >> "$UCI_LOG" ;;\n'
        "esac\n"
    )
    stub.chmod(0o755)
    r = subprocess.run(
        ["busybox", "sh", "-c", "set -e\n" + "\n".join(WAN_PROBE_BLOCK)],
        env={"PATH": f"{tmp_path}:/usr/bin:/bin", "UCI_LOG": str(log),
             "STUB_WAN": wan, "STUB_READBACK": readback},
        capture_output=True, text=True, check=False,
    )
    calls = log.read_text().splitlines() if log.exists() else []
    return r.returncode, calls, r.stderr


@pytest.mark.parametrize(
    "wan, readback, status, calls",
    [
        # a unit with no wan: the placeholder is added, committed only once
        # the device name reads back (AGENTS.md)
        ("", "stub-wan", 0, WAN_CALLS),
        # a unit with a wan keeps it, whatever it is: nothing staged
        ("interface", "stub-wan", 0, []),
        # a readback that disagrees: nothing committed, the step fails
        ("", "eth0.2", 1, WAN_CALLS[:-1]),
    ],
)
def test_wan_probe_block_adds_a_quiet_wan_only_where_there_is_none(
    tmp_path: Path, wan: str, readback: str, status: int, calls: list[str],
):
    assert _run_wan_probe_block(tmp_path, wan, readback)[:2] == (status, calls)


def test_wan_probe_block_never_comes_up():
    # netifd leaves auto=0 alone: no device claim, so no error for the missing
    # device and no traffic on any port. proto=none asks for no address.
    block = "\n".join(WAN_PROBE_BLOCK)
    assert "uci set network.wan.proto='none'" in block
    assert "uci set network.wan.auto='0'" in block
    assert not any("dhcp" in line or "ifname" in line or "bridge" in line for line in WAN_PROBE_BLOCK)


def test_wan_probe_device_cannot_match_a_real_device():
    # The daemon greps `ip neigh` lines for the device name, a substring
    # match: a placeholder that is a substring of a real device ("lan" is
    # inside "br-lan") would match that device's neighbours all over again.
    for real in ("lo", "eth0", "eth1", "lan", "wan", "br-lan", "br-wan", "eth0.2", "wan.7",
                 "phy0-ap0", "phy1-ap1", "m-11s-r0p0", "m-11s-r1p1", "wlan0", "wlan0-1"):
        assert mesh11sd._WAN_PROBE_DEVICE not in real, real


@pytest.mark.parametrize("portal_detect", ["0", "3", "4", "5"])
def test_wan_probe_block_rides_in_auto_detect_mode_only(portal_detect: str):
    lines = _lines({"portal_detect": portal_detect})
    assert not any("network.wan" in line for line in lines)
    assert f"uci set mesh11sd.setup.portal_detect='{portal_detect}'" in lines
    # auto mode: right after the force_link block, before anything the daemon's start reverts
    lines = _lines({})
    at = lines.index(WAN_PROBE_BLOCK[0])
    assert lines[at - len(WAN_PROBE_NOTE) - 1] == LAN_FOLLOWS_LINK_BLOCK[-1]
    assert lines[at - len(WAN_PROBE_NOTE):at] == WAN_PROBE_NOTE
    assert lines[at + len(WAN_PROBE_BLOCK):at + len(WAN_PROBE_BLOCK) + len(LAN_BRIDGE_NOTE) + len(LAN_BRIDGE_BLOCK)] \
        == LAN_BRIDGE_NOTE + LAN_BRIDGE_BLOCK


# -- keep_lan_bridge --------------------------------------------------------------


def _run_lan_bridge_block(tmp_path: Path, *, lan_device: str, before: list[str], after: list[str],
                          committed: dict[str, str], staged: dict[str, str] | None = None,
                          refuse: bool = False) -> tuple[int, list[str], str]:
    """Run the bridge block under `set -e` with a stub uci, the way the
    transport delivers it. `uci -q get network.lan.device` answers from
    `lan_device`; `uci -q show network` lists the bridge sections of the
    merged view (`before`) until `revert network`, then those of the
    committed file (`after`); `uci -q get` answers the staged value over
    the committed one; a set lands in the staging area unless `refuse`.
    Returns (exit status, logged uci calls, stdout)."""
    log = tmp_path / "uci.log"
    stub = tmp_path / "uci"
    stub.write_text(r'''#!/bin/sh
[ "$1" = "-q" ] && shift
lookup() { awk -v k="$1=" 'index($0, k) == 1 { print substr($0, length(k) + 1); exit }' "$2"; }
case "$1" in
  get)
    v=$(lookup "$2" "$STUB_STATE/staged")
    [ -n "$v" ] || v=$(lookup "$2" "$STUB_STATE/committed")
    if [ "$2" = network.lan.device ]; then v=$STUB_LAN_DEVICE; fi
    [ -n "$v" ] && echo "$v"
    ;;
  show)
    printf '%s\n' "$*" >> "$UCI_LOG"
    if [ -f "$STUB_STATE/reverted" ]; then cat "$STUB_STATE/show-after"; else cat "$STUB_STATE/show-before"; fi
    ;;
  revert)
    printf '%s\n' "$*" >> "$UCI_LOG"
    : > "$STUB_STATE/staged"
    touch "$STUB_STATE/reverted"
    ;;
  *)
    printf '%s\n' "$*" >> "$UCI_LOG"
    if [ "$1" = set ] && [ -z "${STUB_REFUSE:-}" ]; then
      printf '%s\n' "$2" >> "$STUB_STATE/staged"
    fi
    ;;
esac
''')
    stub.chmod(0o755)
    state = tmp_path / "state"
    state.mkdir()
    (state / "show-before").write_text("".join(line + "\n" for line in before))
    (state / "show-after").write_text("".join(line + "\n" for line in after))
    (state / "committed").write_text("".join(f"{k}={v}\n" for k, v in committed.items()))
    (state / "staged").write_text("".join(f"{k}={v}\n" for k, v in (staged or {}).items()))
    r = subprocess.run(
        ["busybox", "sh", "-c", "set -e\n" + "\n".join(LAN_BRIDGE_BLOCK)],
        env={"PATH": f"{tmp_path}:/usr/bin:/bin", "UCI_LOG": str(log), "STUB_STATE": str(state),
             "STUB_LAN_DEVICE": lan_device, "STUB_REFUSE": "1" if refuse else ""},
        capture_output=True, text=True, check=False,
    )
    calls = log.read_text().splitlines() if log.exists() else []
    return r.returncode, calls, r.stdout


BRIDGE = "network.@device[0].type='bridge'"
BRIDGE_CALLS = [
    "revert network",
    "show network",
    "set network.@device[0].bridge_empty=1",
    "commit network",
]
SET_MESSAGE = "mesh11sd: bridge_empty='1' set on the lan bridge (br-lan): a bridge with no ports stays " \
              "in place when the wifi interfaces are torn down\n"


def test_lan_bridge_block_sets_bridge_empty_on_a_port_less_bridge(tmp_path: Path):
    # the lan bridge is a `config device` with no ports, next to one with
    # ports: only the first is touched, committed once the value reads back
    status, calls, out = _run_lan_bridge_block(
        tmp_path, lan_device="br-lan", before=[BRIDGE, "network.brmgmt.type='bridge'"],
        after=[BRIDGE, "network.brmgmt.type='bridge'"],
        committed={"network.@device[0].name": "br-lan", "network.brmgmt.name": "br-mgmt",
                   "network.brmgmt.ports": "eth0 ethernet"})
    assert (status, calls, out) == (0, BRIDGE_CALLS, SET_MESSAGE)


@pytest.mark.parametrize(
    "lan_device, sections, committed",
    [
        # a bridge with ports keeps netifd's default
        ("br-lan", [BRIDGE], {"network.@device[0].name": "br-lan", "network.@device[0].ports": "eth0"}),
        # already set: nothing staged, nothing committed
        ("br-lan", [BRIDGE], {"network.@device[0].name": "br-lan", "network.@device[0].bridge_empty": "1"}),
        # no device section for the lan device (an implicit bridge): left alone
        ("br-lan", ["network.brmgmt.type='bridge'"], {"network.brmgmt.name": "br-mgmt"}),
        # a port-less bridge the lan does not use is not ours to touch
        ("br-lan", [BRIDGE], {"network.@device[0].name": "br-guest"}),
    ],
)
def test_lan_bridge_block_leaves_every_other_bridge_alone(
    tmp_path: Path, lan_device: str, sections: list[str], committed: dict[str, str],
):
    assert _run_lan_bridge_block(tmp_path, lan_device=lan_device, before=sections, after=sections,
                                 committed=committed) == (0, ["revert network", "show network"], "")


def test_lan_bridge_block_reads_the_lan_device_before_it_touches_anything(tmp_path: Path):
    # no device on the lan interface: not even the staging area is dropped
    assert _run_lan_bridge_block(tmp_path, lan_device="", before=[BRIDGE], after=[BRIDGE],
                                 committed={"network.@device[0].name": "br-lan"}) == (0, [], "")


def test_lan_bridge_block_finds_the_section_in_the_committed_file(tmp_path: Path):
    # A staged deletion moved the lan bridge up to @device[0] in the merged
    # view. The section is looked up only after the revert, by its committed
    # index; a lookup before it would have written @device[0] -- the bridge
    # with the ports.
    status, calls, out = _run_lan_bridge_block(
        tmp_path, lan_device="br-lan",
        before=[BRIDGE],
        after=[BRIDGE, "network.@device[1].type='bridge'"],
        committed={"network.@device[0].name": "br-mgmt", "network.@device[0].ports": "eth0",
                   "network.@device[1].name": "br-lan"},
        staged={"network.@device[0].name": "br-lan"},
    )
    assert (status, calls, out) == (
        0, [*BRIDGE_CALLS[:2], "set network.@device[1].bridge_empty=1", "commit network"], SET_MESSAGE)


def test_lan_bridge_block_finds_a_named_section(tmp_path: Path):
    status, calls, out = _run_lan_bridge_block(
        tmp_path, lan_device="br-lan", before=["network.lanbr.type='bridge'"],
        after=["network.lanbr.type='bridge'"], committed={"network.lanbr.name": "br-lan"})
    assert (status, calls, out) == (
        0, [*BRIDGE_CALLS[:2], "set network.lanbr.bridge_empty=1", "commit network"], SET_MESSAGE)


def test_lan_bridge_block_does_not_mistake_a_staged_value_for_done(tmp_path: Path):
    # bridge_empty left staged by an aborted run is not in the file: it is
    # dropped with the rest and set again, for good this time
    assert _run_lan_bridge_block(
        tmp_path, lan_device="br-lan", before=[BRIDGE], after=[BRIDGE],
        committed={"network.@device[0].name": "br-lan"},
        staged={"network.@device[0].bridge_empty": "1"})[:2] == (0, BRIDGE_CALLS)


def test_lan_bridge_block_commits_nothing_on_a_readback_that_disagrees(tmp_path: Path):
    assert _run_lan_bridge_block(
        tmp_path, lan_device="br-lan", before=[BRIDGE], after=[BRIDGE],
        committed={"network.@device[0].name": "br-lan"}, refuse=True)[:2] == (1, BRIDGE_CALLS[:-1])


@pytest.mark.parametrize("portal_detect", ["0", "1"])
def test_lan_bridge_block_rides_before_the_daemon_options(portal_detect: str):
    lines = _lines({"portal_detect": portal_detect})
    at = lines.index(LAN_BRIDGE_BLOCK[0])
    assert lines[at - len(LAN_BRIDGE_NOTE):at] == LAN_BRIDGE_NOTE
    last_before = (WAN_PROBE_BLOCK if portal_detect == "1" else LAN_FOLLOWS_LINK_BLOCK)[-1]
    assert lines[at - len(LAN_BRIDGE_NOTE) - 1] == last_before
    assert lines[at + len(LAN_BRIDGE_BLOCK)] == "uci set mesh11sd.setup.auto_mesh_id='testmesh'"
    if portal_detect == "0":
        assert not any("network.wan" in line for line in lines)


def test_roaming_loop_stages_ap_sections_only(tmp_path: Path):
    # Runs the real loop line under sh with a stub uci: it must touch the
    # AP sections the daemon turns into gates, skip mesh/STA sections, and
    # commit right after.
    log = tmp_path / "uci.log"
    stub = tmp_path / "uci"
    stub.write_text(
        "#!/bin/sh\n"
        '[ "$1" = "-q" ] && shift\n'
        'case "$1" in\n'
        "  show) printf '%s\\n' wireless.radio0=wifi-device wireless.default_radio0=wifi-iface "
        "wireless.m11s0=wifi-iface wireless.default_radio1=wifi-iface wireless.sta0=wifi-iface ;;\n"
        '  get) case "$2" in\n'
        "         wireless.m11s0.mode) echo mesh ;;\n"
        "         wireless.sta0.mode) echo sta ;;\n"
        "         *) echo ap ;;\n"
        "       esac ;;\n"
        '  *) printf \'%s\\n\' "$*" >> "$UCI_LOG" ;;\n'
        "esac\n"
    )
    stub.chmod(0o755)
    sed = subprocess.run(
        ["/bin/sh", "-c", "command -v sed"], capture_output=True, text=True, check=True
    ).stdout.strip()
    (tmp_path / "sed").symlink_to(sed)
    r = subprocess.run(
        ["/bin/sh", "-c", _roaming_line({"encryption": "3"}) + "; uci commit wireless"],
        env={"PATH": str(tmp_path), "UCI_LOG": str(log)},
        capture_output=True, text=True, check=True,
    )
    assert r.stdout == ""
    assert log.read_text().splitlines() == [
        f"set wireless.{section}.{opt}={value}"
        for section in ("default_radio0", "default_radio1")
        for opt, value in STAGED_PER_GATE.items()
    ] + ["commit wireless"]


def test_first_boot_defaults_block_parses_with_the_roaming_loop():
    plan = profile.build_plan(
        config.ConwrtConfig(use_cases=[config.UseCaseConfig(name="mesh11sd", params=dict(HW))]),
        mode="asu_build",
    )
    script = plan.asu_defaults_script()
    assert "(\n# --- Mesh11sd 802.11s mesh ---\n" + "\n".join(HEAD) + "\nfor s in $(" in script
    assert "done\nuci commit wireless\n" in script
    for shell in SHELLS:
        assert _syntax_ok(shell, script)


# -- param gates ---------------------------------------------------------------


@pytest.mark.parametrize("encryption", ["1", "2", "3"])
def test_key_gates_for_encrypted_gates(encryption: str):
    for key in ("", "short", "x" * 64):
        with pytest.raises(ValueError, match="key must be 8-63 characters"):
            _lines({"encryption": encryption, "key": key})
    assert "mesh_gate_key='abcdefgh'" in _script({"encryption": encryption, "key": "abcdefgh"})
    assert "mesh_gate_key='" + "x" * 63 + "'" in _script({"encryption": encryption, "key": "x" * 63})


@pytest.mark.parametrize("encryption", ["0", "4"])
def test_open_and_owe_gates_need_no_key(encryption: str):
    assert "uci commit mesh11sd" in _lines({"encryption": encryption, "key": ""})


@pytest.mark.parametrize("suffix, too_long", [("0", "A" * 31), ("1", "A" * 23)])
def test_ssid_length_gate(suffix: str, too_long: str):
    for ssid in (too_long, ""):
        with pytest.raises(ValueError, match="ssid must be"):
            _lines({"encryption": "4", "ssid_suffix": suffix, "ssid": ssid})


@pytest.mark.parametrize("suffix, longest", [("0", "A" * 30), ("1", "A" * 22)])
def test_ssid_length_is_counted_in_bytes(suffix: str, longest: str):
    assert f"mesh_gate_base_ssid='{longest}'" in _script(
        {"encryption": "4", "ssid_suffix": suffix, "ssid": longest})
    with pytest.raises(ValueError, match="ssid must be"):
        # 16 two-byte characters = 32 bytes
        _lines({"encryption": "4", "ssid": "é" * 16})


@pytest.mark.parametrize("country", ["no", "NOR", "N1", "DE'"])
def test_country_gate(country: str):
    with pytest.raises(ValueError, match="country must be two capital letters"):
        _lines({"encryption": "4", "country": country})
    assert "mesh11sd.setup.country='NO'" in _script({"encryption": "4", "country": "NO"})


@pytest.mark.parametrize("channel", ["0", "14", "abc", "1; reboot"])
def test_portal_channel_gate(channel: str):
    with pytest.raises(ValueError, match="portal_channel must be auto, default or 1-13"):
        _lines({"encryption": "4", "portal_channel": channel})


@pytest.mark.parametrize("channel", ["1", "11", "13", "auto", "default"])
def test_portal_channel_values(channel: str):
    assert f"mesh11sd.setup.portal_channel='{channel}'" in _script(
        {"encryption": "4", "portal_channel": channel})


def test_mesh_id_is_required():
    with pytest.raises(ValueError, match="mesh_id is required"):
        UC.build_configure({"key": "meshpass123"})
    with pytest.raises(ValueError, match="requires param 'mesh_id'"):
        use_cases.apply_defaults("mesh11sd", {})


@pytest.mark.parametrize(
    "param, value",
    [
        ("encryption", "5"), ("mesh_band", "5ghz"), ("auto_config", "3"),
        ("ssid_suffix", "yes"), ("vtun_enable", "2"), ("portal_detect", "2"),
        ("keep_lan_ipv4", "true"), ("fast_roaming", "on"), ("lan_follows_link", "on"),
        ("daemon_ula_fix", "on"), ("daemon_ula_fix", "yes"),
        ("daemon_stall_fix", "on"), ("daemon_stall_fix", "yes"),
        ("keep_lan_bridge", "on"), ("keep_lan_bridge", "yes"),
    ],
)
def test_choices_are_enforced_by_the_builder_and_the_registry(param: str, value: str):
    # build_configure() bypasses apply_defaults(), so both gates must hold
    with pytest.raises(ValueError, match="encryption must be one of" if param == "encryption"
                       else f"mesh11sd: {param} must be one of"):
        UC.build_configure({**BASE, param: value})
    with pytest.raises(ValueError, match="must be one of"):
        use_cases.apply_defaults("mesh11sd", {**BASE, param: value})


# -- shell safety --------------------------------------------------------------


def test_quoted_values_reach_the_device_verbatim():
    ssid = "John's \"Mesh\" $HOME"
    script = _script({"encryption": "3", "ssid": ssid, "fast_roaming": "1"})
    lines = script.splitlines()
    set_line = next(line for line in lines if "mesh_gate_base_ssid" in line)
    assert shlex.split(set_line) == ["uci", "set", f"mesh11sd.setup.mesh_gate_base_ssid={ssid}"]
    assert shlex.split(lines[-1]) == ["echo", f"Mesh11sd configured: mesh_id=testmesh ssid={ssid}"]
    # the roaming line carries the SSID only as a hash, never as text
    roaming = _roaming_line({"encryption": "3", "ssid": ssid})
    assert "John" not in roaming and "mobility_domain=" in roaming
    for shell in SHELLS:
        assert _syntax_ok(shell, script)


# -- wiring and registry metadata ----------------------------------------------


def test_ops_render_matches_the_registry_entry():
    resolved = use_cases.apply_defaults("mesh11sd", dict(HW))
    assert render_shell(mesh11sd._build_mesh11sd_ops(resolved)) == UC.build_configure(resolved)


def test_builder_tables_match_the_param_defs():
    # build_configure_ops can be called without apply_defaults; the default
    # and choice tables must not drift from the registry entry.
    assert set(UC.params) == {"mesh_id", *mesh11sd._DEFAULTS}
    assert UC.params["mesh_id"].required and UC.params["mesh_id"].default is None
    for name, default in mesh11sd._DEFAULTS.items():
        assert UC.params[name].default == default, name
    for name, choices in mesh11sd._CHOICES.items():
        assert UC.params[name].choices == choices, name


def test_wpad_swap_rides_the_install_step_not_the_script():
    assert "mesh11sd" in UC.packages and "wpad-mbedtls" in UC.packages
    assert UC.packages_remove == ["wpad-basic-mbedtls"]
    script = _script({})
    assert "opkg" not in script and "apk" not in script
    install = render.opkg_install_script(UC.packages, UC.packages_remove)
    assert "apk add mesh11sd wpad-mbedtls" in install
    assert "wpad-basic-mbedtls" in install


def test_registry_metadata():
    assert UC.test_status == "tested"
    assert UC.requires_capabilities == ["wifi"]
    assert "DHCP" in UC.post_install_notes


# -- daemon_ula_fix --------------------------------------------------------------


# A stand-in for /usr/sbin/mesh11sd: the line the fix edits, verbatim from the
# 7.3.1 file (line 5625), between two other `$ula_base` matches it must leave
# alone, and the text it must become, verbatim from the bench's patch.
ULA_OLD = 'grep "$ula_base"| awk'
ULA_NEW = 'grep -E "$(echo "$ula_base" | sed -E \'s/:0([0-9a-f]{3})/:0?\\1/g\')" | awk'
ULA_LINE = '\tlocal ula_list=$(echo "$ip_addrs" | grep "$node_id" | ' + ULA_OLD + ' \'{printf "%s ", $2}\')'
DAEMON = (
    "#!/bin/sh\n"
    "update_known_portals_from_ras() {\n" + ULA_LINE + "\n"
    '\tcase "$addr" in *"inet6 $ula_base:"*) echo keep ;; esac\n'
    "}\n"
    'ula_base="fd$first:$second:$third"\n'
)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _daemon_fix_world(tmp_path: Path, monkeypatch, daemon_text, *, reproduce: bool = True):
    """Point the fix block at a stand-in daemon and its two hashes: the known
    build hashes to the stand-in, the known patched build to the stand-in with
    the one line replaced (or to nothing, when `reproduce` is false)."""
    sbin = tmp_path / "usr" / "sbin"
    sbin.mkdir(parents=True)
    daemon = sbin / "mesh11sd"
    if daemon_text is not None:
        daemon.write_text(daemon_text)
        daemon.chmod(0o755)
    backup = tmp_path / "etc-mesh11sd" / "mesh11sd.orig-7.3.1"
    monkeypatch.setattr(mesh11sd, "_DAEMON_PATH", str(daemon))
    monkeypatch.setattr(mesh11sd, "_DAEMON_BACKUP_DIR", str(backup.parent))
    monkeypatch.setattr(mesh11sd, "_DAEMON_ORIG_SHA256", _sha(DAEMON))
    monkeypatch.setattr(mesh11sd, "_DAEMON_FIXED_SHA256",
                        _sha(DAEMON.replace(ULA_OLD, ULA_NEW)) if reproduce else "0" * 64)
    return daemon, backup


def _run_daemon_fix() -> subprocess.CompletedProcess:
    # the way the transport delivers the step: under `set -e`, with the rest
    # of the configure script still to come
    script = "set -e\n" + mesh11sd._daemon_ula_fix_block() + "\necho NEXT-STEP\n"
    return subprocess.run(["busybox", "sh", "-c", script], env={"PATH": "/usr/bin:/bin"},
                          capture_output=True, text=True, check=False)


def test_daemon_fix_installs_the_one_line_and_keeps_the_original(tmp_path: Path, monkeypatch):
    daemon, backup = _daemon_fix_world(tmp_path, monkeypatch, DAEMON)
    r = _run_daemon_fix()
    assert r.returncode == 0, r.stderr
    assert "fix installed; original kept at" in r.stdout and "NEXT-STEP" in r.stdout
    assert daemon.read_text() == DAEMON.replace(ULA_OLD, ULA_NEW)  # that one line, nothing else
    assert oct(daemon.stat().st_mode & 0o777) == "0o755"
    assert backup.read_text() == DAEMON and oct(backup.stat().st_mode & 0o777) == "0o755"
    assert not (daemon.parent / "mesh11sd.new").exists()


def test_daemon_fix_is_idempotent(tmp_path: Path, monkeypatch):
    daemon, _ = _daemon_fix_world(tmp_path, monkeypatch, DAEMON)
    assert _run_daemon_fix().returncode == 0
    first = daemon.read_text()
    r = _run_daemon_fix()
    assert "already installed" in r.stdout and "NEXT-STEP" in r.stdout
    assert daemon.read_text() == first


def test_daemon_fix_leaves_any_other_build_alone(tmp_path: Path, monkeypatch):
    other = DAEMON + "# a later build\n"
    daemon, backup = _daemon_fix_world(tmp_path, monkeypatch, other)
    r = _run_daemon_fix()
    assert r.returncode == 0 and "unknown build" in r.stdout and "NEXT-STEP" in r.stdout
    assert daemon.read_text() == other
    assert not backup.exists()


def test_daemon_fix_never_replaces_a_file_it_cannot_reproduce(tmp_path: Path, monkeypatch):
    # A sed that does not turn the known build into the known patched build
    # (another BusyBox, a different file) must not leave a third state behind —
    # and must not stop the mesh configuration that follows.
    daemon, _ = _daemon_fix_world(tmp_path, monkeypatch, DAEMON, reproduce=False)
    r = _run_daemon_fix()
    assert r.returncode == 0 and "NEXT-STEP" in r.stdout
    assert "did not reproduce the known patched file" in r.stderr
    assert daemon.read_text() == DAEMON
    assert not (daemon.parent / "mesh11sd.new").exists()


def test_daemon_fix_without_the_daemon_installed(tmp_path: Path, monkeypatch):
    _daemon_fix_world(tmp_path, monkeypatch, None)
    r = _run_daemon_fix()
    assert r.returncode == 0 and "not found" in r.stdout and "NEXT-STEP" in r.stdout


def test_daemon_fix_names_two_different_builds():
    for value in (mesh11sd._DAEMON_ORIG_SHA256, mesh11sd._DAEMON_FIXED_SHA256):
        assert re.fullmatch(r"[0-9a-f]{64}", value)
    assert mesh11sd._DAEMON_ORIG_SHA256 != mesh11sd._DAEMON_FIXED_SHA256
    # sha256, the one hash BusyBox ships everywhere (AGENTS.md: not md5sum)
    assert "md5sum" not in "\n".join(FIX_BLOCK) and "sha256sum" in "\n".join(FIX_BLOCK)


@pytest.mark.parametrize("flag, present", [("1", True), ("0", False)])
def test_daemon_fix_rides_first_and_before_the_restart(flag: str, present: bool):
    lines = _lines({"daemon_ula_fix": flag, "daemon_stall_fix": flag, "fast_roaming": "1"})
    assert any(line == "f=/usr/sbin/mesh11sd" for line in lines) is present
    assert any("ula_base" in line for line in lines) is present
    if present:
        assert lines[1:1 + len(FIX_NOTE) + len(FIX_BLOCK)] == FIX_NOTE + FIX_BLOCK
        assert lines.index("/etc/init.d/mesh11sd restart") > lines.index(FIX_BLOCK[-1])


# -- daemon_stall_fix ------------------------------------------------------------


# A stand-in for the 7.3.1 daemon with the ULA fix: the four lines the fix
# replaces (2244-2247 of that file), verbatim, between a kept line and the
# brace — and the text they must become, verbatim from the fork's patch.
STALL_OLD = (
    "\t# Counter went backwards. The vif was replaced; this is not a hearing radio.",
    '\tlog_notice "mesh radio stalled, $ifname rx [ $mesh_ctr_rx ] tx [ $mesh_ctr_tx ] now rx [ $rx ] tx [ $tx ]"',
    "\twrite_to_watchdog_nonvolatile_log",
    "\treturn 0",
)
STALL_KEPT = (
    "#!/bin/sh\n"
    "mesh_radio_stalled() {\n"
    "\treturn 0\n"
)
STALL_REST = (
    "}\n"
    'log_notice "mesh radio stalled, $ifname rx unchanged"\n'
)
STALL_DAEMON = STALL_KEPT + "\n".join(STALL_OLD) + "\n" + STALL_REST
STALL_FIXED = STALL_KEPT + "\n".join(mesh11sd._DAEMON_STALL_LINES) + "\n" + STALL_REST


def test_daemon_stall_fix_lines_are_the_forks_fix():
    assert mesh11sd._DAEMON_STALL_LINES == (
        "\t# Counter went backwards. The vif was replaced, so the old baseline is void.",
        "\t# Take this sample as the new baseline and judge the new vif on the next pass.",
        '\tmesh_ctr_if="$ifname"',
        '\tmesh_ctr_rx="$rx"',
        '\tmesh_ctr_tx="$tx"',
        '\tlog_info "mesh radio counters went backwards, $ifname replaced, new baseline rx [ $rx ] tx [ $tx ]"',
        "\twrite_to_watchdog_nonvolatile_log",
        "\treturn 1",
    )
    # 2244-2247 of the 7.3.1 file: the tail of mesh_radio_stalled, up to its brace
    assert (mesh11sd._DAEMON_STALL_KEEP, mesh11sd._DAEMON_STALL_RESUME) == (2243, 2248)
    assert mesh11sd._DAEMON_STALL_RESUME - mesh11sd._DAEMON_STALL_KEEP == 1 + len(STALL_OLD)


def _daemon_stall_world(tmp_path: Path, monkeypatch, daemon_text, *, reproduce: bool = True):
    """Point the fix block at a stand-in daemon: the ULA-fixed build hashes to the
    stand-in, the patched build to the stand-in with the four lines replaced
    (or to nothing, when `reproduce` is false)."""
    sbin = tmp_path / "usr" / "sbin"
    sbin.mkdir(parents=True)
    daemon = sbin / "mesh11sd"
    if daemon_text is not None:
        daemon.write_text(daemon_text)
        daemon.chmod(0o755)
    monkeypatch.setattr(mesh11sd, "_DAEMON_PATH", str(daemon))
    monkeypatch.setattr(mesh11sd, "_DAEMON_FIXED_SHA256", _sha(STALL_DAEMON))
    monkeypatch.setattr(mesh11sd, "_DAEMON_STALL_FIXED_SHA256",
                        _sha(STALL_FIXED) if reproduce else "0" * 64)
    monkeypatch.setattr(mesh11sd, "_DAEMON_STALL_KEEP", STALL_KEPT.count("\n"))
    monkeypatch.setattr(mesh11sd, "_DAEMON_STALL_RESUME",
                        STALL_KEPT.count("\n") + len(STALL_OLD) + 1)
    return daemon


def _run_daemon_stall_fix() -> subprocess.CompletedProcess:
    # the way the transport delivers the step: under `set -e`, with the rest
    # of the configure script still to come
    script = "set -e\n" + mesh11sd._daemon_stall_fix_block() + "\necho NEXT-STEP\n"
    return subprocess.run(["busybox", "sh", "-c", script], env={"PATH": "/usr/bin:/bin"},
                          capture_output=True, text=True, check=False)


def test_daemon_stall_fix_installs_the_fix_and_nothing_else(tmp_path: Path, monkeypatch):
    daemon = _daemon_stall_world(tmp_path, monkeypatch, STALL_DAEMON)
    r = _run_daemon_stall_fix()
    assert r.returncode == 0, r.stderr
    assert "stall-rule fix installed" in r.stdout and "NEXT-STEP" in r.stdout
    assert daemon.read_text() == STALL_FIXED
    assert oct(daemon.stat().st_mode & 0o777) == "0o755"
    assert not (daemon.parent / "mesh11sd.new").exists()


def test_daemon_stall_fix_is_idempotent(tmp_path: Path, monkeypatch):
    daemon = _daemon_stall_world(tmp_path, monkeypatch, STALL_DAEMON)
    assert _run_daemon_stall_fix().returncode == 0
    first = daemon.read_text()
    r = _run_daemon_stall_fix()
    assert "already installed" in r.stdout and "NEXT-STEP" in r.stdout
    assert daemon.read_text() == first


def test_daemon_stall_fix_wants_the_ula_fix_first(tmp_path: Path, monkeypatch):
    # the stock 7.3.1 build: patched only through daemon_ula_fix
    daemon = _daemon_stall_world(tmp_path, monkeypatch, STALL_DAEMON)
    monkeypatch.setattr(mesh11sd, "_DAEMON_FIXED_SHA256", "1" * 64)
    monkeypatch.setattr(mesh11sd, "_DAEMON_ORIG_SHA256", _sha(STALL_DAEMON))
    r = _run_daemon_stall_fix()
    assert r.returncode == 0 and "rides on the leading-zero ULA fix" in r.stderr and "NEXT-STEP" in r.stdout
    assert daemon.read_text() == STALL_DAEMON
    assert not (daemon.parent / "mesh11sd.new").exists()


def test_daemon_stall_fix_leaves_any_other_build_alone(tmp_path: Path, monkeypatch):
    other = STALL_DAEMON + "# a later build\n"
    daemon = _daemon_stall_world(tmp_path, monkeypatch, other)
    r = _run_daemon_stall_fix()
    assert r.returncode == 0 and "unknown build" in r.stdout and "NEXT-STEP" in r.stdout
    assert daemon.read_text() == other


def test_daemon_stall_fix_never_replaces_a_file_it_cannot_reproduce(tmp_path: Path, monkeypatch):
    daemon = _daemon_stall_world(tmp_path, monkeypatch, STALL_DAEMON, reproduce=False)
    r = _run_daemon_stall_fix()
    assert r.returncode == 0 and "NEXT-STEP" in r.stdout
    assert "did not reproduce the known patched file" in r.stderr
    assert daemon.read_text() == STALL_DAEMON
    assert not (daemon.parent / "mesh11sd.new").exists()


def test_daemon_stall_fix_without_the_daemon_installed(tmp_path: Path, monkeypatch):
    _daemon_stall_world(tmp_path, monkeypatch, None)
    r = _run_daemon_stall_fix()
    assert r.returncode == 0 and "not found" in r.stdout and "NEXT-STEP" in r.stdout


def test_daemon_stall_fix_names_builds_beyond_the_ula_fix():
    for value in (mesh11sd._DAEMON_STALL_FIXED_SHA256,):
        assert re.fullmatch(r"[0-9a-f]{64}", value)
    known = {mesh11sd._DAEMON_ORIG_SHA256, mesh11sd._DAEMON_FIXED_SHA256, mesh11sd._DAEMON_STALL_FIXED_SHA256}
    assert len(known) == 3
    block = "\n".join(STALL_BLOCK)
    assert "md5sum" not in block and "sha256sum" in block


def test_the_ula_fix_still_knows_its_build_once_the_stall_fix_is_in():
    # the stall fix replaces the file the ULA fix left: that file must still
    # read as "ULA fix already installed", not as an unknown build
    block = mesh11sd._daemon_ula_fix_block()
    assert f'elif [ "$have" = {mesh11sd._DAEMON_FIXED_SHA256} ] || [ "$have" = {mesh11sd._DAEMON_STALL_FIXED_SHA256} ]; then' in block
    assert block.index("leading-zero ULA fix already installed") > block.index(mesh11sd._DAEMON_STALL_FIXED_SHA256)


@pytest.mark.parametrize("flag, present", [("1", True), ("0", False)])
def test_daemon_stall_fix_rides_after_the_ula_fix_and_before_the_restart(flag: str, present: bool):
    lines = _lines({"daemon_stall_fix": flag, "fast_roaming": "1"})
    assert lines.count("f=/usr/sbin/mesh11sd") == (2 if present else 1)
    if present:
        assert lines[1 + len(FIX_NOTE) + len(FIX_BLOCK):1 + len(HEAD)] == STALL_NOTE + STALL_BLOCK
        assert lines.index("/etc/init.d/mesh11sd restart") > lines.index(STALL_BLOCK[-1])
