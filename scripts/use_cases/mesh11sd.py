"""Mesh11sd — automated 802.11s mesh networking via the mesh11sd daemon.

Verified on a WS-AP3915i (OpenWrt 25.12.6, netifd 2026.02.26, mesh11sd 7.3.1-r1),
2026-12-05:

* mesh11sd reads ``mesh11sd.setup`` when it starts, so every option is
  committed BEFORE the daemon is restarted. A restart on its own reverts all
  uncommitted uci changes in wireless/dhcp/network, which is why nothing here
  is left staged;
* a forced portal (``portal_detect=0``) with ``portal_use_default_ipv4=1``
  keeps ``network.lan.ipaddr``, so the node stays reachable on its address;
* 802.11k/v/r options committed on the AP sections up front survive the
  daemon's own configuration: hostapd runs the gates as WPA-PSK FT-PSK;
* the script exactly as this builder emits it went through conwrt's own
  transport onto the device, and mesh + gates came back by themselves
  after a reboot (daemon enabled, options committed);
* a portal whose only uplink is its own LAN (static ``network.lan.gateway``,
  single-port AP) loses its default route when br-lan is bounced, which
  mesh11sd does on every start: 5 of 5 daemon restarts and every reboot
  ended with no route while netifd's status still listed it. Reproduced
  without mesh11sd: the same ``ip link set br-lan down``, ``address``,
  ``up`` sequence on that netifd silently removes a static LAN's default
  route. That is why ``lan_follows_link`` (default on) sets
  ``network.lan.force_link='0'``: with it the same unit kept its route
  through 4 daemon restarts, 3 reboots, a br-lan bounce, a port flap and a
  60 s cable pull (the last restart and reboot through this block itself);
* a second node in auto-detect mode (``portal_detect=1``) on a unit with no
  ``network.wan`` at all (the same single-port AP) came up as a portal, not a
  peer (2026-12-06): mesh11sd probes ``network.wan.device`` for an upstream
  gateway neighbour, and with no wan the name is empty, so the probe matched
  every neighbour on every interface — here the management session — and the
  node declared itself a portal (its own DHCP/RA server inside the first
  portal's LAN, the daemon exiting and respawning about once a minute). The
  ``network.wan`` placeholder below keeps that probe quiet;
* with that placeholder the auto-detect node detected correctly and peered
  with the first unit (2026-12-06, two WS-AP3915i, mesh11sd 7.3.1-r1): the
  802.11s link came up, a DHCP client behind the peer was served by the
  portal through the mesh with internet reachable, and the peer came back on
  its own after a reboot — but only with a one-line patch on the peer's
  daemon, see the next point. A client (NR7101, 2.4 GHz, wpad-basic:
  802.11k/v, no 802.11r) kept one DHCP lease across three forced moves
  between the two units, 1.3 to 2.7 s of interruption each and none of it
   lost inside the mesh;
 * mesh11sd 7.3.1's stall rule (``mesh_radio_stalled``) reads a replaced
   mesh vif as a stalled radio: ``wifi`` replaces the vif, the new vif's rx
   counter starts below the baseline stored for the old one, the daemon
   logs "mesh radio stalled" and its watchdog reboots a healthy node about
   20 s after the ``wifi``. ``daemon_stall_fix`` (default on) splices the
   fix (take the fresh sample as the new baseline and judge the new vif on
   the next pass) into the 7.3.1 build that already carries the ULA fix,
   by line number; the result must hash to the known patched build before
   it replaces the daemon. The block ran against BusyBox 1.36.1 on that
   file and produced a file byte-identical to the fork's patch
   (Amperstrand/mesh11sd, ``fix/stall-baseline-reset-7.3.1``). On hardware
   (COVR-X1860, 2026-12-09) 29 ``wifi`` reloads on the patched daemon caused
   no reboot, where the stock daemon rebooted the node about 19 s after one;
 * with the node no longer rebooting, every ``wifi`` reload left the mesh and
   gate interfaces on a random subset of br-lan, with no self-heal (the same
   unit: 1 of 8 reloads ended with all three bridged). The bridge is a
   ``config device`` with no ``ports``, and netifd deletes it when the last
   wifi interface leaves it, so the ``lan`` interface loses its device and
   takes the first interface that comes back in its place, unbridged; a
   bridge deleted under hostapd leaves the gate down as well
   (``l2_packet_init: No such device``). ``keep_lan_bridge`` (default on) sets
   ``bridge_empty='1'`` on exactly that bridge: with it 20 of 20 reloads
   ended with all three interfaces bridged (staged by hand, committed across
   a reboot, and set by this use case's own script through conwrt's
    transport), and once the node was booting clean the ``lan`` came back on
    its DHCP lease about 20 s after each reload. It is a workaround for the
    netifd the 25.12 releases ship (``cbb83a18``, also the head of netifd's
    own openwrt-25.12 branch): netifd master (``680cf6b``, 2026-12-09) does
    not need it. On the same node, with the option off and a master build
    swapped in next to a build of the shipped version, master came back
    complete on 8 of 8 reloads and the shipped one on 0 of 4 (2026-12-10).
    On a node that was already degraded the ``lan`` interface needs a reboot
    to come back;
* mesh11sd 7.3.1 decides whether a mesh id can work unpatched: it derives
  the ULA base from the hashed mesh id and then greps the kernel's address
  list for that text uncompressed. When the hash has a leading zero at the
  start of its second or third group (about one mesh id in eight: the
  kernel prints ``fd01:3d3f:fa8:…`` where the daemon looks for
  ``fd01:3d3f:0fa8``), the daemon never finds its own address, never pings
  the portal and never becomes a peer, and its watchdog reboots the node
  about every ten minutes with the node's DHCP server live for part of each
  cycle. ``daemon_ula_fix`` (default on) installs the fix the bench peer ran
  (``grep -E`` with the leading zero optional in
  ``update_known_portals_from_ras``): only on a daemon file that hashes to
  the known 7.3.1 build, and only when the edited file hashes to the known
  patched build; the original is kept next to the config. The block ran
  against BusyBox 1.36.1 on the 7.3.1 file of a 25.12.6 image and produced a
  file byte-identical to the bench's patch, and on hardware through
  ``conwrt configure`` on a second peer in a leading-zero mesh (2026-12-07:
  patched hash, the node peers after a reboot and stays up). The daemon's
  other ``$ula_base`` text matches are untouched. One of them does miss on
  a leading-zero base: the "Part 2" presence check retries its
  deterministic ULA every loop and logs one ``Failed to add ULA address``
  error per loop — the address is present and nothing depends on that
  check (#1032);
* every boot of an auto-detect node serves DHCP for tens of seconds before
  it finds the portal and demotes itself.

Not verified on hardware: SAE/OWE gates, a 5 GHz client, a phone or any
client with 802.11r, unforced (steered) roaming — the test client answered
802.11v BSS-transition requests but did not follow them — an unpatched
two-node mesh, and the ubus transport (shell lines — roaming, the LAN/wan
blocks, the daemon fix — are skipped under ubus).
"""
from __future__ import annotations

import re
from typing import Any

from profile.ops import Comment, Op, ServiceAction, ShellCommand, UciCommit, UciSet, render_shell
from shell_safe import require_choice, sh_quote

from . import ParamDef, UseCase, register

_CHOICES: dict[str, tuple[str, ...]] = {
    "encryption": ("0", "1", "2", "3", "4"),
    "auto_config": ("0", "1", "2"),
    "mesh_band": ("2g", "2g40", "5g", "6g", "60g"),
    "ssid_suffix": ("0", "1"),
    "vtun_enable": ("0", "1"),
    "portal_detect": ("0", "1", "3", "4", "5"),
    "keep_lan_ipv4": ("0", "1"),
    "fast_roaming": ("0", "1"),
    "lan_follows_link": ("0", "1"),
    "daemon_ula_fix": ("0", "1"),
    "daemon_stall_fix": ("0", "1"),
    "keep_lan_bridge": ("0", "1"),
}
_DEFAULTS: dict[str, str] = {
    "mesh_key": "",
    "ssid": "MeshNet",
    "encryption": "1",
    "key": "",
    "auto_config": "1",
    "mesh_band": "2g",
    "portal_channel": "",
    "ssid_suffix": "0",
    "vtun_enable": "0",
    "portal_detect": "1",
    "keep_lan_ipv4": "1",
    "country": "",
    "fast_roaming": "0",
    "lan_follows_link": "1",
    "daemon_ula_fix": "1",
    "daemon_stall_fix": "1",
    "keep_lan_bridge": "1",
}

# WPA3, WPA2/WPA3-mixed and WPA2 gates: they need a key and can carry 802.11r
# (open and OWE gates get k/v only).
_KEY_ENCRYPTIONS = ("1", "2", "3")

# 802.11k/v on every gate: neighbour + beacon reports and BSS transition
# management. `ieee80211v` is the umbrella flag on releases up to 24.10 and
# ignored by the 25.12 wifi scripts; `bss_transition` is read by both.
_KV_OPTIONS = (
    "ieee80211k",
    "rrm_neighbor_report",
    "rrm_beacon_report",
    "ieee80211v",
    "bss_transition",
)

_COUNTRY_RE = re.compile(r"[A-Z]{2}")

# `network.lan.force_link` for a one-armed portal, as a block: the transport
# runs the whole step verbatim under `set -e`. A commit is per config, so
# uncommitted network changes are dropped first (mesh11sd does the same when
# it starts) and the commit is gated on a value readback (AGENTS.md).
# Mirrored byte-for-byte by
# crates/conwrt-core/src/plan/planners.rs::plan_mesh11sd.
_LAN_LINK_NOTE = (
    "A one-armed portal (static gateway on the LAN) must let the LAN follow its link.",
    "By default netifd keeps a static LAN up through link loss, and on OpenWrt 25.12",
    "the default route then does not survive the br-lan bounce mesh11sd does at every start.",
    "Uncommitted network changes are dropped first, as mesh11sd does when it starts.",
)
_LAN_KEEP_UP_NOTE = (
    "By default netifd keeps a static LAN up through link loss. A one-armed portal (static",
    "gateway on the LAN) then loses its default route at the br-lan bounce mesh11sd does at",
    "every start: lan_follows_link=1 avoids that.",
    _LAN_LINK_NOTE[3],
)
_LAN_FOLLOWS_LINK_BLOCK = "\n".join([
    'if [ -n "$(uci -q get network.lan.gateway)" ]; then',
    "\tuci -q revert network 2>/dev/null || true",
    "\tuci set network.lan.force_link='0'",
    "\t[ \"$(uci -q get network.lan.force_link)\" = 0 ] && uci commit network",
    "fi",
])
_LAN_KEEP_UP_BLOCK = "\n".join([
    "if uci -q get network.lan.force_link >/dev/null 2>&1; then",
    "\tuci -q revert network 2>/dev/null || true",
    "\tuci -q delete network.lan.force_link",
    "\tuci commit network",
    "fi",
])

# `network.wan` for a node in auto-detect mode that has none, as a block with
# the same discipline as the force_link block. mesh11sd 7.3.1 (get_portal_state)
# decides portal or peer by looking for a gateway neighbour on
# `network.wan.device`. With no wan the name is empty and the probe matches
# every neighbour on every interface (`ip link show` with no argument lists
# them all, `grep ""` matches every line), so the node takes its own
# management station for an upstream gateway and comes up as a second portal.
# Seen on a WS-AP3915i (one Ethernet port, 2026-12-06): its own DHCP/RA server
# inside the first portal's LAN, and the daemon exiting and respawning. A wan
# that never comes up keeps the probe quiet; the daemon then looks for the
# portal over the mesh. Only ever added: a unit with a wan section keeps it.
# Mirrored byte-for-byte by
# crates/conwrt-core/src/plan/planners.rs::mesh11sd_wan_probe_block.
_WAN_PROBE_DEVICE = "stub-wan"
_WAN_PROBE_NOTE = (
    "mesh11sd's portal auto-detection looks for a gateway neighbour on network.wan.device.",
    "With no wan the name is empty and the probe matches every neighbour on every interface,",
    "so the node takes its own management station for an upstream gateway and becomes a",
    "second portal. A wan that never comes up keeps the probe quiet.",
    "Uncommitted network changes are dropped first; an existing wan section is left alone.",
)
_WAN_PROBE_BLOCK = "\n".join([
    "if ! uci -q get network.wan >/dev/null 2>&1; then",
    "\tuci -q revert network 2>/dev/null || true",
    "\tuci set network.wan=interface",
    f"\tuci set network.wan.device='{_WAN_PROBE_DEVICE}'",
    "\tuci set network.wan.proto='none'",
    "\tuci set network.wan.auto='0'",
    f'\t[ "$(uci -q get network.wan.device)" = {_WAN_PROBE_DEVICE} ] && uci commit network',
    "fi",
])
_LAN_BRIDGE_NOTE = (
    "The mesh and gate wifi interfaces join the lan bridge at run time. A bridge with no",
    "configured ports is deleted when the last of them is torn down, and after a `wifi` reload",
    "the interfaces come back on random subsets of it, or not at all: bridge_empty keeps it.",
    "Only the bridge network.lan uses is touched, and only when it has no ports.",
    _LAN_LINK_NOTE[3],
)
_LAN_BRIDGE_BLOCK = "\n".join([
    "dev=$(uci -q get network.lan.device || true)",
    'if [ -n "$dev" ]; then',
    "\tuci -q revert network 2>/dev/null || true",
    "\tfor s in $(uci -q show network 2>/dev/null | "
    "sed -n 's/^network\\.\\([^.]*\\)\\.type=.bridge.$/\\1/p'); do",
    '\t\t[ "$(uci -q get network.$s.name)" = "$dev" ] || continue',
    '\t\t[ -z "$(uci -q get network.$s.ports)" ] || continue',
    '\t\t[ "$(uci -q get network.$s.bridge_empty)" = 1 ] && continue',
    "\t\tuci set network.$s.bridge_empty='1'",
    '\t\t[ "$(uci -q get network.$s.bridge_empty)" = 1 ] && uci commit network '
    '&& echo "mesh11sd: bridge_empty=\'1\' set on the lan bridge ($dev): a bridge with no ports '
    'stays in place when the wifi interfaces are torn down"',
    "\tdone",
    "fi",
])
# The daemon fix, as a block: mesh11sd 7.3.1-r1 (OpenWrt 25.12.6) derives
# the ULA base from the hashed mesh id and then greps the kernel's address
# list for that text uncompressed. `ip -6 addr` prints a leading zero
# suppressed (`fd01:3d3f:fa8:...`), so for about one mesh id in eight (a
# leading zero at the start of the base's second or third group) the daemon
# never finds its own address, never reaches the portal and never becomes a
# peer, and its watchdog reboots the node about every ten minutes. The fix
# is the one line the bench ran on a two-node mesh (2026-12-06): the grep
# takes the leading zero as optional. Guarded by the file's sha256, so only
# that exact build is touched; anything else is reported and left alone.
# The transformed file must hash to the known patched build before it
# replaces the daemon (so the edit cannot half-apply), and the original is
# kept next to the config. Verified against BusyBox 1.36.1 sh/sed/sha256sum
# on the extracted 7.3.1 file: the result is byte-identical to the
# patch(1) output of the bench's diff. Mirrored byte-for-byte by
# crates/conwrt-core/src/plan/planners.rs::mesh11sd_daemon_ula_fix_block.
_DAEMON_PATH = "/usr/sbin/mesh11sd"
_DAEMON_BACKUP_DIR = "/etc/mesh11sd"
_DAEMON_BACKUP = "mesh11sd.orig-7.3.1"
_DAEMON_ORIG_SHA256 = "23480375ad3b0578ccb30d17985c1565e60d26d8f8b4cf46952e96a2914d15d2"
_DAEMON_FIXED_SHA256 = "d31b2735f1eb24f13d3740233be9c131bd28bc433a519c3e929e4af4b648231e"
# A single quote inside a single-quoted shell word: close, quote, reopen.
_SHELL_Q = "'\"'\"'"
_DAEMON_SED = (
    "sed -e 's@grep \"\\$ula_base\"| awk@grep -E \"$(echo \"$ula_base\" | sed -E "
    + _SHELL_Q + "s/:0([0-9a-f]{3})/:0?\\\\1/g" + _SHELL_Q
    + ")\" | awk@'"
)


_DAEMON_ULA_FIX_NOTE = (
    "mesh11sd 7.3.1 misses its own ULA when the kernel suppresses a leading zero",
    "(about one mesh id in eight) and the node never becomes a peer: with daemon_ula_fix=1",
    "the known 7.3.1 build gets the one-line fix, verified by sha256 before it replaces the",
    "daemon, original kept next to the config; any other build is reported and left alone.",
)


def _daemon_ula_fix_block() -> str:
    """Patch exactly the known mesh11sd 7.3.1 build, or say why it was left."""
    orig, fixed = _DAEMON_ORIG_SHA256, _DAEMON_FIXED_SHA256
    backup = f"{_DAEMON_BACKUP_DIR}/{_DAEMON_BACKUP}"
    return "\n".join([
        f"f={_DAEMON_PATH}",
        "have=$(sha256sum \"$f\" 2>/dev/null | cut -d' ' -f1)",
        f'if [ ! -f "{_DAEMON_PATH}" ]; then',
        f'\techo "mesh11sd: {_DAEMON_PATH} not found: leading-zero ULA fix not applied (is mesh11sd installed?)"',
        f'elif [ "$have" = {orig} ]; then',
        f"\tmkdir -p {_DAEMON_BACKUP_DIR}",
        f'\t[ -f {backup} ] || cp -p "$f" {backup}',
        f'\t{_DAEMON_SED} "$f" > "$f.new"',
        '\tsh -n "$f.new"',
        "\tnow=$(sha256sum < \"$f.new\" | cut -d' ' -f1)",
        f'\tif [ "$now" = {fixed} ]; then',
        '\t\tchmod 0755 "$f.new"',
        '\t\tmv "$f.new" "$f"',
        f'\t\techo "mesh11sd 7.3.1: leading-zero ULA fix installed; original kept at {backup}"',
        "\telse",
        '\t\trm -f "$f.new"',
        '\t\techo "mesh11sd 7.3.1: the fix did not reproduce the known patched file ($now): '
        'daemon left untouched; a mesh id whose ULA base has a leading zero will not peer" >&2',
        "\tfi",
        f'elif [ "$have" = {fixed} ] || [ "$have" = {_DAEMON_STALL_FIXED_SHA256} ]; then',
        '\t\techo "mesh11sd 7.3.1: leading-zero ULA fix already installed"',
        "else",
        f'\t\techo "mesh11sd: unknown build ($have): leading-zero ULA fix not applied"',
        "fi",
    ])


_DAEMON_STALL_KEEP = 2243
_DAEMON_STALL_RESUME = 2248
_DAEMON_STALL_FIXED_SHA256 = "6267bf9468f75aff381ab5bedc02f876f6b5a2228604cd86d770d3f74a80723c"
_DAEMON_STALL_LINES = (
    "\t# Counter went backwards. The vif was replaced, so the old baseline is void.",
    "\t# Take this sample as the new baseline and judge the new vif on the next pass.",
    '\tmesh_ctr_if="$ifname"',
    '\tmesh_ctr_rx="$rx"',
    '\tmesh_ctr_tx="$tx"',
    '\tlog_info "mesh radio counters went backwards, $ifname replaced, new baseline rx [ $rx ] tx [ $tx ]"',
    "\twrite_to_watchdog_nonvolatile_log",
    "\treturn 1",
)


_DAEMON_STALL_FIX_NOTE = (
    "mesh11sd 7.3.1's stall rule reads a replaced mesh vif (after `wifi`) as a stalled radio",
    "and reboots a healthy node: with daemon_stall_fix=1 the build carrying the ULA fix gets",
    "the fix, verified by sha256 before it replaces the daemon; any other build is reported",
    "and left alone.",
)


def _daemon_stall_fix_block() -> str:
    """Patch exactly the known mesh11sd 7.3.1 build with the ULA fix, or say why it was left."""
    orig, fixed = _DAEMON_FIXED_SHA256, _DAEMON_STALL_FIXED_SHA256
    return "\n".join([
        f"f={_DAEMON_PATH}",
        "have=$(sha256sum \"$f\" 2>/dev/null | cut -d' ' -f1)",
        f'if [ ! -f "{_DAEMON_PATH}" ]; then',
        f'\techo "mesh11sd: {_DAEMON_PATH} not found: stall-rule fix not applied (is mesh11sd installed?)"',
        f'elif [ "$have" = {orig} ]; then',
        "\t{",
        f'\t\thead -n {_DAEMON_STALL_KEEP} "$f"',
        *(f"\t\tprintf '{line}\\n'" for line in _DAEMON_STALL_LINES),
        f'\t\ttail -n +{_DAEMON_STALL_RESUME} "$f"',
        '\t} > "$f.new"',
        '\tsh -n "$f.new"',
        "\tnow=$(sha256sum < \"$f.new\" | cut -d' ' -f1)",
        f'\tif [ "$now" = {fixed} ]; then',
        '\t\tchmod 0755 "$f.new"',
        '\t\tmv "$f.new" "$f"',
        '\t\techo "mesh11sd 7.3.1: stall-rule fix installed: a replaced mesh vif no longer counts as a stalled radio"',
        "\telse",
        '\t\trm -f "$f.new"',
        '\t\techo "mesh11sd 7.3.1: the fix did not reproduce the known patched file ($now): '
        'daemon left untouched; a replaced mesh vif will still reboot the node" >&2',
        "\tfi",
        f'elif [ "$have" = {fixed} ]; then',
        '\t\techo "mesh11sd 7.3.1: stall-rule fix already installed"',
        f'elif [ "$have" = {_DAEMON_ORIG_SHA256} ]; then',
        '\t\techo "mesh11sd 7.3.1: the stall-rule fix rides on the leading-zero ULA fix: set daemon_ula_fix=1" >&2',
        "else",
        '\techo "mesh11sd: unknown build ($have): stall-rule fix not applied"',
        "fi",
    ])



def _mobility_domain(ssid: str) -> str:
    """4-hex-digit 802.11r mobility domain derived from the SSID (16-bit fold
    of FNV-1a): every node of one mesh derives the same value with no shared
    secret and no hash dependency. Mirrored byte-for-byte by
    crates/conwrt-core/src/plan/planners.rs::plan_mesh11sd."""
    h = 0x811C9DC5
    for byte in ssid.encode():
        h = ((h ^ byte) * 0x01000193) & 0xFFFFFFFF
    return f"{(h ^ (h >> 16)) & 0xFFFF:04x}"


def _roaming_command(encryption: str, ssid: str) -> str:
    """Stage 802.11k/v (+r) on every existing AP interface — the sections
    mesh11sd turns into mesh gates. It has to stay ONE line: the
    transport-parity extractor only recognises top-level `uci set` lines."""
    sets = [f"uci set wireless.$s.{option}='1'; " for option in _KV_OPTIONS]
    if encryption in _KEY_ENCRYPTIONS:
        # `ft_psk_generate_local=1` for PSK gates only: every PSK BSS derives
        # the same PMK, so each gate can generate the key-holder keys itself
        # (netifd's own default for PSK). An SAE handshake yields a per-BSS
        # PMK, so SAE and mixed gates leave the option to netifd (25.12
        # derives r0kh/r1kh from the key instead).
        sets += [
            "uci set wireless.$s.ieee80211r='1'; ",
            f"uci set wireless.$s.mobility_domain='{_mobility_domain(ssid)}'; ",
            "uci set wireless.$s.ft_over_ds='1'; ",
        ]
        if encryption == "3":
            sets.append("uci set wireless.$s.ft_psk_generate_local='1'; ")
    return (
        "for s in $(uci -q show wireless 2>/dev/null "
        "| sed -n 's/^wireless\\.\\([^.]*\\)=wifi-iface$/\\1/p'); do "
        '[ "$(uci -q get wireless.$s.mode)" = ap ] || continue; '
        + "".join(sets)
        + "done"
    )


def _resolve_params(params: dict[str, Any]) -> dict[str, str]:
    mesh_id = str(params.get("mesh_id", ""))
    if not mesh_id:
        raise ValueError("mesh11sd: mesh_id is required (it must match on all nodes)")
    r = {name: str(params.get(name, default)) for name, default in _DEFAULTS.items()}
    r["mesh_id"] = mesh_id
    # Enforce the ParamDef choices here too: build_configure() bypasses
    # apply_defaults() (parity fixtures, the docs matrix).
    for name, choices in _CHOICES.items():
        require_choice(r[name], choices, f"mesh11sd: {name}")
    ssid_max = 22 if r["ssid_suffix"] == "1" else 30
    if not 0 < len(r["ssid"].encode()) <= ssid_max:
        raise ValueError(
            f"mesh11sd: ssid must be 1-{ssid_max} bytes when ssid_suffix is {r['ssid_suffix']}, "
            f"got {r['ssid']!r}")
    key_len = len(r["key"].encode())
    if r["encryption"] in _KEY_ENCRYPTIONS and not 8 <= key_len <= 63:
        raise ValueError(
            "mesh11sd: key must be 8-63 characters when encryption is 1, 2 or 3 "
            f"(mesh11sd drops shorter keys, WPA-PSK rejects longer ones), got {key_len}")
    if r["country"] and not _COUNTRY_RE.fullmatch(r["country"]):
        raise ValueError(f"mesh11sd: country must be two capital letters (ISO 3166-1), got {r['country']!r}")
    channel = r["portal_channel"]
    if channel and channel not in ("auto", "default") and channel not in {str(n) for n in range(1, 14)}:
        raise ValueError(f"mesh11sd: portal_channel must be auto, default or 1-13, got {channel!r}")
    return r


def _build_mesh11sd_ops(params: dict[str, Any]) -> list[Op]:
    r = _resolve_params(params)
    ops: list[Op] = [Comment(text="--- Mesh11sd 802.11s mesh ---")]
    if r["daemon_ula_fix"] == "1":
        # Before the daemon restarts at the end: that restart starts the fixed file.
        for line in _DAEMON_ULA_FIX_NOTE:
            ops.append(Comment(text=line))
        ops.append(ShellCommand(command=_daemon_ula_fix_block()))
    if r["daemon_stall_fix"] == "1":
        for line in _DAEMON_STALL_FIX_NOTE:
            ops.append(Comment(text=line))
        ops.append(ShellCommand(command=_daemon_stall_fix_block()))
    if r["fast_roaming"] == "1":
        ops.append(ShellCommand(command=_roaming_command(r["encryption"], r["ssid"])))
        ops.append(UciCommit(config="wireless"))
    # Before the daemon restarts: its start reverts uncommitted network changes.
    for line in _LAN_LINK_NOTE if r["lan_follows_link"] == "1" else _LAN_KEEP_UP_NOTE:
        ops.append(Comment(text=line))
    ops.append(ShellCommand(
        command=_LAN_FOLLOWS_LINK_BLOCK if r["lan_follows_link"] == "1" else _LAN_KEEP_UP_BLOCK))
    if r["portal_detect"] == "1":
        # Auto-detect probes network.wan.device: a unit with no wan needs one to be a peer.
        for line in _WAN_PROBE_NOTE:
            ops.append(Comment(text=line))
        ops.append(ShellCommand(command=_WAN_PROBE_BLOCK))
    if r["keep_lan_bridge"] == "1":
        for line in _LAN_BRIDGE_NOTE:
            ops.append(Comment(text=line))
        ops.append(ShellCommand(command=_LAN_BRIDGE_BLOCK))
    values: dict[str, str] = {"auto_mesh_id": r["mesh_id"]}
    if r["mesh_key"]:
        values["auto_mesh_key"] = r["mesh_key"]
    values["auto_mesh_band"] = r["mesh_band"]
    if r["portal_channel"]:
        values["portal_channel"] = r["portal_channel"]
    values["mesh_gate_base_ssid"] = r["ssid"]
    values["mesh_gate_encryption"] = r["encryption"]
    if r["key"]:
        values["mesh_gate_key"] = r["key"]
    values["auto_config"] = r["auto_config"]
    values["ssid_suffix_enable"] = r["ssid_suffix"]
    values["vtun_enable"] = r["vtun_enable"]
    values["portal_detect"] = r["portal_detect"]
    if r["country"]:
        values["country"] = r["country"]
    values["portal_use_default_ipv4"] = r["keep_lan_ipv4"]
    ops.append(UciSet(config="mesh11sd", section="setup", values=values))
    ops.append(UciCommit(config="mesh11sd"))
    ops.append(ServiceAction(name="mesh11sd", action="enable"))
    ops.append(ServiceAction(name="mesh11sd", action="restart"))
    ops.append(ShellCommand(command="echo " + sh_quote(
        f"Mesh11sd configured: mesh_id={r['mesh_id']} ssid={r['ssid']}")))
    return ops


register(UseCase(
    name="mesh11sd",
    description="802.11s mesh networking with auto-config via mesh11sd",
    packages=[
        "mesh11sd",
        "wpad-mbedtls",
        "ip-full",
        "kmod-nft-bridge",
        "vxlan",
    ],
    packages_remove=[
        "wpad-basic-mbedtls",
    ],
    params={
        "mesh_id": ParamDef(type=str, required=True,
                            description="Mesh network ID (must match on all nodes)"),
        "mesh_key": ParamDef(type=str, default=_DEFAULTS["mesh_key"],
                             description="SAE key of the mesh backhaul itself; empty = derived from mesh_id"),
        "ssid": ParamDef(type=str, default=_DEFAULTS["ssid"],
                         description="Base SSID for the mesh gate AP (max 30 bytes, 22 with ssid_suffix=1)"),
        "encryption": ParamDef(type=str, default=_DEFAULTS["encryption"], choices=_CHOICES["encryption"],
                               description="Mesh gate encryption: 0=none, 1=WPA3 (sae), 2=WPA2+WPA3 mixed, "
                                           "3=WPA2 (psk2), 4=OWE"),
        "key": ParamDef(type=str, default=_DEFAULTS["key"],
                        description="WiFi key for the mesh gate AP: required, 8-63 characters, for 1/2/3; "
                                    "unused for 0/4"),
        "auto_config": ParamDef(type=str, default=_DEFAULTS["auto_config"], choices=_CHOICES["auto_config"],
                                description="0=off, 1=mesh11sd configures mesh and gates, 2=configure and commit all"),
        "mesh_band": ParamDef(type=str, default=_DEFAULTS["mesh_band"], choices=_CHOICES["mesh_band"],
                              description="Radio band carrying the mesh backhaul (2g = 2.4 GHz at 20 MHz)"),
        "portal_channel": ParamDef(type=str, default=_DEFAULTS["portal_channel"],
                                   description="2.4 GHz mesh channel: 1-13, auto or default; "
                                               "empty keeps the radio's (forced portals only)"),
        "ssid_suffix": ParamDef(type=str, default=_DEFAULTS["ssid_suffix"], choices=_CHOICES["ssid_suffix"],
                                description="1 = append '-<band>-<mac>-<radio>' to each gate SSID (mesh11sd default)"),
        "vtun_enable": ParamDef(type=str, default=_DEFAULTS["vtun_enable"], choices=_CHOICES["vtun_enable"],
                                description="1 = mesh11sd VTunnel guest network (extra 'VTunnel' SSIDs)"),
        "portal_detect": ParamDef(type=str, default=_DEFAULTS["portal_detect"], choices=_CHOICES["portal_detect"],
                                  description="0=force portal on this node, 1=auto detect upstream (a unit with no wan "
                                              "gets a wan that never comes up, so it can be a peer), 3=CPE, 4=MBP, 5=TPN"),
        "keep_lan_ipv4": ParamDef(type=str, default=_DEFAULTS["keep_lan_ipv4"], choices=_CHOICES["keep_lan_ipv4"],
                                  description="1 = the portal keeps network.lan.ipaddr as configured (conwrt's lan_ip); "
                                              "0 = mesh11sd replaces it with an address hashed from mesh_id"),
        "country": ParamDef(type=str, default=_DEFAULTS["country"],
                            description="ISO regulatory country for the mesh radios (e.g. 'NO'); "
                                        "empty leaves mesh11sd's default 'AD'"),
        "fast_roaming": ParamDef(type=str, default=_DEFAULTS["fast_roaming"], choices=_CHOICES["fast_roaming"],
                                 description="1 = stage 802.11k/v (+802.11r for PSK/SAE gates) on the gate APs"),
        "lan_follows_link": ParamDef(type=str, default=_DEFAULTS["lan_follows_link"],
                                    choices=_CHOICES["lan_follows_link"],
                                    description="1 = when the LAN carries a static gateway (a one-armed portal), set "
                                                "network.lan.force_link='0' so its default route survives the br-lan "
                                                "bounce mesh11sd does at every start (uncommitted network changes are "
                                                "dropped first); 0 = netifd's default"),
        "daemon_ula_fix": ParamDef(type=str, default=_DEFAULTS["daemon_ula_fix"],
                                   choices=_CHOICES["daemon_ula_fix"],
                                   description="1 = when /usr/sbin/mesh11sd is exactly the known mesh11sd 7.3.1 build, "
                                               "install the one-line fix for its leading-zero ULA match (without it about "
                                               "one mesh id in eight never peers and the node reboots every ~10 min); "
                                               "the result is verified by sha256 before it replaces the daemon and the "
                                               "original is kept; any other build is left alone; 0 = never touch the daemon"),
        "daemon_stall_fix": ParamDef(type=str, default=_DEFAULTS["daemon_stall_fix"],
                                     choices=_CHOICES["daemon_stall_fix"],
                                     description="1 = when /usr/sbin/mesh11sd is exactly the known mesh11sd 7.3.1 build with "
                                                 "the leading-zero ULA fix, install the fix for its stall rule (without it a "
                                                 "mesh vif replaced by `wifi` reads as a stalled radio and the node reboots); "
                                                  "the result is verified by sha256 before it replaces the daemon; any other "
                                                  "build is left alone; 0 = never touch the daemon for this"),
        "keep_lan_bridge": ParamDef(type=str, default=_DEFAULTS["keep_lan_bridge"],
                                    choices=_CHOICES["keep_lan_bridge"],
                                    description="1 = set bridge_empty='1' on the bridge network.lan uses when it has no "
                                                "configured ports (the mesh and gate wifi interfaces join it at run time): "
                                                "without it netifd deletes the bridge when the last wifi interface leaves it, "
                                                "and after `wifi` the interfaces come back on random subsets of it, or not "
                                                "at all (uncommitted network changes are dropped first); "
                                                "0 = netifd's default"),
    },
    build_configure=lambda p: render_shell(_build_mesh11sd_ops(p)),
    build_configure_ops=_build_mesh11sd_ops,
    test_status="tested",
    tested_notes="ops verified on two WS-AP3915i (OpenWrt 25.12.6, mesh11sd 7.3.1-r1): "
                  "the emitted script applied through conwrt's transport — mesh on the requested channel, "
                  "gate APs with the configured SSID/encryption and 802.11r/k/v, LAN address kept, "
                  "and mesh + gates back on their own after a reboot. "
                  "With lan_follows_link on, the one-armed portal kept its default route through "
                  "4 daemon restarts, 3 reboots, a br-lan bounce, a port flap and a 60 s cable pull "
                  "(without it: 5 of 5 restarts and every reboot lost the route). "
                  "A second unit in auto-detect mode peered with it (client served by the portal "
                  "through the mesh, three forced client moves at 1.3-2.7 s each, peer back after a "
                  "reboot); that peer ran mesh11sd 7.3.1 patched for a leading-zero ULA base in "
                  "this mesh id, the fix daemon_ula_fix now installs (see the module docstring). "
                  "On a COVR-X1860 peer (2026-12-09) the stall-rule fix stopped the reboot after "
                  "`wifi` (29 reloads, none) and bridge_empty on the lan bridge kept all three "
                  "interfaces bridged through 20 reloads (1 of 8 without). "
                  "SAE/OWE gates, 5 GHz clients, "
                  "802.11r clients and steered roaming are not yet hardware-verified.",
    post_install_notes="The daemon reads its options when it starts: this use case commits them and restarts "
                        "mesh11sd, which reverts any uncommitted change in wireless/dhcp/network. "
                        "A one-armed portal (static gateway on the LAN) needs the LAN to follow its link: "
                        "lan_follows_link does that (dropping uncommitted network changes first). A node in "
                        "auto-detect mode on a unit without a wan gets a placeholder wan that never comes up: "
                        "auto-detect probes the wan device for an upstream gateway, and with no wan to probe "
                        "mesh11sd takes any neighbour for one and makes the node a second portal. A mesh id "
                        "whose hashed ULA base has a leading zero (about one in eight) only peers on a patched "
                        "mesh11sd 7.3.1: daemon_ula_fix installs that fix on exactly that build and keeps the "
                        "original; any other build is reported and left alone. A mesh vif replaced by `wifi` "
                        "still reboots an unpatched mesh11sd 7.3.1 about 20 s later: daemon_stall_fix installs "
                        "that fix on exactly the ULA-fixed build. A bridge with no ports does not survive the "
                        "wifi teardown: keep_lan_bridge sets bridge_empty on the bridge the lan interface uses, "
                        "so the mesh and gate interfaces rejoin it after `wifi`. A portal serves "
                       "DHCP and IPv6 RAs on its LAN side: do not cable that side into a segment with its own "
                       "DHCP/RA authority. Devices shipped with ath10k-ct need the non-ct ath10k driver "
                       "swapped in before the mesh comes up.",
    requires_capabilities=["wifi"],
))
