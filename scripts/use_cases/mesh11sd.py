"""Mesh11sd — automated 802.11s mesh networking via the mesh11sd daemon.

Verified on a WS-AP3915i (OpenWrt 25.12.6, mesh11sd 7.3.1-r1), 2026-12-05:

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
  after a reboot (daemon enabled, options committed).

Known limit seen on that unit (OpenWrt 25.12.6): a portal whose only uplink
is its own LAN (static ``network.lan.gateway``, single-port AP) lost that
default route in 3 of 5 fresh daemon starts. mesh11sd restarts the LAN
interface and br-lan flaps right after, and netifd did not always put the
route back, so mesh clients had no internet until it was re-added by hand.
No other uplink arrangement was tried.

Not verified on hardware: a mesh of two or more nodes, SAE/OWE gates,
client association and roaming, and the ubus transport (the roaming line
is shell-only).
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
    if r["fast_roaming"] == "1":
        ops.append(ShellCommand(command=_roaming_command(r["encryption"], r["ssid"])))
        ops.append(UciCommit(config="wireless"))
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
                                  description="0=force portal on this node, 1=auto detect upstream, 3=CPE, 4=MBP, 5=TPN"),
        "keep_lan_ipv4": ParamDef(type=str, default=_DEFAULTS["keep_lan_ipv4"], choices=_CHOICES["keep_lan_ipv4"],
                                  description="1 = the portal keeps network.lan.ipaddr as configured (conwrt's lan_ip); "
                                              "0 = mesh11sd replaces it with an address hashed from mesh_id"),
        "country": ParamDef(type=str, default=_DEFAULTS["country"],
                            description="ISO regulatory country for the mesh radios (e.g. 'NO'); "
                                        "empty leaves mesh11sd's default 'AD'"),
        "fast_roaming": ParamDef(type=str, default=_DEFAULTS["fast_roaming"], choices=_CHOICES["fast_roaming"],
                                 description="1 = stage 802.11k/v (+802.11r for PSK/SAE gates) on the gate APs"),
    },
    build_configure=lambda p: render_shell(_build_mesh11sd_ops(p)),
    build_configure_ops=_build_mesh11sd_ops,
    test_status="tested",
    tested_notes="ops verified on a WS-AP3915i (OpenWrt 25.12.6, mesh11sd 7.3.1-r1, single node): "
                  "the emitted script applied through conwrt's transport — mesh on the requested channel, "
                  "gate APs with the configured SSID/encryption and 802.11r/k/v, LAN address kept, "
                  "and mesh + gates back on their own after a reboot. "
                  "A multi-node mesh and SAE/OWE gates are not yet hardware-verified.",
    post_install_notes="The daemon reads its options when it starts: this use case commits them and restarts "
                       "mesh11sd, which reverts any uncommitted change in wireless/dhcp/network. A portal serves "
                       "DHCP and IPv6 RAs on its LAN side: do not cable that side into a segment with its own "
                       "DHCP/RA authority. Devices shipped with ath10k-ct need the non-ct ath10k driver "
                       "swapped in before the mesh comes up.",
    requires_capabilities=["wifi"],
))
