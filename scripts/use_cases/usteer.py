"""usteer — 802.11k/v client steering between the gate APs of one ESS.

usteer is OpenWrt's AP roaming-assist daemon (openwrt/usteer, in the 25.12
feed as `usteer`). Every AP that runs it exchanges its node and station table
with the other APs (UDP broadcast / multicast), installs the same-SSID
neighbours in each BSS's 802.11k neighbour report and sends 802.11v BSS
transition requests to clients that would be better off elsewhere. It never
writes uci and never changes a channel.

What it does NOT do: steer mesh peers. 802.11s path selection is the kernel's
job and mesh11sd owns the mesh interfaces; usteer only decides which gate AP
serves a client. Candidates are matched by SSID, so roaming between nodes
needs ONE shared gate SSID on all of them (mesh11sd's `ssid_suffix_enable`
defaults to 1, which makes every node a different ESS).

This preset installs the package, writes `/etc/config/usteer`, enables the
service and gates on the daemon answering on ubus with the configured
interface. The init script of the 25.12 package (pin 1d6524c6) reads the LAST
`usteer` section for `network` and folds every `usteer` section into one JSON
object for `ubus call usteer set_config` - so the preset replaces all
existing sections with one named section.

Three HARD GATES run before anything is written (the #454 class):
  1. the package is installed (`usteerd` present),
  2. at least one hostapd BSS advertises 802.11k AND 802.11v ubus methods
     (`rrm_nr_get_own`, `bss_transition_request`) - a basic wpad has neither,
     and without them usteer can observe but never steer,
  3. every network name exists in netifd.
"""
from __future__ import annotations

from typing import Any

from profile.ops import BlankLine, Comment, Op, ServiceAction, ShellCommand, UciCommit, UciSet
from shell_safe import int_range, interface_name, validate_ssid

from . import ParamDef, UseCase, register

# Integer options the 25.12 init script forwards as JSON ints (names as listed there).
_INT_OPTIONS = (
    "remote_update_interval", "remote_node_timeout", "min_connect_snr", "min_snr", "min_snr_kick_delay",
    "signal_diff_threshold", "roam_trigger_snr", "roam_trigger_interval", "roam_scan_snr", "roam_scan_tries",
    "roam_scan_timeout", "roam_scan_interval", "roam_kick_delay", "roam_process_timeout",
    "load_kick_threshold", "load_kick_delay", "load_kick_min_clients", "load_kick_reason_code",
    "band_steering_threshold", "band_steering_min_snr", "band_steering_interval",
)
_SNR_OPTIONS = {"min_connect_snr", "min_snr", "roam_trigger_snr", "roam_scan_snr", "band_steering_min_snr"}
_RANGE: dict[str, tuple[int, int | None]] = {
    "debug_level": (0, 10),
    "remote_update_interval": (100, 600000),
    "remote_node_timeout": (1, 3600),
    "min_snr_kick_delay": (1, None),
    "signal_diff_threshold": (0, 100),
    "roam_trigger_interval": (100, None),
    "roam_scan_tries": (1, 100),
    "roam_scan_timeout": (1, None),
    "roam_scan_interval": (100, None),
    "roam_kick_delay": (1, None),
    "roam_process_timeout": (100, None),
    "load_kick_threshold": (0, 100),
    "load_kick_delay": (100, None),
    "load_kick_min_clients": (1, None),
    "load_kick_reason_code": (1, 255),
    "band_steering_threshold": (0, 100),
    "band_steering_interval": (1, None),
}


def _resolve_params(params: dict[str, Any]) -> dict[str, Any]:
    networks = [interface_name(x, "usteer network") for x in str(params.get("network", "lan")).replace(",", " ").split()]
    if not networks:
        raise ValueError("network must name at least one uci network (usteer serves its bridge device)")
    # SSIDs are comma separated: an SSID may legitimately contain spaces
    ssids = [validate_ssid(x.strip(), "usteer ssid") for x in str(params.get("ssids", "") or "").split(",") if x.strip()]
    r: dict[str, Any] = {
        "networks": networks,
        "ssids": ssids,
        "syslog": bool(params.get("syslog", True)),
        "ipv6": bool(params.get("ipv6", False)),
        "local_mode": bool(params.get("local_mode", False)),
        "debug_level": int_range(params.get("debug_level", 2), "debug_level", *_RANGE["debug_level"]),
        "load_kick_enabled": bool(params.get("load_kick_enabled", False)),
        "assoc_steering": bool(params.get("assoc_steering", False)),
        "ints": {},
    }
    for opt in _INT_OPTIONS:
        if params.get(opt) is None:
            continue
        if opt in _SNR_OPTIONS:
            lo, hi = -128, 0
        else:
            lo, hi = _RANGE[opt]
        r["ints"][opt] = int_range(params[opt], opt, lo, hi)
    return r


def _build_usteer_ops(params: dict[str, Any]) -> list[Op]:
    r = _resolve_params(params)
    networks = " ".join(r["networks"])

    gate_pkg = (
        'command -v usteerd >/dev/null 2>&1 || '
        '{ echo \'usteer: package not installed - aborting before any config changes\' >&2; exit 1; }'
    )
    # ubus takes -v as a GLOBAL option: `ubus list -v X` treats "-v" as the object pattern and prints nothing,
    # which is how the first hardware run failed this gate on an AP that does have 802.11k/v (bench, 2026-12-08).
    # The check is per object: one BSS must list BOTH methods.
    gate_wpad = (
        '_ok=0; for _o in $(ubus list \'hostapd.*\' 2>/dev/null); do '
        '_v=$(ubus -v list "$_o" 2>/dev/null); '
        'case "$_v" in *rrm_nr_get_own*:*bss_transition_request*) _ok=1;; esac; done; '
        'if [ "$_ok" -ne 1 ]; then '
        'echo \'usteer: no AP with 802.11k/v support found (no hostapd.* object on ubus lists both rrm_nr_get_own and '
        'bss_transition_request) - a full wpad and a running AP with 802.11k/v are required; '
        'aborting before any config changes\' >&2; exit 1; fi'
    )
    gate_net = (
        '_bad=""; '
        f'for _n in {networks}; do ifstatus "$_n" >/dev/null 2>&1 || _bad="$_bad $_n"; done; '
        'if [ -n "$_bad" ]; then echo "usteer: unknown network$_bad - aborting before any config changes" >&2; exit 1; fi'
    )

    values: dict[str, Any] = {
        "network": networks,
        "syslog": "1" if r["syslog"] else "0",
        "ipv6": "1" if r["ipv6"] else "0",
        "local_mode": "1" if r["local_mode"] else "0",
        "debug_level": str(r["debug_level"]),
        "load_kick_enabled": "1" if r["load_kick_enabled"] else "0",
        "assoc_steering": "1" if r["assoc_steering"] else "0",
    }
    values.update({k: str(v) for k, v in r["ints"].items()})
    if r["ssids"]:
        values["ssid_list"] = r["ssids"]

    # the daemon starts under procd and gets its config pushed right after; wait for it, then prove it took it
    readback = (
        '_i=0; while [ $_i -lt 15 ]; do ubus call usteer local_info >/dev/null 2>&1 && break; sleep 1; _i=$((_i+1)); done; '
        'ubus call usteer local_info >/dev/null 2>&1 || '
        '{ echo \'usteer: daemon not answering on ubus after 15s - config committed, service enabled; see logread | grep usteer\' >&2; exit 1; }; '
        f'_d=$(ifstatus {r["networks"][0]} 2>/dev/null | sed -n \'s/.*"l3_device": *"\\([^"]*\\)".*/\\1/p\'); '
        '[ -n "$_d" ] && ubus call usteer get_config 2>/dev/null | grep -q "$_d" || '
        '{ echo "usteer: running config does not list $_d - see ubus call usteer get_config" >&2; exit 1; }'
    )

    return [
        Comment(text=f"--- usteer: 802.11k/v steering on {' '.join(r['networks'])} ---"),
        ShellCommand(command=gate_pkg),
        ShellCommand(command=gate_wpad),
        ShellCommand(command=gate_net),
        BlankLine(),
        # one section only: the init script merges every usteer section and reads the last one for `network`
        ShellCommand(command="for _s in $(uci -q show usteer 2>/dev/null | grep '=usteer' | cut -d. -f2 | cut -d= -f1); "
                             "do uci -q delete \"usteer.$_s\"; done; true"),
        ShellCommand(command="uci set usteer.main=usteer"),
        UciSet(config="usteer", section="main", values=values),
        UciCommit(config="usteer"),
        BlankLine(),
        ServiceAction(name="usteer", action="enable"),
        ServiceAction(name="usteer", action="restart"),
        ShellCommand(command=readback),
        ShellCommand(command=(
            f'echo "usteer configured: networks=\'{networks}\' ssids={len(r["ssids"]) or "all"} '
            f'ipv6={"1" if r["ipv6"] else "0"} local_mode={"1" if r["local_mode"] else "0"} '
            f'load_kick={"1" if r["load_kick_enabled"] else "0"}"'
        )),
    ]


def _params() -> dict[str, ParamDef]:
    p: dict[str, ParamDef] = {
        "network": ParamDef(type=str, default="lan",
                            description="uci network(s) whose bridge device usteer serves (space/comma separated)"),
        "ssids": ParamDef(type=str, default="",
                          description="Only steer these SSIDs (comma separated; an SSID may contain spaces); empty = every BSS"),
        "ipv6": ParamDef(type=bool, default=False,
                         description="Exchange node info with peers over IPv6 multicast too"),
        "local_mode": ParamDef(type=bool, default=False,
                               description="No exchange with other APs (single-node band steering only)"),
        "syslog": ParamDef(type=bool, default=True,
                           description="Log to syslog (logread | grep usteer)"),
        "debug_level": ParamDef(type=int, default=2, min_value=0, max_value=10,
                                description="Debug level 0-10 (higher = more verbose)"),
        "load_kick_enabled": ParamDef(type=bool, default=False,
                                      description="Kick clients from an overloaded AP (needs load_kick_* and several clients)"),
        "assoc_steering": ParamDef(type=bool, default=False,
                                   description="Answer probe/assoc requests with a steer to a better AP"),
        "remote_update_interval": ParamDef(type=int, default=None, min_value=100, max_value=600000,
                                           description="ms between node-info broadcasts to peers"),
        "remote_node_timeout": ParamDef(type=int, default=None, min_value=1, max_value=3600,
                                        description="s before a silent peer AP is dropped"),
        "min_connect_snr": ParamDef(type=int, default=None, min_value=-128, max_value=0,
                                    description="dBm: stations below this are refused at association"),
        "min_snr": ParamDef(type=int, default=None, min_value=-128, max_value=0,
                            description="dBm: stations below this for min_snr_kick_delay are kicked"),
        "min_snr_kick_delay": ParamDef(type=int, default=None, min_value=1,
                                       description="ms a station stays below min_snr before it is kicked"),
        "signal_diff_threshold": ParamDef(type=int, default=None, min_value=0, max_value=100,
                                          description="dB a candidate must be better before a client is moved"),
        "roam_trigger_snr": ParamDef(type=int, default=None, min_value=-128, max_value=0,
                                     description="dBm: below this a station becomes a roam candidate"),
        "roam_trigger_interval": ParamDef(type=int, default=None, min_value=100,
                                          description="ms a station stays below roam_trigger_snr before scanning"),
        "roam_scan_snr": ParamDef(type=int, default=None, min_value=-128, max_value=0,
                                  description="dBm a roam scan candidate must reach to count"),
        "roam_scan_tries": ParamDef(type=int, default=None, min_value=1, max_value=100,
                                    description="scan attempts before giving up on a roaming station"),
        "roam_scan_timeout": ParamDef(type=int, default=None, min_value=1,
                                      description="s to wait for a scan result"),
        "roam_scan_interval": ParamDef(type=int, default=None, min_value=100,
                                       description="ms between roam scans of the same station"),
        "roam_kick_delay": ParamDef(type=int, default=None, min_value=1,
                                    description="ms after a transition request before the station is kicked"),
        "roam_process_timeout": ParamDef(type=int, default=None, min_value=100,
                                         description="ms before an unfinished roam is abandoned"),
        "load_kick_threshold": ParamDef(type=int, default=None, min_value=0, max_value=100,
                                        description="% airtime load above which an AP counts as overloaded"),
        "load_kick_delay": ParamDef(type=int, default=None, min_value=100,
                                    description="ms an AP stays overloaded before clients are kicked"),
        "load_kick_min_clients": ParamDef(type=int, default=None, min_value=1,
                                          description="fewer clients than this: never load-kick"),
        "load_kick_reason_code": ParamDef(type=int, default=None, min_value=1, max_value=255,
                                          description="802.11 reason code sent with a load kick (default 5)"),
        "band_steering_threshold": ParamDef(type=int, default=None, min_value=0, max_value=100,
                                            description="dB the 5 GHz BSS may be worse by and still be preferred"),
        "band_steering_min_snr": ParamDef(type=int, default=None, min_value=-128, max_value=0,
                                          description="dBm below which no band steering is attempted"),
        "band_steering_interval": ParamDef(type=int, default=None, min_value=1,
                                           description="ms between band-steering attempts per station"),
    }
    return p


register(UseCase(
    name="usteer",
    description="802.11k/v client steering between gate APs (roaming assist; never touches mesh peers)",
    packages=["usteer"],
    packages_remove=[],
    params=_params(),
    build_configure_ops=_build_usteer_ops,
    configure_via="ssh",
    test_status="experimental",
    tested_notes="ops applied on two nodes (2026-12-08, OpenWrt 25.12.6: a D-Link COVR-X1860 mesh peer (MT7915) and a "
                  "WS-AP3915i portal), the rendered script piped to sh over ssh: rc=0 in about a second on each, one "
                  "usteer section committed, the daemon enabled and restarted, its own get_config echoed every written "
                  "value (the -128 dBm floors included), local_info listed both gate BSS, 802.11k/v stayed enabled on "
                  "both BSS and mesh peers and APs were unchanged through a 1-9 min soak. Rollback (stop, disable, "
                  "apk del) proven on both: binary, init script, rc.d links and the ubus object gone. "
                  "NOT exercised: steering itself - no station was associated with any gate BSS (single node, "
                  "remote_hosts empty), so no transition request, beacon report or kick was observed; the exchange "
                  "between APs, ssid_list and every roam/load option are unverified. "
                  "The first attempt failed on a gate bug that is now fixed and pinned by a stub-ubus test: "
                  "`ubus list -v` is not the verbose form (ubus takes -v before the command).",
    post_install_notes=(
        "Verify with: ubus call usteer local_info; ubus call usteer remote_hosts (needs a shared SSID on all APs); "
        "ubus call usteer get_clients; logread | grep usteer. Remove with: apk del usteer, then rm /etc/config/usteer "
        "(apk keeps it); hostapd keeps the neighbour-report entries usteer pushed until the next wifi reload. "
        "The package's post-install enables and starts usteerd with its shipped passive defaults before this "
        "preset writes anything."
    ),
    requires_capabilities=["wifi"],
))
