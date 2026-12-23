"""mt3000-ssid-gate — uplink failover + conditional 5GHz SSID gate.

The GL.iNet MT3000 runs three uplinks (Ethernet WAN, Android USB tether,
and a WiFi STA uplink). This preset installs a small procd daemon that:

* probes every ready uplink from its own device (ping, then an HTTP 204
  fallback) and debounces health, so a flapping link does not flap SSIDs;
* raises the default-route metric of an unhealthy uplink by
  ``down_metric_offset`` so netifd/kernel fail over, and restores it when
  healthy (failback);
* keeps the conditional SSID (``conditional_ssid``, section
  ``gated_section``) visible only while at least one uplink is healthy,
  and hides it otherwise;
* always keeps a WPA2/WPA3-protected management SSID (``mgmt_ssid``) on
  ``mgmt_radio``, reusing existing UCI key material at runtime by default;
* installs ``mt3000-ssid-gate status`` (and the
  ``mt3000-ssid-gate-status`` wrapper) to show state, routes, and flags.

No secret is read, printed, or logged by the daemon. The optional
``mgmt_key`` parameter is written to UCI (and to the generated script) only
when the operator explicitly supplies it; previews redact it. The default
path reuses an existing ``wireless`` section's key at runtime and never
embeds it in the generated script.
"""
from __future__ import annotations

import re
from typing import Any

from profile.ops import Comment, Op, ShellCommand, render_shell
from shell_safe import sh_quote

from . import ParamDef, UseCase, apply_defaults, register

# ---
# Validation
# ---

_UPLINK_ITEM_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,31}:[1-9][0-9]{0,3}$")
_IPV4_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$"
)
_SECTION_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_SSID_RE = re.compile(r"^[A-Za-z0-9._ -]{1,32}$")
_URL_RE = re.compile(r"^https?://[A-Za-z0-9._~:/?#@!&()*+,;=%-]{1,512}$")
_ABS_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,256}$")
_KEY_RE = re.compile(r"^[A-Za-z0-9._!@#$%^&*()+=,;:/?~ -]{8,63}$")
_LOG_TAG_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def _require_match(pattern: re.Pattern[str], value: str, field: str) -> str:
    if not pattern.match(value):
        raise ValueError(
            f"[mt3000-ssid-gate] invalid {field}: {value!r}"
        )
    return value


def _parse_uplinks(value: str) -> str:
    items = value.split()
    if not items:
        raise ValueError("[mt3000-ssid-gate] uplinks must not be empty")
    seen: set[str] = set()
    for item in items:
        if not _UPLINK_ITEM_RE.match(item):
            raise ValueError(
                f"[mt3000-ssid-gate] invalid uplink {item!r}; expected name:metric"
            )
        name = item.split(":", 1)[0]
        if name in seen:
            raise ValueError(f"[mt3000-ssid-gate] duplicate uplink {name!r}")
        seen.add(name)
    return " ".join(items)


def _parse_probe_hosts(value: str) -> str:
    items = value.split()
    if not items:
        raise ValueError("[mt3000-ssid-gate] probe_hosts must not be empty")
    for item in items:
        _require_match(_IPV4_RE, item, "probe host (IPv4)")
    return " ".join(items)


def _parse_key_source(value: str) -> str:
    items = value.split()
    if not items:
        raise ValueError("[mt3000-ssid-gate] mgmt_key_source must not be empty")
    for item in items:
        _require_match(_SECTION_RE, item, "mgmt_key_source section")
    return " ".join(items)


def _resolve_params(params: dict[str, Any]) -> dict[str, Any]:
    r = apply_defaults("mt3000-ssid-gate", params)
    for name, value in r.items():
        if isinstance(value, str) and ("\n" in value or "\r" in value or "@@" in value):
            raise ValueError(
                f"[mt3000-ssid-gate] invalid {name}: control characters and "
                "'@@' placeholders are not allowed"
            )
    r["uplinks"] = _parse_uplinks(r["uplinks"])
    r["probe_hosts"] = _parse_probe_hosts(r["probe_hosts"])
    _require_match(_URL_RE, r["probe_url"], "probe_url")
    _require_match(_SSID_RE, r["conditional_ssid"], "conditional_ssid")
    _require_match(_SSID_RE, r["mgmt_ssid"], "mgmt_ssid")
    _require_match(_SSID_RE, r["uplink_ssid"], "uplink_ssid")
    _require_match(_SECTION_RE, r["gated_section"], "gated_section")
    _require_match(_SECTION_RE, r["gated_radio"], "gated_radio")
    _require_match(_SECTION_RE, r["mgmt_section"], "mgmt_section")
    _require_match(_SECTION_RE, r["mgmt_radio"], "mgmt_radio")
    _require_match(_SECTION_RE, r["mgmt_network"], "mgmt_network")
    _require_match(_SECTION_RE, r["uplink_section"], "uplink_section")
    _require_match(_LOG_TAG_RE, r["log_tag"], "log_tag")
    _require_match(_ABS_PATH_RE, r["state_dir"], "state_dir")
    r["mgmt_key_source"] = _parse_key_source(r["mgmt_key_source"])
    if r["mgmt_key_file"]:
        _require_match(_ABS_PATH_RE, r["mgmt_key_file"], "mgmt_key_file")
    if r["mgmt_key"]:
        _require_match(
            _KEY_RE,
            r["mgmt_key"],
            "mgmt_key (8-63 printable ASCII; no quotes or backslash)",
        )
    if r["mgmt_encryption"] not in ("psk2", "psk3", "sae"):
        raise ValueError(
            "[mt3000-ssid-gate] mgmt_encryption must be psk2, psk3, or sae"
        )
    if r["mgmt_section"] == r["gated_section"]:
        raise ValueError(
            "[mt3000-ssid-gate] mgmt_section and gated_section must differ: "
            "the management SSID must not be the one being hidden"
        )
    return r


# ---
# The install script. One template so the Rust planner can mirror it exactly.
# ---

_GATE_TEMPLATE = r"""mkdir -p /usr/bin /etc/init.d
@@MGMT_KEY_WRITE_BLOCK@@cat > /usr/bin/mt3000-ssid-gate << 'GATE_EOF'
#!/bin/sh
# conwrt mt3000-ssid-gate: connectivity-aware uplink failover + conditional
# SSID gate. Generated from config.toml — change the use-case parameters,
# not this file.
#
# Uplink priority (name:base metric, order is priority): @@UPLINKS@@
# Every cycle each ready uplink is probed from its own device (ping, then
# HTTP 204 fallback). Health is debounced (OK_NEED/FAIL_NEED). Unhealthy
# uplinks get base+DOWN_METRIC_OFFSET so netifd/kernel fail over; healthy
# ones are restored (failback). At least one healthy uplink keeps conditional
# SSID "@@CONDITIONAL_SSID@@" (section @@GATED_SECTION@@) visible; otherwise
# it is hidden. Management SSID "@@MGMT_SSID@@" (section @@MGMT_SECTION@@)
# stays available and WPA2/WPA3-protected. The key comes from MGMT_KEY_FILE
# or existing UCI sections and is never embedded in this file or logged.
PATH="${PATH:-/usr/sbin:/usr/bin:/sbin:/bin}"
export PATH

set -u

MODE="${1:-daemon}"
INTERVAL="${GATE_INTERVAL:-@@INTERVAL@@}"
OK_NEED="${GATE_OK_NEED:-@@OK_NEED@@}"
FAIL_NEED="${GATE_FAIL_NEED:-@@FAIL_NEED@@}"
DOWN_METRIC_OFFSET="${GATE_DOWN_METRIC_OFFSET:-@@DOWN_METRIC_OFFSET@@}"
HEARTBEAT_CYCLES="${GATE_HEARTBEAT_CYCLES:-@@HEARTBEAT_CYCLES@@}"
PROBE_HOSTS="${GATE_PROBE_HOSTS:-@@PROBE_HOSTS@@}"
PROBE_URL="${GATE_PROBE_URL:-@@PROBE_URL@@}"
PROBE_TIMEOUT="${GATE_PROBE_TIMEOUT:-@@PROBE_TIMEOUT@@}"
UPLINKS="${GATE_UPLINKS:-@@UPLINKS@@}"
GATED_SECTION="${GATE_GATED_SECTION:-@@GATED_SECTION@@}"
GATED_RADIO="${GATE_GATED_RADIO:-@@GATED_RADIO@@}"
CONDITIONAL_SSID="${GATE_CONDITIONAL_SSID:-@@CONDITIONAL_SSID@@}"
MGMT_SECTION="${GATE_MGMT_SECTION:-@@MGMT_SECTION@@}"
MGMT_SSID="${GATE_MGMT_SSID:-@@MGMT_SSID@@}"
MGMT_RADIO="${GATE_MGMT_RADIO:-@@MGMT_RADIO@@}"
MGMT_NETWORK="${GATE_MGMT_NETWORK:-@@MGMT_NETWORK@@}"
MGMT_ENCRYPTION="${GATE_MGMT_ENCRYPTION:-@@MGMT_ENCRYPTION@@}"
MGMT_KEY_SOURCE="${GATE_MGMT_KEY_SOURCE:-@@MGMT_KEY_SOURCE@@}"
MGMT_KEY_FILE="${GATE_MGMT_KEY_FILE:-@@MGMT_KEY_FILE@@}"
UPLINK_SECTION="${GATE_UPLINK_SECTION:-@@UPLINK_SECTION@@}"
UPLINK_SSID="${GATE_UPLINK_SSID:-@@UPLINK_SSID@@}"
LOG_TAG="${GATE_LOG_TAG:-@@LOG_TAG@@}"
STATE_DIR="${GATE_STATE_DIR:-@@STATE_DIR@@}"
STATE_FILE="${STATE_DIR}/state"
LOCK_FILE="${STATE_DIR}/lock"

mkdir -p "$STATE_DIR" 2>/dev/null || true

log() {
    logger -t "$LOG_TAG" "$*" 2>/dev/null || true
}

reconf_radio_if_running() {
    radio="$1"
    if ubus call "network.interface.$MGMT_NETWORK" status >/dev/null 2>&1; then
        wifi reconf "$radio" >/dev/null 2>&1 || wifi reload >/dev/null 2>&1 || true
    fi
}

# Keep the management SSID present and enabled. Reuse existing UCI key
# material at runtime; never echo the key.
ensure_mgmt() {
    case "$MGMT_ENCRYPTION" in
        psk2|psk3|sae) ;;
        *) log "error: mgmt_encryption must be psk2, psk3, or sae"; return 1 ;;
    esac
    credential=""
    credential_from_file=0
    if [ -n "$MGMT_KEY_FILE" ] && [ -r "$MGMT_KEY_FILE" ]; then
        credential="$(cat "$MGMT_KEY_FILE" 2>/dev/null || true)"
        [ -n "$credential" ] && credential_from_file=1
    fi
    if [ -z "$credential" ]; then
        for src in $MGMT_KEY_SOURCE; do
            credential="$(uci -q get "wireless.$src.key" 2>/dev/null || true)"
            [ -n "$credential" ] && break
        done
    fi
    exists=0
    uci -q get "wireless.$MGMT_SECTION" >/dev/null 2>&1 && exists=1
    # An explicit key file is authoritative (it rotates a different existing
    # key). A key reused from mgmt_key_source only fills in a missing one and
    # never replaces a working credential.
    if [ "$exists" = "1" ] && [ "$credential_from_file" != "1" ]; then
        existing="$(uci -q get "wireless.$MGMT_SECTION.key" 2>/dev/null || true)"
        [ -n "$existing" ] && credential="$existing"
    fi
    if [ -z "$credential" ]; then
        log "error: no management key; set mgmt_key, mgmt_key_file, or an existing wireless key source"
        return 1
    fi
    # Idempotent: poll_once calls this every cycle. Commit and reconf only
    # when a value actually differs, so a healthy AP is not reconfigured
    # every interval.
    if [ "$exists" = "1" ]; then
        current=1
        [ "$(uci -q get "wireless.$MGMT_SECTION.device" 2>/dev/null)" = "$MGMT_RADIO" ] || current=0
        [ "$(uci -q get "wireless.$MGMT_SECTION.network" 2>/dev/null)" = "$MGMT_NETWORK" ] || current=0
        [ "$(uci -q get "wireless.$MGMT_SECTION.mode" 2>/dev/null)" = "ap" ] || current=0
        [ "$(uci -q get "wireless.$MGMT_SECTION.ssid" 2>/dev/null)" = "$MGMT_SSID" ] || current=0
        [ "$(uci -q get "wireless.$MGMT_SECTION.encryption" 2>/dev/null)" = "$MGMT_ENCRYPTION" ] || current=0
        [ "$(uci -q get "wireless.$MGMT_SECTION.key" 2>/dev/null)" = "$credential" ] || current=0
        [ "$(uci -q get "wireless.$MGMT_SECTION.disabled" 2>/dev/null)" = "0" ] || current=0
        if [ "$current" = "1" ]; then
            return 0
        fi
    fi
    uci set "wireless.$MGMT_SECTION=wifi-iface"
    uci set "wireless.$MGMT_SECTION.device=$MGMT_RADIO"
    uci set "wireless.$MGMT_SECTION.network=$MGMT_NETWORK"
    uci set "wireless.$MGMT_SECTION.mode=ap"
    uci set "wireless.$MGMT_SECTION.ssid=$MGMT_SSID"
    uci set "wireless.$MGMT_SECTION.encryption=$MGMT_ENCRYPTION"
    uci set "wireless.$MGMT_SECTION.key=$credential"
    uci set "wireless.$MGMT_SECTION.disabled=0"
    uci commit wireless
    reconf_radio_if_running "$MGMT_RADIO"
    log "management SSID $MGMT_SSID ensured on $MGMT_RADIO ($MGMT_ENCRYPTION)"
    return 0
}

boot_safe() {
    ensure_mgmt || true
    if uci -q get "wireless.$GATED_SECTION" >/dev/null 2>&1; then
        if [ "$(uci -q get "wireless.$GATED_SECTION.disabled" 2>/dev/null || true)" != "1" ]; then
            uci set "wireless.$GATED_SECTION.disabled=1"
            uci commit wireless
            log "boot-safe: conditional SSID $CONDITIONAL_SSID hidden until internet is verified"
        fi
        actual="$(uci -q get "wireless.$GATED_SECTION.ssid" 2>/dev/null || true)"
        if [ -n "$actual" ] && [ "$actual" != "$CONDITIONAL_SSID" ]; then
            log "warning: wireless.$GATED_SECTION.ssid is '$actual', conditional_ssid is '$CONDITIONAL_SSID'"
        fi
    else
        log "warning: wireless.$GATED_SECTION section missing; cannot gate SSID $CONDITIONAL_SSID"
    fi
}

set_gated_visible() {
    visible="$1"
    if ! uci -q get "wireless.$GATED_SECTION" >/dev/null 2>&1; then
        log "warning: wireless.$GATED_SECTION section missing; cannot gate SSID $CONDITIONAL_SSID"
        return 0
    fi
    if [ "$visible" = "1" ]; then desired="0"; else desired="1"; fi
    current="$(uci -q get "wireless.$GATED_SECTION.disabled" 2>/dev/null || echo 0)"
    if [ "$current" != "$desired" ]; then
        uci set "wireless.$GATED_SECTION.disabled=$desired"
        uci commit wireless
        # Targeted radio reconf: hostapd.uc reconciles the BSS list and
        # leaves unchanged BSSs and the other radio alone.
        wifi reconf "$GATED_RADIO" >/dev/null 2>&1 || wifi reload >/dev/null 2>&1 || true
        if [ "$visible" = "1" ]; then
            log "event: conditional SSID $CONDITIONAL_SSID visible (verified uplink available)"
        else
            log "event: conditional SSID $CONDITIONAL_SSID hidden (no verified uplink)"
        fi
    fi
}

# Print gateway/dev/up for one logical interface as three lines.
iface_status() {
    name="$1"
    st="$(ubus call "network.interface.$name" status 2>/dev/null || true)"
    if [ -z "$st" ]; then
        printf '\n\n\n'
        return 0
    fi
    up="$(printf '%s' "$st" | jsonfilter -e '@.up' 2>/dev/null || true)"
    dev="$(printf '%s' "$st" | jsonfilter -e '@.l3_device' 2>/dev/null || true)"
    gw="$(printf '%s' "$st" | jsonfilter -e '@.route[0].nexthop' 2>/dev/null || true)"
    # netifd's ubus status omits the route metric. Read it for the state
    # file and the mismatch warning only — never as the demotion base.
    metric=""
    if [ -n "$gw" ]; then
        metric="$(ip -4 route show default via "$gw" dev "$dev" 2>/dev/null \
            | sed -n 's/.*metric \([0-9][0-9]*\).*/\1/p' | head -n 1)"
    fi
    [ -n "$metric" ] || metric=0
    printf '%s\n%s\n%s\n%s\n' "$up" "$dev" "$gw" "$metric"
}

probe_dev() {
    dev="$1"
    [ -n "$dev" ] || return 1
    for host in $PROBE_HOSTS; do
        if ping -4 -I "$dev" -c 1 -W 1 "$host" >/dev/null 2>&1; then
            return 0
        fi
    done
    code="$(curl -4 --interface "$dev" --noproxy '*' --max-time "$PROBE_TIMEOUT" \
        --silent --output /dev/null --write-out '%{http_code}' \
        "$PROBE_URL" 2>/dev/null || true)"
    [ "$code" = "204" ]
}

apply_uplink_metric() {
    dev="$1"
    gw="$2"
    base="$3"
    health="$4"
    [ -n "$dev" ] && [ -n "$gw" ] || return 0
    down="$((base + DOWN_METRIC_OFFSET))"
    case "$health" in
        up)
            # Always restore to the configured base and always from the
            # configured base: the demoted value is never read back.
            ip -4 route replace default via "$gw" dev "$dev" metric "$base" 2>/dev/null || true
            ip -4 route del default via "$gw" dev "$dev" metric "$down" 2>/dev/null || true
            # anything else in the demoted range is ours (or an older
            # daemon's ratcheted leftover) — drop it
            ip -4 route show default via "$gw" dev "$dev" 2>/dev/null | while read -r line; do
                case "$line" in
                    *"metric "*) m=${line##*metric }; m=${m%% *} ;;
                    *) continue ;;
                esac
                case "$m" in ''|*[!0-9]*) continue ;; esac
                [ "$m" -ge "$down" ] && ip -4 route del default via "$gw" dev "$dev" metric "$m" 2>/dev/null
            done
            ;;
        down)
            # Demote, then remove every other default route for this uplink,
            # so netifd's own route cannot win while the uplink is unhealthy
            # even when its metric differs from the configured base.
            ip -4 route replace default via "$gw" dev "$dev" metric "$down" 2>/dev/null || true
            ip -4 route show default via "$gw" dev "$dev" 2>/dev/null | while read -r line; do
                case "$line" in
                    *"metric "*) m=${line##*metric }; m=${m%% *} ;;
                    *) m=0 ;;
                esac
                case "$m" in ''|*[!0-9]*) continue ;; esac
                [ "$m" = "$down" ] && continue
                if [ "$m" = "0" ]; then
                    ip -4 route del default via "$gw" dev "$dev" 2>/dev/null || true
                else
                    ip -4 route del default via "$gw" dev "$dev" metric "$m" 2>/dev/null || true
                fi
            done
            ;;
    esac
}

init_state() {
    for spec in $UPLINKS; do
        name="${spec%%:*}"
        eval "h_${name}=unknown"
        eval "ok_${name}=0"
        eval "fail_${name}=0"
        eval "lastgood_${name}=never"
        eval "rm_${name}=unknown"
        eval "obs_${name}=0"
        eval "warned_${name}=0"
    done
    cycle=0
}

write_state() {
    visible="$1"
    healthy_list="$2"
    active="$(ip -4 route show default 2>/dev/null | head -n 1 | sed 's/[[:space:]]\+/ /g')"
    tmp="${STATE_FILE}.tmp"
    {
        printf 'checked_at=%s\n' "$(date -u +%FT%TZ)"
        printf 'cycle=%s\n' "$cycle"
        for spec in $UPLINKS; do
            name="${spec%%:*}"
            base="${spec##*:}"
            eval "h=\$h_${name}; ok=\$ok_${name}; fail=\$fail_${name}; lg=\$lastgood_${name}; rm=\$rm_${name}; obs=\$obs_${name}"
            printf 'uplink_%s=%s base_metric=%s route_metric=%s ok_streak=%s fail_streak=%s obs_streak=%s last_ok=%s\n' \
                "$name" "$h" "$base" "$rm" "$ok" "$fail" "$obs" "$lg"
        done
        printf 'healthy_uplinks=%s\n' "${healthy_list:-none}"
        printf 'active_default=%s\n' "${active:-none}"
        printf 'conditional_ssid=%s\n' "$CONDITIONAL_SSID"
        printf 'conditional_section=%s\n' "$GATED_SECTION"
        printf 'conditional_visible=%s\n' "$visible"
        printf 'mgmt_ssid=%s\n' "$MGMT_SSID"
        printf 'mgmt_section=%s\n' "$MGMT_SECTION"
        printf 'mgmt_encryption=%s\n' "$MGMT_ENCRYPTION"
        printf 'uplink_ssid_configured=%s\n' "$UPLINK_SSID"
        printf 'uplink_ssid_actual=%s\n' "$(uci -q get "wireless.$UPLINK_SECTION.ssid" 2>/dev/null || echo unknown)"
    } > "$tmp"
    mv "$tmp" "$STATE_FILE"
}

poll_once() {
    cycle=$((cycle + 1))
    healthy_list=""
    any_healthy=0
    now_utc="$(date -u +%FT%TZ)"

    for spec in $UPLINKS; do
        name="${spec%%:*}"
        base="${spec##*:}"
        eval "h=\$h_${name}; ok=\$ok_${name}; fail=\$fail_${name}; lastgood=\$lastgood_${name}; obs=\$obs_${name}; warned=\$warned_${name}"
        h0="$h"

        st="$(iface_status "$name")"
        up="$(printf '%s\n' "$st" | sed -n '1p')"
        dev="$(printf '%s\n' "$st" | sed -n '2p')"
        gw="$(printf '%s\n' "$st" | sed -n '3p')"
        route_metric="$(printf '%s\n' "$st" | sed -n '4p')"
        # `base` stays the CONFIGURED metric. Reading it back from the route
        # table ratcheted: once this daemon demotes a route, the next poll
        # took the demoted value for the new base.

        good=0
        if [ "$up" = "true" ] && [ -n "$dev" ] && [ -n "$gw" ]; then
            if probe_dev "$dev"; then
                good=1
            fi
        fi

        if [ "$good" = "1" ]; then
            ok=$((ok + 1))
            fail=0
            lastgood="$now_utc"
            if [ "$h" != "up" ] && [ "$ok" -ge "$OK_NEED" ]; then
                h="up"
                log "event: uplink $name healthy (dev=$dev gw=$gw)"
            fi
        else
            fail=$((fail + 1))
            ok=0
            if [ "$h" != "down" ] && [ "$fail" -ge "$FAIL_NEED" ]; then
                h="down"
                if [ "$up" = "true" ] && [ -n "$dev" ]; then
                    log "event: uplink $name unhealthy after $fail probes (dev=$dev gw=$gw)"
                else
                    log "event: uplink $name down (link/dhcp unavailable)"
                fi
            fi
        fi

        # Flap guard: a link that alternates good/bad every probe never
        # reaches OK_NEED or FAIL_NEED, so it would stay "unknown" forever —
        # never demoted, yet never healthy. Once it has been observed
        # OK_NEED + FAIL_NEED times without resolving, treat it as down.
        if [ "$h" != "unknown" ]; then
            obs=0
        else
            obs=$((obs + 1))
            if [ "$obs" -ge "$((OK_NEED + FAIL_NEED))" ]; then
                h="down"
                obs=0
                log "event: uplink $name unresolved after $((OK_NEED + FAIL_NEED)) probes (flapping) - treated as down"
            fi
        fi

        # A healthy uplink whose live route metric differs from the configured
        # base is a config error (demotion still works: it prunes every other
        # default route for the uplink). Say so once.
        if [ "$h0" = "up" ] && [ "$h" = "up" ] && [ -n "$route_metric" ] && [ "$route_metric" != "$base" ]; then
            [ "$warned" = "1" ] || log "warning: uplink $name live route metric $route_metric differs from its configured base $base; demotion uses $base"
            warned=1
        else
            warned=0
        fi

        eval "h_${name}=$h; ok_${name}=$ok; fail_${name}=$fail; lastgood_${name}=$lastgood; rm_${name}=${route_metric:-unknown}; obs_${name}=$obs; warned_${name}=$warned"
        apply_uplink_metric "$dev" "$gw" "$base" "$h"

        if [ "$h" = "up" ]; then
            any_healthy=1
            if [ -n "$healthy_list" ]; then healthy_list="$healthy_list,$name"; else healthy_list="$name"; fi
        fi
    done

    if [ "$any_healthy" = "1" ]; then visible="1"; else visible="0"; fi
    set_gated_visible "$visible"
    ensure_mgmt || true
    write_state "$visible" "$healthy_list"

    if [ "$HEARTBEAT_CYCLES" -gt 0 ] && [ $((cycle % HEARTBEAT_CYCLES)) -eq 0 ]; then
        active="$(ip -4 route show default 2>/dev/null | head -n 1 | sed 's/[[:space:]]\+/ /g')"
        log "heartbeat cycle=$cycle checked_at=$now_utc healthy=${healthy_list:-none} conditional_visible=$visible active_default=${active:-none}"
    fi
}

acquire_lock() {
    exec 9>"$LOCK_FILE"
    if ! flock -n 9; then
        echo "$LOG_TAG: another instance is running ($LOCK_FILE)" >&2
        exit 1
    fi
}

show_status() {
    echo "mt3000-ssid-gate status"
    if [ -f "$STATE_FILE" ]; then
        cat "$STATE_FILE"
    else
        echo "state=none yet ($STATE_FILE)"
    fi
    echo "--- service ---"
    if [ -x /etc/init.d/mt3000-ssid-gate ] && /etc/init.d/mt3000-ssid-gate enabled >/dev/null 2>&1; then
        echo "service_enabled=1"
    else
        echo "service_enabled=0"
    fi
    running="$(ubus call service list '{"name":"mt3000-ssid-gate"}' 2>/dev/null \
        | jsonfilter -e '@["mt3000-ssid-gate"].instances[*].running' 2>/dev/null | head -n 1 || true)"
    if [ "$running" = "true" ]; then echo "service_running=1"; else echo "service_running=0"; fi
    echo "--- default routes ---"
    ip -4 route show default 2>/dev/null || true
    echo "--- flags ---"
    echo "conditional_ssid=$CONDITIONAL_SSID section=$GATED_SECTION disabled=$(uci -q get "wireless.$GATED_SECTION.disabled" 2>/dev/null || echo '?')"
    echo "mgmt_ssid=$MGMT_SSID section=$MGMT_SECTION disabled=$(uci -q get "wireless.$MGMT_SECTION.disabled" 2>/dev/null || echo '?') encryption=$MGMT_ENCRYPTION"
    echo "uplink_ssid_configured=$UPLINK_SSID actual=$(uci -q get "wireless.$UPLINK_SECTION.ssid" 2>/dev/null || echo '?')"
    echo "--- recent log ---"
    if command -v logread >/dev/null 2>&1; then
        logread 2>/dev/null | grep -F "$LOG_TAG" | tail -n 10 || true
    else
        echo "logread unavailable"
    fi
}

case "$MODE" in
    boot-safe)
        boot_safe
        ;;
    once)
        acquire_lock
        init_state
        poll_once
        ;;
    status)
        show_status
        ;;
    daemon)
        acquire_lock
        init_state
        log "daemon started interval=${INTERVAL}s ok_need=${OK_NEED} fail_need=${FAIL_NEED}"
        trap 'log "daemon stopping"; exit 0' TERM INT
        while :; do
            poll_once
            sleep "$INTERVAL"
        done
        ;;
    *)
        echo "usage: $0 {boot-safe|daemon|once|status}" >&2
        exit 2
        ;;
esac
GATE_EOF
chmod 755 /usr/bin/mt3000-ssid-gate
cat > /etc/init.d/mt3000-ssid-gate << 'INIT_EOF'
#!/bin/sh /etc/rc.common
# conwrt mt3000-ssid-gate: procd service. START=18 runs before the network
# comes up, so the boot-safe state (conditional SSID hidden, management SSID
# enabled) is committed before netifd brings WiFi up.

START=18
STOP=90
USE_PROCD=1

start_service() {
@@BOOT_SAFE_BLOCK@@    procd_open_instance
    procd_set_param command /usr/bin/mt3000-ssid-gate daemon
    procd_set_param respawn 3600 5 0
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}
INIT_EOF
chmod 755 /etc/init.d/mt3000-ssid-gate
cat > /usr/bin/mt3000-ssid-gate-status << 'STATUS_EOF'
#!/bin/sh
# Show the gate's state without printing any credential.
exec /usr/bin/mt3000-ssid-gate status
STATUS_EOF
chmod 755 /usr/bin/mt3000-ssid-gate-status
/etc/init.d/mt3000-ssid-gate enable
/etc/init.d/mt3000-ssid-gate restart
"""

DEFAULT_MGMT_KEY_FILE = "/etc/conwrt/ssid-gate/mgmt.key"

_BOOT_SAFE_BLOCK = """    /usr/bin/mt3000-ssid-gate boot-safe 2>/dev/null || \\
        logger -t @@LOG_TAG@@ "error: boot-safe step failed"

"""


def _build_script(params: dict[str, Any]) -> str:
    r = _resolve_params(params)
    # An explicit key is written once by the installer to a 0600 file (under
    # umask 077) and read by the daemon from MGMT_KEY_FILE. It never becomes
    # part of the daemon script, and the named assignment below is what
    # without_secrets redacts in plan previews.
    if r["mgmt_key"]:
        key_file = r["mgmt_key_file"] or DEFAULT_MGMT_KEY_FILE
        key_dir = key_file.rsplit("/", 1)[0] or "/"
        q_file = sh_quote(key_file)
        key_write_block = (
            f"MGMT_KEY={sh_quote(r['mgmt_key'])}\n"
            f"mkdir -p {sh_quote(key_dir)}\n"
            f"(umask 077; printf '%s\\n' \"$MGMT_KEY\" > {q_file}) \\\n"
            f"    && chmod 600 {q_file} \\\n"
            f"    && [ -s {q_file} ] \\\n"
            f"    || {{ echo \"mt3000-ssid-gate: could not write the management key file\" >&2; exit 1; }}\n"
            "unset MGMT_KEY\n"
        )
    else:
        key_file = r["mgmt_key_file"]
        key_write_block = ""
    replacements = {
        "INTERVAL": str(r["interval"]),
        "OK_NEED": str(r["ok_need"]),
        "FAIL_NEED": str(r["fail_need"]),
        "DOWN_METRIC_OFFSET": str(r["down_metric_offset"]),
        "HEARTBEAT_CYCLES": str(r["heartbeat_cycles"]),
        "PROBE_HOSTS": r["probe_hosts"],
        "PROBE_URL": r["probe_url"],
        "PROBE_TIMEOUT": str(r["probe_timeout"]),
        "UPLINKS": r["uplinks"],
        "GATED_SECTION": r["gated_section"],
        "GATED_RADIO": r["gated_radio"],
        "CONDITIONAL_SSID": r["conditional_ssid"],
        "MGMT_SECTION": r["mgmt_section"],
        "MGMT_SSID": r["mgmt_ssid"],
        "MGMT_RADIO": r["mgmt_radio"],
        "MGMT_NETWORK": r["mgmt_network"],
        "MGMT_ENCRYPTION": r["mgmt_encryption"],
        "MGMT_KEY_SOURCE": r["mgmt_key_source"],
        "MGMT_KEY_FILE": key_file,
        "MGMT_KEY_WRITE_BLOCK": key_write_block,
        "UPLINK_SECTION": r["uplink_section"],
        "UPLINK_SSID": r["uplink_ssid"],
        "LOG_TAG": r["log_tag"],
        "STATE_DIR": r["state_dir"],
        "BOOT_SAFE_BLOCK": _BOOT_SAFE_BLOCK.replace("@@LOG_TAG@@", r["log_tag"])
        if r["boot_safe"]
        else "",
    }
    script = _GATE_TEMPLATE
    for key, value in replacements.items():
        script = script.replace(f"@@{key}@@", value)
    if "@@" in script:
        raise AssertionError("mt3000-ssid-gate template left an unresolved placeholder")
    return script


def _build_ops(params: dict[str, Any]) -> list[Op]:
    r = _resolve_params(params)
    return [
        Comment(
            text=(
                f"--- mt3000-ssid-gate (conditional SSID {r['conditional_ssid']} "
                f"gated by uplink health; management SSID {r['mgmt_ssid']}) ---"
            )
        ),
        ShellCommand(command=_build_script(r)),
    ]


def _build_configure(params: dict[str, Any]) -> str:
    return render_shell(_build_ops(params))


register(UseCase(
    name="mt3000-ssid-gate",
    description=(
        "MT3000 uplink failover + conditional SSID gate: probes Ethernet/USB/"
        "WiFi uplinks, fails over by route metric, hides the conditional SSID "
        "when no uplink is healthy, and keeps a WPA2 management SSID. "
        "Installs `mt3000-ssid-gate status`."
    ),
    packages=["curl"],
    packages_remove=[],
    params={
        "uplinks": ParamDef(
            type=str,
            default="wan:10 usbwan:20 wwan:30",
            description="Uplinks as name:base_metric, highest priority first",
        ),
        "interval": ParamDef(type=int, default=5, min_value=2, max_value=300,
                             description="Seconds between probe cycles"),
        "ok_need": ParamDef(type=int, default=2, min_value=1, max_value=20,
                            description="Consecutive good probes before an uplink is healthy"),
        "fail_need": ParamDef(type=int, default=2, min_value=1, max_value=20,
                              description="Consecutive bad probes before an uplink is unhealthy"),
        "down_metric_offset": ParamDef(type=int, default=1000, min_value=1, max_value=9000,
                                       description="Metric penalty added to an unhealthy uplink"),
        "heartbeat_cycles": ParamDef(type=int, default=12, min_value=0, max_value=1000,
                                     description="Log a heartbeat every N cycles (0=off)"),
        "probe_hosts": ParamDef(type=str, default="1.1.1.1 8.8.8.8",
                                description="Space-separated IPv4 hosts pinged per uplink"),
        "probe_url": ParamDef(type=str,
                              default="http://connectivitycheck.gstatic.com/generate_204",
                              description="HTTP 204 fallback probed with curl --interface"),
        "probe_timeout": ParamDef(type=int, default=4, min_value=1, max_value=30,
                                  description="curl --max-time for the HTTP fallback"),
        "conditional_ssid": ParamDef(type=str, default="5", allow_empty=False,
                                     description="SSID shown only while an uplink is healthy"),
        "gated_section": ParamDef(type=str, default="ssid5", allow_empty=False,
                                  description="wireless wifi-iface section for the conditional SSID"),
        "gated_radio": ParamDef(type=str, default="radio1", allow_empty=False,
                                description="Radio reconfigured when the conditional SSID toggles"),
        "mgmt_ssid": ParamDef(type=str, default="mt3000-mgmt", allow_empty=False,
                              description="Always-available management SSID"),
        "mgmt_section": ParamDef(type=str, default="mgmt", allow_empty=False,
                                 description="wireless wifi-iface section for the management SSID"),
        "mgmt_radio": ParamDef(type=str, default="radio1", allow_empty=False,
                               description="Radio carrying the management SSID"),
        "mgmt_network": ParamDef(type=str, default="lan", allow_empty=False,
                                 description="Network attached to the management SSID"),
        "mgmt_encryption": ParamDef(type=str, default="psk2", allow_empty=False,
                                    choices=("psk2", "psk3", "sae"),
                                    description="Management SSID encryption (never open)"),
        "mgmt_key_source": ParamDef(
            type=str, default="default_radio1 ssid5", allow_empty=False,
            description="Existing wireless sections whose key is reused at runtime",
        ),
        "mgmt_key_file": ParamDef(
            type=str, default="",
            description="Optional root-only file holding the management PSK",
        ),
        "mgmt_key": ParamDef(
            type=str, default="",
            description=(
                "Optional explicit management PSK (8-63 printable ASCII). "
                "Default: reuse mgmt_key_source at runtime; never commit this."
            ),
        ),
        "uplink_ssid": ParamDef(type=str, default="2.4", allow_empty=False,
                                description="Upstream STA SSID, reported by status (not configured)"),
        "uplink_section": ParamDef(type=str, default="wwan_sta", allow_empty=False,
                                   description="wireless STA section reported by status"),
        "boot_safe": ParamDef(type=bool, default=True,
                              description="Hide the conditional SSID before the network comes up"),
        "log_tag": ParamDef(type=str, default="mt3000-ssid-gate", allow_empty=False,
                            description="syslog tag for daemon events"),
        "state_dir": ParamDef(type=str, default="/var/run/mt3000-ssid-gate", allow_empty=False,
                              description="Runtime state directory"),
    },
    build_configure=_build_configure,
    build_configure_ops=_build_ops,
    configure_via="both",
    packages_via="auto",
    test_status="tested",
    tested_notes=(
        "GL.iNet MT3000, OpenWrt 25.12.7: live failover and conditional-SSID "
        "gate 2026-12-23 (USB blackhole -> WiFi STA failover; offline -> SSID hidden; "
        "recovery -> restored)"
    ),
    requires_capabilities=["wifi"],
))
