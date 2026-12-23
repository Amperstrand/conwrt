"""USB tethering presets — router gets WAN via USB from Android and/or iPhone.

This use case requires ShellCommand ops throughout because it depends on
runtime hardware discovery: the USB network device is detected by walking
/sys/class/net at boot time, and the uci commands inside the detection
script reference shell variables ($USB_DEV, $zone) that are not known at
op-generation time. This is the canonical example of a use case that
cannot be promoted to typed ops — it is a first-boot script that probes
hardware, not a static UCI configuration."""
from __future__ import annotations

from typing import Any

from profile.ops import BlankLine, Comment, Op, ShellCommand, render_shell
from profile.uci_helpers import uci_add_to_wan_zone_sh

from . import ParamDef, UseCase, register

_ANDROID_PKGS = [
    "kmod-usb-net",
    "kmod-usb-net-rndis",
    "kmod-usb-net-cdc-ether",
    # Modern Android (Pixel 10 / Android 15+) exposes USB tethering via
    # CDC-NCM (class 0x02/0x0a), NOT RNDIS — without cdc_ncm the kernel
    # cannot bind to the phone's network interface at all (field-tested
    # 2026-10-01, conwrt-bench#46).
    "kmod-usb-net-cdc-ncm",
    "kmod-usb2",
    "usbutils",
]

_IOS_PKGS = [
    "kmod-usb-net",
    "kmod-usb-net-ipheth",
    "kmod-usb-net-cdc-ether",
    "usbmuxd",
    "libimobiledevice",
    "usbutils",
    "kmod-usb2",
]

_ADB_PKG = ["adb"]


def _detect_usb_net_device(match_android: bool, match_ios: bool, timeout: int = 45) -> str:
    drivers = []
    if match_android:
        drivers += ["rndis", "cdc_ether", "cdc_ncm", "usbnet"]
    if match_ios:
        drivers += ["ipheth"]
    driver_pattern = "\\|".join(drivers) if drivers else ""

    apple_grep = ""
    if match_ios:
        apple_grep = """\
                iface_desc=""
                [ -e "$dev/device/interface" ] && iface_desc=$(cat "$dev/device/interface" 2>/dev/null || true)
                if echo "$iface_desc" | grep -qi "apple\\|iphone"; then
                    USB_DEV="$name"
                    break 2
                fi"""

    return f"""\
USB_DEV=""
for _ in $(seq 1 {timeout}); do
    for dev in /sys/class/net/*; do
        name=$(basename "$dev")
        case "$name" in
            lo|br-lan|eth0|wlan*) continue ;;
        esac
        driver=$(readlink "$dev/device/driver" 2>/dev/null || true)
        if echo "$driver" | grep -qi "{driver_pattern}"; then
            USB_DEV="$name"
            break 2
        fi
        {apple_grep}
    done
    sleep 1
done
if [ -z "$USB_DEV" ]; then
    for cand in usb0 usb1; do
        [ -e "/sys/class/net/$cand" ] && USB_DEV="$cand" && break
    done
fi"""


def _setup_interface(iface: str) -> str:
    return f"""\
if [ -n "$USB_DEV" ]; then
    uci set network.{iface}=interface
    uci set network.{iface}.proto='dhcp'
    uci set network.{iface}.device="$USB_DEV"
    uci set network.{iface}.metric='20'
    {uci_add_to_wan_zone_sh(iface)}
    uci commit network
    uci commit firewall
    ifup {iface} 2>/dev/null || true
    echo "USB tethering enabled on $USB_DEV -> {iface}"
else
    echo "USB tethering: no USB network device found, skipping" >&2
fi"""


def _start_usbmuxd() -> str:
    return "/usr/sbin/usbmuxd -v -U -f >/dev/null 2>&1 &\n"


def _adb_ui_awk() -> str:
    """POSIX/BusyBox awk parser for Android's tethering settings UI XML.

    Reads a fresh `uiautomator dump` stream and locates the exact
    "USB tethering" title row and its switch by matching the normalized title
    text/content-desc and the real switch bounds. Never guesses a layout
    offset: prints the center of the actual switch bounds, or refuses.
    """
    return r"""# Parse a fresh uiautomator dump for the USB tethering switch.
# Prints: ALREADY usb=true | TAP <x> <y> usb=false
# Exits non-zero when the page, title row, or matching switch is missing/ambiguous.
function clear_attr(   k) {
    for (k in attr) delete attr[k]
}
function parse_attrs(tag,   tok, eq, name, val) {
    clear_attr()
    while (match(tag, /[A-Za-z0-9_:-]+="[^"]*"/)) {
        tok = substr(tag, RSTART, RLENGTH)
        tag = substr(tag, 1, RSTART - 1) substr(tag, RSTART + RLENGTH)
        eq = index(tok, "=")
        name = substr(tok, 1, eq - 1)
        val = substr(tok, eq + 2)
        val = substr(val, 1, length(val) - 1)
        attr[name] = val
    }
}
function parse_bounds(b,   nf, v, i) {
    gsub(/\[/, " ", b)
    gsub(/\]/, " ", b)
    gsub(/,/, " ", b)
    nf = split(b, v, " ")
    if (nf != 4) return 0
    for (i = 1; i <= 4; i++) {
        if (v[i] !~ /^-?[0-9]+$/) return 0
        bb[i] = v[i] + 0
    }
    if (bb[3] <= bb[1] || bb[4] <= bb[2]) return 0
    return 1
}
function is_switch(rid, cls,   r) {
    r = tolower(rid)
    if (index(r, "switch") > 0) return 1
    if (cls ~ /Switch$/) return 1
    if (cls ~ /SwitchCompat$/) return 1
    if (cls ~ /ToggleButton$/) return 1
    return 0
}
function is_usb_title(s) {
    s = tolower(s)
    gsub(/[ \t\r\n]+/, " ", s)
    sub(/^ /, "", s)
    sub(/ $/, "", s)
    return (s == "usb tethering")
}
{
    buf = buf $0 "\n"
}
END {
    if (buf !~ /<hierarchy/ || buf !~ /<\/hierarchy>/) {
        print "no hierarchy in UI dump" > "/dev/stderr"
        exit 2
    }
    nt = 0
    ns = 0
    while (match(buf, /<node[ \t\r\n][^>]*>/)) {
        tag = substr(buf, RSTART, RLENGTH)
        buf = substr(buf, RSTART + RLENGTH)
        parse_attrs(tag)
        if (!parse_bounds(attr["bounds"])) continue
        sw = is_switch(attr["resource-id"], attr["class"])
        if (sw) {
            ns++
            sx1[ns] = bb[1]
            sy1[ns] = bb[2]
            sx2[ns] = bb[3]
            sy2[ns] = bb[4]
            schecked[ns] = attr["checked"]
        } else if (is_usb_title(attr["text"]) || is_usb_title(attr["content-desc"])) {
            nt++
            tx1[nt] = bb[1]
            ty1[nt] = bb[2]
            tx2[nt] = bb[3]
            ty2[nt] = bb[4]
        }
    }
    matched = 0
    last = 0
    for (i = 1; i <= nt; i++) {
        tcy = int((ty1[i] + ty2[i]) / 2)
        th = ty2[i] - ty1[i]
        tol = th > 60 ? th : 60
        for (j = 1; j <= ns; j++) {
            scy = int((sy1[j] + sy2[j]) / 2)
            diff = scy - tcy
            if (diff < 0) diff = -diff
            if (diff <= tol && sx1[j] >= tx1[i] && !seen[j]) {
                seen[j] = 1
                matched++
                last = j
            }
        }
    }
    if (matched == 0) {
        print "usb-tethering: title or matching switch not found" > "/dev/stderr"
        exit 3
    }
    if (matched > 1) {
        print "usb-tethering: expected 1 matching switch, found " matched > "/dev/stderr"
        exit 3
    }
    checked = schecked[last]
    if (checked != "true" && checked != "false") {
        print "usb-tethering: switch has no checked state" > "/dev/stderr"
        exit 3
    }
    cx = int((sx1[last] + sx2[last]) / 2)
    cy = int((sy1[last] + sy2[last]) / 2)
    if (checked == "true") {
        print "ALREADY usb=true"
    } else {
        print "TAP " cx " " cy " usb=false"
    }
}
"""


def _adb_hotplug_script() -> str:
    # Android 14+ rejects privileged tethering APIs from plain adb shell
    # (UID 2000, "Invalid UID range", conwrt-bench#46), and Android <= 12's
    # `svc usb setFunctions rndis` is intentionally not used (it mutates the
    # USB composition and was a guessed legacy path). Instead: wait for a
    # single authorized ADB device, open Settings > Hotspot & tethering, dump
    # the UI fresh, parse the exact "USB tethering" row + switch with the
    # BusyBox-safe awk parser, verify its checked state, and tap the center of
    # the real switch bounds only when unchecked. A lock prevents concurrent
    # hotplug binds from double-toggling; failures retry with backoff and
    # never tap blindly.
    return r"""mkdir -p /etc/hotplug.d/usb /usr/lib
cat > /usr/lib/usb-tether-ui.awk << 'UI_AWK_EOF'
""" + _adb_ui_awk() + r"""UI_AWK_EOF
cat > /etc/hotplug.d/usb/99-usb-tether-adb << 'HOTPLUG_EOF'
[ "$ACTION" = "bind" ] || exit 0
[ "$PRODUCT" ] || exit 0
command -v adb >/dev/null 2>&1 || exit 0
command -v flock >/dev/null 2>&1 || exit 0
exec 9>/tmp/usb-tether-adb.lock
flock -n 9 || exit 0
(
HOME=/root
export HOME
UI_AWK=/usr/lib/usb-tether-ui.awk
[ -r "$UI_AWK" ] || exit 0
tether_active() {
    ip addr show usb0 2>/dev/null | grep -q "inet "
}
adb_ready() {
    ADB_LIST=$(adb devices 2>/dev/null) || return 1
    printf '%s\n' "$ADB_LIST" | awk 'NR > 1 && $1 != "*" && $1 != "List" && NF >= 2 { if ($2 == "device") dev++; else other++ } END { if (dev == 1 && other == 0) exit 0; exit 1 }'
}
open_tether_settings() {
    adb -d shell input keyevent KEYCODE_BACK >/dev/null 2>&1 || true
    adb -d shell input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true
    sleep 1
    if adb -d shell am start -a android.settings.TETHER_SETTINGS >/dev/null 2>&1; then
        sleep 2
        return 0
    fi
    if adb -d shell am start -n com.android.settings/.TetherSettings >/dev/null 2>&1; then
        sleep 2
        return 0
    fi
    return 1
}
dump_ui() {
    adb -d shell rm -f /sdcard/mt3000_ui.xml >/dev/null 2>&1 || true
    adb -d shell uiautomator dump /sdcard/mt3000_ui.xml >/dev/null 2>&1 || return 1
    UI_XML=$(adb -d shell cat /sdcard/mt3000_ui.xml 2>/dev/null) || return 1
    case "$UI_XML" in
        *"<hierarchy"*"</hierarchy>"*) printf '%s\n' "$UI_XML"; return 0 ;;
    esac
    return 1
}
DELAY=1
attempt=0
while [ $attempt -lt 7 ]; do
    attempt=$((attempt + 1))
    sleep $DELAY
    if tether_active; then
        exit 0
    fi
    if adb_ready; then
        open_tether_settings || true
        UI_XML=""
        tries=0
        while [ $tries -lt 3 ]; do
            tries=$((tries + 1))
            if UI_XML=$(dump_ui); then
                break
            fi
            UI_XML=""
            sleep 1
        done
        if [ -n "$UI_XML" ]; then
            RESULT=$(printf '%s\n' "$UI_XML" | awk -f "$UI_AWK" 2>/dev/null)
            PARSE_RC=$?
            if [ $PARSE_RC -eq 0 ]; then
                case "$RESULT" in
                    ALREADY\ usb=true)
                        sleep 3
                        if tether_active; then
                            logger -t usb-tether "USB tethering already enabled (attempt $attempt)"
                            exit 0
                        fi
                        ;;
                    TAP\ *)
                        set -- $RESULT
                        TAP_X=${2:-}
                        TAP_Y=${3:-}
                        case "$TAP_X" in ''|*[!0-9]*) TAP_X="" ;; esac
                        case "$TAP_Y" in ''|*[!0-9]*) TAP_Y="" ;; esac
                        if [ -n "$TAP_X" ] && [ -n "$TAP_Y" ]; then
                            adb -d shell input tap "$TAP_X" "$TAP_Y" >/dev/null 2>&1 || true
                            sleep 3
                            if tether_active; then
                                logger -t usb-tether "ADB UI toggle enabled tethering (attempt $attempt)"
                                exit 0
                            fi
                        fi
                        ;;
                esac
            else
                logger -t usb-tether "UI parse failed (rc=$PARSE_RC, attempt $attempt); phone locked or tethering page not ready"
            fi
        fi
    fi
    DELAY=$((DELAY * 2))
done
logger -t usb-tether "ADB tethering gave up after $attempt attempts"
) &
HOTPLUG_EOF
"""


_IFACE_PARAM = {
    "interface": ParamDef(type=str, default="usbwan",
                          description="OpenWrt network interface name for USB WAN"),
}


def _shell_lines_to_ops(text: str) -> list[Op]:
    lines = text.strip().splitlines()
    ops: list[Op] = []
    for ln in lines:
        s = ln.strip()
        if not s:
            ops.append(BlankLine())
        else:
            ops.append(ShellCommand(command=s))
    return ops


def _build_tether_ops(params: dict[str, Any]) -> list[Op]:
    iface = params.get("interface", "usbwan")
    ops: list[Op] = [Comment(text="--- USB tethering (auto-detect) ---")]
    script = (
        _start_usbmuxd()
        + _detect_usb_net_device(match_android=True, match_ios=True) + "\n"
        + _setup_interface(iface) + "\n"
        + _adb_hotplug_script()
    )
    ops.extend(_shell_lines_to_ops(script))
    return ops


def _build_tether_android_ops(params: dict[str, Any]) -> list[Op]:
    iface = params.get("interface", "usbwan")
    ops: list[Op] = [Comment(text="--- Android USB tethering (manual) ---")]
    script = (
        _detect_usb_net_device(match_android=True, match_ios=False) + "\n"
        + _setup_interface(iface) + "\n"
    )
    ops.extend(_shell_lines_to_ops(script))
    return ops


def _build_tether_android_adb_ops(params: dict[str, Any]) -> list[Op]:
    iface = params.get("interface", "usbwan")
    ops: list[Op] = [Comment(text="--- Android USB tethering (ADB auto-enable) ---")]
    script = (
        _detect_usb_net_device(match_android=True, match_ios=False) + "\n"
        + _setup_interface(iface) + "\n"
        + _adb_hotplug_script()
    )
    ops.extend(_shell_lines_to_ops(script))
    return ops


def _build_tether_ios_ops(params: dict[str, Any]) -> list[Op]:
    iface = params.get("interface", "usbwan")
    ops: list[Op] = [Comment(text="--- iPhone USB tethering ---")]
    script = (
        _start_usbmuxd()
        + _detect_usb_net_device(match_android=False, match_ios=True) + "\n"
        + _setup_interface(iface) + "\n"
    )
    ops.extend(_shell_lines_to_ops(script))
    return ops


register(UseCase(
    name="tether",
    description="Auto-detect Android or iPhone USB WAN. For Android, includes ADB auto-enable.",
    packages=_ANDROID_PKGS + _IOS_PKGS + _ADB_PKG,
    params=_IFACE_PARAM,
    build_configure=lambda p: render_shell(_build_tether_ops(p)),
    build_configure_ops=_build_tether_ops,
    test_status="tested",
    tested_notes="GL.iNet MT3000, Android RNDIS + CDC-NCM (Pixel 10)",
    requires_capabilities=["usb"],
))

register(UseCase(
    name="tether-android",
    description="USB WAN from Android phone. Enable tethering manually on the phone.",
    packages=_ANDROID_PKGS,
    params=_IFACE_PARAM,
    build_configure=lambda p: render_shell(_build_tether_android_ops(p)),
    build_configure_ops=_build_tether_android_ops,
    test_status="tested",
    tested_notes="GL.iNet MT3000",
    requires_capabilities=["usb"],
))

register(UseCase(
    name="tether-android-adb",
    description="USB WAN from Android phone with ADB auto-enable (exact-row UI toggle with checked-state verification; no privileged svc call). Confirm on phone, tethering activates automatically.",
    packages=_ANDROID_PKGS + _ADB_PKG,
    params=_IFACE_PARAM,
    build_configure=lambda p: render_shell(_build_tether_android_adb_ops(p)),
    build_configure_ops=_build_tether_android_adb_ops,
    test_status="tested",
    tested_notes="GL.iNet MT3000, Pixel 10 (Android 15) via UI toggle",
    requires_capabilities=["usb"],
))

register(UseCase(
    name="tether-ios",
    description="USB WAN from iPhone. Enable Personal Hotspot manually on the phone.",
    packages=_IOS_PKGS,
    params=_IFACE_PARAM,
    build_configure=lambda p: render_shell(_build_tether_ios_ops(p)),
    build_configure_ops=_build_tether_ios_ops,
    test_status="experimental",
    tested_notes="wiki-based; needs hardware validation",
    requires_capabilities=["usb"],
))
