# golden: conwrt 1.x output of scripts/use_cases/<plugin>.py build_configure — regenerate with the command in tests/use_case_goldens.rs
# --- USB tethering (auto-detect) ---
/usr/sbin/usbmuxd -v -U -f >/dev/null 2>&1 &
USB_DEV=""
for _ in $(seq 1 45); do
for dev in /sys/class/net/*; do
name=$(basename "$dev")
case "$name" in
lo|br-lan|eth0|wlan*) continue ;;
esac
driver=$(readlink "$dev/device/driver" 2>/dev/null || true)
if echo "$driver" | grep -qi "rndis\|cdc_ether\|cdc_ncm\|usbnet\|ipheth"; then
USB_DEV="$name"
break 2
fi
iface_desc=""
[ -e "$dev/device/interface" ] && iface_desc=$(cat "$dev/device/interface" 2>/dev/null || true)
if echo "$iface_desc" | grep -qi "apple\|iphone"; then
USB_DEV="$name"
break 2
fi
done
sleep 1
done
if [ -z "$USB_DEV" ]; then
for cand in usb0 usb1; do
[ -e "/sys/class/net/$cand" ] && USB_DEV="$cand" && break
done
fi
if [ -n "$USB_DEV" ]; then
uci set network.usbwan=interface
uci set network.usbwan.proto='dhcp'
uci set network.usbwan.device="$USB_DEV"
uci set network.usbwan.metric='20'
for _z in $(uci show firewall 2>/dev/null | grep '=zone' | cut -d. -f2 | cut -d= -f1 || true); do if [ "$(uci -q get firewall."$_z".name)" = 'wan' ]; then uci -q del_list firewall."$_z".network='usbwan' 2>/dev/null; uci add_list firewall."$_z".network='usbwan'; else uci -q del_list firewall."$_z".network='usbwan' 2>/dev/null; fi; done; true
uci commit network
uci commit firewall
ifup usbwan 2>/dev/null || true
echo "USB tethering enabled on $USB_DEV -> usbwan"
else
echo "USB tethering: no USB network device found, skipping" >&2
fi
mkdir -p /etc/hotplug.d/usb /usr/lib
cat > /usr/lib/usb-tether-ui.awk << 'UI_AWK_EOF'
# Parse a fresh uiautomator dump for the USB tethering switch.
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
UI_AWK_EOF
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