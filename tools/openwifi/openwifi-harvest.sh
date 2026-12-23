#!/bin/bash
# openwifi-harvest — connect to any open wifi, whitelist if it passes a real
# traffic round-trip, blacklist if it doesn't. Host-side (NetworkManager).
#
# Design (paid for by the 2026-12-23 live probe):
#   - NEVER switches the working uplink without a backstop: every probe arms
#     a systemd timer that force-restores the PRIMARY profile at +150s.
#   - Association + DHCP is NOT proof: verdict = WAN ping + HTTPS 200.
#   - Whitelist = autoconnect profile at FALLBACK priority (10); the primary
#     (mt3000-mgmt, priority 100) keeps winning while it's up. If the primary
#     drops, NetworkManager fails over to a whitelisted open AP automatically.
#   - Blacklist = autoconnect no + name marker, kept for the record.
#   - Captive portals are their own verdict (not blacklisted — they may be
#     usable via the portal; left for manual decision).
#
# Usage: openwifi-harvest.sh [--dry-run] [--rescan]
set -u
WIFI_IF="${WIFI_IF:-wlp59s0}"
PRIMARY="${PRIMARY:-mt3000-mgmt}"
PRIMARY_PRIO=100
FALLBACK_PRIO=10
WPA=/tmp/opencode/openwifi-harvest

DRY=0; RESCAN=0
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    --rescan) RESCAN=1 ;;
  esac
done

[ "$RESCAN" = "1" ] && nmcli device wifi rescan >/dev/null 2>&1 && sleep 4

# ---- discover open APs (in -t format: SECURITY field is EMPTY for open) ----
declare -a OPEN=()
KNOWN=$("$(dirname "$0")/wifi-known-ssids.sh")
while IFS= read -r line; do
  # -t format: BSSID\:escaped:SSID:SIGNAL:SECURITY — open = trailing empty field
  bssid=$(echo "$line" | sed 's/\\//g' | grep -oP '^([0-9A-F]{2}:){5}[0-9A-F]{2}')
  [ -z "$bssid" ] && continue
  rest="${line//\\/}"
  rest="${rest#"$bssid":}"
  ssid="${rest%%:*}"
  rest="${rest#*:}"
  signal="${rest%%:*}"
  # open check: the last field (security) is empty
  secs="${rest#*:}"
  [ "$secs" != "" ] && continue
  [ -z "$ssid" ] && continue
  # already profiled?
  echo "$KNOWN" | grep -qxF "$ssid" && continue
  OPEN+=("$bssid|$ssid|$signal|open")
done < <(nmcli -t -f BSSID,SSID,SIGNAL,SECURITY device wifi list 2>/dev/null)

echo "open APs found (unprofiled): ${#OPEN[@]}"
[ $DRY -eq 1 ] && { printf '%s\n' "${OPEN[@]}"; exit 0; }

mkdir -p "$WPA"
for entry in "${OPEN[@]}"; do
  IFS='|' read -r bssid ssid signal chan <<< "$entry"
  echo "=== probing $ssid ($bssid, ${signal}%, ch$chan)"
  VERDICT=$("$(dirname "$0")/openwifi-probe.sh" "$ssid" "$bssid" 2>/dev/null | grep -oP 'VERDICT: \K.*' | head -1)
  echo "    verdict: ${VERDICT:-ERROR-no-verdict}"
  case "$VERDICT" in
    WORKS)
      nmcli connection modify "openwifi-probe" \
        connection.id "openwifi-$ssid-wh" \
        connection.autoconnect yes \
        connection.autoconnect-priority $FALLBACK_PRIO 2>/dev/null
      echo "$bssid|$ssid|$(date -Iseconds)|WORKS" >> "$WPA/whitelist.tsv"
      echo "    -> WHITELISTED (fallback priority $FALLBACK_PRIO; primary $PRIMARY stays at $PRIMARY_PRIO)"
      ;;
    CAPTIVE-PORTAL|PARTIAL)
      nmcli connection modify "openwifi-probe" \
        connection.id "openwifi-$ssid-pending" \
        connection.autoconnect no 2>/dev/null
      echo "$bssid|$ssid|$(date -Iseconds)|$VERDICT" >> "$WPA/pending.tsv"
      echo "    -> PENDING (manual decision: portal/partial)"
      ;;
    *)
      nmcli connection modify "openwifi-probe" \
        connection.id "openwifi-$ssid-bl" \
        connection.autoconnect no 2>/dev/null
      echo "$bssid|$ssid|$(date -Iseconds)|${VERDICT:-PROBE-ERROR}" >> "$WPA/blacklist.tsv"
      echo "    -> BLACKLISTED (autoconnect off, record kept)"
      ;;
  esac
done
echo "=== harvest complete: $(wc -l < "$WPA/whitelist.tsv" 2>/dev/null || echo 0) whitelisted, $(wc -l < "$WPA/blacklist.tsv" 2>/dev/null || echo 0) blacklisted, $(wc -l < "$WPA/pending.tsv" 2>/dev/null || echo 0) pending"
echo "records: $WPA/{whitelist,blacklist,pending}.tsv"
