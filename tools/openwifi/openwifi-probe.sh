#!/bin/bash
# openwifi-probe: switch to the open AP, test real traffic, verdict, switch back.
# Detached + watchdog'd: even if the AI session dies mid-test, this script
# AND the systemd backstop both restore mt3000-mgmt.
# Usage: openwifi-probe.sh <SSID> [BSSID]
set -u
SSID="${1:?ssid}"
BSSID="${2:-}"
OUT=/tmp/opencode/openwifi-verdict.txt
PROF="openwifi-probe"

log(){ echo "[$(date +%H:%M:%S)] $*" >> $OUT; }
: > $OUT
log "=== probe start: SSID=$SSID BSSID=$BSSID"

# 0. backstop: systemd returns to the working AP at +150s no matter what
systemd-run --on-active=150 --unit=openwifi-backstop \
  nmcli connection up mt3000-mgmt >/dev/null 2>&1
log "backstop armed (+150s -> mt3000-mgmt)"

# 1. build the probe profile (open, no autoconnect, pinned to the BSSID if given)
nmcli connection delete "$PROF" >/dev/null 2>&1
if [ -n "$BSSID" ]; then
  nmcli connection add type wifi ifname wlp59s0 con-name "$PROF" \
    ssid "$SSID" 802-11-wireless.bssid "$BSSID" \
    connection.autoconnect no >/dev/null 2>&1
else
  nmcli connection add type wifi ifname wlp59s0 con-name "$PROF" \
    ssid "$SSID" connection.autoconnect no >/dev/null 2>&1
fi
log "probe profile created"

# 2. switch
nmcli connection up "$PROF" >> $OUT 2>&1
log "switch attempted (rc=$?)"

# 3. settle + probe: association+DHCP is NOT proof — real round-trips only
sleep 6
GW=$(ip route show default 2>/dev/null | awk '{print $3; exit}')
IP=$(ip -4 addr show wlp59s0 2>/dev/null | grep -oP 'inet \K[0-9.]+')
DNS=$(grep -m1 nameserver /run/NetworkManager/resolv.conf 2>/dev/null | awk '{print $2}')
log "state: ip=$IP gw=$GW dns=$DNS"

if [ -z "$GW" ] || [ -z "$IP" ]; then
  log "VERDICT: FAIL (no L3 — no IP or no gateway)"
  log "detail: likely captive-portal-only or dead uplink"
else
  # real traffic: DNS + HTTP + HTTPS round-trips with hard timeouts
  D1=$(timeout 8 ping -c3 -W3 "$GW" >/dev/null 2>&1 && echo ok || echo fail)
  D2=$(timeout 8 ping -c3 -W3 1.1.1.1 >/dev/null 2>&1 && echo ok || echo fail)
  H1=$(timeout 10 curl -s -o /dev/null -w '%{http_code}' http://neverssl.com 2>/dev/null || echo err)
  H2=$(timeout 10 curl -s -o /dev/null -w '%{http_code}' https://example.com 2>/dev/null || echo err)
  log "probes: gw-ping=$D1 wan-ping=$D2 http=$H1 https=$H2"
  if [ "$D2" = "ok" ] && [ "$H2" = "200" ]; then
    log "VERDICT: WORKS (real internet round-trip: WAN ping + HTTPS 200)"
  elif [ "$D1" = "ok" ] && [ "$H1" = "200" ]; then
    log "VERDICT: PARTIAL (gateway + plain HTTP but no WAN/HTTPS — portal or filtered)"
  elif [ "$H1" = "302" ] || [ "$H1" = "301" ]; then
    log "VERDICT: CAPTIVE-PORTAL (HTTP redirect)"
  else
    log "VERDICT: FAIL (L3 up but no working round-trip)"
  fi
fi

# 4. capture the BSSID actually used (for the record)
ACT=$(iw dev wlp59s0 link 2>/dev/null | grep -oP 'Connected to \K[0-9a-f:]+' | head -1)
log "actual-bssid=$ACT signal=$(iw dev wlp59s0 link 2>/dev/null | grep -oP 'signal: \K-?[0-9]+')"

# 5. ALWAYS return to the working AP
nmcli connection up mt3000-mgmt >> $OUT 2>&1
log "restored mt3000-mgmt (rc=$?)"
systemctl stop openwifi-backstop.timer openwifi-backstop.service >/dev/null 2>&1
log "=== probe done"
