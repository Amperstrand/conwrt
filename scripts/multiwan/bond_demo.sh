#!/usr/bin/env sh
# bond_demo.sh — router-side setup/teardown for the WireGuard dual-tunnel
# bonding experiment documented in docs/multiwan/BONDING.md.
#
# Modes:
#   bond_demo.sh setup    — create wg0/wg1, outer-pin via mwan3, inner pin rules
#   bond_demo.sh teardown — restore the ADR-0016 production state
#
# Required env (or edit the defaults):
#   SRV_IP, SRV_PUB, WG0_KEY, WG1_KEY  (keys: one pair per tunnel)
#   P0 / P1 (outer UDP ports, default 51920/51921)
#   INNER0 / INNER1 (router inner addrs, default 10.99.100.2/30, 10.99.100.6/30)
#   SRV_INNER (server inner addr reachable through both tunnels)
#
# Species-level note: never commit real keys or bench addresses.
set -eu
SRV_IP=${SRV_IP:?SRV_IP required}
SRV_PUB=${SRV_PUB:?SRV_PUB required}
WG0_KEY=${WG0_KEY:?WG0_KEY path required}
WG1_KEY=${WG1_KEY:?WG1_KEY path required}
P0=${P0:-51920}; P1=${P1:-51921}
INNER0=${INNER0:-10.99.100.2/30}
INNER1=${INNER1:-10.99.100.6/30}
SRV_INNER=${SRV_INNER:-10.99.100.1}
MODE=${1:-setup}

inner_host0=$(echo "$SRV_INNER")

if [ "$MODE" = setup ]; then
    for i in 0 1; do ip link del wg$i 2>/dev/null || true; done
    ip link add wg0 type wireguard
    ip link add wg1 type wireguard
    wg set wg0 private-key "$WG0_KEY"
    wg set wg1 private-key "$WG1_KEY"
    wg set wg0 peer "$SRV_PUB" endpoint "$SRV_IP:$P0" \
        allowed-ips "$inner_host0/32" persistent-keepalive 15
    wg set wg1 peer "$SRV_PUB" endpoint "$SRV_IP:$P1" \
        allowed-ips "$inner_host0/32" persistent-keepalive 15
    ip addr add "$INNER0" dev wg0
    ip addr add "$INNER1" dev wg1
    ip link set wg0 up
    ip link set wg1 up
    ip route replace "$inner_host0/32" metric 100 \
        nexthop dev wg0 weight 1 nexthop dev wg1 weight 1

    i0=${INNER0%%/*}; i1=${INNER1%%/*}
    ip rule add from "$i0" lookup 250 priority 900 2>/dev/null || true
    ip rule add from "$i1" lookup 251 priority 901 2>/dev/null || true
    ip route replace "$inner_host0/32" dev wg0 table 250
    ip route replace "$inner_host0/32" dev wg1 table 251

    uci -q delete mwan3.wg_udp_a || true
    uci -q delete mwan3.wg_udp_b || true
    uci set mwan3.wg_udp_a=rule
    uci set mwan3.wg_udp_a.dest_ip="$SRV_IP"
    uci set mwan3.wg_udp_a.dest_port="$P0"
    uci set mwan3.wg_udp_a.proto='udp'
    uci set mwan3.wg_udp_a.use_policy='wan_only'
    uci set mwan3.wg_udp_b=rule
    uci set mwan3.wg_udp_b.dest_ip="$SRV_IP"
    uci set mwan3.wg_udp_b.dest_port="$P1"
    uci set mwan3.wg_udp_b.proto='udp'
    uci set mwan3.wg_udp_b.use_policy='usb_only'
    uci reorder mwan3.wg_udp_a=0
    uci reorder mwan3.wg_udp_b=1
    uci set mwan3.wan_only.last_resort='default'
    uci add_list mwan3.wan.flush_conntrack='ifdown'
    uci commit mwan3
    /etc/init.d/mwan3 restart >/dev/null 2>&1 || true
    echo "bond: tunnels up; wg0->wan(51920), wg1->usbwan(51921)"
    wg show wg0 latest-handshakes
    wg show wg1 latest-handshakes

elif [ "$MODE" = teardown ]; then
    uci -q delete mwan3.wg_udp_a || true
    uci -q delete mwan3.wg_udp_b || true
    uci -q delete mwan3.wan_only.last_resort || true
    uci -q delete mwan3.usb_only.last_resort || true
    uci -q del_list mwan3.wan.flush_conntrack='ifdown' || true
    uci commit mwan3
    /etc/init.d/mwan3 restart >/dev/null 2>&1 || true
    ip rule del from "${INNER0%%/*}" lookup 250 2>/dev/null || true
    ip rule del from "${INNER1%%/*}" lookup 251 2>/dev/null || true
    ip route flush table 250 2>/dev/null || true
    ip route flush table 251 2>/dev/null || true
    ip route del "$inner_host0/32" 2>/dev/null || true
    ip link del wg0 2>/dev/null || true
    ip link del wg1 2>/dev/null || true
    echo "bond: production state restored (ADR-0016 defaults)"
else
    echo "usage: bond_demo.sh {setup|teardown}" >&2
    exit 2
fi
