# --- NordVPN NordLynx WireGuard VPN (access token, server 'de500.nordvpn.com' (endpoint de500.nordvpn.com:51820)) ---
cat > /tmp/vpn_setup.sh << 'VPN_SETUP_EOF'
# jq, which the server-selection filters of some providers need: install via apk (OpenWrt >=25.x) or opkg (<=24.x)
if ! command -v jq >/dev/null 2>&1; then
    apk add jq >/dev/null 2>&1 || { opkg update >/dev/null 2>&1 && opkg install jq >/dev/null 2>&1; }
fi
json_get() {
    # $1 = key name; reads JSON from stdin; prints the value, nothing for null/false/missing.
    # ucode ships in every 25.x image and json() is a real parser.
    ucode -e 'let d = json(require("fs").readfile("/dev/stdin")); let v = d[ARGV[0]]; if (v == null || v === false) exit(0); let t = type(v); if (t == "object" || t == "array") printf("%J\n", v); else if (v === true) print("true\n"); else print(v, "\n");' "$1"
}

WG_PRIV="STUBPRIVKEYbase64filledfortestonly0000="
SERVER_KEY="STUBPUBKEYbase64filledfortestonly0000="
SERVER_IP="de500.nordvpn.com"

# Clean up old WireGuard interface + peers
uci -q delete network.wg0
while uci -q get network.@wireguard_wg0[0] >/dev/null 2>&1; do
    uci delete network.@wireguard_wg0[0]
done


uci -q delete openvpn.nordvpn
# #310: commit the deletion — without it the delete lives only in UCI's
# pending state and the enabled OpenVPN section returns at reboot to run
# alongside WireGuard (route/DNS interference).
uci commit openvpn
/etc/init.d/openvpn stop >/dev/null 2>&1 || true

# WireGuard tunnel (NordLynx)
uci set network.wg0=interface
uci set network.wg0.proto='wireguard'
uci set network.wg0.private_key="$WG_PRIV"
uci add_list network.wg0.addresses='10.5.0.2/32'
uci set network.wg0.mtu='1420'
uci set network.wg0.auto='1'

uci add network wireguard_wg0
uci set network.@wireguard_wg0[0].public_key="$SERVER_KEY"
uci set network.@wireguard_wg0[0].endpoint_host="$SERVER_IP"
uci set network.@wireguard_wg0[0].endpoint_port='51820'
uci add_list network.@wireguard_wg0[0].allowed_ips='0.0.0.0/0'
uci set network.@wireguard_wg0[0].route_allowed_ips='1'
uci set network.@wireguard_wg0[0].persistent_keepalive='25'


uci -q delete network.nordvpn_server_route
uci set network.nordvpn_server_route=route
uci set network.nordvpn_server_route.interface='wwan'
uci set network.nordvpn_server_route.target='de500.nordvpn.com'
uci set network.nordvpn_server_route.netmask='255.255.255.255'
uci set network.nordvpn_server_route.gateway='192.168.8.1'
VPN_SETUP_EOF
sh /tmp/vpn_setup.sh

# --- VPN firewall zone + forwarding ---
while uci show firewall 2>/dev/null | grep -q "name='vpn'"; do _s=$(uci show firewall 2>/dev/null | grep "name='vpn'" | head -1 | cut -d. -f2 | cut -d= -f1); uci delete "firewall.$_s" 2>/dev/null; done; true
while uci show firewall 2>/dev/null | grep -q "dest='vpn'"; do _s=$(uci show firewall 2>/dev/null | grep "dest='vpn'" | head -1 | cut -d. -f2 | cut -d= -f1); uci delete "firewall.$_s" 2>/dev/null; done; true
while uci show firewall 2>/dev/null | grep -q "name='KillSwitch-Reject-NonVPN'"; do _s=$(uci show firewall 2>/dev/null | grep "name='KillSwitch-Reject-NonVPN'" | head -1 | cut -d. -f2 | cut -d= -f1); uci delete "firewall.$_s" 2>/dev/null; done; true
while uci show firewall 2>/dev/null | grep -q "name='Allow-VPN-Management'"; do _s=$(uci show firewall 2>/dev/null | grep "name='Allow-VPN-Management'" | head -1 | cut -d. -f2 | cut -d= -f1); uci delete "firewall.$_s" 2>/dev/null; done; true
uci set firewall.vpn_zone=zone
uci set firewall.vpn_zone.name='vpn'
uci set firewall.vpn_zone.input='REJECT'
uci set firewall.vpn_zone.output='ACCEPT'
uci set firewall.vpn_zone.forward='REJECT'
uci set firewall.vpn_zone.masq='1'
uci set firewall.vpn_zone.mtu_fix='1'
uci set firewall.vpn_zone.network='wg0'
uci set firewall.vpn_fwd=forwarding
uci set firewall.vpn_fwd.src='lan'
uci set firewall.vpn_fwd.dest='vpn'

# --- Management (SSH/LuCI) from the VPN zone ---
uci set firewall.vpn_mgmt=rule
uci set firewall.vpn_mgmt.name='Allow-VPN-Management'
uci set firewall.vpn_mgmt.src='vpn'
uci set firewall.vpn_mgmt.proto='tcp'
uci set firewall.vpn_mgmt.dest_port='22 80 443'
uci set firewall.vpn_mgmt.target='ACCEPT'

uci set firewall.vpn_killswitch=rule
uci set firewall.vpn_killswitch.name='KillSwitch-Reject-NonVPN'
uci set firewall.vpn_killswitch.src='lan'
uci set firewall.vpn_killswitch.dest='wan'
uci set firewall.vpn_killswitch.proto='all'
uci set firewall.vpn_killswitch.target='REJECT'

# --- VPN DNS through tunnel ---
uci del_list dhcp.@dnsmasq[0].server='103.86.96.100' 2>/dev/null; true
uci add_list dhcp.@dnsmasq[0].server='103.86.96.100'
uci del_list dhcp.@dnsmasq[0].server='103.86.99.100' 2>/dev/null; true
uci add_list dhcp.@dnsmasq[0].server='103.86.99.100'
uci set dhcp.@dnsmasq[0].noresolv='1'
# --- VPN-AP teardown (ap_ssid cleared) ---
uci -q delete wireless.wifinet_vpn_ap
uci -q delete network.vpnlan_dev
uci -q delete network.vpnlan
uci -q delete dhcp.vpnlan
uci -q delete firewall.vpn_ap_dns
uci -q delete firewall.vpn_ap_mgmt
uci -q delete firewall.vpnap_zone
uci -q del_list firewall.vpn_zone.network='vpnlan'
uci commit wireless
uci commit network
uci commit dhcp
uci commit firewall
wifi reload >/dev/null 2>&1 || true

uci commit network
uci commit firewall
uci commit dhcp
/etc/init.d/network restart
/etc/init.d/dnsmasq restart
i=0; while [ $i -lt 30 ]; do if wg show wg0 2>/dev/null | grep -q 'latest handshake'; then echo 'VPN: tunnel verified'; exit 0; fi; sleep 1; i=$((i+1)); done; echo 'VPN: tunnel failed — removing kill switch to restore WAN'; uci delete firewall.vpn_killswitch; uci commit firewall; fw4 restart