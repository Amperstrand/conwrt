# --- Mesh11sd 802.11s mesh ---
for s in $(uci -q show wireless 2>/dev/null | sed -n 's/^wireless\.\([^.]*\)=wifi-iface$/\1/p'); do [ "$(uci -q get wireless.$s.mode)" = ap ] || continue; uci set wireless.$s.ieee80211k='1'; uci set wireless.$s.rrm_neighbor_report='1'; uci set wireless.$s.rrm_beacon_report='1'; uci set wireless.$s.ieee80211v='1'; uci set wireless.$s.bss_transition='1'; uci set wireless.$s.ieee80211r='1'; uci set wireless.$s.mobility_domain='2401'; uci set wireless.$s.ft_over_ds='1'; uci set wireless.$s.ft_psk_generate_local='1'; done
uci commit wireless
# A one-armed portal (static gateway on the LAN) must let the LAN follow its link.
# By default netifd keeps a static LAN up through link loss, and on OpenWrt 25.12
# the default route then does not survive the br-lan bounce mesh11sd does at every start.
# Uncommitted network changes are dropped first, as mesh11sd does when it starts.
if [ -n "$(uci -q get network.lan.gateway)" ]; then
	uci -q revert network 2>/dev/null || true
	uci set network.lan.force_link='0'
	[ "$(uci -q get network.lan.force_link)" = 0 ] && uci commit network
fi
uci set mesh11sd.setup.auto_mesh_id='benchmesh-t1'
uci set mesh11sd.setup.auto_mesh_key='benchmeshkey'
uci set mesh11sd.setup.auto_mesh_band='2g'
uci set mesh11sd.setup.portal_channel='11'
uci set mesh11sd.setup.mesh_gate_base_ssid='nw-bench-test'
uci set mesh11sd.setup.mesh_gate_encryption='3'
uci set mesh11sd.setup.mesh_gate_key='benchpass123'
uci set mesh11sd.setup.auto_config='1'
uci set mesh11sd.setup.ssid_suffix_enable='0'
uci set mesh11sd.setup.vtun_enable='0'
uci set mesh11sd.setup.portal_detect='0'
uci set mesh11sd.setup.country='NO'
uci set mesh11sd.setup.portal_use_default_ipv4='1'
uci commit mesh11sd
/etc/init.d/mesh11sd enable
/etc/init.d/mesh11sd restart
echo 'Mesh11sd configured: mesh_id=benchmesh-t1 ssid=nw-bench-test'