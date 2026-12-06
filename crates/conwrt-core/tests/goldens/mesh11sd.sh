# golden: conwrt 1.x output of scripts/use_cases/mesh11sd.py build_configure (mesh_id=testmesh, key=meshpass123) — regenerate with the command in tests/use_case_goldens.rs
# --- Mesh11sd 802.11s mesh ---
# A one-armed portal (static gateway on the LAN) must let the LAN follow its link.
# By default netifd keeps a static LAN up through link loss, and on OpenWrt 25.12
# the default route then does not survive the br-lan bounce mesh11sd does at every start.
# Uncommitted network changes are dropped first, as mesh11sd does when it starts.
if [ -n "$(uci -q get network.lan.gateway)" ]; then
	uci -q revert network 2>/dev/null || true
	uci set network.lan.force_link='0'
	[ "$(uci -q get network.lan.force_link)" = 0 ] && uci commit network
fi
# mesh11sd's portal auto-detection looks for a gateway neighbour on network.wan.device.
# With no wan the name is empty and the probe matches every neighbour on every interface,
# so the node takes its own management station for an upstream gateway and becomes a
# second portal. A wan that never comes up keeps the probe quiet.
# Uncommitted network changes are dropped first; an existing wan section is left alone.
if ! uci -q get network.wan >/dev/null 2>&1; then
	uci -q revert network 2>/dev/null || true
	uci set network.wan=interface
	uci set network.wan.device='stub-wan'
	uci set network.wan.proto='none'
	uci set network.wan.auto='0'
	[ "$(uci -q get network.wan.device)" = stub-wan ] && uci commit network
fi
uci set mesh11sd.setup.auto_mesh_id='testmesh'
uci set mesh11sd.setup.auto_mesh_band='2g'
uci set mesh11sd.setup.mesh_gate_base_ssid='MeshNet'
uci set mesh11sd.setup.mesh_gate_encryption='1'
uci set mesh11sd.setup.mesh_gate_key='meshpass123'
uci set mesh11sd.setup.auto_config='1'
uci set mesh11sd.setup.ssid_suffix_enable='0'
uci set mesh11sd.setup.vtun_enable='0'
uci set mesh11sd.setup.portal_detect='1'
uci set mesh11sd.setup.portal_use_default_ipv4='1'
uci commit mesh11sd
/etc/init.d/mesh11sd enable
/etc/init.d/mesh11sd restart
echo 'Mesh11sd configured: mesh_id=testmesh ssid=MeshNet'
