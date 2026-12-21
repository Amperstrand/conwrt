# golden: conwrt 1.x output of scripts/use_cases/mesh11sd.py build_configure (mesh_id=testmesh, key=meshpass123) — regenerate with the command in tests/use_case_goldens.rs
# --- Mesh11sd 802.11s mesh ---
# mesh11sd 7.3.1 misses its own ULA when the kernel suppresses a leading zero
# (about one mesh id in eight) and the node never becomes a peer: with daemon_ula_fix=1
# the known 7.3.1 build gets the one-line fix, verified by sha256 before it replaces the
# daemon, original kept next to the config; any other build is reported and left alone.
f=/usr/sbin/mesh11sd
have=$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1)
if [ ! -f "/usr/sbin/mesh11sd" ]; then
	echo "mesh11sd: /usr/sbin/mesh11sd not found: leading-zero ULA fix not applied (is mesh11sd installed?)"
elif [ "$have" = 23480375ad3b0578ccb30d17985c1565e60d26d8f8b4cf46952e96a2914d15d2 ]; then
	mkdir -p /etc/mesh11sd
	[ -f /etc/mesh11sd/mesh11sd.orig-7.3.1 ] || cp -p "$f" /etc/mesh11sd/mesh11sd.orig-7.3.1
	sed -e 's@grep "\$ula_base"| awk@grep -E "$(echo "$ula_base" | sed -E '"'"'s/:0([0-9a-f]{3})/:0?\\1/g'"'"')" | awk@' "$f" > "$f.new"
	sh -n "$f.new"
	now=$(sha256sum < "$f.new" | cut -d' ' -f1)
	if [ "$now" = d31b2735f1eb24f13d3740233be9c131bd28bc433a519c3e929e4af4b648231e ]; then
		chmod 0755 "$f.new"
		mv "$f.new" "$f"
		echo "mesh11sd 7.3.1: leading-zero ULA fix installed; original kept at /etc/mesh11sd/mesh11sd.orig-7.3.1"
	else
		rm -f "$f.new"
		echo "mesh11sd 7.3.1: the fix did not reproduce the known patched file ($now): daemon left untouched; a mesh id whose ULA base has a leading zero will not peer" >&2
	fi
elif [ "$have" = d31b2735f1eb24f13d3740233be9c131bd28bc433a519c3e929e4af4b648231e ] || [ "$have" = 6267bf9468f75aff381ab5bedc02f876f6b5a2228604cd86d770d3f74a80723c ]; then
		echo "mesh11sd 7.3.1: leading-zero ULA fix already installed"
else
		echo "mesh11sd: unknown build ($have): leading-zero ULA fix not applied"
fi
# mesh11sd 7.3.1's stall rule reads a replaced mesh vif (after `wifi`) as a stalled radio
# and reboots a healthy node: with daemon_stall_fix=1 the build carrying the ULA fix gets
# the fix, verified by sha256 before it replaces the daemon; any other build is reported
# and left alone.
f=/usr/sbin/mesh11sd
have=$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1)
if [ ! -f "/usr/sbin/mesh11sd" ]; then
	echo "mesh11sd: /usr/sbin/mesh11sd not found: stall-rule fix not applied (is mesh11sd installed?)"
elif [ "$have" = d31b2735f1eb24f13d3740233be9c131bd28bc433a519c3e929e4af4b648231e ]; then
	{
		head -n 2243 "$f"
		printf '	# Counter went backwards. The vif was replaced, so the old baseline is void.\n'
		printf '	# Take this sample as the new baseline and judge the new vif on the next pass.\n'
		printf '	mesh_ctr_if="$ifname"\n'
		printf '	mesh_ctr_rx="$rx"\n'
		printf '	mesh_ctr_tx="$tx"\n'
		printf '	log_info "mesh radio counters went backwards, $ifname replaced, new baseline rx [ $rx ] tx [ $tx ]"\n'
		printf '	write_to_watchdog_nonvolatile_log\n'
		printf '	return 1\n'
		tail -n +2248 "$f"
	} > "$f.new"
	sh -n "$f.new"
	now=$(sha256sum < "$f.new" | cut -d' ' -f1)
	if [ "$now" = 6267bf9468f75aff381ab5bedc02f876f6b5a2228604cd86d770d3f74a80723c ]; then
		chmod 0755 "$f.new"
		mv "$f.new" "$f"
		echo "mesh11sd 7.3.1: stall-rule fix installed: a replaced mesh vif no longer counts as a stalled radio"
	else
		rm -f "$f.new"
		echo "mesh11sd 7.3.1: the fix did not reproduce the known patched file ($now): daemon left untouched; a replaced mesh vif will still reboot the node" >&2
	fi
elif [ "$have" = 6267bf9468f75aff381ab5bedc02f876f6b5a2228604cd86d770d3f74a80723c ]; then
		echo "mesh11sd 7.3.1: stall-rule fix already installed"
elif [ "$have" = 23480375ad3b0578ccb30d17985c1565e60d26d8f8b4cf46952e96a2914d15d2 ]; then
		echo "mesh11sd 7.3.1: the stall-rule fix rides on the leading-zero ULA fix: set daemon_ula_fix=1" >&2
else
	echo "mesh11sd: unknown build ($have): stall-rule fix not applied"
fi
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
# The mesh and gate wifi interfaces join the lan bridge at run time. A bridge with no
# configured ports is deleted when the last of them is torn down, and after a `wifi` reload
# the interfaces come back on random subsets of it, or not at all: bridge_empty keeps it.
# Only the bridge network.lan uses is touched, and only when it has no ports.
# Uncommitted network changes are dropped first, as mesh11sd does when it starts.
dev=$(uci -q get network.lan.device || true)
if [ -n "$dev" ]; then
	uci -q revert network 2>/dev/null || true
	for s in $(uci -q show network 2>/dev/null | sed -n 's/^network\.\([^.]*\)\.type=.bridge.$/\1/p'); do
		[ "$(uci -q get network.$s.name)" = "$dev" ] || continue
		[ -z "$(uci -q get network.$s.ports)" ] || continue
		[ "$(uci -q get network.$s.bridge_empty)" = 1 ] && continue
		uci set network.$s.bridge_empty='1'
		[ "$(uci -q get network.$s.bridge_empty)" = 1 ] && uci commit network && echo "mesh11sd: bridge_empty='1' set on the lan bridge ($dev): a bridge with no ports stays in place when the wifi interfaces are torn down"
	done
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