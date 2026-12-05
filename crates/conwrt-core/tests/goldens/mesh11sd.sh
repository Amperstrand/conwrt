# golden: conwrt 1.x output of scripts/use_cases/mesh11sd.py build_configure (mesh_id=testmesh, key=meshpass123) — regenerate with the command in tests/use_case_goldens.rs
# --- Mesh11sd 802.11s mesh ---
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