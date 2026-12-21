# golden: conwrt 1.x output of scripts/use_cases/radius_nas.py build_configure — regenerate with the command in tests/use_case_goldens.rs
# --- RADIUS NAS: point hostapd at the authorization server ---
# This AP is the NAS. RADIUS AA(A) runs on the server, not here.

_n=0; for _s in $(uci show wireless 2>/dev/null | grep '=wifi-iface' | cut -d. -f2 | cut -d= -f1); do [ "$(uci -q get wireless.$_s.mode)" = "ap" ] || continue; uci set wireless.$_s.ieee8021x='1'; uci set wireless.$_s.auth_server='radius.example.com'; uci set wireless.$_s.auth_port='1812'; uci set wireless.$_s.auth_secret='GOLDENplaceholder0123456789abc'; uci set wireless.$_s.acct_server='radius.example.com'; uci set wireless.$_s.acct_port='1813'; uci set wireless.$_s.acct_secret='GOLDENplaceholder0123456789abc'; uci set wireless.$_s.disabled='0'; uci set wireless.$_s.encryption='wpa2+ccmp'; _n=$((_n+1)); done; [ "$_n" -gt 0 ] || { echo "radius-nas: no AP-mode wifi-iface found" >&2; exit 1; }
# hostapd only reads auth_* once 802.1X is on, so commit and reload
uci commit wireless
wifi reload 2>/dev/null || true

# --- Verification: read the values back, do not trust uci set ---
_n=0; for _s in $(uci show wireless 2>/dev/null | grep '=wifi-iface' | cut -d. -f2 | cut -d= -f1); do [ "$(uci -q get wireless.$_s.mode)" = "ap" ] || continue; _v=$(uci -q get wireless.$_s.auth_server); [ -n "$_v" ] || { echo "MISSING auth_server on $_s"; exit 1; }; _n=$((_n+1)); done; [ "$_n" -gt 0 ] || { echo "radius-nas: no AP-mode wifi-iface to verify" >&2; exit 1; }; echo 'radius-nas: auth_* set on every AP-mode wifi-iface'