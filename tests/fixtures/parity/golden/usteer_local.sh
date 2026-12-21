# --- usteer: 802.11k/v steering on lan ---
command -v usteerd >/dev/null 2>&1 || { echo 'usteer: package not installed - aborting before any config changes' >&2; exit 1; }
_ok=0; for _o in $(ubus list 'hostapd.*' 2>/dev/null); do _v=$(ubus -v list "$_o" 2>/dev/null); case "$_v" in *rrm_nr_get_own*:*bss_transition_request*) _ok=1;; esac; done; if [ "$_ok" -ne 1 ]; then echo 'usteer: no AP with 802.11k/v support found (no hostapd.* object on ubus lists both rrm_nr_get_own and bss_transition_request) - a full wpad and a running AP with 802.11k/v are required; aborting before any config changes' >&2; exit 1; fi
_bad=""; for _n in lan; do ifstatus "$_n" >/dev/null 2>&1 || _bad="$_bad $_n"; done; if [ -n "$_bad" ]; then echo "usteer: unknown network$_bad - aborting before any config changes" >&2; exit 1; fi

for _s in $(uci -q show usteer 2>/dev/null | grep '=usteer' | cut -d. -f2 | cut -d= -f1); do uci -q delete "usteer.$_s"; done; true
uci set usteer.main=usteer
uci set usteer.main.network='lan'
uci set usteer.main.syslog='1'
uci set usteer.main.ipv6='1'
uci set usteer.main.local_mode='0'
uci set usteer.main.debug_level='4'
uci set usteer.main.load_kick_enabled='1'
uci set usteer.main.assoc_steering='0'
uci set usteer.main.remote_update_interval='2000'
uci set usteer.main.remote_node_timeout='20'
uci set usteer.main.signal_diff_threshold='8'
uci set usteer.main.roam_trigger_snr='-72'
uci set usteer.main.load_kick_threshold='80'
uci set usteer.main.load_kick_delay='15000'
uci set usteer.main.load_kick_min_clients='4'
uci set usteer.main.load_kick_reason_code='5'
uci add_list usteer.main.ssid_list='Bench-Net'
uci add_list usteer.main.ssid_list='Bench-Net-IoT'
uci commit usteer

/etc/init.d/usteer enable
/etc/init.d/usteer restart
_i=0; while [ $_i -lt 15 ]; do ubus call usteer local_info >/dev/null 2>&1 && break; sleep 1; _i=$((_i+1)); done; ubus call usteer local_info >/dev/null 2>&1 || { echo 'usteer: daemon not answering on ubus after 15s - config committed, service enabled; see logread | grep usteer' >&2; exit 1; }; _d=$(ifstatus lan 2>/dev/null | sed -n 's/.*"l3_device": *"\([^"]*\)".*/\1/p'); [ -n "$_d" ] && ubus call usteer get_config 2>/dev/null | grep -q "$_d" || { echo "usteer: running config does not list $_d - see ubus call usteer get_config" >&2; exit 1; }
echo "usteer configured: networks='lan' ssids=2 ipv6=1 local_mode=0 load_kick=1"