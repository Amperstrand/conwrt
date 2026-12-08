#!/bin/sh
# nr7101-ecm.sh — the NR7101 cellular data path over ECM (usbnet=1).
#
# WHY THIS FILE EXISTS
# A manual bring-up of this exact path worked on 2026-12-08 and was, at the
# time, *not* reproducible: the steps lived in a session log, the one
# non-obvious setting (defaultroute) lived in one shell's history, and the two
# things that actually blocked it were both silent. This file is that session
# turned into something a stranger can run on a different unit.
#
# WHAT IT IS NOT
# It is not wwand. `docs/nr7101/NR7101-CELLULAR-GUIDE.md` §1 records stock QMI
# as DEAD on this firmware (the uqmi client cannot handshake the CTL) and ECM as
# PROVEN (57.1 Mbit/s, 24h+) via `proto dhcp` on usb0. This drives ECM.
#
# THE TWO SILENT FAILURES THIS ENCODES
#   1. usbnet=0 (the QMI-only composition) means there is NO ECM INTERFACE AT
#      ALL — no usb0, nothing to configure. Nothing reports an error; the
#      interface simply does not exist. `ecm_composition` reads the value and
#      `ecm_composition_set` changes it, both explicitly.
#   2. netifd can accept a DHCP lease and NOT install the default route. The
#      lease is real, the address is real, `ubus` shows a route entry, and
#      `ip route` has no default — so the unit registers, holds an IP, and
#      forwards nothing. Setting `defaultroute=1` plus one re-ifup fixed it
#      here; the gate re-reads `ip route` from the node rather than trusting
#      either ubus or the DHCP event.
#
# SAFETY ENVELOPE
#   * Never touches br-lan, the LAN address, DHCPv4/v6, or RA. Bringing up a new
#     interface and adding it to the wan firewall zone is additive; the LAN
#     service (silent link) is left exactly as configured.
#   * `ecm_composition_set` re-enumerates the modem. That is a card/USB event,
#     not a card-data event: no profile is touched, no code is spent. It is
#     opt-in and the only thing here that can take the modem away for ~30 s.
#   * No purchase, no download, no activation code, no profile operation.
#   * Package installation is offline and signature-verified: a staged .apk plus
#     the matching signed `packages.adb` from the same release. There is no
#     `--allow-untrusted` anywhere in this file.
#
# USAGE
#   scp nr7101-ecm.sh root@<router>:/usr/libexec/nr7101-ecm.sh
#   ssh root@<router> 'sh /usr/libexec/nr7101-ecm.sh ecm_gates'
#   ssh root@<router> 'sh /usr/libexec/nr7101-ecm.sh ecm_verify'
#   ssh root@<router> 'sh /usr/libexec/nr7101-ecm.sh ecm_apply'   # mutating
#   ssh root@<router> 'sh /usr/libexec/nr7101-ecm.sh ecm_rollback'
#
# POSIX sh + BusyBox only: this image has no bash, no `timeout`, no `od`, and no
# fractional `sleep`. `read -t` is the only timer available.

set -u

BOARD_EXPECTED="${BOARD_EXPECTED:-zyxel,nr7101}"
AT_DEV="${AT_DEV:-/dev/ttyUSB2}"
USB_IF="${USB_IF:-usb0}"
IFACE="${IFACE:-ecmw}"
APN="${APN:-data.esim}"
APN_AUTH="${APN_AUTH:-none}"
PDPTYPE="${PDPTYPE:-ipv4}"
PROBE_TARGET="${PROBE_TARGET:-1.1.1.1}"
ECM_REPO_DIR="${ECM_REPO_DIR:-/tmp/ecm-repo}"
ECM_KMOD="${ECM_KMOD:-kmod-usb-net-cdc-ether}"
FW_ZONE_NAME="${FW_ZONE_NAME:-wan}"
# How long to wait for the modem to come back after a re-enumeration, and for
# usb0 to appear after that. Both in seconds; the loop sleeps 2 at a time
# because this image has no fractional sleep.
REATTACH_SECS="${REATTACH_SECS:-90}"
USB_WAIT_SECS="${USB_WAIT_SECS:-60}"

say()  { printf '[ecm] %s\n' "$*"; }
pass() { printf '[ecm] PASS  %s\n' "$*"; return 0; }
fail() { printf '[ecm] FAIL  %s\n' "$*"; return 1; }
info() { printf '[ecm]   %s\n' "$*"; }

# ---------------------------------------------------------------------------
# AT access. No `timeout` applet exists here, so each read is bounded by
# `read -t`. The port is opened and closed per command: holding it across a
# re-enumeration leaves a dead fd and the next write goes nowhere.
# ---------------------------------------------------------------------------
at_cmd() {
  _cmd="$1"
  _secs="${2:-4}"
  [ -c "$AT_DEV" ] || { printf '\n'; return 1; }
  exec 3<>"$AT_DEV" || return 1
  printf '%s\r\n' "$_cmd" >&3
  while read -t "$_secs" -r _line <&3; do
    printf '%s\n' "$_line"
  done
  exec 3<&-
  return 0
}

# Strip CRs and echo only the payload line of a single-value query.
at_value() {
  at_cmd "$1" "${2:-4}" | tr -d '\r' | sed -n "s/^+[A-Z0-9_]*: *//p" | head -1
}

# ---------------------------------------------------------------------------
# Gates — read-only. Each one is a thing that silently blocks the bring-up.
# ---------------------------------------------------------------------------

# G1: the unit is the species this role claims to support.
ecm_gate_board() {
  _b="$(cat /tmp/sysinfo/board_name 2>/dev/null)"
  [ "$_b" = "$BOARD_EXPECTED" ] \
    || { fail "board is '${_b:-unknown}', expected '$BOARD_EXPECTED'"; return 1; }
  pass "board is $BOARD_EXPECTED"
}

# G2: no uncommitted UCI edits. A pending change makes `uci commit` write
# someone else's intent together with ours (#287 class), so refuse instead.
ecm_gate_uci_clean() {
  _c="$(uci changes 2>/dev/null)"
  [ -z "$_c" ] || { fail "pending UCI changes (revert before applying): $_c"; return 1; }
  pass "no pending UCI changes"
}

# G3: the card is usable. Two ways to know that, and the ORDER matters.
#
#   * If the ECM data path is already up and passing traffic, that IS the
#     evidence: the modem is carrying packets on this profile. Nothing else
#     needs to be read, and nothing else CAN be: in ECM mode the modem removes
#     /dev/cdc-wdm0, so the slot power-cycle rung is unavailable, and the modem
#     holds the card for its own data session, so an lpac read competes with it
#     (the #970 class — one reader per device). Measured on the unit: after the
#     path came up, `lpac profile list` returned `euicc_init` and `uqmi` could
#     not open the control device at all.
#   * If the path is NOT up, an enabled profile must be proven with lpac before
#     anything else, because that is the precondition for the bring-up.
#
# This gate was first written as "always read lpac", which made it fail on a
# WORKING unit. That is the worst kind of gate: it reports a fault on the thing
# it is supposed to bless.
ecm_gate_profile() {
  # Already carrying traffic? Then the profile is enabled, by demonstration.
  if ip route 2>/dev/null | grep '^default ' | grep -q "dev $USB_IF"; then
    if ping -c 1 -W 5 "$PROBE_TARGET" 2>/dev/null | grep -q 'bytes from'; then
      pass "data path is up on $USB_IF and passing traffic — profile proven by use"
      return 0
    fi
    say "default route exists on $USB_IF but the probe did not answer; reading the card"
  fi

  _e=""
  for _d in /usr/lib/lpac /opt/converge-r3/lib/lpac /opt/converge/lib/lpac; do
    if [ -x "$_d/lpac" ] || [ -x "/usr/bin/lpac" ]; then
      _e="$_d"
      break
    fi
  done
  [ -n "$_e" ] || { fail "no lpac install found to read the profile"; return 1; }
  # LPAC_DRIVER_HOME is the directory that CONTAINS `driver/` — here that is the
  # lib dir itself (/usr/lib/lpac), not its parent. Pointing at the parent gives
  # "No APDU driver found", which reads like a missing bundle.
  _bin="$_e/lpac"
  [ -x "$_bin" ] || _bin=lpac
  _out="$(LPAC_DRIVER_HOME="$_e" LD_LIBRARY_PATH="$_e" \
    LPAC_APDU=at_csim LPAC_APDU_AT_HEX=UPPER LPAC_APDU_AT_DEVICE="$AT_DEV" \
    "$_bin" profile list 2>/dev/null | tail -1)"
  case "$_out" in
    *'"profileState":"enabled"'*) pass "an eSIM profile is installed and enabled" ; return 0 ;;
    '') fail "profile list returned nothing — is $AT_DEV free and readable?" ; return 1 ;;
  esac
  # The card answered but not with a profile. Distinguish the two cases, because
  # they have different fixes and one of them is NOT a fault.
  case "$_out" in
    *euicc_init*)
      fail "card is in a latched session (euicc_init) — recover with a slot power-cycle, but NOTE: in ECM mode /dev/cdc-wdm0 does not exist, so re-power the unit or switch composition back to QMI first"
      return 1 ;;
    *) fail "no enabled profile on the card: $(printf '%s' "$_out" | cut -c1-120)" ; return 1 ;;
  esac
}

# G4: the ECM kernel module. Separate from the package check because a module
# can be installed and not loaded, and because a kmod for the wrong kernel
# version installs "successfully" and then does nothing.
ecm_gate_kmod() {
  if lsmod 2>/dev/null | grep -q '^cdc_ether'; then
    pass "cdc_ether is loaded"
    return 0
  fi
  if apk list -I "$ECM_KMOD" >/dev/null 2>&1 && apk list -I "$ECM_KMOD" | grep -q .; then
    fail "$ECM_KMOD is installed but cdc_ether is not loaded (reboot or modprobe)"
    return 1
  fi
  fail "$ECM_KMOD is not installed — stage it and run ecm_install_kmod"
}

ecm_gates() {
  ecm_gate_board && ecm_gate_uci_clean && ecm_gate_profile
}

# ---------------------------------------------------------------------------
# Composition — the silent one. usbnet=0 means no usb0 will EVER exist.
# ---------------------------------------------------------------------------
ecm_composition() {
  _v="$(at_value 'AT+QCFG="usbnet"')"
  case "$_v" in
    ''|*OK*) fail "could not read usbnet composition (no answer on $AT_DEV)"; return 1 ;;
  esac
  printf '[ecm] composition usbnet=%s\n' "$_v"
  printf '%s\n' "$_v"
}

ecm_composition_set() {
  _want="${1:-1}"
  _have="$(ecm_composition 2>/dev/null | tail -1)"
  if [ "$_have" = "$_want" ] && [ -e "/sys/class/net/$USB_IF" ]; then
    pass "composition already usbnet=$_want and $USB_IF exists"
    return 0
  fi
  say "setting usbnet=$_want (modem will re-enumerate)"
  at_cmd "AT+QCFG=\"usbnet\",$_want" 4 >/dev/null
  # The APN lives in modem NVM, so it must be written before the reset while
  # the port still exists. Writing it here rather than after is the difference
  # between one re-enumeration and two.
  say "setting APN $APN on cid 1"
  at_cmd "AT+CGDCONT=1,\"IPV4V6\",\"$APN\"" 4 >/dev/null
  say "requesting re-enumeration (AT+CFUN=1,1)"
  at_cmd "AT+CFUN=1,1" 4 >/dev/null
  ecm_wait_reattach || return 1
  ecm_wait_usb || return 1
  pass "composition is usbnet=$_want and $USB_IF is present"
}

# Wait for the AT port to come back after a reset.
ecm_wait_reattach() {
  _n=0
  while [ "$_n" -lt "$REATTACH_SECS" ]; do
    if [ -c "$AT_DEV" ] && at_cmd 'AT' 3 | grep -q OK; then
      pass "modem answered again after ${_n}s"
      return 0
    fi
    sleep 2; _n=$((_n + 2))
  done
  fail "modem did not answer on $AT_DEV within ${REATTACH_SECS}s"
  return 1
}

ecm_wait_usb() {
  _n=0
  while [ "$_n" -lt "$USB_WAIT_SECS" ]; do
    [ -e "/sys/class/net/$USB_IF" ] && { pass "$USB_IF appeared after ${_n}s"; return 0; }
    sleep 2; _n=$((_n + 2))
  done
  fail "$USB_IF did not appear within ${USB_WAIT_SECS}s — check cdc_ether is loaded"
  return 1
}

# ---------------------------------------------------------------------------
# Offline, signature-verified package install.
# The unit has no WAN before this path works, so `apk add` with the network on
# cannot work: it needs the release index over HTTPS, which needs the very link
# being built. The operator therefore stages the matching signed index plus the
# .apk, and this installs from a local repository.
#
# The layout is load-bearing and was found by measurement: apk v3 wants
#   <repo>/<arch>/APKINDEX.tar.gz   and   <repo>/<arch>/<name>-<version>.apk
# A flat directory with the file's original name fails with
# "package mentioned in index not found", which reads like a missing package.
# ---------------------------------------------------------------------------
ecm_install_kmod() {
  _arch="$(apk --print-arch 2>/dev/null)"
  [ -n "$_arch" ] || { fail "cannot determine apk arch"; return 1; }
  [ -f "$ECM_REPO_DIR/$_arch/APKINDEX.tar.gz" ] \
    || { fail "staged index missing: $ECM_REPO_DIR/$_arch/APKINDEX.tar.gz"; return 1; }
  _n="$(ls "$ECM_REPO_DIR/$_arch"/*.apk 2>/dev/null | wc -l)"
  [ "$_n" -gt 0 ] || { fail "no .apk staged under $ECM_REPO_DIR/$_arch"; return 1; }
  printf '%s\n' "$ECM_REPO_DIR" > /tmp/ecm-repositories
  say "installing $ECM_KMOD from the staged repository ($_n package(s))"
  apk --no-network --no-cache --repositories-file /tmp/ecm-repositories \
      add "$ECM_KMOD" 2>&1 | tail -5
  lsmod 2>/dev/null | grep -q '^cdc_ether' \
    || { fail "install finished but cdc_ether is not loaded"; return 1; }
  pass "$ECM_KMOD installed and cdc_ether loaded"
}

# ---------------------------------------------------------------------------
# UCI configuration. Every write is followed by a readback of the VALUE, and a
# mismatch aborts rather than committing something nobody checked (the
# single-quote bug wrote a literal '$_host' as an IP address).
# ---------------------------------------------------------------------------
# Returns 0 either way; sets ECM_CHANGED=1 only when the value actually moved.
# A write that sets the value it already had is a no-op, and a role that calls
# it "changed" is a role that can never prove idempotency.
ECM_CHANGED=0
_uci_set_verify() {
  _k="$1"; _v="$2"
  _before="$(uci -q get "$_k" 2>/dev/null)"
  uci set "$_k=$_v" || return 1
  _got="$(uci -q get "$_k")"
  [ "$_got" = "$_v" ] || { fail "$_k readback '$_got' != '$_v'"; return 1; }
  [ "$_before" = "$_v" ] || ECM_CHANGED=1
}

ecm_config_uci() {
  uci revert network 2>/dev/null || true
  _uci_set_verify "network.$IFACE" interface || return 1
  _uci_set_verify "network.$IFACE.device" "$USB_IF" || return 1
  _uci_set_verify "network.$IFACE.proto" dhcp || return 1
  # Explicit, and it is not cosmetic: netifd accepted a lease without a default
  # route on this unit until this was set.
  _uci_set_verify "network.$IFACE.defaultroute" 1 || return 1
  if [ "$ECM_CHANGED" = 1 ]; then
    pass "network.$IFACE configured on $USB_IF (dhcp, defaultroute=1)"
  else
    printf '[ecm] OK    network.%s already correct on %s (no change)\n' "$IFACE" "$USB_IF"
  fi
}

ecm_config_firewall() {
  _zone=""
  for _z in $(uci show firewall 2>/dev/null | sed -n 's/^firewall\.\(@zone\[[0-9]*\]\)=zone$/\1/p'); do
    [ "$(uci -q get "firewall.$_z.name")" = "$FW_ZONE_NAME" ] && _zone="$_z" && break
  done
  [ -n "$_zone" ] || { fail "no firewall zone named '$FW_ZONE_NAME'"; return 1; }
  _nets="$(uci -q get "firewall.$_zone.network")"
  case " $_nets " in
    *" $IFACE "*) printf '[ecm] OK    %s already in firewall zone %s (no change)\n' "$IFACE" "$FW_ZONE_NAME"; return 0 ;;
  esac
  uci add_list "firewall.$_zone.network=$IFACE" || return 1
  fw4 check >/tmp/ecm-fw4check.log 2>&1 \
    || { fail "fw4 rejected the zone change: $(cat /tmp/ecm-fw4check.log)"; return 1; }
  pass "added $IFACE to firewall zone $FW_ZONE_NAME"
}

# ---------------------------------------------------------------------------
# Verification — read from the node, never from the command that made the change.
# ---------------------------------------------------------------------------
ecm_verify_route() {
  # Two traps, both measured on the unit:
  #
  #   1. BusyBox `ip route show default` IGNORES the "default" argument and
  #      prints the whole table. So the output always contains
  #      "192.168.225.0/24 dev usb0 scope link", which is present the moment
  #      the lease lands — with or without a default route. Matching
  #      '*dev usb0*' therefore passes a unit that forwards nothing.
  #   2. The subnet route and any stale default on br-lan are in the same blob.
  #
  # So anchor on the literal word at the start of a line, then require the
  # device. `grep '^default '` is the only thing that distinguishes an actual
  # default route here.
  _r="$(ip route 2>/dev/null | grep '^default ' || true)"
  case "$_r" in
    *"dev $USB_IF"*) pass "default route via $USB_IF: $(printf '%s' "$_r" | tr '\n' ' ')" ;;
    "") fail "no default route at all (ip route: $(ip route 2>/dev/null | tr '\n' ' '))"; return 1 ;;
    *) fail "default route is not via $USB_IF: $(printf '%s' "$_r" | tr '\n' ' ')"; return 1 ;;
  esac
}

ecm_verify_nat() {
  _n="$(nft list chain inet fw4 srcnat_wan 2>/dev/null)"
  case "$_n" in
    *masquerade*) : ;;
    *) fail "no masquerade rule in srcnat_wan"; return 1 ;;
  esac
  _a="$(nft list chain inet fw4 accept_to_wan 2>/dev/null)"
  case "$_a" in
    *"\"$USB_IF\""*) : ;;
    *) fail "accept_to_wan does not mention $USB_IF — firewall reloaded before the zone change?"; return 1 ;;
  esac
  pass "masquerade and forward rules cover $USB_IF"
}

ecm_verify_internet() {
  _p="$(ping -c 2 -W 5 "$PROBE_TARGET" 2>&1)"
  case "$_p" in
    *"100% packet loss"*|*"bad address"*|'') fail "probe $PROBE_TARGET failed: $(printf '%s' "$_p" | tail -2 | tr '\n' ' ')"; return 1 ;;
  esac
  case "$_p" in
    *"bytes from"*) pass "probe $PROBE_TARGET answered ($(printf '%s' "$_p" | grep -c 'bytes from') reply/ies)" ;;
    *) fail "probe $PROBE_TARGET gave no replies: $(printf '%s' "$_p" | tail -2 | tr '\n' ' ')"; return 1 ;;
  esac
}

ecm_verify() {
  ecm_verify_route && ecm_verify_nat && ecm_verify_internet
}

# Bring the interface up and make sure the route actually landed. The single
# retry is on one specific signature — a lease with no default route — and not a
# general retry loop: a link with no lease must fail, not spin.
ecm_bringup() {
  _was_up="$(ip route 2>/dev/null | grep '^default ' | grep -c "dev $USB_IF" || true)"
  ifup "$IFACE" 2>/dev/null || true
  sleep 12
  if ! ip route show default 2>/dev/null | grep -q "dev $USB_IF"; then
    say "lease arrived without a default route — re-ifup once (known netifd behaviour)"
    ifdown "$IFACE" 2>/dev/null || true
    sleep 2
    ifup "$IFACE" 2>/dev/null || true
    sleep 15
  fi
  fw4 reload >/dev/null 2>&1 || true
  # A bring-up on a path that was already up and routing changed nothing.
  if [ "${_was_up:-0}" -gt 0 ] && ip route 2>/dev/null | grep '^default ' | grep -q "dev $USB_IF"; then
    printf '[ecm] OK    %s was already up with a default route (no change)\n' "$IFACE"
  else
    pass "bring-up complete"
  fi
}

ecm_apply() {
  ecm_gates || return 1
  ecm_gate_kmod || { say "installing the kmod from the staged repository first"; ecm_install_kmod || return 1; }
  ecm_state_save
  ecm_config_uci || { fail "uci configuration failed — rolling back"; ecm_rollback; return 1; }
  uci commit network || return 1
  ecm_config_firewall || { fail "firewall configuration failed — rolling back"; ecm_rollback; return 1; }
  uci commit firewall || return 1
  if [ ! -e "/sys/class/net/$USB_IF" ]; then
    ecm_composition_set 1 || { fail "composition switch failed — rolling back"; ecm_rollback; return 1; }
  else
    say "$USB_IF already exists; composition change not needed"
  fi
  ecm_bringup
  ecm_verify
}

# ---------------------------------------------------------------------------
# State and rollback. Rollback restores the saved files rather than using
# `uci revert` — a commit cannot be undone by reverting.
# ---------------------------------------------------------------------------
ECM_STATE_DIR=/etc/nr7101-ecm-backup

ecm_state_save() {
  mkdir -p "$ECM_STATE_DIR"
  [ -f "$ECM_STATE_DIR/network" ] || cp /etc/config/network "$ECM_STATE_DIR/network" 2>/dev/null || true
  [ -f "$ECM_STATE_DIR/firewall" ] || cp /etc/config/firewall "$ECM_STATE_DIR/firewall" 2>/dev/null || true
  _u="$(at_value 'AT+QCFG="usbnet"')"
  [ -n "$_u" ] && printf '%s\n' "$_u" > "$ECM_STATE_DIR/usbnet"
  pass "saved pre-change state under $ECM_STATE_DIR"
}

ecm_rollback() {
  case "${1:-}" in
    --to-qmi)
      say "restoring usbnet composition from the saved state"
      _u="$(cat "$ECM_STATE_DIR/usbnet" 2>/dev/null)"
      if [ -n "$_u" ] && [ "$_u" != "1" ]; then
        at_cmd "AT+QCFG=\"usbnet\",$_u" 4 >/dev/null || true
        at_cmd 'AT+CFUN=1,1' 4 >/dev/null || true
        ecm_wait_reattach || true
      fi
      ;;
  esac
  for _f in network firewall; do
    if [ -f "$ECM_STATE_DIR/$_f" ]; then
      cp "$ECM_STATE_DIR/$_f" "/etc/config/$_f" && say "restored /etc/config/$_f"
    fi
  done
  ifdown "$IFACE" 2>/dev/null || true
  fw4 reload >/dev/null 2>&1 || true
  pass "rollback complete — LAN, DHCP and RA were never modified"
}

ecm_status() {
  printf '[ecm] board       %s\n' "$(cat /tmp/sysinfo/board_name 2>/dev/null)"
  # The composition read needs the AT port, and in ECM mode the modem owns the
  # card for its data session — an unanswered AT query here is EXPECTED, not a
  # fault, so it must not print FAIL in a status listing.
  _c="$(at_value 'AT+QCFG="usbnet"' 3 2>/dev/null)"
  if [ -n "$_c" ]; then
    printf '[ecm] composition usbnet=%s\n' "$_c"
  elif [ -e "/sys/class/net/$USB_IF" ]; then
    printf '[ecm] composition unknown (AT busy — expected in ECM mode; %s present)\n' "$USB_IF"
  else
    printf '[ecm] composition unknown (AT busy and %s absent)\n' "$USB_IF"
  fi
  printf '[ecm] usb         %s\n' "$([ -e "/sys/class/net/$USB_IF" ] && echo present || echo absent)"
  printf '[ecm] route       %s\n' "$(ip route show default 2>/dev/null | tr '\n' ' ')"
  printf '[ecm] iface       %s\n' "$(ubus call "network.interface.$IFACE" status 2>/dev/null | grep -o '"up": [a-z]*' | head -1)"
}

case "${1:-}" in
  ecm_gates)            ecm_gates ;;
  ecm_gate_profile)     ecm_gate_profile ;;
  ecm_status)           ecm_status ;;
  ecm_composition)      ecm_composition ;;
  ecm_composition_set)  shift; ecm_composition_set "${1:-1}" ;;
  ecm_install_kmod)     ecm_install_kmod ;;
  ecm_config_uci)       ecm_config_uci ;;
  ecm_config_firewall)  ecm_config_firewall ;;
  ecm_bringup)          ecm_bringup ;;
  ecm_verify)           ecm_verify ;;
  ecm_verify_route)     ecm_verify_route ;;
  ecm_verify_nat)       ecm_verify_nat ;;
  ecm_verify_internet)  ecm_verify_internet ;;
  ecm_apply)            ecm_apply ;;
  ecm_rollback)         shift; ecm_rollback "${1:-}" ;;
  *) cat <<'USAGE'
nr7101-ecm.sh — NR7101 cellular data path over ECM (usbnet=1)

READ-ONLY
  ecm_gates             board is nr7101, UCI clean, an enabled eSIM profile
  ecm_status            board, composition, usb presence, route, iface state
  ecm_composition       read AT+QCFG="usbnet" (0 = QMI-only, no usb0 will exist)
  ecm_verify            default route via usb0 + live NAT + a public ping

MUTATING
  ecm_install_kmod      offline install from the staged repo (signature-verified)
  ecm_config_uci        network.<iface> = dhcp on usb0, defaultroute=1 (readback)
  ecm_config_firewall   add usb0's interface to the 'wan' zone by NAME
  ecm_bringup           ifup + one re-ifup if the lease carries no default route
  ecm_composition_set N set usbnet=N and re-enumerate the modem (default 1)
  ecm_apply             the whole sequence, gates first, rollback on failure
  ecm_rollback [--to-qmi]  restore saved /etc/config/{network,firewall}

Env: AT_DEV USB_IF IFACE APN PDPTYPE PROBE_TARGET ECM_REPO_DIR ECM_KMOD

Never touches br-lan, the LAN address, DHCPv4/v6 or RA: the silent link stays
silent. No activation code, no profile operation, no purchase.
USAGE
    exit 2 ;;
esac
