#!/bin/sh
# wwand-doctor.sh — is this unit in its normal shape? Read-only.
#
# Why. After every card session and every daemon window on 2026-12-05 the unit
# was read back by hand — daemon, AT port, line, address, route, log, card,
# clock — and the list lived in a private log where the next session had to
# remember it. This is that list as one command. For each item it prints what
# it found and whether that is the normal shape; for everything that is not,
# it says what that means and what to do next.
#
# How to run: streamed, never installed. From the host:
#   ssh root@<unit> 'sh -s -- --now '"$(date +%s)" < tools/nadanada/wwand-doctor.sh
# With --probe it sends traffic as well (opt-in): three pings to a public
# address through the line's device, and one DNS lookup that the kernel routes
# its own way. Only the ping is bound to the device, so only the ping is the
# line's verdict (12, check_probe).
#
# What it never does. No AT command, no uqmi, no lpac, no card command, and it
# writes nothing on the unit. It asks the daemon for `status` and netifd for
# each context's `status`, and reads /proc, the log and the routing table.
# Without --probe it sends nothing at all. (The daemon is what talks to the
# card and the modem: a second reader on the AT port takes the replies of the
# first — conwrt#977 — and uqmi beside the daemon has its own record, #970.)
#
# Output. One line per item, "[doctor] VERDICT text", the verdict being PASS,
# WARN, FAIL, UNKNOWN or NOTE, and a last line with the verdict for the unit.
# The text never carries what identifies the unit or its card: no IMEI, IMSI,
# ICCID or EID, and no address — counts are printed instead — unless --full is
# given. Everything the unit says goes through the same mask.
#
# Exit: 0 normal · 1 at least one FAIL · 2 nothing failed, but at least one
# UNKNOWN (cannot say) · 3 warnings only · 4 usage.
#
# What the daemon answers was read on the unit (2026-12-05) and the tests
# build their fake unit on that shape: `ubus call wwand status` has `modems`
# (an object by name), each with state, at_tty, registration, datapath, esim
# and its counters; `contexts` (an object by interface), each with state,
# l3_device and its address. A modem is named through its context: jsonfilter
# prints values, not keys.
#
# Env: NADANADA_AT_DEVICE (the AT port watched, default /dev/ttyUSB2),
# WWAND_INIT (default /etc/init.d/wwand), WINDOW_STATE_DIR (default /tmp),
# DOCTOR_GATES (default /usr/libexec/nr7101-esim-gates.sh),
# DOCTOR_PROBE_NAME (default example.com), DOCTOR_PING_TARGET (default
# 9.9.9.9), PROC_ROOT (where other processes are looked up; the tests pass a
# fake tree).

set -u

PROC_ROOT="${PROC_ROOT:-/proc}"
STATE_DIR="${WINDOW_STATE_DIR:-/tmp}"
INIT="${WWAND_INIT:-/etc/init.d/wwand}"
AT_DEV="${NADANADA_AT_DEVICE:-/dev/ttyUSB2}"
GATES="${DOCTOR_GATES:-/usr/libexec/nr7101-esim-gates.sh}"
PROBE_NAME="${DOCTOR_PROBE_NAME:-example.com}"
PROBE_TARGET="${DOCTOR_PING_TARGET:-9.9.9.9}"
STATE="$STATE_DIR/wwand-window.state"
PIDF="$STATE_DIR/wwand-window.deadman"
WLOG="$STATE_DIR/wwand-window.log"
SLOP=2

PROBE=0
FULL=0
NOW=""
NOW_GIVEN=0
FAILS=0
WARNS=0
UNKNOWNS=0
JS=""
NI=""
DPIDS=""

usage() {
  cat <<'U'
usage: wwand-doctor.sh [--probe] [--full] [--now <epoch of the host>]
  --probe      also send traffic: 3 pings to a public address through the
               line's device (the line's verdict) and one DNS lookup put to
               the line's own resolver (routed by the kernel: not the verdict)
  --full       print addresses too (the default prints counts: the output is
               meant to be pasteable)
  --now EPOCH  the host's time when ssh started; the unit's clock is compared
Read-only otherwise. Exit 0 normal, 1 something failed, 2 cannot say,
3 warnings only, 4 usage.
U
}

# ------------------------------------------------------------------ output
# The one way out. Unless --full, a mask runs over every line: an activation
# code, an address, then any run of twelve or more hex digits — which is an
# EID, an IMEI or an ICCID whatever letters it has. (Hex before digits: run
# the digit rule first and an EID's digit stretch is eaten out of its middle.)
mask() {
  if [ "$FULL" = 1 ]; then cat; return 0; fi
  sed -E -e 's#LPA:[0-9][^ ]*#<activation-code>#g' -e 's/([0-9]{1,3}\.){3}[0-9]{1,3}/<addr>/g' \
         -e 's/[0-9a-fA-F]{12,}/<id>/g'
}
emit() { # level text
  printf '[doctor] %-7s %s\n' "$1" "$2" | mask
}
ok()   { emit PASS "$1"; }
warn() { WARNS=$((WARNS + 1)); emit WARN "$1"; }
bad()  { FAILS=$((FAILS + 1)); emit FAIL "$1"; }
unk()  { UNKNOWNS=$((UNKNOWNS + 1)); emit UNKNOWN "$1"; }
note() { emit NOTE "$1"; }

dur() { # seconds -> 6d16h | 26h36m | 5m12s | 12s
  s="${1:-0}"
  case "$s" in ''|*[!0-9]*) printf '?'; return 0 ;; esac
  if [ "$s" -ge 86400 ]; then printf '%sd%sh' "$((s / 86400))" "$(((s % 86400) / 3600))"
  elif [ "$s" -ge 3600 ]; then printf '%sh%sm' "$((s / 3600))" "$(((s % 3600) / 60))"
  elif [ "$s" -ge 60 ]; then printf '%sm%ss' "$((s / 60))" "$((s % 60))"
  else printf '%ss' "$s"; fi
}

# ------------------------------------------------------------ who is there
# One line per process that holds device $1: "pid comm" (the command line too
# under --full). Exit 2 with the reason on stdout means the scan itself is
# blind: unknown is never free. The command line is withheld by default: a
# session's command line can carry an activation code, which is a credential.
# The same scan as dev_holders in nr7101-esim-gates.sh (conwrt#987) and
# holders in wwand-window.sh: this script is streamed on its own.
holders() { # device
  scan="$(ls -l "$PROC_ROOT"/[0-9]*/fd/* 2>/dev/null)"
  seen="$(printf '%s\n' "$scan" | grep -c -- ' -> ')"
  [ "$seen" -gt 0 ] 2>/dev/null \
    || { printf 'the holder scan under %s saw no file descriptors\n' "$PROC_ROOT"; return 2; }
  pids="$(printf '%s\n' "$scan" | grep -F -- " -> $1" \
           | sed -n 's=^.*/\([0-9][0-9]*\)/fd/[0-9][0-9]* -> .*$=\1=p' | sort -u)"
  for pid in $pids; do
    [ "$pid" = "$$" ] && continue
    comm="$(cat "$PROC_ROOT/$pid/comm" 2>/dev/null || echo '?')"
    line="$pid $comm"
    if [ "$FULL" = 1 ]; then
      cmd="$(tr '\0\n' '  ' 2>/dev/null < "$PROC_ROOT/$pid/cmdline" | cut -c1-90)"
      while [ "${cmd% }" != "$cmd" ]; do cmd="${cmd% }"; done
      line="$line${cmd:+ ($cmd)}"
    fi
    printf '%s\n' "$line"
  done
  return 0
}

# The daemon's processes, by command line (the unit shows the daemon as
# "ucode /usr/sbin/wwand"). The pattern is a bracket on purpose: a plain one
# finds the scan itself.
daemon_pids() {
  grep -l -- '[/]usr/sbin/wwand' "$PROC_ROOT"/[0-9]*/cmdline 2>/dev/null \
    | while IFS= read -r f; do
        f="${f%/cmdline}"
        pid="${f##*/}"
        [ "$pid" = "$$" ] && continue
        printf '%s\n' "$pid"
      done
  return 0
}

# Every process whose command line says it is a window's deadman. The
# pattern is written out with its first letter in a bracket: the bracket
# replaces that letter, it does not go before it ("[w]" + the mark would ask
# for "www"; seen as a deadman that was alive and not found).
live_deadmen() {
  grep -l -- '[w]wand-window-deadman' "$PROC_ROOT"/[0-9]*/cmdline 2>/dev/null \
    | sed -n 's=^.*/\([0-9][0-9]*\)/cmdline$=\1=p'
  return 0
}

# ------------------------------------------------------------- the answers
# The daemon's status, once: every field below is read from the same answer.
snapshot() {
  JS="$(ubus call wwand status 2>/dev/null </dev/null)"
  [ -n "$JS" ]
}
field_of() { printf '%s\n' "$JS" | jsonfilter -e "$1" 2>/dev/null; }
# netifd's answer for interface $1.
netifd() { # interface
  NI="$(ubus call "network.interface.$1" status 2>/dev/null </dev/null)"
  [ -n "$NI" ]
}
nf() { printf '%s\n' "$NI" | jsonfilter -e "$1" 2>/dev/null; }
state_get() { sed -n "s/^$1=//p" "$STATE" 2>/dev/null | head -1; }

# ------------------------------------------------------------- the checks
# 1. The daemon: running, registered on ubus, answering.
check_daemon() {
  DPIDS="$(daemon_pids)"
  if [ -z "$DPIDS" ]; then
    what=""; [ -e "$INIT" ] || what=" (and there is no $INIT)"
    bad "the daemon is not running: no process runs /usr/sbin/wwand$what. Start it: $INIT start"
    return 0
  fi
  note "daemon: $(printf '%s\n' "$DPIDS" | grep -c .) process(es), pid(s) $(printf '%s ' $DPIDS | sed 's/ $//')"
  if ! ubus list </dev/null 2>/dev/null | grep -qx -- wwand; then
    bad "the daemon runs, but 'wwand' is not registered on ubus: it is still starting, or it is not serving. If this lasts: $INIT restart"
    return 0
  fi
  if snapshot; then ok "daemon: registered on ubus and answering status"
  else bad "the daemon runs and is on ubus, but answers nothing to 'ubus call wwand status'. If this lasts: $INIT restart"; fi
  return 0
}

# 2. No window left: the daemon was not stopped for a session and forgotten.
check_window() {
  if [ -f "$STATE" ]; then
    if [ -n "$(state_get FIRED)" ]; then
      bad "a window is open and its deadman has already fired ($(state_get FIRED)): the daemon was started again under whatever was running — tag=$(state_get TAG), opened $(state_get OPENED_AT)"
    else
      bad "a window is open: the daemon was stopped for a session and not started back — tag=$(state_get TAG), opened $(state_get OPENED_AT), limit $(state_get LIMIT)s, returns in $(returns_in)s"
    fi
    note "read it with: wwand-window.sh status $(state_get TAG); end it with: wwand-window.sh close <tag> (starts the daemon, proves the line back)"
  elif [ -f "$PIDF" ]; then
    warn "a deadman's pidfile is left with no window file ($PIDF): nothing starts the daemon by itself now; be sure that pid is gone before removing the file"
  elif [ -f "$WLOG" ]; then
    note "no window is open; a window's log is left under $WLOG"
  else
    ok "no window open: the daemon was not stopped for a session, or the window was closed"
  fi
  for pid in $(live_deadmen); do
    bad "a window's deadman is alive (pid $pid): when its limit passes it starts the daemon, under whatever is running then"
  done
  return 0
}
returns_in() { # seconds until the deadman fires, from the window file
  o="$(state_get OPENED)"; l="$(state_get LIMIT)"
  printf '%s' "$(( ${o:-0} + ${l:-0} - $(date +%s) ))"
}

# 3. One reader per AT port, and it is the daemon.
# others_from HOLDERS: the holders that are not daemon processes, "pid comm" per line.
others_from() {
  for pid in $(printf '%s\n' "$1" | sed 's/ .*//'); do
    printf '%s\n' "$DPIDS" | grep -q -x -- "$pid" || printf '%s\n' "$1" | grep "^$pid "
  done
  return 0
}
check_port() {
  ports="$AT_DEV"
  for t in $(field_of '@.modems[*].at_tty'); do
    case " $ports " in *" $t "*) ;; *) ports="$ports $t" ;; esac
  done
  for dev in $ports; do
    if ! h="$(holders "$dev")"; then unk "port $dev: the holder scan is blind ($h)"; continue; fi
    others="$(others_from "$h")"
    if [ -n "$others" ]; then
      bad "port $dev has a reader that is not the daemon: $(echo $others). One reader per AT port — two readers take each other's replies (conwrt#977). Stop that reader; to stop the daemon for a session, use tools/nadanada/wwand-window.sh"
      printf '%s\n' "$h" | while IFS= read -r one; do note "holder of $dev: $one"; done
    elif [ -z "$h" ]; then
      if [ -n "$DPIDS" ]; then
        warn "nobody holds $dev while the daemon is up: it holds no descriptor on the port, so it is not managing this modem"
      else
        note "port $dev is free (the daemon is not running)"
      fi
    else
      ok "port $dev: held by the daemon alone"
    fi
  done
  for dev in $(field_of '@.modems[*].gps_port') $(field_of '@.modems[*].diag_port'); do
    h="$(holders "$dev")" || continue
    others="$(others_from "$h")"
    [ -n "$others" ] && warn "port $dev, which the daemon also uses, is held by another process: $(echo $others)"
  done
  return 0
}

# 4. The modem: READY, and registered.
NAMES=""
check_modems() {
  total="$(field_of '@.modems[*].state' | grep -c .)"
  NAMES="$(field_of '@.contexts[*].modem' | sort -u)"
  if [ "$total" -eq 0 ] 2>/dev/null; then unk "the daemon's status names no modem"; return 0; fi
  named="$(printf '%s\n' "$NAMES" | grep -c .)"
  if [ "$named" -lt "$total" ]; then
    note "$total modem(s), $named with a context (the only ones that can be named: jsonfilter prints values, not keys); states: $(field_of '@.modems[*].state' | tr '\n' ' ' | sed 's/ $//')"
  fi
  for m in $NAMES; do
    q="@.modems[\"$m\"]"
    st="$(field_of "$q.state")"
    reg="$(field_of "$q.registration.registration")"
    roam="$(field_of "$q.registration.roaming")"
    rat="$(field_of "$q.rat")"
    dp="$(field_of "$q.datapath")"
    net="$(field_of "$q.registration.plmn.description")"
    line="modem $m: ${st:-no state}, ${rat:-rat ?}, datapath ${dp:-?}, registration ${reg:-?}${roam:+, roaming $roam}${net:+, network $net}"
    if [ "$st" != READY ]; then bad "$line. A modem that is not READY has no line; the daemon's own recovery climbs for it — if the state stays, power-cycle the modem"
    elif [ "$reg" = 1 ]; then ok "$line"
    else warn "$line. Not registered: the line carries nothing until it is"; fi
    [ "$(field_of "$q.sim_busy")" = true ] && warn "modem $m: the daemon says the SIM is busy"
    [ "$(field_of "$q.detached")" = true ] && bad "modem $m: detached from USB; the daemon's recovery repowers it"
  done
  return 0
}

# 5. The line: every context CONNECTED.
IFS_CTX=""
check_line() {
  IFS_CTX="$(field_of '@.contexts[*].interface')"
  if [ -z "$IFS_CTX" ]; then bad "the daemon's status names no context: no line is configured"; return 0; fi
  for if in $IFS_CTX; do
    q="@.contexts[\"$if\"]"
    st="$(field_of "$q.state")"
    l3="$(field_of "$q.l3_device")"
    err="$(field_of "$q.last_error")"
    fam="ipv4"; [ -n "$(field_of "$q.ipv6")" ] && fam="ipv4+ipv6"
    if [ "$st" = CONNECTED ]; then
      ok "line: context $if CONNECTED (l3_device ${l3:-?}, $fam)"
    else
      bad "line: context $if is ${st:-in an unknown state} (l3_device ${l3:-?})${err:+; last_error: $err}. It comes back by itself once the modem is READY and registered; if it does not: $INIT restart"
    fi
  done
  return 0
}

# 6. The address and the route, through netifd and through the kernel.
default_route() { # 0 when the kernel has a default route through device $1
  ip -4 route show default </dev/null 2>/dev/null | grep -q -E -- " dev $1( |\$)"
}
check_netifd() {
  for if in $IFS_CTX; do
    [ "$(field_of "@.contexts[\"$if\"].state")" = CONNECTED ] || { note "netifd $if: not examined (the context is not CONNECTED)"; continue; }
    if ! netifd "$if"; then
      bad "netifd has no interface $if, and the context is CONNECTED: nothing brings its address up (config interface '$if', proto wwand)"
      continue
    fi
    up="$(nf '@.up')"; proto="$(nf '@.proto')"; dev="$(nf '@.l3_device')"
    [ -n "$dev" ] || dev="$(field_of "@.contexts[\"$if\"].l3_device")"
    [ -n "$dev" ] || dev="$if"
    if [ "$up" = true ]; then ok "netifd $if up for $(dur "$(nf '@.uptime')") (proto ${proto:-?}, l3_device $dev)"
    else bad "netifd $if is down (proto ${proto:-?}), and its context is CONNECTED"; fi
    dp="$(field_of "@.modems[\"$(field_of "@.contexts[\"$if\"].modem")\"].datapath")"
    if [ "$dev" != "$if" ]; then
      note "the address sits on $dev (l3_device), not on $if: the normal shape of a ${dp:-?} datapath, not a fault"
    fi
    # The address itself only under --full (the first one): one line per address.
    addrs="$(ip -4 -o addr show dev "$dev" </dev/null 2>/dev/null | grep ' inet ' | sed -n 's/^.* inet \([^ ]*\) .*$/\1/p')"
    n="$(printf '%s\n' "$addrs" | grep -c .)"
    if [ "$n" -gt 0 ]; then
      ok "IPv4: $n address(es) on $dev"
      if [ "$FULL" = 1 ]; then
        printf '%s\n' "$addrs" | while IFS= read -r a; do note "IPv4 on $dev: $a"; done
      fi
    else
      bad "no IPv4 address on $dev: the context is CONNECTED and the address did not arrive. $INIT restart asks for it again"
    fi
    if default_route "$dev"; then
      # A default through the device is not by itself the daemon's: the ECM
      # recipe's leftover DHCP client installs one on the same netdev and the
      # wwand proto, told defaultroute='0', holds none (conwrt#1082). Ask who
      # owns it before calling the shape normal, or the traffic test this
      # doctor exists to support measures the other manager's path.
      if [ "$(nf '@.route[*].mask' | grep -c '^0$')" -eq 0 ]; then
        bad "a default route through $dev is not the daemon's: netifd holds no default for $if, so another manager installed it and a traffic test through $dev would measure that path, not the context's"
      else
        ok "route: a default route goes through $dev"
      fi
    else
      bad "no default route through $dev: the context is up and nothing leaves the unit. $INIT restart sets it again"
    fi
    if [ "$(nf '@.route[*].mask' | grep -c '^0$')" -gt 0 ] && ! default_route "$dev"; then
      note "netifd holds a default route for $if and the kernel does not: the interface was reloaded and the route was lost"
    fi
    d="$(nf '@["dns-server"][*]' | grep -c .)"
    if [ "$d" -gt 0 ]; then ok "DNS: $d server(s) on $if"
    else warn "no DNS server on $if: names do not resolve"; fi
  done
  return 0
}

# 7. Since the daemon started: no protocol error, no recovery fired, and what
#    the daemon itself says about its own configuration.
check_health() {
  for m in $NAMES; do
    q="@.modems[\"$m\"]"
    qe="$(field_of "$q.qmi_errors")"; pe="$(field_of "$q.proto_errors")"
    fr="$(field_of "$q.recovery.fired")"
    if [ "${qe:-0}" = 0 ] && [ "${pe:-0}" = 0 ] && [ "${fr:-0}" = 0 ]; then
      ok "modem $m: no protocol error and no recovery since the daemon started"
    else
      warn "modem $m, since the daemon started: qmi_errors ${qe:-?}, proto_errors ${pe:-?}, recovery fired ${fr:-?}. A rung that fired means the modem went away once; count on it happening again"
    fi
    i=0
    while [ -n "$(field_of "$q.config_warnings[$i].severity")" ]; do
      sev="$(field_of "$q.config_warnings[$i].severity")"
      chk="$(field_of "$q.config_warnings[$i].check")"
      msg="$(field_of "$q.config_warnings[$i].message")"
      if [ "$sev" = info ]; then note "modem $m, the daemon's own note [$chk]: $msg"
      else warn "modem $m, the daemon's own config warning [$chk]: $msg"; fi
      i=$((i + 1))
    done
  done
  return 0
}

# 8. The card, as the daemon last read it: one profile enabled. Nothing is
#    asked of the card for this.
check_card() {
  for m in $NAMES; do
    n=0; k=0; enabled=""
    while :; do
      st="$(field_of "@.modems[\"$m\"].esim.profiles[$n].state")"
      [ -n "$st" ] || break
      if [ "$st" = enabled ]; then
        k=$((k + 1)); enabled="$enabled $(field_of "@.modems[\"$m\"].esim.profiles[$n].provider")"
      fi
      n=$((n + 1))
    done
    if [ "$n" -eq 0 ]; then unk "card: the daemon's status lists no eSIM profile for modem $m (none read yet, or no card seated)"; continue; fi
    e="$(printf '%s' "$enabled" | sed 's/^ *//')"
    if [ "$k" -eq 1 ]; then ok "card: $n profile(s) on modem $m, one enabled: $e (EID and ICCIDs not printed)"
    elif [ "$k" -eq 0 ]; then warn "card: $n profile(s) on modem $m and none enabled"
    else warn "card: $n profile(s) on modem $m, $k enabled: $e"; fi
  done
  return 0
}

# 9. The log: no reply taken by the daemon's reader, and the lines that look
#    alarming and are not, said so. Only counts and timestamps are printed.
check_log() {
  if ! command -v logread >/dev/null 2>&1; then unk "log: no logread on this unit"; return 0; fi
  txt="$(logread </dev/null 2>/dev/null)"
  n="$(printf '%s\n' "$txt" | grep -c .)"
  if [ "$n" -eq 0 ]; then unk "log: logread returns nothing"; return 0; fi
  first="$(printf '%s\n' "$txt" | head -1 | cut -c1-24)"
  last="$(printf '%s\n' "$txt" | tail -1 | cut -c1-24)"
  note "log: $n lines in the buffer, from $first to $last (the taken-reply count covers this span only)"
  ll="$(field_of '@.globals.log_level')"
  taken="$(printf '%s\n' "$txt" | grep -c 'urc\[at\]: +CSIM')"
  if [ "$ll" = debug ]; then
    if [ "$taken" -gt 0 ]; then
      tfirst="$(printf '%s\n' "$txt" | grep 'urc\[at\]: +CSIM' | head -1 | cut -c5-19)"
      tlast="$(printf '%s\n' "$txt" | grep 'urc\[at\]: +CSIM' | tail -1 | cut -c5-19)"
      bad "log: $taken repl$([ "$taken" = 1 ] && echo y || echo ies) to an AT+CSIM command taken by the daemon's reader (urc[at]: +CSIM, $tfirst .. $tlast): a second reader was asking the card, and two readers take each other's replies (conwrt#977). Nothing to repair on the unit; the session that saw starved commands was starved by this, and tools/nadanada/at-session-verdict.py says which"
    else
      ok "log: no reply taken by the daemon's reader in the buffer"
    fi
  else
    unk "log: taken replies are logged at debug level only, and log_level is '${ll:-unset}' — the count is not evidence"
  fi
  b1="$(printf '%s\n' "$txt" | grep -c 'ra_lifetime to 0')"
  if [ "$b1" -gt 0 ]; then
    note "log: $b1 line(s) that look alarming and are not: odhcpd 'No default route present, setting ra_lifetime to 0' — printed on every router advertisement while the context is IPv4-only"
  fi
  b2="$(printf '%s\n' "$txt" | grep -c 'connect failed (-68)')"
  if [ "$b2" -gt 0 ]; then
    note "log: $b2 line(s) that look alarming and are not: 'connect failed (-68)' from the IPA poll of the eIM — harmless when that eIM is not meant to be reachable; it does not touch the line or the card"
  fi
  return 0
}

# 9b. The kernel's view: USB disconnects this boot.
#     wwand's own recovery counters never see the modem re-enumerating
#     (the cycles happen beneath the daemon; its recovery does not fire,
#     and a doctor that reads only wwandctl reports PASS while the modem
#     re-enumerates every ~6-8 h — conwrt#1126, measured 2026-12-11: six
#     cycles in a 48.5 h boot, gap 6.0-8.4 h, each `usb 2-1: USB
#     disconnect` followed by the ttyUSB ports dropping and the netdev
#     registering again). Each cycle also resets the modem's interface
#     uptime, so N1's session-lifetime measurements must not read
#     interface uptime as session lifetime: the count is a
#     measurement-integrity fact as much as a health one.
#     What is counted is every `USB disconnect` the kernel logged this
#     boot, with the device's bus address — not an assertion that the
#     modem is the unit's only USB device (not established). On the unit
#     measured, every one of them was the modem's.
check_usb_cycles() {
  if ! command -v dmesg >/dev/null 2>&1; then
    unk "usb: no dmesg on this unit — USB disconnects are not examined"
    return 0
  fi
  dmesg_out="$(dmesg 2>/dev/null)"
  if [ -z "$dmesg_out" ]; then
    unk "usb: dmesg read nothing — USB disconnects are not examined"
    return 0
  fi
  # BusyBox grep -c exits 1 on zero matches while printing the count: the
  # documented safe form reads the number, never the status.
  count="$(printf '%s\n' "$dmesg_out" | grep -c 'USB disconnect' || true)"
  case "$count" in
    ''|*[!0-9]*) unk "usb: the USB-disconnect count is not a number"; return 0 ;;
  esac
  if [ "$count" -eq 0 ]; then
    ok "usb: no USB disconnect recorded this boot"
    return 0
  fi
  # `<bus address>@<kernel seconds>` for each disconnect: what disconnected,
  # and when. The first six, then how many more.
  where="$(printf '%s\n' "$dmesg_out" \
    | sed -n 's/^\[ *\([0-9.]*\)\] *\(usb [0-9a-zA-Z.-]*\): USB disconnect.*/\2@\1/p' \
    | head -6 | tr '\n' ' ')"
  where="${where% }"
  if [ "$count" -gt 6 ]; then where="$where (+$((count - 6)) more)"; fi
  warn "usb: $count USB disconnect(s) this boot (${where:-device and time unreadable}) — on the unit measured 2026-12-11 these were the modem re-enumerating, which the daemon's recovery counters never see (#1126): every cycle resets the modem's interface uptime, so interface uptime is not session lifetime"
  return 0
}

# 10. The clock: at the host's time, and in UTC (the stamps at-session-verdict.py
#     places replies by are UTC).
check_clock() {
  if [ -n "$NOW" ]; then
    off=$(( $(date +%s) - NOW ))
    if [ "$off" -lt 0 ]; then off=$((0 - off)); how="behind"; else how="ahead of"; fi
    if [ "$off" -gt "$SLOP" ]; then
      warn "clock: the unit is ${off}s $how the host (at the moment of the ssh). at-session-verdict.py places a reply by time with ${SLOP}s of slop: read across this offset, it blames the wrong command"
    else
      note "clock: the unit is within ${off}s of the host"
    fi
  fi
  z="$(date +%z)"
  if [ "$z" = "+0000" ]; then
    note "clock: local time is UTC — logread stamps are UTC, as at-session-verdict.py assumes"
  else
    warn "clock: local time is $z — logread stamps are local time, and at-session-verdict.py assumes UTC"
  fi
  return 0
}

# 11. The card tooling, when it is installed: the same closure test a session
#     runs first. Nothing is asked of the card: the loader is the arbiter.
check_tooling() {
  if [ ! -f "$GATES" ]; then
    note "lpac bundle: the pre-flight gates are not installed at $GATES; they are streamed when a session needs them"
    return 0
  fi
  out="$(sh "$GATES" gate_closure </dev/null 2>&1)"; rc=$?
  if [ "$rc" -eq 0 ]; then
    ok "lpac bundle: closure proven by the installed pre-flight gates (gate_closure)"
  else
    bad "lpac bundle: the installed pre-flight gates refuse it (gate_closure, exit $rc). Reinstall it: docs/NR7101-ESIM-PLAYBOOK.md"
    printf '%s\n' "$out" | grep . | while IFS= read -r l; do note "gates say: $l"; done
  fi
  return 0
}

# 12. With --probe only: does anything pass? Three pings to a public address
#     through the l3 device, and one DNS lookup put to the line's own resolver.
#     Not the gateway: on the unit's network the gateway and the resolver
#     answer no ping while everything else passes (read 2026-12-05), so a
#     gateway that is silent is not a finding. Only the ping is bound to the
#     device, so only the ping is the line's verdict: 3 of 3 passes, 1 or 2
#     is a warning, none is a failure. A ping that cannot start is none of
#     these: BusyBox ping says `bad address '<name>'` for a device that is
#     not a netdev here and for a target that does not resolve, and exits 1
#     like three lost pings (conwrt#1103) — that is UNKNOWN, the gate's
#     error, never the line's verdict. The lookup cannot be bound without a
#     write (no `nslookup -I` on this image): the kernel routes it by its
#     preferred default, which on a unit with two defaults need not be this
#     line's. A resolver that answers says names resolve from this unit and
#     nothing about the line (conwrt#1097): it gets its own line, with the
#     way the kernel says it went, and it never weighs on the ping.
check_probe() {
  for if in $IFS_CTX; do
    [ "$(field_of "@.contexts[\"$if\"].state")" = CONNECTED ] || continue
    netifd "$if" || continue
    dev="$(nf '@.l3_device')"
    dns="$(nf '@["dns-server"][0]')"
    if [ -n "$dns" ] && nslookup "$PROBE_NAME" "$dns" </dev/null >/dev/null 2>&1; then
      dns_ok=1; ok "probe: $PROBE_NAME resolves through the line's resolver"
    else
      dns_ok=0; bad "probe: $PROBE_NAME does not resolve through the line's resolver"
    fi
    if [ -n "$dns" ]; then
      way="$(ip -4 route get "$dns" </dev/null 2>/dev/null)"
      if [ -n "$way" ] && ! printf '%s\n' "$way" | grep -q -E -- " dev $dev( |\$)"; then
        other="$(printf '%s\n' "$way" | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)"
        note "probe: the lookup to the resolver goes through ${other:-another device}, the kernel's preferred way, not through $dev: the line about names is about this unit, not about the line"
      fi
    fi
    # Both streams, and into a variable: the doctor writes nothing. What ping
    # says about a name it cannot use is on stderr; read as a count of
    # replies it is 0 of 3, the line's verdict for a gate that named a
    # netdev the image does not have (conwrt#1103).
    pout="$(ping -c 3 -W 2 -I "$dev" "$PROBE_TARGET" </dev/null 2>&1)"
    said="$(printf '%s\n' "$pout" | grep 'bad address' | head -1)"
    got="$(printf '%s\n' "$pout" | grep -c ' bytes from ')"
    if [ -n "$said" ]; then
      unk "probe: could not run ($said) — $dev, the device netifd names for the line, is not a netdev on this unit, or $PROBE_TARGET does not resolve. That is a gate error, not packet loss: the gate is wrong for this image, not the line. A gate that names the ECM netdev usb0 on a wwand unit says exactly this (conwrt#1103)"
    elif [ "$got" -eq 3 ]; then ok "probe: 3 of 3 replies from $PROBE_TARGET through $dev"
    elif [ "$got" -gt 0 ]; then
      warn "probe: $got of 3 replies from $PROBE_TARGET through $dev: the line carries traffic (a reply came back through the device), but $((3 - got)) of 3 pings drew no reply"
    elif [ "$dns_ok" = 1 ]; then
      bad "probe: 0 of 3 replies from $PROBE_TARGET through $dev — no reply came back through the device. The ping is bound to the device, so this is the line's verdict whatever the resolver answered (conwrt#1097). ICMP may be blocked on this network: a TCP test bound to $dev as a device, not to its address, is the next rung"
    else
      bad "probe: 0 of 3 replies from $PROBE_TARGET through $dev and no name resolves — the context is up and next to nothing passes. $INIT restart, then look at the modem"
    fi
  done
  return 0
}

# -------------------------------------------------------------------- main
# -------------------------------------------------------------------- the run
# Everything that runs sits in one function, called from the last line: a
# streamed script is read in chunks, and whatever is still unread when a
# command runs is what a command that reads stdin would eat.
main() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --probe) PROBE=1 ;;
      --full) FULL=1 ;;
      --now) shift; [ $# -gt 0 ] || { usage >&2; exit 4; }; NOW="$1"; NOW_GIVEN=1 ;;
      -h|--help) usage; exit 0 ;;
      *) usage >&2; exit 4 ;;
    esac
    shift
  done
  if [ "$NOW_GIVEN" = 1 ]; then
    case "$NOW" in ''|*[!0-9]*) echo "wwand-doctor.sh: --now takes the host's epoch seconds" >&2; exit 4 ;; esac
  fi

  up="$(cut -d' ' -f1 "$PROC_ROOT/uptime" 2>/dev/null | cut -d. -f1)"
  board="$(cat /tmp/sysinfo/board_name 2>/dev/null)"
  note "unit: up $(dur "$up")${board:+, board $board}; probe $( [ "$PROBE" = 1 ] && echo on || echo off ); addresses $( [ "$FULL" = 1 ] && echo shown || echo withheld )"

  check_daemon
  check_window
  check_port
  if [ -n "$JS" ]; then
    check_modems
    check_line
    check_netifd
    check_health
    check_card
  else
    unk "the daemon's status was not read: modem, line, address, route, counters and card are not examined"
  fi
  check_log
  check_usb_cycles
  check_clock
  check_tooling
  [ "$PROBE" = 1 ] && check_probe

  if [ "$FAILS" -gt 0 ]; then verdict="not normal: $FAILS failed"; code=1
  elif [ "$UNKNOWNS" -gt 0 ]; then verdict="cannot say: $UNKNOWNS unknown, nothing failed"; code=2
  elif [ "$WARNS" -gt 0 ]; then verdict="healthy with $WARNS warning(s)"; code=3
  else verdict="normal"; code=0; fi
  emit VERDICT "$verdict (failed $FAILS, unknown $UNKNOWNS, warnings $WARNS)"
  exit "$code"
}

main "$@"
