#!/bin/sh
# nr7101-esim-gates.sh — the pre-flight gates for the NR7101 eSIM install path.
#
# WHY THIS FILE EXISTS
# Every one of these gates is a mistake that was paid for at least once. They
# live here, executable and version-controlled, instead of in prose, because a
# documented gate that nobody runs is the same as no gate at all.
#
# Each function returns 0 (pass) or non-zero (fail) and prints a one-line
# verdict. `run_all` runs them in order and aborts on the first failure — the
# ordering matters: a transport that cannot read must not be asked to install.
#
# SAFETY ENVELOPE
#   * Nothing here writes to the card. The only state-changing call is
#     `gate_cold_repower`, which is OPT-IN (--repower) and powers the SIM down
#     and back up — the documented recovery for a latched ISD-R session.
#   * No purchase, no download, no activation code is consumed by any gate.
#   * Every gate that reads a number prints it; none assume a value.
#   * uqmi is refused while anything else holds the QMI control device. There
#     is no override for that: two readers take each other's replies
#     (conwrt#970 — it most likely left an eUICC answering SW=6A81 until the
#     SIM slot was toggled). `qmi_owners` prints who holds the device.
#   * lpac is refused while anything else holds the AT port, for the same
#     reason (conwrt#977 — 4 of 8 card sessions beside a daemon lost a reply).
#     There is no override for that either. `at_owners` prints who holds it.
#
# USAGE
#   scp nr7101-esim-gates.sh root@<router>:/usr/libexec/nr7101-esim-gates.sh
#   ssh root@<router> 'sh /usr/libexec/nr7101-esim-gates.sh run_all'
#   ssh root@<router> 'sh /usr/libexec/nr7101-esim-gates.sh gate_cold_repower'
#   ssh root@<router> 'sh /usr/libexec/nr7101-esim-gates.sh qmi_owners'
#   ssh root@<router> 'sh /usr/libexec/nr7101-esim-gates.sh at_owners'
#   sh nr7101-esim-gates.sh gate_diagnostics     # on the host relay.py runs on
#   sh nr7101-esim-gates.sh preflight --host <unit>   # HOST-SIDE: the full
#       download verdict (the esim library's gates, facts gathered over ssh).
#       With --collect-cold-reset it re-powers the eUICC first, every uqmi
#       holder-checked below, and writes the bound evidence record.
#
# The gates are deliberately POSIX sh + BusyBox only: this image has no bash,
# no `stat`, no `readelf`, no `timeout` applet and no fractional `sleep`.

set -u

LPAC_HOME="${LPAC_HOME:-/opt/converge-r3}"
LPAC_BIN="${LPAC_BIN:-$LPAC_HOME/bin/lpac}"
APDU_DEV="${APDU_DEV:-/dev/ttyUSB2}"
WDM_DEV="${WDM_DEV:-/dev/cdc-wdm0}"
# Where the holder scan looks. Overridable only so the test suite can stage
# processes that hold the device.
PROC_ROOT="${PROC_ROOT:-/proc}"
# Any dynamically linked program the loader can start with the driver
# preloaded. Overridable only so the test suite can observe the probe.
TRUE_BIN="${TRUE_BIN:-/bin/true}"
ISDR_AID="${ISDR_AID:-a0000005591010ffffffff8900000100}"

# Expected artifact identity. Blank = do not check (a hash you have not been
# given is worse than no check: it fails for the wrong reason).
LPAC_SHA256_EXPECTED="${LPAC_SHA256_EXPECTED:-}"

say()  { printf '[gate] %s\n' "$*"; }
pass() { printf '[gate] PASS  %s\n' "$*"; return 0; }
fail() { printf '[gate] FAIL  %s\n' "$*"; return 1; }

# lpac needs its driver home and lib dir; the layout differs between the
# converge release (/opt/converge-r3/{bin,lib/lpac}) and the flat r484 build.
#
# THE TRAP THIS AVOIDS: LPAC_DRIVER_HOME must point at the directory that
# CONTAINS driver/ — i.e. .../lib/lpac, not the install root. Pointing it at the
# root makes lpac report "No APDU driver found", which reads exactly like a
# missing or broken driver bundle and sends you hunting the wrong fault. This
# was hit live while writing this script; the resolver therefore DISCOVERS the
# directory instead of assuming it.
lpac_home_dir() {
  for cand in "$LPAC_HOME/lib/lpac" "$LPAC_HOME"; do
    [ -d "$cand/driver" ] && { echo "$cand"; return 0; }
  done
  return 1
}

lpac_env() {
  home="$(lpac_home_dir)" || { echo ""; return 0; }
  if [ -d "$home/lib" ]; then
    echo "LPAC_DRIVER_HOME=$home LD_LIBRARY_PATH=$home/lib"
  else
    echo "LPAC_DRIVER_HOME=$home"
  fi
}

# The only way this script runs lpac. The one-reader law for the AT port is
# consulted HERE, so that no gate can forget it (see "the one-reader law (AT)");
# the reason goes to stderr, and a caller that captures it sees it in the reply.
#
# The two diagnostic switches (LPAC_APDU_DEBUG, LPAC_DEBUG_ES10B) go through on
# the same terms as the backend settings above, with ONE difference: they get
# no default. relay.py, which runs the paid step, forwards each only when it is
# set in its own environment, so a read here must show exactly the APDU lines
# the download will show — a default of "on" on this line would make a gates
# run look diagnosed while the paid step ran blind. gate_diagnostics is the
# gate for them; this line only keeps the two honest with each other.
# shellcheck disable=SC2046
lpac() {
  at_check FAIL >&2 || return 1
  env $(lpac_env) \
      LPAC_APDU="${LPAC_APDU:-at_csim}" \
      LPAC_APDU_AT_HEX="${LPAC_APDU_AT_HEX:-UPPER}" \
      LPAC_APDU_AT_DEVICE="$APDU_DEV" \
      ${LPAC_APDU_DEBUG:+LPAC_APDU_DEBUG="$LPAC_APDU_DEBUG"} \
      ${LPAC_DEBUG_ES10B:+LPAC_DEBUG_ES10B="$LPAC_DEBUG_ES10B"} \
      "$LPAC_BIN" "$@"
}

# Settle between consecutive lpac invocations.
#
# MEASURED, NOT GUESSED: two lpac runs back-to-back on this modem family fail
# the second one with euicc_init / "no +CSIM response", because the serial port
# has not released the previous session. Ten seconds from the completion of the
# prior call is what the bench settled on. A single retry after a settle also
# rescues the case where the port release is slower than usual.
#
# This matters most in Ansible because tasks run back-to-back with no operator
# pause, so a role that omits the settle turns a working sequence into a
# failure. The gate script owns this so every caller gets it.
lpac_settle() {
  s="${LPAC_SETTLE:-10}"
  [ "$s" -gt 0 ] 2>/dev/null || return 0
  sleep "$s"
}

# Run lpac with one settle-and-retry on the contention signature. Only the
# AT-contention error is retried; anything else is returned immediately so a
# real failure is not masked by a second attempt.
lpac_stable() {
  out="$("$@" 2>&1)"
  case "$out" in
    *euicc_init*|*"no +CSIM response"*)
      lpac_settle
      out="$("$@" 2>&1)"
      ;;
  esac
  printf '%s\n' "$out"
}

# ---------------------------------------------------------------- G0: artifact
# Gate 0: the binary runs at all, and is the artifact we think it is.
# The sha256 check exists because a stale tarball wasted a whole session: the
# release was re-uploaded with a fix, and the old extract was still in place,
# so a fixed defect kept being re-reported. An unverified binary is a variable
# that looks like a constant.
gate_artifact() {
  [ -x "$LPAC_BIN" ] || { fail "lpac not executable at $LPAC_BIN"; return 1; }
  if [ -n "$LPAC_SHA256_EXPECTED" ]; then
    # sha256sum IS present on this image (base-files depends on it);
    # md5sum is not, and the fleet rule is sha256 for that reason.
    got="$(sha256sum "$LPAC_BIN" | cut -d' ' -f1)"
    [ "$got" = "$LPAC_SHA256_EXPECTED" ] || {
      fail "lpac sha256 $got != expected $LPAC_SHA256_EXPECTED"
      return 1
    }
    pass "artifact $got matches expectation"
  else
    pass "artifact present (no expected sha256 supplied)"
  fi
}

# --------------------------------------------------------------- G0b: closure
# Gate 0b: every shared object the bundle needs actually loads.
# `ldd` on the curl HTTP driver is the cheap whole-closure test: it walks
# NEEDED recursively, so a missing transitive library shows up here rather
# than as "symbol not found" at the moment an install is attempted.
# This is the gate that would have caught the two release defects:
#   1. libcurl.so.4 -> libcurl.so.4.8.0 (dangling symlink; target not shipped)
#   2. libatomic.so.1 (needed by libssl/libcrypto; in neither bundle nor base)
gate_closure() {
  drv=""
  for d in "$LPAC_HOME/lib/lpac/driver" "$LPAC_HOME/driver"; do
    [ -f "$d/driver_http_curl.so" ] && drv="$d/driver_http_curl.so" && break
  done
  # No curl driver means the closure cannot be proven, and the paid download
  # needs that driver. This gate fails closed like the others.
  [ -n "$drv" ] || { fail "no curl driver under $LPAC_HOME — closure cannot be proven"; return 1; }

  # dangling symlinks are invisible to ldd (it reports the resolved name), so
  # check them explicitly first
  libdir="$(dirname "$drv")/../lib"
  [ -d "$libdir" ] || libdir="$(dirname "$LPAC_HOME")/lib/lpac/lib"
  if [ -d "$libdir" ]; then
    for f in "$libdir"/*; do
      [ -L "$f" ] || continue
      [ -e "$f" ] || { fail "dangling symlink: $f -> $(readlink "$f")"; return 1; }
    done
  fi

  # ldd answers in two formats. glibc prints "\tlibatomic.so.1 => not found"
  # on stdout. musl (OpenWrt) is the loader itself: it prints "Error loading
  # shared library X: No such file or directory (needed by Y)" on STDERR and
  # exits 127, and never prints "not found". So read the status and BOTH
  # streams; a stderr-discarding grep for "not found" cannot fail there.
  # shellcheck disable=SC2046
  out="$(env $(lpac_env) ldd "$drv" 2>&1)"; rc=$?
  case "$out" in
    *'not found'*|*'Error loading shared library'*)
      printf '%s\n' "$out" | grep -E 'not found|Error loading shared library' | head -5
      fail "closure: unresolved librar(ies) in $drv"
      return 1 ;;
  esac
  [ "$rc" -eq 0 ] || {
    printf '%s\n' "$out" | tail -5
    fail "closure: ldd exited $rc for $drv"
    return 1
  }

  # The arbiter is the loader itself. Preloading the driver forces every
  # NEEDED entry (its own and the transitive ones) to resolve now, and one
  # that cannot resolve fails the process: status 127, "Error relocating
  # driver_http_curl.so: libatomic.so.1: ..." (r2 on a clean NR7101).
  # What the probe cannot prove, and why ldd comes first: a preload the
  # loader cannot load is SKIPPED, in silence, with status 0 (musl 1.2.5,
  # measured 2026-12-04: a nonexistent path, a text file, /dev/null,
  # busybox, a kernel module). ldd is what refuses those, so the probe's
  # status is evidence only after it, and only together with an empty
  # output: exit 0 AND nothing printed (#966).
  # There is no positive control for the probe on a healthy unit, so it
  # rests on that recorded failure, not on a self-test (#981).
  # shellcheck disable=SC2046
  perr="$(env $(lpac_env) LD_PRELOAD="$drv" "$TRUE_BIN" 2>&1)"; prc=$?
  if [ "$prc" -ne 0 ] || [ -n "$perr" ]; then
    printf '%s\n' "$perr" | tail -5
    fail "closure: loader could not preload $(basename "$drv") (rc $prc)"
    return 1
  fi
  pass "closure complete (ldd clean, loader preloads $(basename "$drv"))"
}

# ----------------------------------------------------------------- G1: transport
# Gate 1: the card answers over the APDU transport. chip info reads the EID and
# EUICCInfo2, so a pass proves transport + card in one call.
# NOTE on drivers: LPAC_APDU=at (AT+CGLA) is upstream's "for demo purposes only"
# backend and is slated for removal; at_csim (AT+CSIM) is the supported one.
# A 255-byte STORE DATA block becomes a ~530-char CGLA line, which is not the
# proven carrier on the RG502Q. This gate asserts the driver, not just a reply.
# It also asserts the backend and the hex case, before the first call: the
# paid step must run with the ones the gates validated, and a backend nobody
# has run on a unit is not a pass, whatever chip info answers (it used to be a
# note). LPAC_APDU_AT_HEX upper-cases the APDUs only when it reads UPPER, in
# any case; any other value leaves them as sent, silently.
gate_transport() {
  case "${LPAC_APDU:-at_csim}" in
    at_csim) : ;;
    at) fail "LPAC_APDU=at is the demo backend — use at_csim (see header)"; return 1 ;;
    *)  fail "LPAC_APDU='${LPAC_APDU}' is not a backend validated on a unit — only at_csim is"; return 1 ;;
  esac
  case "$(printf '%s' "${LPAC_APDU_AT_HEX:-UPPER}" | tr 'a-z' 'A-Z')" in
    UPPER|LOWER) : ;;
    *) fail "LPAC_APDU_AT_HEX='${LPAC_APDU_AT_HEX}': only UPPER or LOWER — anything else silently sends lower-case hex"; return 1 ;;
  esac
  say "backend at_csim, APDU hex case ${LPAC_APDU_AT_HEX:-UPPER}"

  lpac_settle
  out="$(lpac_stable lpac chip info 2>&1 | tail -2)"
  case "$out" in
    *'"code":0'*) pass "chip info code:0" ;;
    *) fail "chip info: $out"; return 1 ;;
  esac
}

# ---------------------------------------------------------- G1b: diagnostics
# Gate 1b: both lpac diagnostic switches are set — and not blank.
#
# WHY THIS IS A GATE. relay.py forwards LPAC_APDU_DEBUG and LPAC_DEBUG_ES10B to
# the unit's lpac only when they are set in ITS OWN environment, and without
# them the lpac trace carries no APDU lines. A download whose driver is dead
# then reports a bare error and nothing shows why. That is how an activation
# code was lost once: the driver was dead and nobody could see it. No other
# gate in this file fails when they are unset, so a run that passes every
# other gate can still spend its code blind.
#
# WHERE IT RUNS: in the environment relay.py reads — the host the provisioner
# runs on (`sh nr7101-esim-gates.sh gate_diagnostics` there). Streamed to the
# unit with `sh -s --` it would read the unit's login environment, which is
# not the one the relay forwards from. That is why it is not part of run_all:
# run_all is a unit-side sequence.
#
# Blank is as good as unset. relay.py forwards a value only when it is
# non-empty, so an empty switch never reaches lpac, and a value of blanks only
# is one the relay refuses to forward. Neither shows an APDU line.
#
# It calls nothing: no lpac, no uqmi, no port. Every switch that is off is
# named, as unset or as blank.
gate_diagnostics() {
  bad=""
  if ! diag_on "${LPAC_APDU_DEBUG:-}"; then
    [ -n "${LPAC_APDU_DEBUG+x}" ] && how="blank" || how="unset"
    bad="$bad${bad:+, }LPAC_APDU_DEBUG ($how)"
  fi
  if ! diag_on "${LPAC_DEBUG_ES10B:-}"; then
    [ -n "${LPAC_DEBUG_ES10B+x}" ] && how="blank" || how="unset"
    bad="$bad${bad:+, }LPAC_DEBUG_ES10B ($how)"
  fi
  [ -z "$bad" ] || {
    fail "diagnostics off — $bad — without both the lpac trace shows no APDU lines and a failed download is spent blind; export LPAC_APDU_DEBUG=1 and LPAC_DEBUG_ES10B=1 in the environment of the run"
    return 1
  }
  pass "diagnostics on: LPAC_APDU_DEBUG=$LPAC_APDU_DEBUG LPAC_DEBUG_ES10B=$LPAC_DEBUG_ES10B"
}

# 0 when the diagnostic switch whose value is $1 is on (see gate_diagnostics).
diag_on() { [ -n "$(printf '%s' "$1" | tr -d ' \t\r\n')" ]; }

# ------------------------------------------------------------ G2: card empty/known
# Gate 2: the profile list is readable AND parseable.
#
# This is the gate that broke the public provisioner: it required the word
# "iccid" in the profile list, which is correct for a unit that already has a
# profile and impossible for an EMPTY eUICC — the one situation the gate exists
# to protect. `profile list` returning {"code":0,"data":[]} is a successful
# read of a healthy empty card, not a transport failure.
# So: assert code:0 (the read worked) and record the profile count separately.
gate_card_readable() {
  lpac_settle
  out="$(lpac_stable lpac profile list 2>&1 | tail -2)"
  case "$out" in
    *'"code":0'*) : ;;
    *) fail "profile list: $out"; return 1 ;;
  esac
  # The count is read from the reply's JSON line, wherever it sits among the
  # two kept: the other is kept for a failure's sake.
  n="$(printf '%s\n' "$out" | grep '"code":0' | grep -o '"iccid"' | grep -c . || true)"
  pass "profile list code:0, ${n:-0} profile(s) installed"
}

# --------------------------------------------------------- G2b: notification queue
# Gate 2b: the pending-notification queue is readable.
# A non-empty queue before an install means a previous operation left PIRs
# undrained. `notification process -a -r` clears them (the -r is mandatory:
# without it lpac delivers but leaves the entries on the card).
gate_notifications() {
  lpac_settle
  out="$(lpac_stable lpac notification list 2>&1 | tail -2)"
  case "$out" in
    *'"code":0'*) pass "notification list code:0" ;;
    *) fail "notification list: $out"; return 1 ;;
  esac
}

# ------------------------------------------------- the one-reader law (QMI)
# uqmi is refused while anything else holds the QMI control device.
#
# PAID FOR (2026-12-04, conwrt#970): uqmi and a daemon such as wwand both open
# /dev/cdc-wdm0 directly, and the cdc-wdm driver hands each reply to whichever
# reader reads first. A "read-only" probe next to a running daemon is therefore
# not harmless: it loses its own replies ("Request timed out / Failed to
# connect to service") AND takes the daemon's. Three such probes overlapped
# wwand's hourly eIM poll; most likely they took the answers to its two UIM
# OPEN_LOGICAL_CHANNEL requests, and the eUICC then answered SW=6A81 to every
# MANAGE CHANNEL until the SIM slot was toggled (bench session log, private).
# So "Failed to connect to service" can mean "someone else holds the device",
# not only "the service is down" — and a modem reset does not fix what follows.
#
# The check is by file descriptor, not by process name: whatever holds the
# device is a second reader — wwand runs as "ucode", and a probe orphaned days
# ago can still hold a deleted inode. wwand is also named from ubus, for the
# moment between two opens when its descriptor is closed.
#
# There is deliberately no override variable. The remedy is to stop the holder
# or, on a wwand unit, not to use uqmi at all. This is a point-in-time check:
# it catches the standing cases, not a process that opens the device a moment
# later.
# One line per process that holds device $1, or nothing. Exit 2 with a reason
# on stdout means the scan itself is blind, which is "unknown", never "free".
dev_holders() {
  scan="$(ls -l "$PROC_ROOT"/[0-9]*/fd/* 2>/dev/null)"
  seen="$(printf '%s\n' "$scan" | grep -c -- ' -> ')"
  [ "$seen" -gt 0 ] 2>/dev/null \
    || { printf 'the holder scan under %s saw no file descriptors\n' "$PROC_ROOT"; return 2; }
  # The target is matched as a prefix so a deleted inode ("... (deleted)")
  # counts: that is what an orphaned probe holds after a modem re-enumeration.
  pids="$(printf '%s\n' "$scan" | grep -F -- " -> $1" \
           | sed -n 's=^.*/\([0-9][0-9]*\)/fd/[0-9][0-9]* -> .*$=\1=p' | sort -u)"
  for pid in $pids; do
    # the shell running this script is not "another reader"
    [ "$pid" = "$$" ] && continue
    # 2>/dev/null FIRST: a process that exits between the scan and this read
    # makes the input redirection fail, and that is not worth a line. The
    # NULs AND newlines go: a multi-line command line must not break the
    # one-line-per-holder format.
    cmd="$(tr '\0\n' '  ' 2>/dev/null < "$PROC_ROOT/$pid/cmdline" | cut -c1-90)"
    printf '%s %s%s\n' "$pid" "$(cat "$PROC_ROOT/$pid/comm" 2>/dev/null || echo '?')" "${cmd:+ ($cmd)}"
  done
  return 0
}

qmi_holders() {
  # Prints one line per holder of the QMI control device, or nothing when
  # nobody holds it (exit 0 in both cases — callers test the OUTPUT). Exit 2
  # with a reason means the scan itself is blind, which is "unknown", never
  # "free".
  dev_holders "$WDM_DEV" || return $?
  if command -v ubus >/dev/null 2>&1 && ubus list 2>/dev/null | grep -qx wwand; then
    printf '%s\n' "wwand (ubus object registered — it opens $WDM_DEV itself)"
  fi
  return 0
}

# 0 when uqmi may open the device. Otherwise prints why, under the verdict word
# $1 ("FAIL" for a gate that stops there, "WARN" for one that continues), and
# returns 1.
qmi_check() {
  holders="$(qmi_holders)"; rc=$?
  [ "$rc" -eq 0 ] && [ -z "$holders" ] && return 0
  if [ "$rc" -eq 0 ]; then
    printf '[gate] %s  uqmi not run — %s is held by another reader:\n' "$1" "$WDM_DEV"
    printf '%s\n' "$holders" | sed 's/^/[gate]       /'
  else
    printf '[gate] %s  uqmi not run — %s; the state of %s is unknown\n' "$1" "$holders" "$WDM_DEV"
  fi
  say "one reader per control device: two readers take each other's replies (conwrt#970). Stop the holder — on a wwand unit, do not use uqmi"
  return 1
}

# The only way this script runs uqmi. The reason goes to stderr, so a caller
# capturing stdout (an IMEI, a SIM state) never mistakes it for a reply.
uqmi() {
  qmi_check FAIL >&2 || return 1
  command uqmi "$@"
}

# For callers over ssh (`sh -s -- qmi_owners`): one word — free / held /
# unknown — then the holders. The exit status carries the same verdict.
qmi_owners() {
  holders="$(qmi_holders)"; rc=$?
  if [ "$rc" -ne 0 ]; then printf 'unknown\n%s\n' "$holders"; return 2; fi
  if [ -n "$holders" ]; then printf 'held\n%s\n' "$holders"; return 1; fi
  printf 'free\n'
  return 0
}

# ------------------------------------------------- the one-reader law (AT)
# lpac is refused while anything else holds the AT port the card answers on.
#
# PAID FOR (2026-12-05, conwrt#977): a daemon such as wwand registers a reader
# on the AT port for the life of its process and reads whenever data arrives,
# not only when it polls. Linux hands each reply to whichever reader reads
# first, so a second opener does not get a copy of the reply; it gets a coin
# toss. On 2026-12-05, 4 of 8 card sessions run beside the daemon lost at
# least one reply. Each loss costs an AT timeout (30 s). A lost reply to a
# channel OPEN costs more: lpac never learns the channel number, cannot close
# it, and the card answers SW=6A81 to the next MANAGE CHANNEL. In a paid
# download the lost reply is the last thing the code bought.
#
# Timing the session against the daemon's poll does not help — the reader is
# not the poll. The remedy is the window: stop the holder, run, start it
# again, with its restart armed BEFORE the stop so it comes back whatever
# happens to the shell that stopped it. On the bench unit that window took 4 s
# to release the port and 5 s to get the line back, and the card kept its
# state across it.
#
# The decision is by file descriptor. Unlike the QMI check, a wwand registered
# on ubus is NOT counted as a holder here: the daemon holds the AT port from
# its own start-up for the life of the process (every read of a running unit
# showed its descriptor), so a registered wwand with no descriptor on the port
# is a daemon that is not managing this modem. That is a note on a PASS, not a
# refusal; the descriptor is the fact.
#
# Like the QMI check this is a point-in-time check: it catches the standing
# holder, not a process that opens the port a moment later.

# For callers over ssh (`sh -s -- at_owners`): one word — free / held /
# unknown — then the holders (or a note). The exit status carries the verdict.
at_owners() {
  holders="$(dev_holders "$APDU_DEV")"; rc=$?
  if [ "$rc" -ne 0 ]; then printf 'unknown\n%s\n' "$holders"; return 2; fi
  if [ -n "$holders" ]; then printf 'held\n%s\n' "$holders"; return 1; fi
  if command -v ubus >/dev/null 2>&1 && ubus list 2>/dev/null | grep -qx wwand; then
    printf 'free\nwwand is registered on ubus and holds no descriptor on %s: it is not managing this modem\n' "$APDU_DEV"
  else
    printf 'free\n'
  fi
  return 0
}

# The tail of the last line of both AT refusals. "Stop the holder, armed
# first" is a recipe whose arming is left to whoever reads it: on a unit that
# runs wwand one command is that recipe (the playbook: "The daemon-stop window
# as a command"). It shares that line on purpose — see at_check.
AT_WINDOW_WAY=' — on a unit that runs wwand that is one command: tools/nadanada/wwand-window.sh (open <tag> 480 before the session, close <tag> after it)'

# 0 when lpac may open the port. Otherwise prints why, under the verdict word
# $1, and returns 1.
at_check() {
  holders="$(dev_holders "$APDU_DEV")"; rc=$?
  [ "$rc" -eq 0 ] && [ -z "$holders" ] && return 0
  if [ "$rc" -eq 0 ]; then
    # The first holder shares the headline's line, and the refusal is two
    # lines and no more: every gate keeps the tail of lpac's reply, two lines,
    # and a refusal that loses its own headline reads as an unnamed failure
    # (one that kept one line showed the law with nobody named, 2026-12-06).
    # Further holders follow indented.
    first="$(printf '%s\n' "$holders" | head -1)"
    rest="$(printf '%s\n' "$holders" | sed 1d)"
    printf '[gate] %s  lpac not run — %s is held by another reader: %s\n' "$1" "$APDU_DEV" "$first"
    [ -z "$rest" ] || printf '%s\n' "$rest" | sed 's/^/[gate]       /'
  else
    printf '[gate] %s  lpac not run — %s; the state of %s is unknown\n' "$1" "$holders" "$APDU_DEV"
  fi
  say "one reader per AT port: two readers take each other's replies (conwrt#977). Stop the holder for the session, its restart armed first, and start it again afterwards$AT_WINDOW_WAY"
  return 1
}

# The gate form: a verdict of its own before any card read, so that a port
# held by someone else never reads as a dead card or a broken bundle.
gate_at_port() {
  holders="$(dev_holders "$APDU_DEV")"; rc=$?
  if [ "$rc" -ne 0 ]; then
    fail "AT port $APDU_DEV is unknown — $holders (unknown is never free)"
    return 1
  fi
  if [ -n "$holders" ]; then
    printf '[gate] FAIL  AT port %s is held by another reader:\n' "$APDU_DEV"
    printf '%s\n' "$holders" | sed 's/^/[gate]       /'
    say "one reader per AT port: two readers take each other's replies — 4 of 8 sessions lost one beside a daemon on 2026-12-05 (conwrt#977)"
    say "stop the holder for the session, its restart armed first, and start it again afterwards$AT_WINDOW_WAY"
    return 1
  fi
  pass "AT port $APDU_DEV is free: every card read below is its only reader"
}

# ---------------------------------------------------------------- G2c: IMEI path
# Gate 2c: the IMEI is obtainable for the -i argument.
#
# Three paths have been tried and only one works on this species with no wwand:
#   * AT+CGSN     — unreadable on this unit (raw tty writes got no digit run)
#   * ubus wwand  — requires wwand, which is NOT installed here
#   * uqmi DMS    — WORKS (verified on the bench unit)
# The download runs without -i if none work (the IMEI is optional in
# es10b_authenticate_server_r: `if (param_user->imei)`), but the check-digit
# nibble fix then goes unexercised, so a missing IMEI is a WARNING not a FAIL.
#
# Where wwand IS installed, "uqmi works" is not the question: it is the second
# reader (the one-reader law above). This gate checks before it calls, so the
# warning names the holder instead of reading as "no IMEI on this modem".
gate_imei() {
  if ! qmi_check WARN; then
    say "WARN  IMEI not read — the download will run without -i"
    return 0
  fi
  v="$(uqmi -t 8000 -d "$WDM_DEV" --get-imei 2>/dev/null | tr -d '"[[:space:]]')"
  case "$v" in
    ''|*[!0-9]*) say "WARN  IMEI not readable via uqmi — download will run without -i"; return 0 ;;
  esac
  [ "${#v}" -eq 15 ] && pass "IMEI readable via uqmi (15 digits)" \
                     || { say "WARN  IMEI '$v' is not 15 digits — not passing it as -i"; return 0; }
}

# ------------------------------------------------------------- G3: cold re-power
# Gate 3: a cold re-power of the ACTIVE eUICC, before any paid download.
#
# Why it is unconditional: `6985` (conditions of use not satisfied) on the first
# STORE DATA is a card-state refusal that survives reads. Reads do not prove a
# clean load session, so "profile list works" is not evidence the load will.
#
# TWO NAMESPACES — this is the trap this gate exists to prevent:
#   * AT (AT+QUIMSLOT) numbers the PHYSICAL slot. This card is 2.
#   * QMI numbers the LOGICAL slot. The same card is 1.
# wwand's src-ucode/sim.uc (`uim_slot()`) states QMI logical-channel operations
# address the logical slot while the public APDU API takes a physical one, and an
# active physical slot 2 maps to logical 1.
#
# Measured on this unit (read-only, no mutation):
#   AT+QUIMSLOT? -> 2   | uqmi --uim-get-sim-state -> card_slot 1
#   uqmi --uim-channel-open <ISD-R AID> --uim-slot=1 -> sw1=144 sw2=0 (=9000)
# The 9000 on an ISD-R SELECT is what proves logical slot 1 IS the eUICC: a
# plain SIM refuses that AID. So the slot argument here is 1, NOT the 2 that AT
# reports — and a switch aimed at the AT number would have toggled the OTHER
# card.
#
# The upstream checklist's `--uim-switch-slot` verb does not exist in the stock
# uqmi on 25.12.4; --uim-power-off/--uim-power-on with --uim-slot is the door
# that does, and is verified here (card genuinely disappears, returns in ~5 s).
SIM_SLOT="${SIM_SLOT:-1}"
REPOWER_SECS="${REPOWER_SECS:-20}"

gate_slot_identity() {
  # The one-reader law, before the first call: the refusal must say "the
  # device is held", not "the slot did not answer" — and gate_cold_repower,
  # which starts here, must stop before anything is powered off.
  qmi_check FAIL || return 1

  # Pre-flight 0 — the card's power state, BEFORE anything is asked of the
  # eUICC (#1137). A powered-off card makes the channel-open below answer
  # 'Invalid arguments given', which the verdict used to misread as a wrong
  # slot number — the gate's stated purpose. uqmi's --uim-get-sim-state
  # answers '{}' for a card that is off (measured 2026-12-11, bench DUT,
  # uqmi-2025.07.30~7914da43-r2); a card that is on carries state keys.
  #
  # The EXACT form that was measured — no --uim-slot on it, and the same
  # shape as the cold-repower probes below. Every slot-carrying verb in
  # this file that has been run on a unit carries the slot AFTER the verb;
  # a state read WITH a slot has not been run on one, and an unproven
  # option on a modem interface is a new probe (decode before probe).
  #
  # Advisory by design: ONLY a MEASURED '{}' (rc 0 — the #986 class: a
  # failed probe whose reply says {} is not a measurement) changes the
  # verdict. A state read that fails or answers anything else proceeds to
  # the channel-open — the open remains the proof, and environments where
  # state reads fail while the card answers (the cold-repower probe class)
  # are not this gate's business.
  state_out="$(uqmi -t 8000 -d "$WDM_DEV" --uim-get-sim-state 2>&1)"
  state_rc=$?
  state_flat="$(printf '%s' "$state_out" | tr -d ' \t\r\n')"
  if [ "$state_rc" -eq 0 ]; then
    case "$state_flat" in
      '{}')
        fail "the SIM state read answered {} — the measured answer for a card that is powered off (2026-12-11). Power the card on before proving slot $SIM_SLOT's identity; the slot number is not in question"
        return 1
        ;;
    esac
  fi

  # Pre-flight: confirm that logical slot SIM_SLOT really answers as an eUICC
  # BEFORE powering anything, so a wrong slot number is caught without mutation.
  #
  # One deliberate exception: a stale QMI-UIM logical channel (left behind by a
  # killed run) makes the open below fail with a misleading error, so channel 1
  # is closed first. A logical channel is a session with the card, not card
  # state; closing one changes nothing on the eUICC.
  uqmi -t 8000 -d "$WDM_DEV" --uim-channel-close --uim-slot="$SIM_SLOT" \
        --uim-channel-id=1 >/dev/null 2>&1 || true
  # The order here is the one that has been RUN on a unit: the slot after
  # the verb, as in the header above and as in every other slot-carrying
  # verb in this file (close, power-off, power-on). #1137 asks whether the
  # slot should come first, on the hypothesis that this uqmi build applies
  # options in order; that is unverified, and the proven forms all sit the
  # other way round — so the command is left as run until a card-on unit
  # can check the reordered form (#1137 ask 2, open).
  out="$(uqmi -t 10000 -d "$WDM_DEV" --uim-channel-open "$ISDR_AID" \
        --uim-slot="$SIM_SLOT" 2>&1)"
  # The answer with every space, tab, CR and newline removed. uqmi prints JSON in
  # the layout its libc likes: one line on the bench unit, four with a tab
  # before each key on the production unit (2026-12-07), where a real 9000
  # read as a FAIL while only spaces were removed.
  flat="$(printf '%s' "$out" | tr -d ' \t\r\n')"
  ch="$(printf '%s' "$out" | sed -n 's/.*"channel_id": *\([0-9]*\).*/\1/p' | head -1)"
  # Close what this gate opened BEFORE any verdict, pass or fail. The ISD-R
  # applet takes one logical channel: one left open makes every later
  # session's SELECT of the applet answer 6999, until the channel is closed
  # (2026-12-07: a false FAIL here did exactly that, repaired with this same
  # close by id).
  [ -n "$ch" ] && uqmi -t 8000 -d "$WDM_DEV" --uim-channel-close \
        --uim-slot="$SIM_SLOT" --uim-channel-id="$ch" >/dev/null 2>&1 || true
  # 9000 is BOTH bytes: sw1 144 and sw2 0. Matching sw1 alone let a
  # 61xx / 63Cx status through as a proven eUICC.
  #
  # `uqmi` pretty-prints its JSON across lines with tabs and embedded \r\n, so
  # the separator between the two fields is a newline, not just a space. The
  # first version of this stripped spaces only and therefore never matched its
  # own output: it printed `"sw1": 144, "sw2": 0` (which IS 9000) and then
  # reported "did not answer the ISD-R AID with 9000" in the same breath. Strip
  # ALL whitespace, including newlines and CRs, before matching.
  # uqmi rejecting the call is not a card answer (#1137 ask 3): the verdict
  # must never point at the slot number for it. Matched on the RAW output —
  # $flat strips whitespace and the message carries spaces.
  case "$out" in
    *'Invalid arguments given'*)
      fail "the slot-identity call was not made — uqmi rejected it: $out"
      return 1
      ;;
  esac
  case "$flat" in
    *'"sw1":144,"sw2":0'*) : ;;
    *) fail "logical slot $SIM_SLOT did not answer the ISD-R AID with 9000: $out"; return 1 ;;
  esac
  pass "logical slot $SIM_SLOT is the eUICC (ISD-R SELECT 9000)"
}

# Put the slot back the way the gate found it. Called on every failure path
# AFTER a power-off: a gate that leaves the eUICC powered off turns the next
# attempt into a transport hunt. The verdict stays FAIL; this only limits the
# damage and names the manual command.
restore_power() {
  if uqmi -t 15000 -d "$WDM_DEV" --uim-power-on --uim-slot="$SIM_SLOT" >/dev/null 2>&1; then
    say "RECOVER: power-on re-issued on logical slot $SIM_SLOT (card state not re-proven)"
  else
    say "RECOVER: power-on REFUSED — run by hand: uqmi -d $WDM_DEV --uim-power-on --uim-slot=$SIM_SLOT"
  fi
}

gate_cold_repower() {
  gate_slot_identity || return 1

  say "powering OFF logical slot $SIM_SLOT"
  uqmi -t 10000 -d "$WDM_DEV" --uim-power-off --uim-slot="$SIM_SLOT" >/dev/null 2>&1 \
    || { fail "uim-power-off refused"; return 1; }

  # PROVE the card is gone. This is the whole point: a "power-off" that returns
  # success while the card still answers is the state that has been mistaken for
  # a reset before.
  #
  # The ONLY reply that counts as gone is the measured no-card answer: uqmi
  # prints {} with no card application. Everything else keeps polling. A probe
  # that times out, fails or prints something unrecognized is NOT evidence of a
  # reset: read as "gone", it hands a latched session to the paid step.
  i=0
  gone=0
  last=none
  while [ "$i" -lt 10 ]; do
    s="$(uqmi -t 5000 -d "$WDM_DEV" --uim-get-sim-state 2>/dev/null)"; rc=$?
    s="$(printf '%s' "$s" | tr -d ' \n')"
    if [ "$rc" -eq 0 ] && [ "$s" = "{}" ]; then gone=1; break; fi
    last="rc=$rc reply=${s:-<empty>}"
    i=$((i + 1))
    sleep 1
  done
  [ "$gone" -eq 1 ] || {
    fail "card still answers after power-off — not a real reset (last probe: $last)"
    restore_power
    return 1
  }
  say "card confirmed absent after power-off (probe answered {})"

  sleep "$REPOWER_SECS"

  say "powering ON logical slot $SIM_SLOT"
  uqmi -t 15000 -d "$WDM_DEV" --uim-power-on --uim-slot="$SIM_SLOT" >/dev/null 2>&1 \
    || { fail "uim-power-on refused — the eUICC is POWERED OFF; run by hand: uqmi -d $WDM_DEV --uim-power-on --uim-slot=$SIM_SLOT"; return 1; }

  # AND PROVE IT CAME BACK. A power-on that returns success and leaves a dead
  # card turns the next paid download into a guaranteed failure.
  i=0
  while [ "$i" -lt 30 ]; do
    s="$(uqmi -t 5000 -d "$WDM_DEV" --uim-get-sim-state 2>/dev/null | tr -d ' \n')"
    case "$s" in
      *'"card_application_state":"ready"'*) pass "card ready again after ${i}s"; return 0 ;;
    esac
    i=$((i + 1))
    sleep 1
  done
  fail "card did not return to ready within 30s of power-on (slot is powered; check the card)"
}

# ------------------------------------------------------------------ run_all
# HOST-SIDE preflight: the full download verdict (the esim library).
#
# This is the ONE pre-flight surface for a paid download (conwrt#1355): the
# verdict module scripts/esim/download_gate.py is the library, and THIS
# script is the surface that calls it. The runbook and the stand-alone
# esim-preflight.py CLI of the felixfelix branches folded into this
# subcommand; they do not exist as separate entry points.
#
# It runs on the HOST (it execs python3, which the unit does not have) and
# gathers its facts over ssh: bundle closure, uqmi verbs, cold-reset
# evidence, WAN/relay/DP reachability. With --collect-cold-reset it powers
# the eUICC down and back up FIRST (uqmi, the holder scan in front of every
# call, no override) and writes the attempt-scoped record the verdict then
# consumes — so READY always rests on evidence minted in the same run, never
# on a file that predates it.
preflight() {
  here="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
  py="$here/../../scripts/esim/preflight.py"
  if [ ! -f "$py" ]; then
    fail "preflight: $py not found — run from a checkout (host-side subcommand; the unit has no python3)"
    return 2
  fi
  command -v python3 >/dev/null 2>&1 \
    || { fail "preflight: python3 not found — host-side subcommand"; return 2; }
  exec python3 "$py" "$@"
}

run_all() {
  repower=0
  # An unknown option used to mean "no re-power" with a passing verdict.
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --repower) repower=1 ;;
      *) fail "run_all: unknown argument '$1' — only --repower is accepted"; return 2 ;;
    esac
    shift
  done
  gate_artifact      || return 1
  gate_closure       || return 1
  gate_at_port       || return 1
  gate_transport     || return 1
  gate_card_readable || return 1
  gate_notifications || return 1
  gate_imei          || return 1
  if [ "$repower" -eq 1 ]; then
    gate_cold_repower || return 1
    say "ALL GATES PASSED (G3 cold re-power proven)"
  else
    say "READ GATES PASSED — G3 cold re-power NOT proven (pass --repower; it is required before a paid download)"
  fi
}

case "${1:-}" in
  run_all)            shift; run_all "$@" ;;
  preflight)          shift; preflight "$@" ;;
  gate_artifact)      gate_artifact ;;
  gate_closure)       gate_closure ;;
  gate_at_port)       gate_at_port ;;
  at_owners)          at_owners ;;
  gate_transport)     gate_transport ;;
  gate_diagnostics)    gate_diagnostics ;;
  gate_card_readable) gate_card_readable ;;
  gate_notifications) gate_notifications ;;
  gate_imei)          gate_imei ;;
  qmi_owners)         qmi_owners ;;
  gate_slot_identity) gate_slot_identity ;;
  gate_cold_repower)  gate_cold_repower ;;
  *) cat <<'USAGE'
nr7101-esim-gates.sh — pre-flight gates for the NR7101 eSIM install path

  run_all [--repower]   every gate in order; --repower enables G3
  preflight [opts]      HOST-SIDE: the full download verdict (esim library);
                        --host <unit> required; --collect-cold-reset re-powers
                        the card and writes the evidence record first
  gate_artifact         binary present (+ sha256 when LPAC_SHA256_EXPECTED set)
  gate_closure          no dangling symlinks / unresolved libs in the bundle
  gate_at_port          nobody else holds APDU_DEV (one reader per AT port, conwrt#977)
  at_owners             free / held / unknown, then whoever holds the AT port
  gate_transport        chip info code:0 over at_csim
  gate_diagnostics      both diagnostic switches set (run it on the relay HOST)
  gate_card_readable    profile list code:0 (EMPTY CARD IS VALID)
  gate_notifications    notification list code:0
  gate_imei             IMEI via uqmi DMS (warning if absent or the device is held)
  qmi_owners            free / held / unknown, then whoever holds the QMI device
  gate_slot_identity    prove logical slot N answers as an eUICC (no mutation)
  gate_cold_repower     G3: power-off -> prove gone -> power-on -> prove ready

uqmi is refused while another process holds WDM_DEV (one reader per control
device, conwrt#970), and lpac while another process holds APDU_DEV (one reader
per AT port, conwrt#977). There is no override for either: stop the holder.
On a wwand unit that means stopping the daemon for the session, with its
restart armed first: tools/nadanada/wwand-window.sh is that as one command.

gate_diagnostics is the one gate outside run_all: relay.py forwards
LPAC_APDU_DEBUG and LPAC_DEBUG_ES10B from the environment of ITS OWN host, so
that gate is run in the shell the relay runs in, not streamed to the unit.
preflight is host-side too (it execs python3 with scripts/esim/preflight.py):
run it from a checkout on the host the download is driven from —
`sh nr7101-esim-gates.sh preflight --host <unit>`.

Env: LPAC_HOME LPAC_BIN APDU_DEV WDM_DEV PROC_ROOT SIM_SLOT REPOWER_SECS
     LPAC_SHA256_EXPECTED TRUE_BIN LPAC_APDU_DEBUG LPAC_DEBUG_ES10B
USAGE
     exit 2 ;;
esac
