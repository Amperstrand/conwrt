#!/usr/bin/env bash
# nadanada-provision-lpac.sh — the DIRECT lpac download (Felix's split-transport
# flow) against a REAL purchased profile. THIS is the path that exercises the
# lpac fork's 9-fix bundle (MSS 255, SM-DP+ address verification, IMEI nibble,
# PIR delivery) — the eIM/ipad path does NOT use lpac.
#
# Usage: nadanada-provision-lpac.sh <LPA-activation-code> [confirmation-code]
#
# Phases (each gated; consumption rule: a failure BEFORE getBoundProfilePackage
# leaves the activation code usable — after the BPP fetch, assume spent even
# when the install then fails, conwrt #933):
#   0. Environment snapshot (versions, card state) — via the SAME transport
#      the download will use (relay.py), proving the path with a cheap read
#      BEFORE spending the code (Felix's #867 rule, paid for 3 times).
#   1. Activation-code parse (+ optional confirmation code for -c).
#   2. Pre-checks: ci-bundle has the production root, the SM-DP+ resolves and
#      its TLS chain VERIFIES against the bundle from the host (openssl
#      s_client — no protocol messages, nothing consumed).
#   2b. Who holds the AT port (the one-reader law, conwrt#977): the gates'
#      holder scan must report it free BEFORE the first card read. A daemon
#      on that port takes whichever reply it reads first; the run stops here
#      otherwise, before anything touches the card.
#   2c. The diagnostic switches: relay.py forwards LPAC_APDU_DEBUG and
#      LPAC_DEBUG_ES10B to the unit's lpac only when they are set HERE, and
#      without them the lpac trace shows no APDU lines. The gates'
#      gate_diagnostics runs locally before the first card read; a run
#      without both stops here — a failed download must not be spent blind.
#   3. Gate 0 BEFORE via relay: profile list + notification list (each read
#      must answer code:0 — a failed read is not an empty queue).
#   4. Who holds the QMI device (the one-reader law, conwrt#970), then IMEI
#      collection: uqmi DMS --get-imei on the router ONLY while nothing else
#      holds the device; ubus/wwand otherwise. For -i (PR 3, the nibble fix).
#   4b. G3 cold re-power + the pre-flight verdict (mandatory, THE #1355 fold):
#       the gates script's `preflight --collect-cold-reset` re-powers the
#       eUICC (uqmi holder-checked in front of every call, no override) and
#       the verdict module decides READY from attempt-scoped evidence —
#       bundle closure, card gone/ready, unit/boot/attempt binding, HTTP
#       path. BLOCKED stops the run before the paid step. There is no
#       NADANADA_SKIP_REPOWER any more: an unproven load session is not a
#       spendable state; open the daemon-stop window instead.
#   5. THE DOWNLOAD: relay.py -- profile download -s <smdp> -m @@CODE@@
#      -i <imei> [-c <cc>]   (the matching ID is substituted on the unit from
#      a 0600 file — it never appears in an argv; full output captured; the
#      no-cancel fork build sends no CancelSession on error —
#      ESIM-ORDER-SAFETY-AND-REPLAY.md §1)
#   6. PIR delivery: notification list -> notification process (PR 4).
#   7. Gate 0 AFTER + new-ICCID detection + evidence bundle.
#   8. Summary.
#
# The read gates and the cold re-power live in nr7101-esim-gates.sh (it runs on
# the router). This script owns the paid sequence and never spends a code on an
# unproven load session.
set -euo pipefail

# Separate explicit modes: never reached from the paid activation path.
# Apply is experimental and requires local-target safety acknowledgements.
if [ "${1:-}" = --route-owner-apply ]; then
  exec python3 "$(dirname "$0")/route-owner-transaction.py" "$@"
fi
# Offline review needs neither target access nor an activation code.
if [ "${1:-}" = --route-owner-plan ]; then
  shift
  exec python3 "$(dirname "$0")/plan-nr7101-route-owner.py" "$@"
fi

ROUTER="${NADANADA_ROUTER:-}"
RELAY="${NADANADA_RELAY:-$(dirname "$0")/esim-http-relay/relay.py}"
CTX="${NADANADA_CA_BUNDLE:-$(dirname "$0")/gsma-ci-bundle.pem}"
EVIDIR="${NADANADA_EVIDIR:-nadanada-lpac-$(date +%Y%m%d-%H%M%S)}"
SSH_OPTS=(-o ConnectTimeout=10 -o BatchMode=yes -o StrictHostKeyChecking=no)

mkdir -p "$EVIDIR"
log()  { printf '\n[%s] %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$EVIDIR/run.log"; }
# The AT-port settle (the contention class, hit twice live): sequential relay
# sessions on the same modem tty flake if fired back-to-back. Settle between.
relay() { sleep "${RELAY_SETTLE:-10}"; timeout "${2:-180}" python3 "$RELAY" -- "${@:3}" 2>&1; }
die()  { printf '\n!!! ABORT: %s\n' "$*" | tee -a "$EVIDIR/run.log" >&2; exit 1; }

# grep exits 1 on "no match", which under `set -o pipefail` fails the whole
# pipeline — fatal to an assignment, and silent (conwrt#971): the verdict
# lines below used to die on an empty notification list, a drained queue, a
# fresh eUICC and a failed download, each without an ABORT or a RESULT line.
# "Nothing matched" is an answer; these two return it as one.
count_matches() { { grep -o  "$1" "$2" 2>/dev/null || true; } | wc -l; }
match_lines()  { { grep -oE "$1" "$2" 2>/dev/null || true; } | sort -u; }

# Counts the pending notifications in a FRESH `notification list` transcript
# ($1). Non-zero when the relay exited non-zero or the transcript lacks code:0:
# a failed read is "unknown", never zero — the live-fire lesson.
count_notifications() {
  local rc=0
  sleep "${RELAY_SETTLE:-10}"
  timeout 120 python3 "$RELAY" -- notification list > "$1" 2>&1 || rc=$?
  [ "$rc" -eq 0 ] || return 1
  grep -qE '"code":[[:space:]]*0' "$1" || return 1
  count_matches '"seqNumber":[0-9]*' "$1"
}

AC="${1:-}"; CC="${2:-}"
[ -n "$AC" ] || die "usage: $0 <LPA-activation-code> [confirmation-code]"

# ---------- Phase 1: parse ----------
log "PHASE 1: parsing activation code"
case "$AC" in
  LPA:1\$*) SMDP="$(printf '%s' "$AC" | cut -d'$' -f2)"; MATCH="$(printf '%s' "$AC" | cut -d'$' -f3)" ;;
  1\$*)     SMDP="$(printf '%s' "$AC" | cut -d'$' -f2)"; MATCH="$(printf '%s' "$AC" | cut -d'$' -f3)" ;;
  *) die "not an activation code: $AC" ;;
esac
[ -n "$SMDP" ] && [ -n "$MATCH" ] || die "parse failed (smdp='$SMDP' matching='$MATCH')"
printf 'smdp=%s\nmatching=%s\nconfirmation_code=%s\n' "$SMDP" "$MATCH" "${CC:-none}" > "$EVIDIR/activation-code.txt"
log "parsed OK: SM-DP+ = $SMDP (matching ID redacted, saved to evidence dir)${CC:+ + confirmation code}"

# ---------- Phase 2: pre-checks ----------
log "PHASE 2: pre-checks (bundle, relay tool, SM-DP+ DNS + TLS chain from the host)"
[ -f "$CTX" ] || die "missing CA bundle $CTX"
grep -q "GSM Association - RSP2 Root CI1" <(openssl crl2pkcs7 -nocrl -certfile "$CTX" | openssl pkcs7 -print_certs -noout) \
  || die "CA bundle lacks the production root (RSP2 Root CI1)"
[ -x "$RELAY" ] || die "missing relay tool $RELAY"
getent hosts "$SMDP" > /dev/null 2>&1 || die "host cannot resolve $SMDP"
# TLS chain verification against the GSMA bundle (the connection is closed
# immediately; no ES9+ message is sent — the matching ID is NOT consumed):
echo | timeout 20 openssl s_client -connect "$SMDP:443" -servername "$SMDP" \
  -CAfile "$CTX" -verify_return_error 2>"$EVIDIR/smdp-tls-verify.txt" \
  | grep -E "Verify return code" > "$EVIDIR/smdp-tls-result.txt" || true
grep -q "Verify return code: 0" "$EVIDIR/smdp-tls-result.txt" \
  || { cat "$EVIDIR/smdp-tls-verify.txt" | tail -5; die "TLS chain to $SMDP does not verify against the GSMA bundle"; }
log "$SMDP TLS chain verifies against the production root (RSP2 Root CI1)"

# ---------- Phase 2b: the one-reader law (AT) ----------
# Every card session in this script — the Gate 0 reads, the re-power's proof
# reads, the download — goes through the modem's AT port, and the relay runs
# lpac beside whatever else holds it. A daemon such as wwand keeps a reader on
# that port for the life of its process and reads whenever data arrives: each
# reply goes to whichever reader reads first. On 2026-12-05, 4 of 8 sessions
# beside it lost at least one reply (conwrt#977) — an AT timeout each, a
# leaked channel when the lost reply was the channel OPEN, and in a paid
# download the last thing the code bought. Timing against the daemon's poll
# does not help: the reader is not the poll.
# So the first card read waits until the gates' holder scan says the port is
# free. Anything else — held, a blind scan, an empty answer, a missing gates
# script, an older gates script's usage text — stops the run here, before
# anything touches the card.
GATES="${NADANADA_GATES:-$(dirname "$0")/nr7101-esim-gates.sh}"
[ -f "$GATES" ] \
  || die "missing gates script $GATES — cannot prove who holds the AT port, and a second reader there takes whichever reply it reads first (conwrt#977); refusing to spend the code"
AT_OWNERS="$(ssh "${SSH_OPTS[@]}" "$ROUTER" "sh -s -- at_owners" < "$GATES" 2>/dev/null || true)"
printf '%s\n' "$AT_OWNERS" > "$EVIDIR/at-owners.txt"
case "$AT_OWNERS" in
  free|free$'\n'*)
    log "PHASE 2b: the AT port is free — every card session below is its only reader" ;;
  *)
    printf '%s\n' "$AT_OWNERS" | sed 's/^/    /' | tee -a "$EVIDIR/run.log"
    die "the AT port is not reported free by the gates, and a second reader takes whichever reply it reads first (conwrt#977). Stop the holder for the session — arm its restart FIRST — and run again"
    ;;
esac

# ---------- Phase 2c: the diagnostic switches (THIS host's environment) ----------
# relay.py forwards LPAC_APDU_DEBUG and LPAC_DEBUG_ES10B to the unit's lpac only
# when they are set in the environment IT runs in — this one. Without them the
# lpac trace carries no APDU lines, and a download whose driver is dead reports
# a bare error: an activation code was spent that way once, with nothing in the
# transcript to show why. No other gate in this script fails when they are unset.
#
# So the gates' gate_diagnostics runs HERE, locally, before the first card
# read: this is the environment the relay reads, and the same gates script
# decides what "on" means. It is deliberately NOT streamed to the unit with the
# other gates (sh -s --): over ssh it would read the unit's login environment,
# which is not the one the relay forwards from. It calls nothing — no lpac, no
# port — so it costs one sh.
# The status AND the proof line are the verdict, as for the re-power: an older
# gates script answers with its usage and exits 2, and anything that exits 0
# without the PASS line is no verdict either.
DIAG_RC=0
DIAG_OUT="$(sh "$GATES" gate_diagnostics 2>&1)" || DIAG_RC=$?
printf '%s\n' "$DIAG_OUT" > "$EVIDIR/diagnostics.txt"
if [ "$DIAG_RC" -ne 0 ] || ! grep -q 'PASS  diagnostics on' "$EVIDIR/diagnostics.txt"; then
  tail -5 "$EVIDIR/diagnostics.txt" | sed 's/^/    /' | tee -a "$EVIDIR/run.log"
  die "the lpac diagnostic switches are not both on — do NOT spend the code blind: export LPAC_APDU_DEBUG=1 and LPAC_DEBUG_ES10B=1 in this shell and run again (see diagnostics.txt)"
fi
log "PHASE 2c: diagnostics on — $(head -1 "$EVIDIR/diagnostics.txt")"

# ---------- Phases 0+3: environment + Gate 0 BEFORE (through the SAME relay path) ----------
log "PHASE 0/3: environment + Gate 0 BEFORE via relay (cheap read proves the transport)"
{
  echo "=== $(date -u +%Y-%m-%dT%H:%M:%SZ) nadanada LPAC-path environment ==="
  ssh "${SSH_OPTS[@]}" "$ROUTER" '
    echo "OpenWrt: $(. /etc/openwrt_release; echo $DISTRIB_RELEASE)"
    echo "lpac sha256: $(sha256sum /usr/bin/lpac | cut -d" " -f1)"
    echo "modem: $(wwandctl status 2>/dev/null | grep MODEM | head -1)"
    echo "net: $(wwandctl status 2>/dev/null | grep network | head -1)"
  '
} > "$EVIDIR/environment-before.txt" 2>&1

# Each relay read gets its OWN transcript and its own exit status. They used to
# share one file, so the gate below (reading "code":0 anywhere in it) was
# satisfied by the notification list while the profile list had failed.
echo "--- relay transport check: profile list ---" >> "$EVIDIR/environment-before.txt"
PROFILES_RC=0; timeout 120 python3 "$RELAY" -- profile list > "$EVIDIR/profile-list-before.txt" 2>&1 || PROFILES_RC=$?
cat "$EVIDIR/profile-list-before.txt" >> "$EVIDIR/environment-before.txt"
echo "--- notification list (BEFORE) ---" >> "$EVIDIR/environment-before.txt"
# The BEFORE baseline (conwrt#971 E). This read used to be fired back-to-back
# after the profile list and swallowed with `|| true` — no settle (the AT
# contention class; hit live: "AT command timeout" -> "modem reports no +CSIM
# support") and no verdict, so the run went on to the paid download with
# nothing to diff the PIRs against. One retry behind a longer settle; the
# failed attempt is kept. Two failures stop the run: no baseline, no spend.
NOTIF_RC=0
count_notifications "$EVIDIR/notification-list-before.txt" || NOTIF_RC=$?
if [ "$NOTIF_RC" -ne 0 ]; then
  cp "$EVIDIR/notification-list-before.txt" "$EVIDIR/notification-list-before.attempt1.txt"
  log "BEFORE notification list did not return code:0 — one retry after a longer settle (attempt 1 kept as notification-list-before.attempt1.txt)"
  sleep 15
  NOTIF_RC=0
  count_notifications "$EVIDIR/notification-list-before.txt" || NOTIF_RC=$?
fi
cat "$EVIDIR/notification-list-before.txt" >> "$EVIDIR/environment-before.txt"
[ "$NOTIF_RC" -eq 0 ] \
  || { tail -5 "$EVIDIR/notification-list-before.txt"; die "no notification baseline — the BEFORE notification list failed twice (see notification-list-before.txt; FIX THIS BEFORE SPENDING THE CODE)"; }

# THE EMPTY-CARD GATE (fixed 2026-12).
# This used to require the literal word "iccid" in the profile list, i.e. it
# demanded that a profile ALREADY be installed. On a fresh eUICC `profile list`
# correctly answers {"code":0,"data":[]} and the script died with "relay
# transport check failed — FIX THIS BEFORE SPENDING THE CODE" — aborting every
# run on precisely the situation the gate exists to protect. It was written
# against a bench unit that happened to have a profile on it.
#
# The property that actually proves the transport is that the READ SUCCEEDED:
# code:0 from profile list means the APDU channel opened, the ISD-R answered and
# the response parsed. A profile count is a separate fact, recorded separately.
#
# The verdict checks both relay.py's propagated exit status and the profile-list
# transcript alone: a zero exit with "code":0 present and no lpac error payload.
# A relay or unit-side failure is not a transport proof either.
[ "$PROFILES_RC" -eq 0 ] \
  || die "relay transport check failed — relay exited $PROFILES_RC on profile list (see profile-list-before.txt; FIX THIS BEFORE SPENDING THE CODE)"
grep -qF '"type":"lpa","payload":{"code":-1' "$EVIDIR/profile-list-before.txt" \
  && die "relay transport check failed — lpac reported an error on profile list (see profile-list-before.txt; FIX THIS BEFORE SPENDING THE CODE)"
grep -qE '"code":[[:space:]]*0' "$EVIDIR/profile-list-before.txt" \
  || die "relay transport check failed — profile list did not return code:0 (see profile-list-before.txt; FIX THIS BEFORE SPENDING THE CODE)"
# Counted on the profile list alone (the notification list carries ICCIDs too).
BEFORE_PROFILES="$(grep -o '"iccid"' "$EVIDIR/profile-list-before.txt" | grep -c . || true)"
log "relay transport proven: profile list code:0, ${BEFORE_PROFILES:-0} profile(s) installed (an empty eUICC is the normal case before an install)"

# ---------- Phase 4: who holds the QMI device, then the IMEI ----------
log "PHASE 4: reading the modem IMEI (for -i; exercises the check-digit nibble fix)"
# IMEI for -i. THREE paths tried; only one works on a unit with no wwand:
#   1. ubus call wwand status  — requires the wwand daemon. ABSENT on a stock
#      25.12.4 install, so this path yields "" there.
#   2. AT+CGSN over the raw tty — unreadable on this unit (no digit run came
#      back from a raw write).
#   3. uqmi DMS --get-imei      — WORKS on stock 25.12.4 with no wwand. The
#      primary path WHERE THE QMI DEVICE IS FREE — and forbidden where it is
#      not: see the one-reader law below. ubus is the path there.
# The IMEI is genuinely optional (es10b_authenticate_server_r:
# `if (param_user->imei)`), so its absence is a WARNING, not a die — but the
# check-digit nibble fix then goes unexercised and that is worth saying out loud.
#
# ONE READER PER QMI CONTROL DEVICE (conwrt#970). uqmi and a daemon such as
# wwand both open /dev/cdc-wdm0 directly, and the driver hands each reply to
# whichever reader reads first. A "read-only" uqmi next to wwand is therefore
# not harmless: it loses its own replies AND takes the daemon's, and on
# 2026-12-04 that most likely left an eUICC answering SW=6A81 until the SIM
# slot was toggled. So uqmi runs only when the gates' holder scan says the
# device is free. Anything else — held, an unreadable scan, an empty answer, an
# older gates script's usage text — means no uqmi.
QMI_OWNERS="unknown"
if [ -f "$GATES" ]; then
  QMI_OWNERS="$(ssh "${SSH_OPTS[@]}" "$ROUTER" "sh -s -- qmi_owners" < "$GATES" 2>/dev/null || true)"
fi
printf '%s\n' "$QMI_OWNERS" > "$EVIDIR/qmi-owners.txt"
case "$QMI_OWNERS" in
  free) QMI_HELD=0 ;;
  *)    QMI_HELD=1 ;;
esac
IMEI=""
if [ "$QMI_HELD" -eq 0 ]; then
  # uqmi is a ROUTER binary. The primary path is the router itself, over ssh: a
  # `command -v uqmi` guard here ran on the HOST, where it never exists, so the
  # primary path was dead and every run fell through to the ubus/wwand fallback.
  # shellcheck disable=SC2029
  IMEI="$(ssh "${SSH_OPTS[@]}" "$ROUTER" "uqmi -t 8000 -d \"${WDM_DEV:-/dev/cdc-wdm0}\" --get-imei 2>/dev/null" 2>/dev/null | tr -d '"[[:space:]]' || true)"
  case "$IMEI" in
    ''|*[!0-9]*) IMEI="" ;;
    *) [ "${#IMEI}" -eq 15 ] || IMEI="" ;;
  esac
else
  log "PHASE 4: uqmi NOT run — the gates did not report the QMI device as free, and a second reader takes its replies (conwrt#970). The gates report:"
  printf '%s\n' "$QMI_OWNERS" | sed 's/^/    /' | tee -a "$EVIDIR/run.log"
fi
if [ -z "$IMEI" ]; then
  # ubus is a socket, not the QMI device: this read contends with nobody. A
  # unit that runs wwand exposes the IMEI in the ubus payload (wwandctl status
  # simply does not PRINT it — #923's correction).
  IMEI="$(ssh "${SSH_OPTS[@]}" "$ROUTER" "ubus call wwand status" 2>/dev/null | grep -oE '\"imei\": *\"[0-9]{15}\"' | grep -oE '[0-9]{15}' | head -1 || true)"
fi
if [ -n "$IMEI" ]; then
  if [ "$QMI_HELD" -eq 0 ]; then IMEI_VIA=uqmi; else IMEI_VIA="wwand (ubus)"; fi
  log "IMEI: $IMEI (via $IMEI_VIA)"
elif [ "$QMI_HELD" -eq 1 ]; then
  log "WARNING: IMEI not read — the QMI device is held and wwand did not expose it; the download will run without -i (the check-digit nibble fix goes untested)"
else
  log "WARNING: IMEI not readable via uqmi or wwand — download will run without -i (the check-digit nibble fix goes untested)"
fi

# ---------- Phase 4b: G3 COLD RE-POWER + THE PRE-FLIGHT VERDICT ----------
# MISSING FROM THE ORIGINAL SCRIPT, and this is the omission that matters most:
# a `6985` (conditions of use not satisfied) on the FIRST STORE DATA is a
# card-state refusal that survives reads. Every read gate above can be green
# while the load session is latched, so "profile list works" is not evidence.
#
# THE FOLD (conwrt#1355): one gate implementation. The gates script's
# `preflight` subcommand runs the verdict module (scripts/esim/download_gate.py)
# with facts gathered over ssh, and --collect-cold-reset re-powers the eUICC
# FIRST — uqmi under the gates' own holder scan, in front of every call, no
# override (#970) — writing the attempt-scoped record into THIS run's evidence
# dir. The verdict then consumes the record it just watched being minted:
# READY can never rest on evidence that predates this attempt (the #986
# review's "one record authorizes every download" class).
#
# NADANADA_SKIP_REPOWER IS GONE. It let the paid step run on an UNPROVEN load
# session ("the operator did the slot toggle"), which is exactly what this
# gate exists to refuse — the verdict cannot be bypassed, so the flag had no
# honest meaning left. On a unit whose QMI device is held: open the
# daemon-stop window (tools/nadanada/wwand-window.sh — its restart is armed
# first) so the collector can run, then re-run. On a wwand unit the SIM slot
# toggle alone does not free the device; the window does.
log "PHASE 4b: G3 cold re-power + pre-flight verdict (mandatory — reads do not prove a clean load session)"
[ -f "$GATES" ] \
  || die "missing gates script $GATES — cannot prove a clean load session, refusing to spend the code"
# The one-reader law (conwrt#970) stops this here, before anything is spent:
# the collector is uqmi, uqmi is refused while another reader holds the
# device, and an unproven load session is exactly what the paid step must
# not get. On a wwand unit the documented re-power is the SIM slot toggle —
# but the collection still needs the device free, and the window is the
# command for that (open <tag> 480 before the run, close after).
if [ "$QMI_HELD" -eq 1 ]; then
  printf '%s\n' "$QMI_OWNERS" | sed 's/^/    /' | tee -a "$EVIDIR/run.log"
  die "the cold-reset collector needs uqmi and the QMI device has another reader — do NOT spend the code on an unproven load session. Open the daemon-stop window (tools/nadanada/wwand-window.sh open <tag> 480; its restart is armed first) and re-run; on a wwand unit the SIM slot toggle alone does not free the device"
fi
# The backend the download will actually use (relay.py's remote env hardcodes
# the same pair) is declared here so the verdict checks the real shape; the
# diagnostic switches flow from this shell (Phase 2c proved both set).
PREFLIGHT_OUT="$EVIDIR/preflight.txt"
PREFLIGHT_RC=0
LPAC_APDU="${LPAC_APDU:-at_csim}" LPAC_APDU_AT_HEX="${LPAC_APDU_AT_HEX:-UPPER}" \
  sh "$GATES" preflight --host "$ROUTER" \
    --gates "$GATES" --dp "$SMDP" --relay-path "$RELAY" \
    --evidence "$EVIDIR/g3-evidence.json" --collect-cold-reset \
    > "$PREFLIGHT_OUT" 2>&1 || PREFLIGHT_RC=$?
tail -15 "$PREFLIGHT_OUT" | sed 's/^/    /' | tee -a "$EVIDIR/run.log"
# ssh's status alone is not the verdict (the repower rule, applied to the
# verdict itself): an older gates script answers with its usage and exits 2,
# and anything that exits 0 without the READY line is no verdict either.
if [ "$PREFLIGHT_RC" -ne 0 ] || ! grep -q 'VERDICT: READY' "$PREFLIGHT_OUT"; then
  die "pre-flight verdict BLOCKED (rc=$PREFLIGHT_RC) — do NOT spend the code: the blockers are named in $PREFLIGHT_OUT"
fi
log "pre-flight verdict READY (cold re-power, bundle closure, evidence binding and HTTP path all proven): $(grep -c PASS "$PREFLIGHT_OUT") PASS line(s)"
sleep "${RELAY_SETTLE:-10}"

# ---------- Phase 5: THE DOWNLOAD ----------
log "PHASE 5: profile download (direct, split transport) — the live fire"
# THE MATCHING ID NEVER SEES AN ARGV (kept from the rebased head, #1355): it
# is the credential that spends the order, and it used to ride the relay's
# command line — this process's argv, the unit's `ps`, and every transcript.
# It is staged to a 0600 file on the unit over ssh's STDIN (not the command
# line), and the relay's @@CODE@@ sentinel substitutes it on the REMOTE side.
CODE_REMOTE="${NADANADA_CODE_FILE:-/tmp/nadanada-code.txt}"
printf '%s' "$MATCH" | ssh "${SSH_OPTS[@]}" "$ROUTER" \
  "cat > '$CODE_REMOTE' && chmod 600 '$CODE_REMOTE' && echo staged" \
  >> "$EVIDIR/run.log" 2>&1 \
  || die "could not stage the matching ID on the unit (ssh stdin path; see run.log) — refusing to spend the code"
DL_ARGS=(profile download -s "$SMDP" -m "@@CODE@@")
[ -n "$IMEI" ] && DL_ARGS+=(-i "$IMEI")
[ -n "$CC" ] && DL_ARGS+=(-c "$CC")
# Detached discipline (bench AGENTS): the download MUST survive a tool/SSH
# timeout — a SIGKILL mid-BPP-load leaves no CancelSession. Run the relay
# detached on the HOST (setsid + on-disk log), poll for completion up to 10 min.
# The relay needs the pin discipline (NADANADA_RELAY_REQUIRE_PIN=1: an
# unpinned SM-DP+ is refused, a pinned one must match) and the staged code
# file's path for the @@CODE@@ substitution.
DL_LOG="$EVIDIR/download-run.log"
DL_PIDFILE="$EVIDIR/download.pid"
run_download() {
  NADANADA_CODE_FILE="$CODE_REMOTE" NADANADA_RELAY_REQUIRE_PIN=1 \
    setsid nohup timeout 600 python3 "$RELAY" -- "${DL_ARGS[@]}" > "$DL_LOG" 2>&1 < /dev/null &
  echo $! > "$DL_PIDFILE"
}
run_download
log "download running detached (pid $(cat "$DL_PIDFILE")) — transcript: download-run.log"
DL_DEADLINE=$((SECONDS + 620))
while [ $SECONDS -lt $DL_DEADLINE ]; do
  kill -0 "$(cat "$DL_PIDFILE")" 2>/dev/null || break
  sleep 5
done
if kill -0 "$(cat "$DL_PIDFILE")" 2>/dev/null; then
  log "download still running after 10 min — leaving it detached; verdict comes from Gate 0"
else
  DL_RC=0
  wait "$(cat "$DL_PIDFILE")" 2>/dev/null || DL_RC=$?
  log "download finished rc=$DL_RC (full transcript: download-run.log)"
  # The euicc_init AT-timeout class (hit live): the channel-open flaked on a
  # busy port — the cheap-read 1s earlier worked. Retry ONCE after a settle.
  if grep -qF '"message":"euicc_init"' "$DL_LOG" && grep -qF 'AT command timeout' "$DL_LOG"; then
    log "euicc_init AT-timeout — retrying the download once after a settle (known contention class)"
    sleep "${RELAY_SETTLE:-10}"
    run_download
    DL_DEADLINE=$((SECONDS + 620))
    while [ $SECONDS -lt $DL_DEADLINE ]; do
      kill -0 "$(cat "$DL_PIDFILE")" 2>/dev/null || break
      sleep 5
    done
    if ! kill -0 "$(cat "$DL_PIDFILE")" 2>/dev/null; then
      RETRY_RC=0
      wait "$(cat "$DL_PIDFILE")" 2>/dev/null || RETRY_RC=$?
      log "retry finished rc=$RETRY_RC"
    fi
  fi
  # NOTE (the false-positive lesson): a textual error grep FIRED while the run
  # SUCCEEDED (it matched "errorReason" in a success JSON). Never verdict on
  # text — Phase 7's Gate-0 ICCID diff is the ONLY success verdict.
  grep -qF '"type":"lpa","payload":{"code":-1' "$DL_LOG" && \
    log "note: lpac reported a nonzero code — check the transcript; consumption rule: a failure BEFORE getBoundProfilePackage is free; AFTER the BPP fetch, assume spent (the 2026-11-29 #919 correction)"
fi
# the copy artifact (kept for diffing conventions)
cp "$DL_LOG" "$EVIDIR/download-run-copy.log" 2>/dev/null || true

# ---------- Phase 6: PIR delivery (notification processing) ----------
log "PHASE 6: notification list -> process -a -r (the PIR delivery + removal, PR 4)"
# The -r lesson (live, twice): WITHOUT -r lpac DELIVERS (204) but leaves the
# notification on the card BY DESIGN — the queue never drains. -r removes.
sleep "${RELAY_SETTLE:-10}"
timeout 120 python3 "$RELAY" -- notification list > "$EVIDIR/notifications-after-install.txt" 2>&1 || true
# transport-timeout ≠ empty list (the live-fire lesson: an AT timeout read as
# "no pending notifications" while 2 PIRs sat pending). Distinguish by lpac's rc.
if grep -qF '"type":"lpa","payload":{"code":-1' "$EVIDIR/notifications-after-install.txt"; then
  log "notification list had a TRANSPORT ERROR — retrying once"
  sleep 15
  timeout 120 python3 "$RELAY" -- notification list > "$EVIDIR/notifications-after-install.txt" 2>&1 || true
fi
# count_matches, not `grep | wc -l`: an empty queue is the normal answer after
# a download that installed nothing, and under pipefail that grep killed the
# script here (conwrt#971 A, hit live) — before Gate 0 AFTER could say so.
NOTIF_COUNT="$(count_matches '"seqNumber":[0-9]*' "$EVIDIR/notifications-after-install.txt")"
if [ "${NOTIF_COUNT:-0}" -gt 0 ]; then
  sleep "${RELAY_SETTLE:-10}"
  timeout 300 python3 "$RELAY" -- notification process -a -r > "$EVIDIR/notification-process.log" 2>&1 || true
  # The truthful count: re-list AFTER processing (the earlier version logged
  # the PRE count and called it "processed" while the run had died — a lie).
  # Zero only when the list was actually read; a failed read says unknown.
  LEFT_COUNT="$(count_notifications "$EVIDIR/notifications-after-process.txt")" \
    || LEFT_COUNT="UNKNOWN — the list after processing did not return code:0, PIRs may still be pending (see notifications-after-process.txt)"
  log "pending before: $NOTIF_COUNT | remaining after: $LEFT_COUNT (see notification-process.log)"
else
  log "no pending notifications (list empty)"
fi

# ---------- Phase 7: Gate 0 AFTER (fault-tolerant: retry once; the verdict MUST survive) ----------
log "PHASE 7: Gate 0 AFTER"
gather_after() {
  {
    echo "--- profile list (AFTER) ---"
    sleep "${RELAY_SETTLE:-10}"
    timeout 120 python3 "$RELAY" -- profile list 2>&1
    echo "--- notification list (AFTER) ---"
    sleep "${RELAY_SETTLE:-10}"
    timeout 120 python3 "$RELAY" -- notification list 2>&1
    echo "--- net state ---"
    ssh "${SSH_OPTS[@]}" "$ROUTER" 'wwandctl status 2>/dev/null | grep -E "SIM|network|euicc" | head -3'
  } > "$EVIDIR/environment-after.txt" 2>&1
}
gather_after || { log "Gate-0 gather had a transient failure — retrying once"; sleep 15; gather_after; } || true
# match_lines, not bare grep (conwrt#971 C): a fresh eUICC carries no ICCID
# in the BEFORE transcript — the normal case before a first install — and the
# old line killed the script AFTER the paid step had succeeded.
BEFORE_ICCIDS="$(match_lines '"iccid":"[0-9]+' "$EVIDIR/environment-before.txt")"
AFTER_ICCIDS="$(match_lines '"iccid":"[0-9]+' "$EVIDIR/environment-after.txt")"
# No new ICCID is the definition of "failed" (conwrt#971 D), not a silent exit.
NEW_ICCID="$({ comm -13 <(printf '%s\n' "$BEFORE_ICCIDS") <(printf '%s\n' "$AFTER_ICCIDS") | head -1 || true; } | { grep -oE '[0-9]+' || true; })"
if [ -n "$NEW_ICCID" ]; then
  FINAL=ok; log "SUCCESS — NEW PROFILE ON CARD: ICCID $NEW_ICCID"
else
  FINAL=failed; log "no new ICCID on the card (final state: $FINAL)"
fi

# ---------- Phase 8: summary ----------
log "PHASE 8: summary (FINAL=$FINAL)"
{
  echo "final_state: $FINAL"
  echo "new_iccid: ${NEW_ICCID:-none}"
  echo "evidence_dir: $EVIDIR"
  echo "artifacts:"
  ls -la "$EVIDIR" | tail -n +2 | awk '{print "  " $NF " (" $5 " bytes)"}'
} | tee -a "$EVIDIR/run.log"

[ "$FINAL" = ok ] && echo "RESULT: SUCCESS — profile downloaded+installed via the lpac split transport (Felix's flow)" \
                  || echo "RESULT: $FINAL — inspect $EVIDIR (download-run.log first). Consumption: the code is reusable ONLY if this run failed BEFORE getBoundProfilePackage; after the BPP fetch, assume spent (conwrt #933)"
# The exit status says what the RESULT line says (conwrt#971 F): a failed
# install used to exit 0, because the last command was a successful echo.
[ "$FINAL" = ok ] || exit 1
