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
#   3. Gate 0 BEFORE via relay: profile list + notification list.
#   4. IMEI collection (AT+CGSN) for -i (PR 3, the check-digit nibble fix).
#   5. THE DOWNLOAD: relay.py -- profile download -s <smdp> -m <matching>
#      -i <imei> [-c <cc>]   (full output captured; the no-cancel fork build
#      sends no CancelSession on error — ESIM-ORDER-SAFETY-AND-REPLAY.md §1)
#   6. PIR delivery: notification list -> notification process (PR 4).
#   7. Gate 0 AFTER + new-ICCID detection + evidence bundle.
set -euo pipefail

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
  echo "--- relay transport check: profile list ---"
  timeout 120 python3 "$RELAY" -- profile list 2>&1
  echo "--- notification list (BEFORE) ---"
  timeout 120 python3 "$RELAY" -- notification list 2>&1
} > "$EVIDIR/environment-before.txt" 2>&1
grep -q '"iccid"' "$EVIDIR/environment-before.txt" \
  || die "relay transport check failed — profile list did not return ICCIDs (see environment-before.txt; FIX THIS BEFORE SPENDING THE CODE)"
log "relay transport proven: profile list returned $(grep -c '"iccid"' "$EVIDIR/environment-before.txt") profiles"

# ---------- Phase 4: IMEI ----------
log "PHASE 4: reading the modem IMEI (for -i; exercises the check-digit nibble fix)"
# The ubus path (2026-11-30, #923's correction): the wwand daemon reads the IMEI
# via QMI DMS GET_IDS and exposes it in its ubus status payload — `wwandctl
# status` just does not PRINT it. The raw-AT read is dead on this species
# (unresponsive ttys) and uqmi is blocked by the daemon's client hold.
IMEI="$(ssh "${SSH_OPTS[@]}" "$ROUTER" "ubus call wwand status" 2>/dev/null | grep -oE '"imei": *"[0-9]{15}"' | grep -oE '[0-9]{15}' | head -1 || true)"
[ -n "$IMEI" ] || log "WARNING: IMEI not readable — download will run without -i (PR 3 untested)"
log "IMEI: ${IMEI:-<none>}"

# ---------- Phase 5: THE DOWNLOAD ----------
log "PHASE 5: profile download (direct, split transport) — the live fire"
DL_ARGS=(profile download -s "$SMDP" -m "$MATCH")
[ -n "$IMEI" ] && DL_ARGS+=(-i "$IMEI")
[ -n "$CC" ] && DL_ARGS+=(-c "$CC")
# Detached discipline (bench AGENTS): the download MUST survive a tool/SSH
# timeout — a SIGKILL mid-BPP-load leaves no CancelSession. Run the relay
# detached on the HOST (setsid + on-disk log), poll for completion up to 10 min.
DL_LOG="$EVIDIR/download-run.log"
DL_PIDFILE="$EVIDIR/download.pid"
run_download() {
  setsid nohup timeout 600 python3 "$RELAY" -- "${DL_ARGS[@]}" > "$DL_LOG" 2>&1 < /dev/null &
  echo $! > "$DL_PIDFILE"
}
sleep "${RELAY_SETTLE:-10}"   # settle AFTER the Phase-0/3 relay session (contention class)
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
  wait "$(cat "$DL_PIDFILE")" 2>/dev/null; DL_RC=$?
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
    kill -0 "$(cat "$DL_PIDFILE")" 2>/dev/null || { wait "$(cat "$DL_PIDFILE")" 2>/dev/null; log "retry finished rc=$?"; }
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
NOTIF_COUNT="$(grep -o '"seqNumber":[0-9]*' "$EVIDIR/notifications-after-install.txt" 2>/dev/null | wc -l)"
if [ "${NOTIF_COUNT:-0}" -gt 0 ]; then
  sleep "${RELAY_SETTLE:-10}"
  timeout 300 python3 "$RELAY" -- notification process -a -r > "$EVIDIR/notification-process.log" 2>&1 || true
  sleep "${RELAY_SETTLE:-10}"
  # The truthful count: re-list AFTER processing (the earlier version logged
  # the PRE count and called it "processed" while the run had died — a lie).
  LEFT_COUNT="$(timeout 120 python3 "$RELAY" -- notification list 2>&1 | grep -o '"seqNumber":[0-9]*' | wc -l)"
  log "pending before: $NOTIF_COUNT | remaining after: ${LEFT_COUNT:-?} (see notification-process.log)"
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
BEFORE_ICCIDS="$(grep -oE '"iccid":"[0-9]+' "$EVIDIR/environment-before.txt" | sort -u)"
AFTER_ICCIDS="$(grep -oE '"iccid":"[0-9]+' "$EVIDIR/environment-after.txt" | sort -u)"
NEW_ICCID="$(comm -13 <(printf '%s\n' "$BEFORE_ICCIDS") <(printf '%s\n' "$AFTER_ICCIDS") | head -1 | grep -oE '[0-9]+')"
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
