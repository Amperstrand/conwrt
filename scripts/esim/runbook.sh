#!/bin/sh
# nr7101-esim-runbook — the ordered, gated sequence for installing a profile
# on an NR7101 (RG502Q-EA). Each gate must pass before the next runs; the paid
# step is last and is never the place you discover a missing prerequisite.
#
# This file exists because the sequence was previously tribal knowledge in a
# chat thread, and every re-derivation cost something: a wrong APDU backend, a
# missing cold reset, an undiagnosable failure, a stale release asset.
#
# Usage:
#   runbook.sh stage     # deploy + verify the bundle (no card contact)
#   runbook.sh g3        # card cold reset, writes /tmp/g3-state.json
#   runbook.sh gates     # G1/G2/G2b read gates
#   runbook.sh download  # the PAID step (requires a staged activation code)
#
# Every subcommand is idempotent and read-only except `download`.
set -eu

# --- configuration (override via env) ---------------------------------------
HOST="${NR7101_HOST:-192.168.1.1}"
LPAC_ROOT="${LPAC_ROOT:-/opt/converge-r3}"
BUNDLE_URL="${BUNDLE_URL:-https://github.com/Amperstrand/lpac/releases/download/v2.3.0-amperstrand-converge-a78a498-r3/lpac-25.12.4-ramips-mt7621-mipsel-r3.tar.gz}"
# Pinned: the first asset in this line that is self-contained on a stock unit
# (dangling sonames fixed AND libatomic.so.1 shipped).
BUNDLE_SHA="${BUNDLE_SHA:-4b88e2d922e0d5551c5902a0a85cc627310bbbaf08ab4f6722bae95a3b4abdba}"
LPAC_BIN="$LPAC_ROOT/bin/lpac"
LPAC_LIB="$LPAC_ROOT/lib/lpac"
TMO="${TMO:-/tmp/tmo}"          # SIGTERM-first deadline; busybox has no timeout
SETTLE="${SETTLE:-10}"          # seconds between invocations (AT-port contention)
CODE_FILE="${CODE_FILE:-/tmp/esim-act.txt}"

# The download backend. at_csim is AT+CSIM; 'at' is AT+CGLA and mangles the
# 255-byte STORE DATA blocks into ~530-char command lines that die on load.
export LPAC_APDU=at_csim
export LPAC_APDU_AT_HEX=UPPER
export LPAC_APDU_AT_DEVICE=/dev/ttyUSB2
export LPAC_APDU_DEBUG=1
export LPAC_DEBUG_ES10B=1
export LPAC_DRIVER_HOME="$LPAC_LIB"
export LD_LIBRARY_PATH="$LPAC_LIB/lib"

die() { echo "FATAL: $*" >&2; exit 1; }
say() { echo "== $*"; }

rsh() { ssh -T -o BatchMode=yes -o ConnectTimeout=10 "root@$HOST" "$@"; }

# One reader per QMI control device (#970): uqmi and a daemon such as wwand both
# open /dev/cdc-wdm0 directly, and the driver hands each reply to whichever
# reader reads first — the second reader loses its own replies and takes the
# daemon's. So uqmi runs only when the gates' holder scan says the device is
# free. Anything else — held, an unreadable scan, an empty answer, a missing
# gates script — means no uqmi. The gates script is streamed, never installed.
GATES="${NADANADA_GATES:-$(dirname "$0")/../../tools/nadanada/nr7101-esim-gates.sh}"
qmi_free_or_die() {
    owners="unknown"
    if [ -f "$GATES" ]; then
        owners="$(rsh "sh -s -- qmi_owners" < "$GATES" 2>/dev/null || true)"
    fi
    [ "$owners" = free ] && return 0
    say "uqmi not run — $WDM_DEV is not known to be free:"
    printf '%s\n' "$owners" | sed 's/^/     /'
    die "one reader per control device: stop the holder first (on a wwand unit the documented re-power is the SIM slot toggle)"
}

# Env vars do NOT cross ssh. Every lpac invocation must export them inside the
# remote command line, or the remote lpac silently takes the default (non-CSIM)
# branch and hangs at the load stage.
REMOTE_ENV="LPAC_APDU=$LPAC_APDU LPAC_APDU_AT_HEX=$LPAC_APDU_AT_HEX \
LPAC_APDU_AT_DEVICE=$LPAC_APDU_AT_DEVICE LPAC_APDU_DEBUG=$LPAC_APDU_DEBUG \
LPAC_DEBUG_ES10B=$LPAC_DEBUG_ES10B LPAC_DRIVER_HOME=$LPAC_LIB \
LD_LIBRARY_PATH=$LPAC_LIB/lib"

# Run lpac under the SIGTERM wrapper. Never kill -9: a hard kill strands the
# modem's logical channel and every later run then fails to initialise.
lpac() {
    rsh "cd /tmp && env $REMOTE_ENV $TMO -k 10 90000 -- $LPAC_BIN $*"
}

# --- stage: fetch, verify, deploy ------------------------------------------
cmd_stage() {
    say "bundle sha must match the pin"
    tmp=$(mktemp -d)
    curl -fsSL "$BUNDLE_URL" -o "$tmp/b.tgz" || die "download failed"
    got=$(sha256sum "$tmp/b.tgz" | cut -d' ' -f1)
    [ "$got" = "$BUNDLE_SHA" ] || die "sha mismatch: got $got want $BUNDLE_SHA"
    say "sha ok ($got)"

    say "deploy to $LPAC_ROOT"
    mkdir -p "$tmp/x" && tar xzf "$tmp/b.tgz" -C "$tmp/x"
    ( cd "$tmp/x" && tar czf "$tmp/d.tgz" -C usr . )
    scp -O -q "$tmp/d.tgz" "root@$HOST:/tmp/d.tgz" || die "scp failed"
    rsh "rm -rf $LPAC_ROOT && mkdir -p $LPAC_ROOT && tar xzf /tmp/d.tgz -C $LPAC_ROOT"
    # The binary hardcodes RUNPATH=/usr/lib/lpac[:/usr/lib/lpac/lib]; point it at
    # the deployed tree so nothing is written into / itself.
    rsh "rm -f /usr/lib/lpac && ln -s $LPAC_LIB /usr/lib/lpac"
    rm -rf "$tmp"

    say "bundle closure gate (this is the check 'lpac version' cannot make)"
    rc=$(rsh "LD_LIBRARY_PATH=$LPAC_LIB/lib LD_PRELOAD=$LPAC_LIB/driver/driver_http_curl.so /bin/true >/dev/null 2>&1; echo \$?")
    [ "$rc" = "0" ] || die "curl driver does not load (rc=$rc) — bundle is not self-contained"
    missing=$(rsh "LD_LIBRARY_PATH=$LPAC_LIB/lib ldd $LPAC_LIB/driver/driver_http_curl.so 2>&1 | grep -c 'not found' || true")
    [ "$missing" = "0" ] || die "$missing unresolved sonames — bundle is not self-contained"

    say "version"
    # Capture, then print. `rsh ... | tail -1` would report tail's status, not
    # rsh's — a dead lpac would look like a successful probe. Same trap as the
    # download below; both were real bugs.
    if ! ver=$(rsh "$LPAC_BIN version" 2>&1); then
        printf '%s\n' "$ver"
        die "lpac version failed — the bundle is not usable"
    fi
    printf '%s\n' "$ver" | tail -1
    say "stage complete"
}

# --- g3: the card cold reset ------------------------------------------------
# Successful reads do NOT show the load session is clean; only a power cycle
# does. The proof is the card being observably GONE between off and on.
cmd_g3() {
    WDM_DEV=/dev/cdc-wdm0
    U="uqmi -t 20000 -d $WDM_DEV"
    qmi_free_or_die
    # Exact parsed-state match: a substring test accepts "not ready", and a
    # failed query must never be read as the card being absent.
    READY='"card_application_state":"ready"'
    say "g3 baseline"
    before=$(rsh "$U --uim-get-sim-state") || die "baseline query failed (rc $?)"
    printf '%s' "$before" | tr -d ' \n\t' | grep -q "$READY" || die "card not ready at baseline: $before"

    say "power off slot 1"
    rsh "$U --uim-power-off --uim-slot=1" >/dev/null || die "power-off rejected"
    sleep "$SETTLE"

    say "confirm the card is actually gone"
    off=$(rsh "$U --uim-get-sim-state") || die "powered-off query failed (rc $?)"
    printf '%s' "$off" | tr -d ' \n\t' | grep -q "$READY" && die "card still ready while powered off — wrong slot or no-op, not a reset"

    say "power on slot 1"
    rsh "$U --uim-power-on --uim-slot=1" >/dev/null || die "power-on rejected"

    say "poll for ready"
    i=0
    after=""
    while [ $i -lt 12 ]; do
        sleep 5
        after=$(rsh "$U --uim-get-sim-state") || after=""
        printf '%s' "$after" | tr -d ' \n\t' | grep -q "$READY" && break
        i=$((i+1))
    done
    printf '%s' "$after" | tr -d ' \n\t' | grep -q "$READY" || die "card did not return to ready — reboot the router (the modem re-powers the UIM at boot)"

    # Advisory record only: the pre-flight gate no longer accepts external
    # state as authorization. uqmi already prints JSON; compact it so the file
    # stays parseable (unexpected output simply yields an unusable file).
    printf '{"before":%s,"powered_off":%s,"after":%s}\n' \
        "$(printf '%s' "$before" | tr -d ' \n\t')" \
        "$(printf '%s' "$off" | tr -d ' \n\t')" \
        "$(printf '%s' "$after" | tr -d ' \n\t')" > /tmp/g3-state.json
    say "g3 complete — card observed gone then ready"
}

# --- gates: the read checks -------------------------------------------------
cmd_gates() {
    say "G1 chip info"
    out=$(lpac chip info) || die "chip info failed — transport or card"
    echo "$out" | grep -q '"code":0' || die "chip info not code:0: $out"
    sleep "$SETTLE"

    say "G2 profile list"
    out=$(lpac profile list) || die "profile list failed"
    echo "$out" | grep -q '"code":0' || die "profile list not code:0: $out"
    say "profiles: $out"
    sleep "$SETTLE"

    say "G2b notification list (a stale PIR confuses the next run)"
    out=$(lpac notification list) || die "notification list failed"
    say "notifications: $out"
    say "gates complete"
}

# --- download: the paid step ------------------------------------------------
cmd_download() {
    [ -f "$CODE_FILE" ] || die "no activation code at $CODE_FILE"
    say "pre-flight gate — refusing to spend a code if anything is unproven"
    scripts/esim-preflight.py --host "$HOST" --lpac-root "$LPAC_ROOT" \
        --g3-state /tmp/g3-state.json || die "pre-flight blocked; not spending the code"

    say "live download (one authorized flow; no capture-then-retry)"
    # Pass the code via a file substitution on the REMOTE side: it contains '$',
    # which an unquoted remote shell would expand into garbage.
    #
    # CAPTURE, THEN PRINT. `rsh ... | tee log | tail -20` reports the status of
    # `tail`, which is always 0 — so a download that died exited 0 and printed
    # "result written to ...". On the one operation that consumes a one-time
    # code, a false success is worse than a crash. Capture the output and the
    # real exit status first, then print.
    set +e
    out=$(rsh "cd /tmp && env $REMOTE_ENV $TMO -k 10 300000 -- $LPAC_BIN profile download -a \"\$(cat $CODE_FILE)\"" 2>&1)
    rc=$?
    set -e
    printf '%s\n' "$out" >/tmp/esim-download.log
    printf '%s\n' "$out" | tail -20

    if [ "$rc" -ne 0 ]; then
        say "DOWNLOAD FAILED (rc=$rc). Log: /tmp/esim-download.log"
        say "This is a spent-or-uncertain code. Do NOT retry blindly: read the"
        say "first STORE DATA SW pair and reconcile with the provider first."
        return "$rc"
    fi

    say "result written to /tmp/esim-download.log — read the first STORE DATA SW pair before deciding anything"
}

case "${1:-}" in
    stage)    cmd_stage ;;
    g3)       cmd_g3 ;;
    gates)    cmd_gates ;;
    download) cmd_download ;;
    *)        echo "usage: $0 {stage|g3|gates|download}" >&2; exit 2 ;;
esac
