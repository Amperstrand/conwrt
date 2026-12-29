#!/bin/sh
# seat-adopt.sh — pin a bench seat's host key, but only after the box at that
# address has proved it is the unit (conwrt#1483).
#
# WHY THIS EXISTS
#
# The failover role keyed its pin on a SEAT alias (conwrt#1466/#1469) so that a
# different device at the unit's address can neither satisfy nor invalidate
# it. The remaining hole was the first contact: every ssh and scp the role made
# carried `StrictHostKeyChecking=accept-new`, so a run against an UNPINNED seat
# wrote whatever answered into the pin file — before the board identity gate had
# read anything. Measured 2026-12-29: `192.168.1.1` answered as a TollGate box
# (`http://192.168.1.1/` returns `<title>TollGate Portal</title>`), the role's
# own options wrote its key under `nr7101-bench`, and the next run against the
# real unit would have failed as REMOTE HOST IDENTIFICATION CHANGED — the
# impersonation-shaped refusal #1466 was filed to make legible, triggered by our
# own tool.
#
# WHAT IT DOES, IN THIS ORDER
#
#   1. refuses if the seat already has a pin (adoption is a first-contact act;
#      replacing an existing pin must stay the operator's deliberate step);
#   2. reads the served key WITHOUT logging in (`ssh-keyscan`, or --served-keys);
#   3. writes that key to a TEMPORARY known_hosts only, and logs in through it
#      with StrictHostKeyChecking=yes to read /tmp/sysinfo/board_name;
#   4. appends the key to the real pin file ONLY if the board is the expected
#      one — so a refused seat leaves no pin behind, which is the invariant the
#      rest of the lane already assumes.
#
# It is the only code in this repo that writes a pin, and it never removes one.
#
# USAGE
#
#   tools/nr7101/seat-adopt.sh ADDRESS --alias SEAT [--known-hosts FILE]
#                               [--expect-board BOARD] [--served-keys FILE]
#                               [--timeout SECONDS]
#
#   ADDRESS         the address the unit answers at right now
#   --alias         the seat name the pin is keyed on (default nr7101-bench)
#   --known-hosts   the pin file (default ~/.ssh/known_hosts_nr7101)
#   --expect-board  the board_name the unit must report (default zyxel,nr7101)
#   --served-keys   read the served keys from FILE (ssh-keyscan format) instead
#                   of scanning; the hardware-free tests use this
#
# OUTPUT
#
#   seat-adopt: alias=nr7101-bench address=192.0.2.10 served=ssh-ed25519 SHA256:AAA...
#               board=zyxel,nr7101 verdict=pinned
#
# EXIT
#
#   0  pinned       the seat now has a pin, made after the identity read
#   2  already      the seat is already pinned; nothing was read or written
#   3  unreachable  nothing was served; nothing was compared and nothing written
#   4  wrong-unit   the box answered, was not the unit; NO pin was written
#   5  unproven     the identity could not be read (auth/connection); NO pin
#                   written — "could not prove" is not "proved otherwise"
#
# POSIX sh on purpose: it runs from the operator's host and from CI.

set -u

ALIAS="nr7101-bench"
KNOWN_HOSTS="${HOME:-}/.ssh/known_hosts_nr7101"
EXPECT_BOARD="zyxel,nr7101"
SERVED_FILE=""
ADDRESS=""
SCAN_TIMEOUT=5
TMP_PIN=""

die() {
    printf 'seat-adopt: error: %s\n' "$*" >&2
    exit 3
}

usage() {
    sed -n '/^# USAGE/,/^# POSIX/p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 3
}

cleanup() {
    [ -n "$TMP_PIN" ] && rm -f "$TMP_PIN"
}
trap cleanup EXIT INT TERM HUP

while [ $# -gt 0 ]; do
    case "$1" in
        --alias)        [ $# -ge 2 ] || die "--alias needs a value"; ALIAS="$2"; shift ;;
        --known-hosts)  [ $# -ge 2 ] || die "--known-hosts needs a value"; KNOWN_HOSTS="$2"; shift ;;
        --expect-board) [ $# -ge 2 ] || die "--expect-board needs a value"; EXPECT_BOARD="$2"; shift ;;
        --served-keys)  [ $# -ge 2 ] || die "--served-keys needs a value"; SERVED_FILE="$2"; shift ;;
        --timeout)      [ $# -ge 2 ] || die "--timeout needs a value"; SCAN_TIMEOUT="$2"; shift ;;
        -h|--help)      usage ;;
        -*)             die "unknown option: $1" ;;
        *)              [ -z "$ADDRESS" ] || die "more than one address given: $1"
                        ADDRESS="$1" ;;
    esac
    shift
done

[ -n "$ADDRESS" ] || die "no address given"
[ -n "$ALIAS" ] || die "the alias is empty"
case "$ALIAS" in
    *" "*|*"	"*|*","*|*'"'*) die "the alias must be a bare seat name, got: $ALIAS" ;;
esac
case "$EXPECT_BOARD" in
    *" "*|*"	"*) die "the expected board must be one token, got: $EXPECT_BOARD" ;;
esac

# --- 1. an existing pin is not ours to touch ------------------------------
# A seat that already has an entry is the case #1466/#1469 made legible: either
# the key matches (nothing to do) or the box changed (an operator decision,
# never a silent overwrite). Either way this script stops.
if [ -f "$KNOWN_HOSTS" ] && ssh-keygen -F "$ALIAS" -f "$KNOWN_HOSTS" >/dev/null 2>&1; then
    printf 'seat-adopt: alias=%s address=%s verdict=already\n' "$ALIAS" "$ADDRESS"
    printf 'The seat %s already has a pin in %s. Adoption is first contact only;\n' \
        "$ALIAS" "$KNOWN_HOSTS" >&2
    printf 'replacing a pin is an operator decision. Read the current verdict with\n' >&2
    printf '  tools/nr7101/hostkey-probe.sh %s --alias %s --known-hosts %s\n' \
        "$ADDRESS" "$ALIAS" "$KNOWN_HOSTS" >&2
    exit 2
fi

# --- 2. what does the address serve? (no login) ---------------------------
if [ -n "$SERVED_FILE" ]; then
    [ -f "$SERVED_FILE" ] || die "no such served-keys file: $SERVED_FILE"
    SERVED_RAW="$(cat "$SERVED_FILE")"
else
    command -v ssh-keyscan >/dev/null 2>&1 || die "ssh-keyscan is not installed"
    SERVED_RAW="$(ssh-keyscan -T "$SCAN_TIMEOUT" "$ADDRESS" 2>/dev/null)" || true
fi

SERVED_KEYS="$(printf '%s\n' "$SERVED_RAW" | awk '
    $1 ~ /^#/ { next }
    {
        for (i = 1; i <= 3 && i < NF; i++) {
            if ($i ~ /^(ssh-|ecdsa-|rsa-|sk-)/) { print $i, $(i + 1); next }
        }
    }')"

if [ -z "$SERVED_KEYS" ]; then
    printf 'seat-adopt: alias=%s address=%s served=none verdict=unreachable\n' "$ALIAS" "$ADDRESS"
    printf 'Nothing answered with an SSH host key within %ss. No pin was written:\n' \
        "$SCAN_TIMEOUT" >&2
    printf 'a unit that is off, rebooting or not listening looks exactly like this.\n' >&2
    exit 3
fi

# ed25519 first, matching hostkey-probe.sh's order: the two tools must agree
# about WHICH key they are talking about or their verdicts look contradictory.
pick_one() {
    for want in ssh-ed25519 ecdsa-sha2-nistp256 ecdsa-sha2-nistp384 \
                ecdsa-sha2-nistp521 rsa-sha2-512 rsa-sha2-256 ssh-rsa ssh-dss; do
        line="$(printf '%s\n' "$1" | awk -v w="$want" '$1 == w' | head -1)"
        if [ -n "$line" ]; then
            printf '%s\n' "$line"
            return 0
        fi
    done
    printf '%s\n' "$1" | awk 'NF >= 2' | head -1
}

SERVED_PAIR="$(pick_one "$SERVED_KEYS")"
[ -n "$SERVED_PAIR" ] || die "could not read the served key(s)"
SERVED_FP="$(printf '%s\n' "$SERVED_PAIR" \
    | ssh-keygen -lf - -E sha256 2>/dev/null | awk '{ print $2 }')"
[ -n "$SERVED_FP" ] || die "could not fingerprint the served key"
SERVED_SHOWN="$(printf '%s\n' "$SERVED_PAIR" | awk '{ print $1 }') $SERVED_FP"

# --- 3. identity through a TEMPORARY pin only ----------------------------
# The real pin file is not touched until step 4 has passed. This is the whole
# point: a wrong box must leave the file exactly as it found it.
TMP_PIN="$(mktemp "${TMPDIR:-/tmp}/seat-adopt.XXXXXX")" || die "could not create a temporary file"
chmod 600 "$TMP_PIN" || die "could not restrict the temporary file"
printf '%s %s\n' "$ALIAS" "$SERVED_PAIR" >"$TMP_PIN" || die "could not write the temporary pin"

command -v ssh >/dev/null 2>&1 || die "ssh is not installed"
BOARD="$(ssh -o BatchMode=yes \
             -o StrictHostKeyChecking=yes \
             -o "UserKnownHostsFile=$TMP_PIN" \
             -o "HostKeyAlias=$ALIAS" \
             -o "ConnectTimeout=$SCAN_TIMEOUT" \
             "root@$ADDRESS" 'cat /tmp/sysinfo/board_name 2>/dev/null' 2>/dev/null)" || BOARD=""

if [ -z "$BOARD" ]; then
    printf 'seat-adopt: alias=%s address=%s served=%s board=none verdict=unproven\n' \
        "$ALIAS" "$ADDRESS" "$SERVED_SHOWN"
    printf 'The host key was read and the box at %s answered, but the identity read\n' \
        "$ADDRESS" >&2
    printf '(/tmp/sysinfo/board_name) did not complete: authentication or connection\n' >&2
    printf 'failed. "Could not prove which box it is" is not "proved it is another",\n' >&2
    printf 'so NO pin was written. Fix access, then run this again.\n' >&2
    exit 5
fi

BOARD="$(printf '%s\n' "$BOARD" | tr -d '\r' | head -1)"

if [ "$BOARD" != "$EXPECT_BOARD" ]; then
    printf 'seat-adopt: alias=%s address=%s served=%s board=%s verdict=wrong-unit\n' \
        "$ALIAS" "$ADDRESS" "$SERVED_SHOWN" "$BOARD"
    printf 'Refused: board_name=%s, expected %s. NO pin was written — %s is\n' \
        "$BOARD" "$EXPECT_BOARD" "$KNOWN_HOSTS" >&2
    printf 'byte-identical to what it was before this run. This is the #1483 case:\n' >&2
    printf 'addresses are reused, and a pin made here would name a stranger as the\n' >&2
    printf 'bench seat. Find the unit (or the address it holds now) and run this there.\n' >&2
    exit 4
fi

# --- 4. the identity read passed: make the pin ---------------------------
# Append-only. A concurrent or earlier entry is never rewritten, and the seat
# entry this run adds is the one step 1 proved absent.
mkdir -p "$(dirname "$KNOWN_HOSTS")" 2>/dev/null || true
printf '%s %s\n' "$ALIAS" "$SERVED_PAIR" >>"$KNOWN_HOSTS" || die "could not write the pin to $KNOWN_HOSTS"
[ -f "$KNOWN_HOSTS" ] || die "the pin file vanished: $KNOWN_HOSTS"
chmod 600 "$KNOWN_HOSTS" 2>/dev/null || true

printf 'seat-adopt: alias=%s address=%s served=%s board=%s verdict=pinned\n' \
    "$ALIAS" "$ADDRESS" "$SERVED_SHOWN" "$BOARD"
printf 'Pinned %s for the seat %s in %s, after reading board_name=%s through a\n' \
    "$SERVED_SHOWN" "$ALIAS" "$KNOWN_HOSTS" "$BOARD" >&2
printf 'temporary file. Every later connection to this seat must carry\n' >&2
printf '  -o HostKeyAlias=%s -o UserKnownHostsFile=%s\n' "$ALIAS" "$KNOWN_HOSTS" >&2
exit 0
