#!/bin/sh
# hostkey-probe.sh — is the device at ADDRESS the one this seat's pin is for?
#
# WHY THIS EXISTS (conwrt#1466)
#
# The failover role keeps the unit's SSH host key in a known_hosts file keyed
# on a SEAT alias (HostKeyAlias=nr7101-bench by default), not on the address.
# Before that change the pin was keyed on the address, and on 2026-12-27 the
# bench address answered for different hardware: a TollGate unit with a portal
# on :2051. The converge then printed
#
#   @@@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!
#   Offending ED25519 key in ~/.ssh/known_hosts_nr7101:1
#
# which reads as an attack on a device we own, and cost a whole node-side run
# to the wrong box. `StrictHostKeyChecking=accept-new` does not soften that
# case and must not: the entry exists and differs.
#
# The two tempting resolutions are both refused, here and everywhere else in
# this repo: clearing the pin, and switching host-key checking off. Either one
# turns an unanswered security question into a silent yes. So this probe only
# READS: it fingerprints what ADDRESS actually serves, fingerprints what is
# pinned for ALIAS, and says which of four things is true. It never writes the
# pin and it never logs in.
#
# WHAT IT DOES NOT NEED
#
# No authentication: `ssh-keyscan` reads the host key out of the SSH banner
# exchange, so this works before a password or a key has been offered, and
# against a device whose login we cannot use.
#
# USAGE
#
#   tools/nr7101/hostkey-probe.sh ADDRESS [--alias SEAT]
#                                   [--known-hosts FILE]
#                                   [--served-keys FILE]
#                                   [--timeout SECONDS]
#
#   ADDRESS          the address to read keys from (e.g. 192.0.2.10)
#   --alias          the seat name the pin is keyed on (default nr7101-bench)
#   --known-hosts    the pin file (default ~/.ssh/known_hosts_nr7101)
#   --served-keys    read the served keys from FILE instead of scanning; the
#                    file is in `ssh-keyscan` output format. The hardware-free
#                    tests use this; so does the case where the keys were
#                    captured earlier and the address has since moved.
#   --timeout        ssh-keyscan connect timeout, seconds (default 5)
#
# OUTPUT
#
# Exactly one machine-readable line, then a plain-English verdict:
#
#   hostkey-probe: alias=nr7101-bench address=192.0.2.10 \
#     served=ssh-ed25519 SHA256:AAA... pinned=ssh-ed25519 SHA256:BBB... \
#     verdict=mismatch
#
# EXIT
#
#   0  match        the served key is the pinned one; the pin answers for it
#   1  mismatch     the device answering ADDRESS is not the one pinned for ALIAS
#   2  unpinned     trust-on-first-use has not happened yet for this seat
#   3  unreachable  nothing was served, or the input cannot be read. Nothing
#                   was compared: this is NOT a verdict about the pin.
#
# POSIX sh on purpose: this runs from the operator's host and from CI, and
# nothing here may need bash.

set -u

ALIAS="nr7101-bench"
KNOWN_HOSTS="${HOME:-}/.ssh/known_hosts_nr7101"
SERVED_FILE=""
ADDRESS=""
SCAN_TIMEOUT=5

die() {
    printf 'hostkey-probe: error: %s\n' "$*" >&2
    exit 3
}

usage() {
    sed -n '/^# USAGE/,/^# POSIX/p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 3
}

# --- argument parsing -----------------------------------------------------
# One loop, no getopt(1): busybox getopt and GNU getopt disagree about long
# options, and this has to run on both.

while [ $# -gt 0 ]; do
    case "$1" in
        --alias)       [ $# -ge 2 ] || die "--alias needs a value"; ALIAS="$2"; shift ;;
        --known-hosts) [ $# -ge 2 ] || die "--known-hosts needs a value"; KNOWN_HOSTS="$2"; shift ;;
        --served-keys) [ $# -ge 2 ] || die "--served-keys needs a value"; SERVED_FILE="$2"; shift ;;
        --timeout)     [ $# -ge 2 ] || die "--timeout needs a value"; SCAN_TIMEOUT="$2"; shift ;;
        -h|--help)     usage ;;
        -*)            die "unknown option: $1" ;;
        *)             [ -z "$ADDRESS" ] || die "more than one address given: $1"
                       ADDRESS="$1" ;;
    esac
    shift
done

[ -n "$ADDRESS" ] || die "no address given"
[ -n "$ALIAS" ] || die "the alias is empty"
# A seat name, not a pattern: a glob or a comma list here would make
# ssh-keygen -F match something other than one seat's pin.
case "$ALIAS" in
    *" "*|*"	"*|*","*|*'"'*) die "the alias must be a bare seat name, got: $ALIAS" ;;
esac

# --- fingerprints, in the one format the verdict prints ------------------
# stdin:  `<type> <base64> [comment]` lines, as known_hosts and ssh-keyscan
#         write them.
# stdout: `<type> SHA256:<fp>` lines. The type leads because a fingerprint on
#         its own does not say whether an ed25519 question was answered by an
#         RSA key, and #1466 was read as an impersonation partly for that.

fp_lines() {
    while read -r ktype kblob _rest; do
        [ -n "${ktype:-}" ] || continue
        [ -n "${kblob:-}" ] || continue
        one="$(printf '%s %s\n' "$ktype" "$kblob" \
            | ssh-keygen -lf - -E sha256 2>/dev/null)" || continue
        [ -n "$one" ] || continue
        printf '%s %s\n' "$ktype" "$(printf '%s\n' "$one" | awk '{ print $2 }')"
    done
}

# One line out of many: a pin comparison can only be made against one pair.
# ed25519 first, because that is what this bench's unit serves; the order is
# stated so a reader can see why a host with three key types reports one.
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

# known_hosts entries for PATTERN, reduced to `<type> <base64>` pairs.
# $1 = the pattern (a seat alias, or an address), $2 = the pin file.
# Read-only, like everything else here: `ssh-keygen -F` matches hashed entries
# too, which is why the legacy entries left by the address-keyed scheme are
# still findable below.
seat_pairs() {
    _file="$2"
    [ -f "$_file" ] || return 0
    _found="$(ssh-keygen -F "$1" -f "$_file" 2>/dev/null)" || _found=""
    [ -n "$_found" ] || return 0
    printf '%s\n' "$_found" | awk '
        $1 ~ /^#/ { next }
        {
            for (i = 1; i <= 3 && i < NF; i++) {
                if ($i ~ /^(ssh-|ecdsa-|rsa-|sk-)/) { print $i, $(i + 1); next }
            }
        }'
}

# --- 1. what does ADDRESS actually serve? --------------------------------

if [ -n "$SERVED_FILE" ]; then
    [ -f "$SERVED_FILE" ] || die "no such served-keys file: $SERVED_FILE"
    SERVED_RAW="$(cat "$SERVED_FILE")"
else
    command -v ssh-keyscan >/dev/null 2>&1 || die "ssh-keyscan is not installed"
    # stderr carries per-host handshake noise. A host that answers nothing
    # produces no key lines at all, which is handled just below.
    SERVED_RAW="$(ssh-keyscan -T "$SCAN_TIMEOUT" "$ADDRESS" 2>/dev/null)" || true
fi

# ssh-keyscan writes `<host> <type> <base64> [comment]` and `# comment` lines;
# a known_hosts-shaped fixture is already `<type> <base64> [comment]`. Both are
# accepted: the field that starts `ssh-`/`ecdsa-`/`rsa-` is the key type.
SERVED_KEYS="$(printf '%s\n' "$SERVED_RAW" | awk '
    $1 ~ /^#/ { next }
    {
        for (i = 1; i <= 3 && i < NF; i++) {
            if ($i ~ /^(ssh-|ecdsa-|rsa-|sk-)/) { print $i, $(i + 1); next }
        }
    }')"

if [ -z "$SERVED_KEYS" ]; then
    printf 'hostkey-probe: alias=%s address=%s served=none pinned=n/a verdict=unreachable\n' \
        "$ALIAS" "$ADDRESS"
    printf 'The address answered no SSH host key within %ss.\n' "$SCAN_TIMEOUT" >&2
    printf 'Nothing was compared, so this says nothing about the pin: a unit that\n' >&2
    printf 'is off, rebooting, or not listening on :22 looks exactly like this.\n' >&2
    exit 3
fi

served_fps="$(printf '%s\n' "$SERVED_KEYS" | fp_lines)"
[ -n "$served_fps" ] || die "could not fingerprint the served key(s)"

served_pair="$(pick_one "$served_fps")"
[ -n "$served_pair" ] || die "could not read the served key(s)"

# --- 2. what is pinned for ALIAS? -----------------------------------------
# `ssh-keygen -F <alias>` looks the alias up as a host pattern and prints the
# matching entries plus a `# Host <alias> found: line N` comment; exit 1 means
# no entry. It is READ-ONLY. There is no `ssh-keygen -R` anywhere in this repo
# and there must not be: removing an entry is the operator's deliberate act.

pinned_pair="none"
pinned_keys="$(seat_pairs "$ALIAS" "$KNOWN_HOSTS")"
if [ -n "$pinned_keys" ]; then
    pinned_fps="$(printf '%s\n' "$pinned_keys" | fp_lines)"
    if [ -n "$pinned_fps" ]; then
        pinned_pair="$(pick_one "$pinned_fps")"
    fi
fi

# --- 2b. what a seat change leaves behind: an ADDRESS-keyed entry --------
# Measured on 2026-12-27, immediately after the seat alias landed: this host's
# pin file still held two hashed ADDRESS-keyed entries and no seat entry, so
# the probe said `pinned=none verdict=unpinned` while the file was 284 bytes
# and looked populated. Read together, those two facts suggest one step --
# copy the old key onto the seat -- and that is how the wrong box gets pinned:
# the address it was written for now answers for different hardware. So the
# legacy entry is named, with its fingerprint, and explicitly disowned. It is
# never promoted to the seat's pin, and nothing here removes it.

legacy_pair=""
legacy_keys="$(seat_pairs "$ADDRESS" "$KNOWN_HOSTS")"
if [ -n "$legacy_keys" ]; then
    legacy_fps="$(printf '%s\n' "$legacy_keys" | fp_lines)"
    if [ -n "$legacy_fps" ]; then
        legacy_pair="$(pick_one "$legacy_fps")"
    fi
fi

# --- 3. the comparison ----------------------------------------------------

if [ "$pinned_pair" = "none" ]; then
    printf 'hostkey-probe: alias=%s address=%s served=%s pinned=none verdict=unpinned\n' \
        "$ALIAS" "$ADDRESS" "$served_pair"
    printf 'No host key is pinned for the seat %s in %s, so nothing was compared.\n' \
        "$ALIAS" "$KNOWN_HOSTS" >&2
    if [ -n "$legacy_pair" ]; then
        printf '\n' >&2
        printf 'note: %s also holds an ADDRESS-keyed pin for %s (%s), written by\n' \
            "$KNOWN_HOSTS" "$ADDRESS" "$legacy_pair" >&2
        printf 'this role before the pin was keyed on the seat. That entry is NOT the seat\n' >&2
        printf 'pin, no connection uses it any more, and that is why this verdict says\n' >&2
        printf 'none. Do not copy it onto the seat by hand: an address can be handed to\n' >&2
        printf 'different hardware (conwrt#1466). Confirm the fingerprint out of band, then\n' >&2
        printf 'run the command below. Retiring the legacy entry is the operator'\''s call --\n' >&2
        printf 'this probe does not edit the file.\n' >&2
    fi
    printf 'Trust-on-first-use has NOT happened yet for this seat. Pin it once, by\n' >&2
    printf 'hand, after confirming the fingerprint out of band (unit label, serial\n' >&2
    printf 'console, or the image you just flashed):\n\n' >&2
    printf '  ssh -o HostKeyAlias=%s -o UserKnownHostsFile=%s root@%s\n\n' \
        "$ALIAS" "$KNOWN_HOSTS" "$ADDRESS" >&2
    printf 'It will serve %s. The alias is what makes the pin survive a DHCP move,\n' \
        "$served_pair" >&2
    printf 'so the same -o HostKeyAlias must ride every later connection to this seat\n' >&2
    printf '(the role does that for you).\n' >&2
    printf 'This probe did not run that command and did not write the pin.\n' >&2
    exit 2
fi

if [ "$served_pair" = "$pinned_pair" ]; then
    printf 'hostkey-probe: alias=%s address=%s served=%s pinned=%s verdict=match\n' \
        "$ALIAS" "$ADDRESS" "$served_pair" "$pinned_pair"
    printf 'The device answering %s serves the key pinned for %s. The pin is current,\n' \
        "$ADDRESS" "$ALIAS" >&2
    printf 'and a converge aimed at this address is aimed at the right box.\n' >&2
    exit 0
fi

printf 'hostkey-probe: alias=%s address=%s served=%s pinned=%s verdict=mismatch\n' \
    "$ALIAS" "$ADDRESS" "$served_pair" "$pinned_pair"
printf 'The device answering %s is not the one pinned for %s.\n' "$ADDRESS" "$ALIAS" >&2
printf '  pinned for %s : %s\n' "$ALIAS" "$pinned_pair" >&2
printf '  served at %s : %s\n' "$ADDRESS" "$served_pair" >&2
printf 'The usual cause is address reuse by different hardware: the unit moved on\n' >&2
printf 'DHCP, or another box was given the address it used to hold. It is also what\n' >&2
printf 'an impersonation attempt is shaped like, which is exactly why this is one\n' >&2
printf 'line instead of a warning to interpret.\n\n' >&2
printf 'do NOT clear the pin. Clearing it, or turning host-key checking off, would\n' >&2
printf 'turn "which box is at this address?" into a silent yes. Instead find the\n' >&2
printf 'unit'"'"'s current address (or confirm out of band which box is meant), then\n' >&2
printf 'pin it deliberately once:\n\n' >&2
printf '  ssh -o HostKeyAlias=%s -o UserKnownHostsFile=%s root@<the unit address>\n\n' \
    "$ALIAS" "$KNOWN_HOSTS" >&2
exit 1
