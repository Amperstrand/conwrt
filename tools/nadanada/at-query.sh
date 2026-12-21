#!/bin/sh
# at-query.sh — send one AT command to a modem port and print the reply.
#
# Exists because doing this inline with shell redirection produces silent
# "unreadable" results: a `printf > port &` backgrounded write and a separate
# `cat` do not reliably interleave, and BusyBox has no `timeout` on all builds.
#
# Usage: at-query.sh <device> <command>
#   at-query.sh /dev/ttyUSB3 'AT+QCFG="usbnet"'
#
# Prints the reply on stdout, one line per response line, CRs stripped.
# Exit 0 when a reply was read, 3 when the port did not answer.
#
# Deliberately BusyBox-only: no timeout(1), no od, no python.

DEV="${1:?device required}"
CMD="${2:?command required}"

[ -c "$DEV" ] || { echo "not a character device: $DEV" >&2; exit 4; }

# Raw mode if stty exists; some builds omit it, and the modem tolerates the
# default line discipline well enough to answer a short command either way.
if command -v stty >/dev/null 2>&1; then
    stty -F "$DEV" raw -echo 115200 2>/dev/null || true
fi

# One file descriptor, read and write, so the reply cannot race the write.
exec 3<>"$DEV" 2>/dev/null || { echo "cannot open $DEV" >&2; exit 4; }

printf '%s\r' "$CMD" >&3

# BusyBox `read -t` is the only portable timer here.
i=0
got=""
while [ "$i" -lt 40 ]; do
    if IFS= read -r -t 1 line <&3; then
        # Strip CR and any echo of the command itself.
        line="$(printf '%s' "$line" | tr -d '\r')"
        case "$line" in
            "$CMD"|"") : ;;
            *) got="${got}${line}
";;
        esac
        case "$line" in
            *OK*|*ERROR*) break ;;
        esac
    fi
    i=$((i + 1))
done
exec 3<&- 3>&-

if [ -z "$got" ]; then
    exit 3
fi
printf '%s' "$got"
