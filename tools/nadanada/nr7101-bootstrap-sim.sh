#!/bin/sh
# nr7101-bootstrap-sim.sh — report SIM, registration and datapath state.
# Runs ON THE UNIT, streamed over ssh. Read-only.
#
# WHY wwandctl FIRST, AT SECOND
#   Once wwand runs it HOLDS the AT ports (observed: `ucode /usr/sbin/wwand`
#   with two ttyUSB descriptors open). A second reader on those ports gets
#   interleaved fragments — the reply is literally the echo of an older
#   command (`AT+CGACT?`, `AT+CSQAT+QR`). Probing AT while the daemon runs is
#   therefore not a measurement, it is noise. Use the daemon's own door.
#
#   Also: `wwandctl status`'s byte counters are MODEM-LIFETIME, not this
#   session. The per-session figure is /sys/class/net/<netdev>/statistics.

say() { printf '%s\n' "$*"; }

if command -v wwandctl >/dev/null 2>&1; then
    say "  SOURCE  wwandctl (the daemon owns the AT ports; do not probe beside it)"
    st="$(wwandctl status 2>&1)"
    printf '%s\n' "$st" | grep -E 'MODEM|state|SIM|network|signal|apdu|datapath|INTERFACE|BOARD' | sed 's/^/  /'
    say ""
    netdev="$(printf '%s\n' "$st" | sed -n 's/.*netdev \([a-z0-9]*\).*/\1/p' | head -1)"
    [ -n "$netdev" ] || netdev=wwand0
    rx="$(cat /sys/class/net/$netdev/statistics/rx_bytes 2>/dev/null || echo 0)"
    tx="$(cat /sys/class/net/$netdev/statistics/tx_bytes 2>/dev/null || echo 0)"
    say "  THIS SESSION  $netdev rx=$rx tx=$tx bytes (per-netdev, not modem lifetime)"
    if [ "$rx" -lt 10000 ] 2>/dev/null; then
        say "  VERDICT  no real traffic yet. If state=CONNECTED and ping fails 100%,"
        say "           the usual cause is ZERO SIM BALANCE, not a broken datapath."
    else
        say "  VERDICT  interface has carried traffic"
    fi
    exit 0
fi

say "  SOURCE  AT port (wwand not installed — ECM fallback path)"
Q=/usr/libexec/nr7101-at-query.sh
if [ ! -x "$Q" ]; then
    say "  at-query helper absent; skipping AT probe (deploy with: make esim-gates HOST=<unit>)"
    exit 0
fi
dev=""
for d in /dev/ttyUSB3 /dev/ttyUSB1 /dev/ttyUSB2 /dev/ttyUSB0; do
    [ -c "$d" ] && dev="$d" && break
done
[ -n "$dev" ] || { say "  no AT port found"; exit 0; }
say "  AT port $dev"
printf '%s\n' "$("$Q" "$dev" 'AT+CPIN?' 2>/dev/null | grep -m1 CPIN || echo 'CPIN unreadable')" | sed 's/^/  /'
printf '%s\n' "$("$Q" "$dev" 'AT+QCFG="usbnet"' 2>/dev/null | grep -m1 QCFG || echo 'QCFG unreadable')" | sed 's/^/  /'
