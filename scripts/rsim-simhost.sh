#!/bin/sh
# rsim-simhost — set up a laptop as the SIM host for wwand-rsim over Bluetooth.
#
# The NR7101 has no Bluetooth stack (measured 2026-12-11: /sys/class/bluetooth
# absent, no bnep module, no external USB socket). So the Bluetooth end of a
# phone's SIM has to be another machine. This script prepares that machine and
# then explains the two remaining steps that need the operator.
#
# Usage:
#   rsim-simhost.sh check              # what is present, changes nothing
#   rsim-simhost.sh prepare            # install rsim-card + bluez, start bluetoothd
#   rsim-simhost.sh pair <MAC>         # pair and trust the phone (interactive)
#   rsim-simhost.sh authorise <line-file>
#                                      # append the router's restricted key
#   rsim-simhost.sh verify <MAC>       # ask the phone for its SIM, once
#
# Everything here is off-router. It never touches the NR7101.

set -u

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

need_root() {
    [ "$(id -u)" = 0 ] || die "run as root (sudo), or use 'check' which does not need it"
}

cmd_check() {
    say "== bluetooth =="
    if command -v bluetoothctl >/dev/null 2>&1; then
        say "  bluetoothctl: present"
    else
        say "  bluetoothctl: ABSENT — install bluez"
    fi
    if systemctl is-active bluetooth >/dev/null 2>&1; then
        say "  bluetoothd: active"
    else
        say "  bluetoothd: NOT running"
    fi
    # The adapter must exist before anything else is worth trying.
    if [ -d /sys/class/bluetooth ] && ls /sys/class/bluetooth/ 2>/dev/null | grep -q .; then
        say "  adapters: $(ls /sys/class/bluetooth/ | tr '\n' ' ')"
    else
        say "  adapters: NONE — no Bluetooth adapter on this machine"
    fi

    say "== rsim-card =="
    if command -v rsim-card >/dev/null 2>&1; then
        say "  rsim-card: $(command -v rsim-card)"
    else
        say "  rsim-card: ABSENT — 'prepare' builds or installs it"
    fi

    say "== notes =="
    say "  rsim-card needs root and the INIT network namespace:"
    say "  Bluetooth sockets do not exist in a container's namespace."
    say "  On this machine that means running it directly, not inside Docker."
}

cmd_prepare() {
    need_root
    if command -v apt-get >/dev/null 2>&1; then
        apt-get install -y -qq bluez || die "bluez install failed"
    elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache bluez bluez-deprecated || die "bluez install failed"
    else
        die "no apt-get or apk; install bluez and rsim-card by hand"
    fi
    systemctl enable --now bluetooth 2>/dev/null || service bluetooth start 2>/dev/null || true
    if ! command -v rsim-card >/dev/null 2>&1; then
        say ""
        say "rsim-card is not packaged for this distribution. Build it from the"
        say "helper/ directory of the wwand-rsim source:"
        say "  cmake -B build -DRSIM_STATIC=ON && cmake --build build"
        say "  install -m755 build/rsim-card /usr/local/bin/rsim-card"
        say ""
        say "Static linking is worth it: the binary then has nothing to install."
    fi
    say "prepared. Next: rsim-simhost.sh pair <PHONE_MAC>"
}

cmd_pair() {
    need_root
    mac="${1:-}"
    [ -n "$mac" ] || die "usage: rsim-simhost.sh pair <PHONE_BLUETOOTH_MAC>"
    command -v bluetoothctl >/dev/null 2>&1 || die "bluetoothctl missing; run 'prepare'"

    say "Put the phone in discoverable mode, then this pairs and trusts it."
    say "The phone will ask whether this device may use its SIM — allow it"
    say "PERMANENTLY. The first connection gives up after 60 s."
    say ""
    # agent on: the phone asks for confirmation; this makes the prompt show up.
    bluetoothctl --agent NoInputNoOutput scan on >/dev/null 2>&1 &
    scan_pid=$!
    sleep 8
    kill "$scan_pid" 2>/dev/null || true
    bluetoothctl pair "$mac" || die "pair failed — is the phone discoverable and in range?"
    bluetoothctl trust "$mac" || die "trust failed"
    say ""
    say "paired and trusted: $mac"
    say "Next: paste the router's key with 'authorise <file>'"
}

cmd_authorise() {
    need_root
    line="${1:-}"
    [ -n "$line" ] || die "usage: rsim-simhost.sh authorise <file-with-the-line>"
    [ -f "$line" ] || die "no such file: $line"
    # The line is command="rsim-card --serve 'bt:...'" restricted to wwand-rsim's
    # own calls. Refuse anything that is not that shape: pasting an unrestricted
    # key here would give the router a shell on this machine.
    if ! grep -q 'command="rsim-card --serve' "$line"; then
        die "that file does not contain a restricted 'command=\"rsim-card --serve' line; refusing"
    fi
    auth="$HOME/.ssh/authorized_keys"
    mkdir -p "$(dirname "$auth")"
    touch "$auth" && chmod 600 "$auth"
    if grep -qF "$(awk '{print $2}' "$line")" "$auth" 2>/dev/null; then
        say "key already authorised"
        return 0
    fi
    cat "$line" >> "$auth"
    chmod 600 "$auth"
    say "authorised in $auth"
    say "It is restricted to rsim-card --serve and nothing else."
}

cmd_verify() {
    need_root
    mac="${1:-}"
    [ -n "$mac" ] || die "usage: rsim-simhost.sh verify <PHONE_BLUETOOTH_MAC>"
    command -v rsim-card >/dev/null 2>&1 || die "rsim-card missing; run 'prepare'"
    say "Asking the phone for its SIM, once. It will drop its own network briefly."
    # --list reports the sources without lending; a real lend is the router's job.
    rsim-card --list "bt:$mac" 2>&1 | head -20
    say ""
    say "If that named the phone's SAP service, the chain is ready."
    say "Then, on the router:"
    say "  wwandctl rsim <modem> use <reader-name> --wait 120"
}

case "${1:-}" in
    check)     cmd_check ;;
    prepare)   cmd_prepare ;;
    pair)      shift; cmd_pair "$@" ;;
    authorise) shift; cmd_authorise "$@" ;;
    verify)    shift; cmd_verify "$@" ;;
    *)
        say "usage: $0 {check|prepare|pair <MAC>|authorise <file>|verify <MAC>}"
        say "  check      what is present; changes nothing"
        say "  prepare    install bluez, start bluetoothd, point at rsim-card"
        say "  pair       pair and trust the phone (interactive)"
        say "  authorise  append the router's restricted key to authorized_keys"
        say "  verify     ask the phone for its SIM once"
        exit 64
        ;;
esac
