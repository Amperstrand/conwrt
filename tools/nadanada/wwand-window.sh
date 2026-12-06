#!/bin/sh
# One daemon-stop window around a card session, on a unit that runs wwand.
#
# Why this exists. On a unit that runs wwand the daemon holds the modem's AT
# port for the life of its process and reads whenever data arrives. A second
# reader on the same port, lpac for one, gets a coin toss on every reply: 4 of
# 8 card sessions lost one that way on 2026-12-05, and a lost reply to a
# channel open leaks the channel (conwrt#977). The pre-flight gates refuse
# lpac beside a holder and say: stop the holder for the session, its restart
# armed first, and start it again afterwards. This is that, as a command.
#
#   open <tag> <240|480|600>   arm a deadman (the daemon starts again by itself
#                              after that many seconds), stop the daemon, wait
#                              until nothing holds the AT port
#   close <tag>                start the daemon, wait until it is READY and the
#                              line is back as it was, cancel the deadman
#   status [<tag>]             read only: what the window file says, and what
#                              holds the port now
#
# Nothing is installed. Stream it over ssh, one command per call:
#   ssh root@<unit> 'sh -s -- open X1 480'  < tools/nadanada/wwand-window.sh
#   <the card session: the only reader>
#   ssh root@<unit> 'sh -s -- close X1'     < tools/nadanada/wwand-window.sh
#
# What it costs. The cellular line is down from `open` to `close`, about
# 10 s when nothing else is done in between: the port is free when `stop`
# returns, and the daemon is READY 5 s after `start`, the line a second
# later (NR7101, 2026-12-05: six hand-run windows, then this script once).
# A daemon stop/start does not reset the card. The LAN is not affected. Only
# management traffic goes over the LAN: a session that talks to a server
# needs the line, and does not fit in the window. (A card session over a
# relay on the LAN does.)
#
# The rules it keeps:
#  - The deadman is armed BEFORE the daemon is stopped, and is cancelled only
#    after the daemon holds the port again. It is a process group of its own,
#    and it is cancelled as a group: on the unit a deadman is two processes
#    (a shell and its sleep), and killing the shell alone leaves the sleep
#    behind. A BusyBox built with nofork applets runs the sleep inside the
#    shell instead; the group is still what gets ended. Only an empty group
#    proves the window closed.
#  - `close` does not start the daemon beside a process that still holds the
#    port. It says who holds it and leaves the deadman armed, so the daemon
#    comes back by itself when the limit passes. The session must end inside
#    the window: give it a budget below the limit.
#  - One window at a time.
#  - `close` proves the line is back as it was (every modem READY, the same
#    contexts CONNECTED) and that the daemon, and only the daemon, holds the
#    port.
#  - A deadman that has fired is reported by `close` and by `status`, never
#    hidden: the daemon was started under a session that may still have been
#    running. "Fired" is a fact the deadman writes into the window file when
#    its limit passes, not a conclusion drawn from the deadman being gone.
#  - A deadman that started after `open` had stopped waiting for its pid is
#    looked for by its marker and cancelled, after a second wait. `open` fails
#    and the daemon is not stopped. One that starts later than that wait is
#    still on nobody's record: the last line of `open` says so (conwrt#994).
#
# Env: NADANADA_AT_DEVICE (the port watched, default /dev/ttyUSB2; must equal
# the daemon's own at_tty), WWAND_INIT (default /etc/init.d/wwand),
# WINDOW_STATE_DIR (default /tmp, which is RAM on OpenWrt), PROC_ROOT (where
# other processes are looked up; the tests pass a fake tree).

set -u

PROC_ROOT="${PROC_ROOT:-/proc}"
# The deadman is this script's own child: it is looked up in the real tree,
# whatever PROC_ROOT says, so a fake tree can never hide it.
REAL_PROC=/proc
STATE_DIR="${WINDOW_STATE_DIR:-/tmp}"
INIT="${WWAND_INIT:-/etc/init.d/wwand}"
AT_DEV="${NADANADA_AT_DEVICE:-/dev/ttyUSB2}"
MARK="wwand-window-deadman"

STATE="$STATE_DIR/wwand-window.state"
PIDF="$STATE_DIR/wwand-window.deadman"
LOG="$STATE_DIR/wwand-window.log"

# ------------------------------------------------------------------ output
# Every line goes to the caller and to the log with a stamp. The first word
# after the tag is the verdict: OPEN, CLOSED, FAIL, NOTE or STATUS.
emit() { # level text
  printf '[window] %s %s\n' "$1" "$2"
  printf '%s %s %s\n' "$(date -u +%FT%TZ)" "$1" "$2" >>"$LOG" 2>/dev/null
}
fail() { emit FAIL "$1"; }
note() { emit NOTE "$1"; }

usage() {
  cat <<'U'
usage: wwand-window.sh open <tag> <240|480|600> | close <tag> | status [<tag>]
  open    arm a deadman (the daemon starts by itself after N seconds), stop the
          daemon, wait until nothing holds the AT port
  close   start the daemon, wait for READY and the line, cancel the deadman
  status  read only: the open window, and what holds the port now
U
}

# ------------------------------------------------------------ who is there
# One line per process that holds the device, "pid comm (command line)", or
# nothing. Exit 2 with the reason on stdout means the scan itself is blind:
# unknown is never free. The same test as dev_holders in
# nr7101-esim-gates.sh (conwrt#987), repeated here because this script is
# streamed to the unit on its own, in a window where the line is down: it
# must not depend on a second file.
holders() {
  scan="$(ls -l "$PROC_ROOT"/[0-9]*/fd/* 2>/dev/null)"
  seen="$(printf '%s\n' "$scan" | grep -c -- ' -> ')"
  [ "$seen" -gt 0 ] 2>/dev/null \
    || { printf 'the holder scan under %s saw no file descriptors\n' "$PROC_ROOT"; return 2; }
  # A prefix match, so a deleted inode ("... (deleted)") counts too.
  pids="$(printf '%s\n' "$scan" | grep -F -- " -> $AT_DEV" \
           | sed -n 's=^.*/\([0-9][0-9]*\)/fd/[0-9][0-9]* -> .*$=\1=p' | sort -u)"
  for pid in $pids; do
    [ "$pid" = "$$" ] && continue
    # NULs and newlines go: one holder, one line, whatever the command line.
    cmd="$(tr '\0\n' '  ' 2>/dev/null < "$PROC_ROOT/$pid/cmdline" | cut -c1-90)"
    # The spaces the NULs became are not part of the command line.
    while [ "${cmd% }" != "$cmd" ]; do cmd="${cmd% }"; done
    printf '%s %s%s\n' "$pid" "$(cat "$PROC_ROOT/$pid/comm" 2>/dev/null || echo '?')" "${cmd:+ ($cmd)}"
  done
  return 0
}

# The daemon's processes, by command line. The unit shows the daemon as
# "ucode /usr/sbin/wwand"; a daemon that is stopping may have let go of the
# port and still be alive, and it would take the port again. So "free" needs
# this empty as well.
daemon_pids() {
  # One grep over all command lines, not one per process. The pattern is a
  # bracket on purpose: a grep's own command line holds its pattern, and on
  # the real /proc the grep's own entry is among the files it reads (the glob
  # is expanded by the process that becomes the grep). A plain pattern finds
  # the scan itself, as a daemon that never goes away (seen on the unit).
  grep -l -- '[/]usr/sbin/wwand' "$PROC_ROOT"/[0-9]*/cmdline 2>/dev/null \
    | while IFS= read -r f; do
        f="${f%/cmdline}"
        pid="${f##*/}"
        [ "$pid" = "$$" ] && continue
        printf '%s\n' "$pid"
      done
  return 0
}

# 0: the port is held, and only by daemon processes.
# 1: nobody holds it, or someone who is not the daemon does.
# 2: the scan is blind.
holders_are_daemon_only() {
  h="$(holders)" || return 2
  [ -n "$h" ] || return 1
  d="$(daemon_pids)"
  [ -n "$d" ] || return 1
  for pid in $(printf '%s\n' "$h" | sed 's/ .*//'); do
    printf '%s\n' "$d" | grep -q -x -- "$pid" || return 1
  done
  return 0
}

# ------------------------------------------------------------- the daemon
# One read, kept: every field taken below comes from the same moment.
snapshot() {
  JS="$(ubus call wwand status 2>/dev/null </dev/null)"
  [ -n "$JS" ]
}
field_of() { printf '%s\n' "$JS" | jsonfilter -e "$1" 2>/dev/null; }

# One line per modem. Ready means every line is READY.
modem_ready() {
  m="$(field_of '@.modems[*].state')"
  [ -n "$m" ] && [ -z "$(printf '%s\n' "$m" | grep -v -x READY)" ]
}

# "wwan0=CONNECTED ..." for each context, in the daemon's order.
ctx_pairs() {
  ifs="$(field_of '@.contexts[*].interface')"
  sts="$(field_of '@.contexts[*].state')"
  out=""
  i=0
  for ifname in $ifs; do
    i=$((i + 1))
    out="$out $ifname=$(printf '%s\n' "$sts" | sed -n "${i}p")"
  done
  printf '%s' "${out# }"
}

line_up() { # "yes" when there is at least one context and all are CONNECTED
  [ -n "$1" ] || { printf no; return; }
  for p in $1; do
    case "$p" in *=CONNECTED) ;; *) printf no; return ;; esac
  done
  printf yes
}

wait_ready() { # polls (1 s apart) until every modem is READY; prints the count, or 99 at the limit $1
  i=0
  while :; do
    if snapshot && modem_ready; then printf '%s' "$i"; return 0; fi
    [ "$i" -ge "${1:-150}" ] && { printf 99; return 1; }
    i=$((i + 1)); sleep 1
  done
}

wait_line() { # polls until the contexts are exactly $1; prints the count, or 99 at the limit $2
  i=0
  while :; do
    if snapshot && [ "$(ctx_pairs)" = "$1" ]; then printf '%s' "$i"; return 0; fi
    [ "$i" -ge "${2:-90}" ] && { printf 99; return 1; }
    i=$((i + 1)); sleep 1
  done
}

wait_port_free() { # polls until nothing holds the port and no daemon is left; prints the count, or 99 after 45
  i=0
  while :; do
    h="$(holders)" && [ -z "$h" ] && [ -z "$(daemon_pids)" ] && { printf '%s' "$i"; return 0; }
    [ "$i" -ge 45 ] && { printf 99; return 1; }
    i=$((i + 1)); sleep 1
  done
}

# ------------------------------------------------------------- the deadman
# The body ends in a builtin on purpose. ash runs the last command of a -c
# string by exec-ing it, so a body that ends in the init script, or in the
# sleep, stops being a shell: its command line, and with it the marker below,
# is gone. The marker is what tells our deadman from any process that later
# gets the same pid.
arm_deadman() { # seconds tag
  rm -f "$PIDF"
  WW_LIMIT="$1" WW_TAG="$2" WW_PIDF="$PIDF" WW_LOG="$LOG" WW_INIT="$INIT" WW_STATE="$STATE" \
  setsid sh -c '
    echo $$ > "$WW_PIDF"
    sleep "$WW_LIMIT"
    # Fired goes into the window file first, before the log line and the
    # start: close and status read the fact from there.
    echo "FIRED=$(date -u +%FT%TZ)" >> "$WW_STATE"
    echo "$(date -u +%FT%TZ) DEADMAN [$WW_TAG] fired after ${WW_LIMIT}s without a close: $WW_INIT start" >> "$WW_LOG"
    "$WW_INIT" start </dev/null >> "$WW_LOG" 2>&1
    rc=$?
    echo "$(date -u +%FT%TZ) DEADMAN [$WW_TAG] start rc=$rc" >> "$WW_LOG"
    rm -f "$WW_PIDF"
    exit $rc
  ' "$MARK" "$2" </dev/null >/dev/null 2>&1 &
  # The deadman writes its own pid: it is the one that knows whether setsid
  # ran in place or forked.
  i=0
  while [ ! -s "$PIDF" ]; do
    i=$((i + 1))
    [ "$i" -ge 20 ] && return 1
    sleep 1
  done
  return 0
}

# 0 when $1 is a live deadman armed for $2: leader of a session and a process
# group of its own, and carrying the marker.
deadman_ours() { # pid tag
  dp="$1"
  dt="$2"
  [ -n "$dp" ] && [ -r "$REAL_PROC/$dp/stat" ] || return 1
  IFS= read -r l < "$REAL_PROC/$dp/stat" 2>/dev/null || return 1
  # pid (comm) state ppid pgrp session ...: comm may hold spaces, so count from its end
  r="${l##*) }"
  # set -- replaces the parameters: the tag was saved first.
  set -- $r
  [ "$3" = "$dp" ] && [ "$4" = "$dp" ] || return 1
  tr '\0' ' ' < "$REAL_PROC/$dp/cmdline" 2>/dev/null | grep -q -F -- "$MARK $dt "
}

# The pid of a live deadman armed for $1, found by its marker alone: the
# second way to learn a deadman's pid, for one that started after
# arm_deadman had stopped waiting for its pid file. Only a leader of its own
# process group is read further. A deadman is one (setsid), and what else
# carries the marker is a fork of its own in flight: until that fork has
# exec'd its sleep it shows the deadman's command line, and it is not the
# deadman. (It also keeps the scan short: the command line is read for a few
# dozen processes, not for all of them.) What is found is asked again, by
# deadman_ours, before anything is sent to it.
deadman_by_mark() { # tag
  t="$1"
  for f in "$REAL_PROC"/[0-9]*/stat; do
    p="${f%/stat}"
    p="${p##*/}"
    [ -r "$f" ] || continue
    IFS= read -r l < "$f" 2>/dev/null || continue
    r="${l##*) }"
    set -- $r
    [ "$3" = "$p" ] || continue
    tr '\0' ' ' < "$REAL_PROC/$p/cmdline" 2>/dev/null | grep -q -F -- "$MARK $t " || continue
    printf '%s\n' "$p"
    return 0
  done
  return 1
}

# 0 while a live process is left in process group $1. Zombies do not count:
# they hold no port and run nothing. The files are read with the shell's own
# read: one cat per process is a thousand forks on a busy host.
pg_alive() {
  g="$1"
  for f in "$REAL_PROC"/[0-9]*/stat; do
    [ -r "$f" ] || continue
    IFS= read -r l < "$f" 2>/dev/null || continue
    r="${l##*) }"
    set -- $r
    [ "$1" = Z ] && continue
    [ "$3" = "$g" ] && return 0
  done
  return 1
}

kill_group() { # signal pgid. One form, and no "--": BusyBox's builtin kill
  # and dash both refuse "kill -TERM -- -PGID" ("invalid number" / "Illegal
  # number"), and leave the group alone. "kill -TERM -PGID" was verified on
  # BusyBox ash, dash and bash (2026-12-05).
  kill "-$1" "-$2"
}

cancel_deadman() { # pid tag. Sets CANCELLED: cancelled, had-fired, gone, foreign or still-there.
  dp="$1"
  CANCELLED=gone
  if deadman_ours "$dp" "$2"; then
    kill_group TERM "$dp"
    i=0
    while pg_alive "$dp"; do
      i=$((i + 1)); [ "$i" -ge 5 ] && break
      sleep 1
    done
    if pg_alive "$dp"; then
      note "the deadman did not end on TERM: sending KILL to its process group $dp"
      kill_group KILL "$dp"
      i=0
      while pg_alive "$dp"; do
        i=$((i + 1)); [ "$i" -ge 5 ] && break
        sleep 1
      done
    fi
    if pg_alive "$dp"; then CANCELLED=still-there; else CANCELLED=cancelled; fi
  elif pg_alive "$dp"; then
    # That process group is someone else's now: never killed.
    CANCELLED=foreign
  fi
  # Fired is read from the window file, where the deadman put it when its
  # limit passed. It is not concluded from the deadman being gone, and not
  # from a line in the log: a deadman that fired is alive as well while its
  # start runs, and it fired all the same (a close that arrived in that time
  # was told "cancelled"); and the log outlives the window, so the line of an
  # earlier window with the same tag stays in it for good.
  case "$CANCELLED" in
    still-there | foreign) ;;
    *) if [ -n "$(state_get FIRED)" ]; then CANCELLED=had-fired; fi ;;
  esac
  rm -f "$PIDF"
}

# ---------------------------------------------------------- the window file
state_get() { sed -n "s/^$1=//p" "$STATE" 2>/dev/null | head -1; }

returns_in() { # seconds until the deadman fires, from the window file
  o="$(state_get OPENED)"
  l="$(state_get LIMIT)"
  printf '%s' "$(( ${o:-0} + ${l:-0} - $(date -u +%s) ))"
}

check_tag() {
  case "$1" in '' | *[!A-Za-z0-9_-]*) return 1 ;; esac
  [ "${#1}" -le 32 ]
}

restore_line() { # ctx: start the daemon, wait for it; for the path where open failed after the stop
  "$INIT" start </dev/null >>"$LOG" 2>&1
  a="$(wait_ready 150)" && b="$(wait_line "$1" 90)" && holders_are_daemon_only
}

# ---------------------------------------------------------------- commands
cmd_open() { # tag seconds
  tag="$1"
  limit="$2"
  case "$limit" in 240 | 480 | 600) ;; *) usage; fail "the limit is 240, 480 or 600 seconds, not '$limit'"; exit 2 ;; esac
  [ -x "$INIT" ] || { fail "no init script at $INIT: not a wwand unit, or WWAND_INIT is wrong"; exit 1; }
  mkdir -p "$STATE_DIR" 2>/dev/null
  : >>"$LOG" 2>/dev/null || { printf '[window] FAIL cannot write the log %s\n' "$LOG"; exit 1; }

  if [ -f "$STATE" ]; then
    old="$(state_get TAG)"
    if deadman_ours "$(state_get DEADMAN)" "$old"; then
      fail "a window is already open (tag $old; its daemon returns in $(returns_in)s): close it first"
      exit 1
    fi
    stale="$STATE.stale.$(date -u +%Y%m%dT%H%M%SZ)"
    mv "$STATE" "$stale"
    note "the window file of an earlier window was still there and its deadman is gone: kept as $stale"
  fi

  # A window is opened only on a line that is up, so that close can prove it
  # is back.
  snapshot || { fail "the daemon does not answer on ubus: not opening a window"; exit 1; }
  modem_ready || { fail "the modem is not READY ($(field_of '@.modems[*].state' | tr '\n' ' ')): not opening a window on a line that is down"; exit 1; }
  ctx="$(ctx_pairs)"
  [ "$(line_up "$ctx")" = yes ] || { fail "the line is not up ($ctx): not opening a window on a line that is down"; exit 1; }
  tty="$(field_of '@.modems[*].at_tty' | head -1)"
  if [ -n "$tty" ] && [ "$tty" != "$AT_DEV" ]; then
    fail "the daemon's AT port is $tty and this window watches $AT_DEV: set NADANADA_AT_DEVICE"
    exit 1
  fi

  # Only the daemon's hold on the port is taken away.
  holders_are_daemon_only; rc=$?
  h="$(holders 2>/dev/null)"
  if [ "$rc" -eq 2 ]; then
    fail "cannot tell who holds $AT_DEV: $h (unknown is never free). Nothing was stopped"
    exit 1
  fi
  if [ "$rc" -ne 0 ]; then
    fail "$AT_DEV is not held by the daemon alone. Nothing was stopped"
    if [ -n "$h" ]; then printf '%s\n' "$h" | sed 's/^/[window]       /'; else note "nothing holds $AT_DEV: is the daemon running?"; fi
    exit 1
  fi
  before="$(daemon_pids | tr '\n' ' ')"
  before="${before% }"

  note "tag=$tag: arming the deadman first ($limit s), then stopping the daemon ($before)"
  arm_deadman "$limit" "$tag" || {
    fail "the deadman did not arm: the daemon was not stopped"
    # It may have started all the same, and late. A deadman on nobody's
    # record fires when its limit passes: it starts the daemon under whatever
    # window is open then, marks that window fired, and takes the pid file of
    # any window armed meanwhile. So it is looked for by its marker, with a
    # second wait for a start that is still on its way, and cancelled.
    late=""
    i=0
    while ! late="$(deadman_by_mark "$tag")"; do
      i=$((i + 1)); [ "$i" -ge 10 ] && break
      sleep 1
    done
    if [ -n "$late" ]; then
      cancel_deadman "$late" "$tag"
      fail "a deadman for tag $tag had started after all (process group $late): it is $CANCELLED"
    else
      note "no deadman for tag $tag is running. If one starts later still, it is on nobody's record: before the next open, look for '$MARK $tag' in /proc/*/cmdline"
    fi
    rm -f "$PIDF"
    exit 1
  }
  dp="$(cat "$PIDF" 2>/dev/null)"
  if ! deadman_ours "$dp" "$tag"; then
    fail "pid $dp is not a deadman of its own process group: the daemon was not stopped"
    cancel_deadman "$dp" "$tag"
    exit 1
  fi

  opened="$(date -u +%s)"
  {
    printf 'TAG=%s\n' "$tag"
    printf 'OPENED=%s\n' "$opened"
    printf 'OPENED_AT=%s\n' "$(date -u +%FT%TZ)"
    printf 'LIMIT=%s\n' "$limit"
    printf 'DEADMAN=%s\n' "$dp"
    printf 'AT_DEV=%s\n' "$AT_DEV"
    printf 'CTX=%s\n' "$ctx"
    printf 'DAEMON=%s\n' "$before"
  } >"$STATE" 2>/dev/null || { fail "cannot write $STATE: the daemon was not stopped"; cancel_deadman "$dp" "$tag"; exit 1; }

  "$INIT" stop </dev/null >>"$LOG" 2>&1
  stop_rc=$?
  if ! n="$(wait_port_free)"; then
    fail "the daemon did not let go of $AT_DEV in 45 s (stop rc=$stop_rc): starting it again"
    if restore_line "$ctx"; then
      # The deadman goes only now that the daemon holds the port again.
      cancel_deadman "$dp" "$tag"
      rm -f "$STATE"
      emit FAIL "tag=$tag NOT OPEN: the daemon is back and holds the port; the deadman is $CANCELLED. Look at $LOG before trying once more"
    else
      emit FAIL "tag=$tag NOT OPEN, and the line is NOT back: the deadman runs $INIT start in $(returns_in)s; run it by hand if that does not bring the daemon back. The window file is kept: close $tag finishes the job once the daemon runs"
    fi
    exit 1
  fi

  [ "$n" -eq 0 ] && how="nothing held $AT_DEV when stop returned" || how="$AT_DEV was free ${n}s after stop"
  emit OPEN "tag=$tag limit=${limit}s: $how; the session that follows is its only reader"
  note "the line is down until close $tag. The daemon comes back by itself in $(returns_in)s, started or not. End the session before that: close $tag refuses while another process still holds the port"
  exit 0
}

cmd_close() { # tag
  tag="$1"
  [ -f "$STATE" ] || { fail "no window file under $STATE_DIR: nothing to close"; exit 1; }
  want="$(state_get TAG)"
  [ "$want" = "$tag" ] || { fail "the open window is $want, not $tag: close $want"; exit 1; }
  dp="$(state_get DEADMAN)"
  ctx="$(state_get CTX)"

  # The session must have ended. Starting the daemon beside another reader is
  # the race this window exists to avoid.
  holders_are_daemon_only; rc=$?
  h="$(holders 2>/dev/null)"
  d="$(daemon_pids)"
  if [ "$rc" -eq 2 ]; then
    fail "cannot tell who holds $AT_DEV: $h. Nothing was started"
    exit 1
  fi
  if [ "$rc" -eq 1 ] && [ -n "$h" ]; then
    fail "$AT_DEV is still held, the session has not ended: close does not start the daemon beside another reader"
    printf '%s\n' "$h" | sed 's/^/[window]       /'
    [ -z "$d" ] || fail "the daemon is running as well: there are two readers on the port right now. End the session now"
    if deadman_ours "$dp" "$tag"; then
      fail "nothing was started; the deadman starts the daemon in $(returns_in)s whether or not the session has ended"
    else
      fail "nothing was started, and no deadman is armed: start the daemon by hand when the session has ended ($INIT start)"
    fi
    exit 1
  fi

  if [ "$rc" -eq 0 ]; then
    note "the daemon is already running and holds the port: its deadman fired, or it was started by hand"
    a=0
    b="$(wait_line "$ctx" 90)"
  else
    "$INIT" start </dev/null >>"$LOG" 2>&1
    a="$(wait_ready 150)"
    [ "$a" = 99 ] || b="$(wait_line "$ctx" 90)"
  fi
  holders_are_daemon_only; hrc=$?
  now_ctx="$(ctx_pairs 2>/dev/null)"
  if [ "$a" != 99 ] && [ "${b:-99}" != 99 ] && [ "$hrc" -eq 0 ]; then
    cancel_deadman "$dp" "$tag"
    after="$(daemon_pids | tr '\n' ' ')"
    after="${after% }"
    emit CLOSED "tag=$tag: modem READY after ${a}s, line back ${b}s later, $AT_DEV held by the daemon again ($after); deadman $CANCELLED"
    rm -f "$STATE" "$PIDF"
    case "$CANCELLED" in
      had-fired) note "the deadman had fired: the daemon was started by it, before this close. Was a session still running then? If so its replies were not its own: check the session's result before trusting it" ;;
      still-there | foreign)
        fail "the deadman (process group $dp) is $CANCELLED. It would run $INIT start when its limit passes, which is harmless while the daemon runs. Look at $LOG"
        exit 1
        ;;
    esac
    exit 0
  fi

  fail "the line is not back: modem READY=$([ "$a" != 99 ] && echo yes || echo no), contexts '$now_ctx' (were: $ctx), port held by the daemon alone=$([ "$hrc" -eq 0 ] && echo yes || echo no). The window file is kept"
  if deadman_ours "$dp" "$tag"; then
    fail "the deadman is still armed: it runs $INIT start in $(returns_in)s"
  else
    fail "no deadman is armed: $INIT start by hand, and look at $LOG"
  fi
  exit 1
}

cmd_status() { # [tag]
  [ -f "$STATE" ] || { emit STATUS "no window is open (no file under $STATE_DIR)"; exit 1; }
  tag="$(state_get TAG)"
  if [ -n "${1:-}" ] && [ "$1" != "$tag" ]; then emit STATUS "the open window is $tag, not $1"; exit 1; fi
  # modem_ready answers with its exit status alone.
  if snapshot; then
    if modem_ready; then r=READY; else r=not-READY; fi
    m="modem=$r line=$(ctx_pairs)"
  else
    m="the daemon does not answer on ubus"
  fi
  h="$(holders 2>/dev/null)" || h="$h (the scan is blind)"
  dpids="$(daemon_pids | tr '\n' ' ')"; dpids="${dpids% }"
  # armed: asleep, and it starts the daemon when the limit passes. fired: it
  # has done so, whether or not its start has returned.
  dl=gone
  if deadman_ours "$(state_get DEADMAN)" "$tag"; then dl=armed; fi
  if [ -n "$(state_get FIRED)" ]; then
    if [ "$dl" = armed ]; then dl=fired,start-running; else dl=fired; fi
  fi
  emit STATUS "tag=$tag opened=$(state_get OPENED_AT) limit=$(state_get LIMIT)s returns_in=$(returns_in)s deadman=$dl $m port=$AT_DEV holders=[${h:-none}] daemon=[${dpids:-none}]"
  exit 0
}

# ------------------------------------------------------------------- main
case "${1:-}" in
  open)
    [ $# -eq 3 ] && check_tag "${2:-}" || { usage; exit 2; }
    cmd_open "$2" "$3"
    ;;
  close)
    [ $# -eq 2 ] && check_tag "${2:-}" || { usage; exit 2; }
    cmd_close "$2"
    ;;
  status)
    [ $# -le 2 ] || { usage; exit 2; }
    cmd_status "${2:-}"
    ;;
  *)
    usage
    exit 2
    ;;
esac
