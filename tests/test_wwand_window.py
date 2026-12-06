"""Hardware-free tests for tools/nadanada/wwand-window.sh: one daemon-stop
window around a card session on a unit that runs wwand.

The window was run by hand six times on 2026-12-05 before it was a script
(``xwin.sh``; evidence in the private bench repo). The script is that run,
with the places where the hand version was wrong or lucky closed. Every
assertion pins one of them, or a rule the script states.

Pinned classes:
1. THE DEADMAN'S LEFTOVER SLEEP. The hand version killed the deadman's shell
   by pid. On the unit a deadman is two processes, the shell and its sleep
   (seen there), and killing one leaves the other. Here the deadman is a
   process group of its own, and ``close`` proves that no live process is
   left in it. (A BusyBox built with nofork applets runs the sleep inside
   the shell, so under Ubuntu's ``busybox sh`` the group holds one process.
   It is ended the same way.)
2. THE MARKER THAT VANISHES. ash runs the last command of a ``sh -c`` string
   by exec-ing it: a body that ends in the init script stops being a shell,
   and a guard that looks for its marker in the command line finds nothing
   (seen on the unit). The body ends in a builtin, and the deadman is
   identified by leading its own session and process group.
3. ``kill -- -PGID`` IS REFUSED. BusyBox's builtin kill answers "invalid
   number" and dash "Illegal number", and both leave the group alone. The one
   form that works on BusyBox ash, dash and bash is ``kill -TERM -PGID``.
4. UNKNOWN IS NEVER FREE. A holder scan that sees nothing opens no window.
5. ONE READER. ``close`` does not start the daemon beside a process that
   still holds the port. It says who holds it and leaves the deadman armed,
   so the daemon comes back by itself when the limit passes.
6. THE LINE IS PROVEN BACK. ``close`` succeeds only when every modem is
   READY, the contexts are as they were before the window, and the daemon
   alone holds the port. Otherwise it fails, keeps the window file, and
   leaves the deadman armed.
7. OPEN ONLY ON A LINE THAT IS UP. And only on the daemon's own AT port, only
   when the daemon alone holds it, and only one window at a time.
8. A DEADMAN THAT HAS FIRED IS REPORTED, never hidden: the daemon was started
   under a session that may still have been running. The deadman writes
   "fired" into the window file when its limit passes, so it is reported
   also while its start is still running, and a later window with the same
   tag is not marked by it.
9. STREAMED, NOT INSTALLED. The documented way to run the script is
   ``sh -s`` over ssh. A command in it that read stdin would eat the rest of
   the script.
10. A DEADMAN THAT STARTED LATE IS NOT LEFT ARMED. ``open`` gives up waiting
   for the deadman's pid file, and the deadman starts after that: on
   nobody's record, it would fire into whatever window is open then. It is
   looked for by its marker and cancelled, and only a leader of its own
   process group counts (conwrt#994).

No router, no network, no card: the script runs under ``sh`` against a fake
unit built from stub binaries on PATH and a fake /proc. The deadman is real
(a real ``setsid``, a real sleep, the host's /proc); nothing else is.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import stat
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

import pytest

if not Path("/proc/self/stat").exists():
    pytest.skip("the deadman is a real process group: this suite needs /proc", allow_module_level=True)

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "tools" / "nadanada" / "wwand-window.sh"
AT_DEV = "/dev/ttyUSB2"
# Fake pids, far from the host's: the script skips its own pid in the scans.
DAEMON = 3999001
DAEMON2 = 3999002
SESSION = 3999003
REAL_SLEEP = shutil.which("sleep")
REAL_SETSID = shutil.which("setsid")
MARK = "wwand-window-deadman"
# The script must run under the host's sh (dash) and under BusyBox ash, the
# shell of the unit. They differ where this script lives: ash expands a
# pipeline's glob in the process that becomes the command, and its builtin
# kill refuses "--". Where busybox is installed, the shell-sensitive tests
# run under both.
SHELLS = ["sh"] + (["busybox sh"] if shutil.which("busybox") else [])


def _under(win: Unit, shell: str) -> None:
    win.shell = shell.split()


# --------------------------------------------------------------------------
# the fake unit
# --------------------------------------------------------------------------
def _write_stub(dirpath: Path, name: str, body: str) -> None:
    p = dirpath / name
    p.write_text("#!/bin/sh\n" + body)
    p.chmod(p.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


def _fake_proc(proc: Path, pid: int, comm: str, cmd: bytes, holds: list[str]) -> None:
    d = proc / str(pid) / "fd"
    d.mkdir(parents=True)
    (d.parent / "comm").write_text(comm + "\n")
    (d.parent / "cmdline").write_bytes(cmd)
    for n, target in enumerate(holds):
        os.symlink(target, d / str(n))


def _group_members(pgid: int, proc: Path = Path("/proc")) -> list[tuple[int, str]]:
    """(pid, command line) of the live processes in process group pgid, read from `proc`.

    A process without a command line is left out, as a zombie is, and so is
    one gone by the time its command line is read. Both are a fork in flight:
    the suite's sleep forks and execs `/usr/bin/sleep 0.01` every 10 ms, and
    for some tens of microseconds around each exec the new process shows no
    command line. Judged as a member, that failed CI's 3.10 leg on master
    (2026-12-05): of 6000 runs of the test, 46 were asserted on such a
    snapshot and 17 raised on a member gone between the two reads.
    """
    out = []
    for d in proc.iterdir():
        if not d.name.isdigit():
            continue
        try:
            text = (d / "stat").read_text()
        except OSError:
            continue
        rest = text[text.rindex(")") + 2 :].split()
        if rest[0] == "Z":
            continue
        if int(rest[2]) == pgid:
            try:
                cmd = (d / "cmdline").read_bytes()
            except OSError:  # gone between the two reads
                continue
            if cmd:
                out.append((int(d.name), cmd.replace(b"\0", b" ").decode()))
    return out


def _stat_fields(pid: int) -> list[str]:
    text = Path(f"/proc/{pid}/stat").read_text()
    return text[text.rindex(")") + 2 :].split()


@dataclass
class Unit:
    """A unit that runs wwand: what the script sees of it, and what it did."""

    env: dict[str, str]
    stubs: Path
    proc: Path
    state: Path
    shell: list[str] = field(default_factory=lambda: ["sh"])

    def run(self, *args: str, timeout: int = 60) -> subprocess.CompletedProcess[str]:
        cmd = [*self.shell, str(SCRIPT), *args]
        return subprocess.run(cmd, env=self.env, capture_output=True, text=True, timeout=timeout)

    def run_streamed(self, *args: str, timeout: int = 60) -> subprocess.CompletedProcess[str]:
        """The documented form: the script on stdin, as `ssh unit 'sh -s -- …' < script` sends it."""
        cmd = [*self.shell, "-s", "--", *args]
        return subprocess.run(
            cmd, env=self.env, input=SCRIPT.read_text(), capture_output=True, text=True, timeout=timeout
        )

    def set_line(
        self,
        name: str,
        modem: str = "READY",
        contexts: tuple[tuple[str, str], ...] = (("wwan0", "CONNECTED"),),
        tty: str = AT_DEV,
    ) -> None:
        """What `ubus call wwand status` answers in the state `name` (up, back)."""
        (self.stubs / f"{name}.modem").write_text(modem + "\n")
        (self.stubs / f"{name}.tty").write_text(tty + "\n")
        (self.stubs / f"{name}.if").write_text("".join(f"{i}\n" for i, _ in contexts))
        (self.stubs / f"{name}.ctx").write_text("".join(f"{s}\n" for _, s in contexts))

    def add_daemon(self, pid: int = DAEMON2, port: bool = True) -> None:
        _fake_proc(self.proc, pid, "ucode", b"ucode\0/usr/sbin/wwand\0", [AT_DEV] if port else [])

    def add_session(self, pid: int = SESSION) -> None:
        _fake_proc(self.proc, pid, "lpac", b"lpac profile list\0", [AT_DEV])

    def remove(self, pid: int) -> None:
        shutil.rmtree(self.proc / str(pid), ignore_errors=True)

    def flag(self, name: str, text: str = "") -> None:
        (self.stubs / name).write_text(text)

    def unflag(self, name: str) -> None:
        (self.stubs / name).unlink(missing_ok=True)

    def holder_pids(self) -> list[int]:
        out = set()
        for d in self.proc.iterdir():
            if d.name.isdigit() and (d / "fd").is_dir():
                for link in (d / "fd").iterdir():
                    if os.readlink(link) == AT_DEV:
                        out.add(int(d.name))
        return sorted(out)

    def init_calls(self) -> list[str]:
        f = self.stubs / "init.calls"
        return f.read_text().split() if f.exists() else []

    def window_field(self, key: str) -> str:
        f = self.state / "wwand-window.state"
        if not f.exists():
            return ""
        for line in f.read_text().splitlines():
            if line.startswith(key + "="):
                return line[len(key) + 1 :]
        return ""

    def armed(self) -> bool:
        return (self.state / "wwand-window.deadman").exists()

    def deadman_pid(self) -> int:
        text = (
            (self.state / "wwand-window.deadman").read_text().strip() if self.armed() else self.window_field("DEADMAN")
        )
        return int(text) if text.isdigit() else 0

    def log(self) -> str:
        f = self.state / "wwand-window.log"
        return f.read_text() if f.exists() else ""


def _kill_group(pgid: int) -> None:
    """What the end of a test does about a decoy: its whole session's group,
    the sleep it waits in included."""
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _end_deadmen(unit: Unit) -> None:
    """What the end of a test does about deadmen. The one on record is killed.
    The stub's sleep ends as well, so that a deadman which starts after this,
    and is on nobody's record, ends by itself (2026-12-05: one was found 40
    minutes after its test, still in its sleep)."""
    (unit.stubs / "fire").touch()
    pid = unit.deadman_pid()
    if pid and _is_deadman(pid):
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


@pytest.fixture()
def win(tmp_path):
    if REAL_SLEEP is None:
        pytest.skip("the stubs need a real sleep binary")
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    proc = tmp_path / "proc"
    proc.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    _fake_proc(proc, 1, "init", b"init\0", ["/dev/console"])
    _fake_proc(proc, DAEMON, "ucode", b"ucode\0/usr/sbin/wwand\0", [AT_DEV])

    # The init script: every call is logged. stop lets the daemon go at once,
    # unless the test says it sticks; start begins the daemon's way back.
    _write_stub(
        stubs,
        "wwand.init",
        """\
echo "$1" >> "$STUB_DIR/init.calls"
case "$1" in
  stop)
    touch "$STUB_DIR/stopped"
    [ -f "$STUB_DIR/stick" ] && exit 0
    for f in "$STUB_DIR"/daemon*.pid; do
      [ -f "$f" ] && rm -rf "$PROC_ROOT/$(cat "$f")"
    done
    ;;
  start)
    touch "$STUB_DIR/started"
    echo 0 > "$STUB_DIR/status.n"
    # A start that does not return while the flag is there: the daemon is
    # coming up, and whoever ran this script is still inside it.
    while [ -f "$STUB_DIR/hang" ]; do "$REAL_SLEEP" 0.01; done
    ;;
esac
exit 0
""",
    )

    # No real waiting in a hardware-free suite. A poll is a few milliseconds,
    # enough for a child to get going. The deadman's own wait ends when the
    # test says the limit has passed. (Under `busybox sh` this stub is not
    # used: that shell runs its own sleep applet. Nothing in the fake unit
    # depends on it; the daemon's way back is driven by the ubus stub.)
    _write_stub(
        stubs,
        "sleep",
        f"""\
case "$1" in
  240|480|600)
    while [ ! -f "$STUB_DIR/fire" ]; do {REAL_SLEEP} 0.01; done
    exit 0
    ;;
  *)
    exec {REAL_SLEEP} 0.005
    ;;
esac
""",
    )

    # The daemon comes back as a new pid (so the script cannot be relying on
    # the old one), and holds the port unless the test says it does not.
    _write_stub(
        stubs,
        "restart-daemon",
        """\
new="$(cat "$STUB_DIR/daemon2.pid")"
[ -d "$PROC_ROOT/$new" ] && exit 0
mkdir -p "$PROC_ROOT/$new/fd"
printf 'ucode\\n' > "$PROC_ROOT/$new/comm"
printf 'ucode\\0/usr/sbin/wwand\\0' > "$PROC_ROOT/$new/cmdline"
[ -f "$STUB_DIR/noport" ] || ln -s /dev/ttyUSB2 "$PROC_ROOT/$new/fd/3"
""",
    )

    # up: before the window. down: the daemon is stopped, no answer. back:
    # the daemon is running again.
    _write_stub(
        stubs,
        "unit-state",
        """\
for f in "$STUB_DIR"/daemon*.pid; do
  [ -f "$f" ] || continue
  if [ -f "$STUB_DIR/started" ] && [ -d "$PROC_ROOT/$(cat "$f")" ]; then echo back; exit 0; fi
done
[ -f "$STUB_DIR/stopped" ] && { echo down; exit 0; }
echo up
""",
    )

    # ubus builds the status JSON from the files set_line wrote; jsonfilter
    # answers from the same files.
    _write_stub(
        stubs,
        "ubus",
        """\
echo "$*" >> "$STUB_DIR/ubus.calls"
[ "$1" = list ] && { cat "$STUB_DIR/ubus.list" 2>/dev/null; exit 0; }
[ "$*" = "call wwand status" ] || exit 2
[ -f "$STUB_DIR/ubus.dead" ] && exit 2
# Each status read after a start brings the daemon one step closer
# (back.after steps). Counted here, not in the sleep stub: this stub is used
# under every shell.
if [ -f "$STUB_DIR/started" ] && [ -f "$STUB_DIR/stopped" ]; then
  n=$(( $(cat "$STUB_DIR/status.n" 2>/dev/null || echo 0) + 1 ))
  echo "$n" > "$STUB_DIR/status.n"
  if [ "$n" -ge "$(cat "$STUB_DIR/back.after" 2>/dev/null || echo 3)" ]; then
    sh "$STUB_DIR/restart-daemon"
  fi
fi
s="$(sh "$STUB_DIR/unit-state")"
[ "$s" != down ] || exit 2
printf '{"modems":{"wwmodem_auto":{"state":"%s","at_tty":"%s"}},"contexts":{' \\
  "$(cat "$STUB_DIR/$s.modem")" "$(cat "$STUB_DIR/$s.tty")"
i=0
while [ "$i" -lt "$(wc -l < "$STUB_DIR/$s.if")" ]; do
  i=$((i + 1))
  [ "$i" -gt 1 ] && printf ','
  f="$(sed -n "${i}p" "$STUB_DIR/$s.if")"
  printf '"%s":{"interface":"%s","state":"%s"}' "$f" "$f" "$(sed -n "${i}p" "$STUB_DIR/$s.ctx")"
done
printf '}}\\n'
""",
    )
    _write_stub(
        stubs,
        "jsonfilter",
        """\
s="$(sh "$STUB_DIR/unit-state")"
[ "$s" != down ] || exit 1
case "${2:-}" in
  '@.modems[*].state')       cat "$STUB_DIR/$s.modem" ;;
  '@.modems[*].at_tty')      cat "$STUB_DIR/$s.tty" ;;
  '@.contexts[*].interface') cat "$STUB_DIR/$s.if" ;;
  '@.contexts[*].state')     cat "$STUB_DIR/$s.ctx" ;;
  *) echo "jsonfilter stub: unsupported expression: $2" >&2; exit 1 ;;
esac
""",
    )

    env = dict(os.environ)
    env.update(
        {
            "PATH": f"{stubs}:{os.environ.get('PATH', '')}",
            "STUB_DIR": str(stubs),
            "REAL_SLEEP": REAL_SLEEP,
            "PROC_ROOT": str(proc),
            "WINDOW_STATE_DIR": str(state),
            "WWAND_INIT": str(stubs / "wwand.init"),
            "NADANADA_AT_DEVICE": AT_DEV,
        }
    )
    unit = Unit(env=env, stubs=stubs, proc=proc, state=state)
    (stubs / "daemon.pid").write_text(f"{DAEMON}\n")
    (stubs / "daemon2.pid").write_text(f"{DAEMON2}\n")
    unit.set_line("up")
    unit.set_line("back")
    yield unit

    # A deadman left by a failing test must not outlive it.
    _end_deadmen(unit)


def _is_deadman(pid: int) -> bool:
    try:
        cmd = Path(f"/proc/{pid}/cmdline").read_bytes().decode(errors="replace")
    except OSError:
        return False
    return MARK in cmd


def _settled_group(pgid: int, count: int) -> list[tuple[int, str]]:
    """The group once it has `count` members and the marker once: the snapshot
    to assert on. The last snapshot, if it never gets there.

    The first snapshot with enough members is not the group. Until the fork
    for the sleep has exec'd it still shows its parent's command line, marker
    included: of 300 deadmen started on an idle host (2026-12-05), two were
    first seen with the marker twice.
    """
    members = _group_members(pgid)
    for _ in range(200):
        if len(members) >= count and sum(MARK in c for _, c in members) == 1:
            break
        time.sleep(0.01)
        members = _group_members(pgid)
    return members


def _wait_until(cond, count: int = 500) -> bool:
    """Up to `count` polls 10 ms apart for cond to hold: a state the deadman reaches."""
    for _ in range(count):
        if cond():
            return True
        time.sleep(0.01)
    return bool(cond())


# --------------------------------------------------------------------------
# the cycle
# --------------------------------------------------------------------------
def test_open_and_close_the_window(win):
    """The whole cycle on a healthy unit: stop with the deadman armed, start, prove, cancel."""
    r = win.run("open", "X1", "480")
    assert r.returncode == 0, r.stdout + r.stderr
    opened = [line for line in r.stdout.splitlines() if line.startswith("[window] OPEN")]
    assert len(opened) == 1
    assert "tag=X1" in opened[0] and "limit=480s" in opened[0] and AT_DEV in opened[0]
    # stopped, and stopped only once the deadman was there
    assert win.init_calls() == ["stop"]
    assert win.armed()
    assert win.holder_pids() == []
    assert win.window_field("CTX") == "wwan0=CONNECTED"
    assert win.window_field("DAEMON") == str(DAEMON)
    # the session inside the window is the only reader
    win.add_session()
    assert win.holder_pids() == [SESSION]
    win.remove(SESSION)

    r = win.run("close", "X1")
    assert r.returncode == 0, r.stdout + r.stderr
    closed = [line for line in r.stdout.splitlines() if line.startswith("[window] CLOSED")]
    assert len(closed) == 1 and "deadman cancelled" in closed[0]
    assert win.init_calls() == ["stop", "start"]
    # back as it was, held by the new daemon and nothing else
    assert win.holder_pids() == [DAEMON2]
    assert not win.armed()
    assert not (win.state / "wwand-window.state").exists()
    assert "DEADMAN [X1] fired" not in win.log()


@pytest.mark.parametrize("shell", SHELLS)
def test_the_deadman_is_a_process_group_and_is_cancelled_as_one(win, shell):
    """Classes 1 to 3 and 9: two processes in a group of their own; after close, none is left.

    `open` is run the documented way, the script on stdin, under the shell of
    the unit as well as under the host's: ash execs the last command of a
    `sh -c` string, and refuses `kill -- -PGID`.
    """
    _under(win, shell)
    r = win.run_streamed("open", "X1", "480")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "[window] OPEN tag=X1" in r.stdout and win.init_calls() == ["stop"]
    pid = win.deadman_pid()
    assert pid
    rest = _stat_fields(pid)
    assert rest[2] == str(pid) and rest[3] == str(pid)  # leads its own process group and session
    cmd = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode()
    assert f"{MARK} X1" in cmd  # still a shell, so the marker is still there
    # The shell, and under dash, on the unit and under most BusyBox builds its
    # wait as a second process. Ubuntu's busybox runs the sleep inside the shell.
    wanted = 2 if shell != "busybox sh" or len(_group_members(pid)) >= 2 else 1
    members = _settled_group(pid, wanted)
    assert sum(MARK in c for _, c in members) == 1, members
    assert all("sleep" in c for _, c in members if MARK not in c), members
    assert len(members) >= 1, members

    r = win.run("status", "X1")
    assert r.returncode == 0 and "deadman=armed" in r.stdout and "holders=[none]" in r.stdout
    r = win.run_streamed("close", "X1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert win.init_calls() == ["stop", "start"]
    assert _group_members(pid) == []
    assert not win.armed()


def test_a_member_without_a_command_line_is_not_read(tmp_path):
    """What is read as a member of the group. A process in its exec shows no
    command line, and one gone between the two reads cannot be read: neither
    is a member (2026-12-05: 46 and 17 of 6000 runs of the test, and the 3.10
    leg of CI red)."""
    proc = tmp_path / "proc"

    def process(pid, pgrp, state, cmd):
        d = proc / str(pid)
        d.mkdir(parents=True)
        (d / "stat").write_text(f"{pid} (sleep (stub)) {state} 1 {pgrp} {pgrp} 0 0\n")
        if cmd is not None:
            (d / "cmdline").write_bytes(cmd)

    process(10, 7, "S", b"sh\0sleep\0")
    process(11, 7, "R", b"")  # in its exec
    process(12, 7, "S", None)  # gone between the two reads
    process(13, 7, "Z", b"")  # a zombie
    process(14, 8, "S", b"another\0group\0")
    (proc / "cpuinfo").write_text("not a process\n")
    assert _group_members(7, proc) == [(10, "sh sleep ")]


def test_the_group_is_asserted_on_once_its_fork_has_exec_d(monkeypatch):
    """The first snapshot with enough members is not the group: until the fork
    for the sleep has exec'd, it shows its parent's command line, marker
    included (2026-12-05: two deadmen in 300)."""
    shell = (10, f"sh -c '.' {MARK} X1")
    fork = (11, shell[1])
    wait = (11, "/bin/sh /stubs/sleep 480")
    snapshots = iter([[shell, fork], [shell, wait]])
    monkeypatch.setitem(globals(), "_group_members", lambda pgid: next(snapshots))
    assert _settled_group(10, 2) == [shell, wait]


def test_kill_form_is_the_one_every_shell_accepts():
    """Class 3, as a text proof: the form BusyBox ash and dash refuse must not come back."""
    text = SCRIPT.read_text()
    assert 'kill "-$1" "-$2"' in text
    assert '-- "-$' not in text


@pytest.mark.parametrize("shell", SHELLS)
def test_the_daemon_scan_does_not_find_itself(win, shell):
    """Against the real /proc.

    The scan's command line holds its own pattern, and on the real /proc its
    own entry is among the files it reads (the glob is expanded by the process
    that becomes the grep). With a plain pattern the scan lists itself, as a
    daemon that never goes away: `open` would wait for it and give up. The
    fake tree has no entry for the scan, so only this test can see it. It was
    seen on the unit (2026-12-05), before anything was stopped, under ash:
    dash expands the glob before it forks, and does not show it. That is why
    this test runs under both shells, and why the others cannot stand in for
    it.
    """
    _under(win, shell)
    win.env["PROC_ROOT"] = "/proc"
    (win.state / "wwand-window.state").write_text("TAG=T\nDEADMAN=999999\nOPENED=1\nLIMIT=240\n")
    r = win.run("status", "T")
    assert r.returncode == 0, r.stdout + r.stderr
    line = [l for l in r.stdout.splitlines() if l.startswith("[window] STATUS")][0]
    found = re.search(r"daemon=\[([^\]]*)\]", line).group(1)
    for pid in [p for p in found.split() if p != "none"]:  # an empty list prints as none
        comm = Path(f"/proc/{pid}/comm").read_text().strip()
        assert comm != "grep", f"the scan found itself: {line}"


# --------------------------------------------------------------------------
# class 7: what open refuses
# --------------------------------------------------------------------------
def test_only_one_window_at_a_time(win):
    assert win.run("open", "X1", "480").returncode == 0
    r = win.run("open", "Y", "240")
    assert r.returncode == 1
    assert "already open" in r.stdout and "tag X1" in r.stdout and "close it first" in r.stdout
    assert win.init_calls() == ["stop"]
    assert win.window_field("TAG") == "X1"
    assert win.run("close", "X1").returncode == 0


@pytest.mark.parametrize(
    "why, how",
    [
        ("the modem is not READY", lambda u: u.set_line("up", modem="DOWN")),
        ("the modem is not READY", lambda u: u.set_line("up", modem="READY\nDOWN")),
        ("the line is not up", lambda u: u.set_line("up", contexts=(("wwan0", "DISCONNECTED"),))),
        ("the line is not up", lambda u: u.set_line("up", contexts=(("wwan0", "CONNECTED"), ("wwan1", "IDLE")))),
        ("does not answer on ubus", lambda u: u.flag("ubus.dead")),
    ],
)
def test_open_refuses_a_line_that_is_down(win, why, how):
    """A window is opened only on a line that is up: close proves it is back."""
    how(win)
    r = win.run("open", "X1", "480")
    assert r.returncode == 1
    assert why in r.stdout
    assert win.init_calls() == []
    assert not win.armed() and win.holder_pids() == [DAEMON]


def test_open_refuses_a_port_that_is_not_the_daemons(win):
    win.set_line("up", tty="/dev/ttyUSB3")
    r = win.run("open", "X1", "480")
    assert r.returncode == 1
    assert "the daemon's AT port is /dev/ttyUSB3" in r.stdout and "NADANADA_AT_DEVICE" in r.stdout
    assert win.init_calls() == []


def test_open_refuses_a_port_held_by_someone_else(win):
    win.add_session()
    r = win.run("open", "X1", "480")
    assert r.returncode == 1
    assert "not held by the daemon alone" in r.stdout and "Nothing was stopped" in r.stdout
    assert f"{SESSION} lpac (lpac profile list)" in r.stdout
    assert win.init_calls() == []
    assert win.holder_pids() == [DAEMON, SESSION]
    assert not win.armed()


def test_open_refuses_when_nothing_holds_the_port(win):
    win.remove(DAEMON)
    win.add_daemon(DAEMON, port=False)
    r = win.run("open", "X1", "480")
    assert r.returncode == 1
    assert "not held by the daemon alone" in r.stdout and "is the daemon running?" in r.stdout
    assert win.init_calls() == []


def test_open_refuses_when_the_scan_is_blind(win):
    """Class 4: a scan that sees no file descriptor at all knows nothing."""
    win.remove(1)
    win.remove(DAEMON)
    r = win.run("open", "X1", "480")
    assert r.returncode == 1
    assert "cannot tell who holds" in r.stdout and "unknown is never free" in r.stdout
    assert win.init_calls() == []


@pytest.mark.parametrize(
    "args",
    [
        ("open", "X1", "300"),
        ("open", "X1", "0"),
        ("open", "X1", "-240"),
        ("open", "bad tag", "480"),
        ("open", "../x", "480"),
        ("open", ""),
        ("open", "X1"),
        ("close"),
        ("close", "a", "b"),
        ("close", ""),
        ("status", "a", "b"),
        ("nonsense",),
        (),
    ],
)
def test_usage_errors_arm_nothing(win, args):
    r = win.run(*args)
    assert r.returncode == 2
    assert "usage:" in r.stdout
    assert win.init_calls() == []
    assert not win.armed()


def test_a_stale_window_file_is_kept_and_replaced(win):
    """The opener died without closing, and its deadman is gone: evidence is kept, then a new window."""
    (win.state / "wwand-window.state").write_text("TAG=OLD\nDEADMAN=999999\n")
    r = win.run("open", "X1", "480")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "its deadman is gone: kept as" in r.stdout
    stale = list(win.state.glob("wwand-window.state.stale.*"))
    assert len(stale) == 1 and "TAG=OLD" in stale[0].read_text()
    assert win.run("close", "X1").returncode == 0


# --------------------------------------------------------------------------
# open that fails after the stop
# --------------------------------------------------------------------------
def test_open_starts_the_daemon_again_when_the_port_does_not_free(win):
    win.flag("stick")
    r = win.run("open", "X1", "480")
    assert r.returncode == 1
    assert "did not let go" in r.stdout and "NOT OPEN" in r.stdout and "the daemon is back" in r.stdout
    assert win.init_calls() == ["stop", "start"]
    assert win.holder_pids() == [DAEMON]
    assert not win.armed()
    assert not (win.state / "wwand-window.state").exists()


def test_open_keeps_the_deadman_when_the_line_does_not_come_back(win):
    """The deadman goes only once the daemon holds the port again."""
    win.flag("stick")
    win.set_line("back", modem="DOWN")
    r = win.run("open", "X1", "480")
    assert r.returncode == 1
    assert "the line is NOT back" in r.stdout and "the deadman runs" in r.stdout
    assert win.init_calls() == ["stop", "start"]
    assert win.armed()
    assert win.window_field("TAG") == "X1"


# --------------------------------------------------------------------------
# class 5: close and the session that has not ended
# --------------------------------------------------------------------------
def test_close_does_not_start_the_daemon_beside_a_session(win):
    assert win.run("open", "X1", "480").returncode == 0
    win.add_session()
    r = win.run("close", "X1")
    assert r.returncode == 1
    assert "the session has not ended" in r.stdout
    assert f"{SESSION} lpac (lpac profile list)" in r.stdout
    assert "the deadman starts the daemon in" in r.stdout
    assert win.init_calls() == ["stop"]  # nothing was started
    assert win.armed()  # and the deadman is still there

    # the session ends: the same close now works
    win.remove(SESSION)
    r = win.run("close", "X1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert win.init_calls() == ["stop", "start"]


def test_close_names_two_readers_when_the_daemon_is_back_too(win):
    """The worst state: the daemon was started under a session that is still running."""
    assert win.run("open", "X1", "480").returncode == 0
    win.add_session()
    win.add_daemon()
    r = win.run("close", "X1")
    assert r.returncode == 1
    assert "two readers on the port" in r.stdout and "End the session now" in r.stdout
    assert win.init_calls() == ["stop"]


@pytest.mark.parametrize("modem, shown", [("READY", "modem=READY"), ("DOWN", "modem=not-READY")])
def test_status_reads_the_modem(win, modem, shown):
    """With the daemon back inside the window. The first version asked the modem
    with `[ "$(modem_ready)" ]`, and that function answers with its exit status
    alone: status said not-READY whatever the modem said."""
    assert win.run("open", "X1", "480").returncode == 0
    win.flag("started")
    win.add_daemon()
    win.set_line("back", modem=modem)
    r = win.run("status", "X1")
    assert r.returncode == 0, r.stdout
    assert shown in r.stdout and "line=wwan0=CONNECTED" in r.stdout
    assert f"holders=[{DAEMON2} ucode (ucode /usr/sbin/wwand)]" in r.stdout
    assert f"daemon=[{DAEMON2}]" in r.stdout


def test_close_accepts_a_daemon_that_is_already_back(win):
    win.run("open", "X1", "480")
    win.flag("started")
    win.add_daemon()
    r = win.run("close", "X1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "already running and holds the port" in r.stdout
    assert win.init_calls() == ["stop"]  # no second start
    assert not win.armed()


# --------------------------------------------------------------------------
# class 8: a deadman that fired
# --------------------------------------------------------------------------
def test_close_reports_a_deadman_that_fired(win):
    assert win.run("open", "X1", "480").returncode == 0
    pid = int(win.window_field("DEADMAN"))
    win.flag("fire")  # the limit passes
    assert _wait_until(lambda: "DEADMAN [X1] start rc=" in win.log()), "the deadman did not finish"
    assert "DEADMAN [X1] fired after 480s" in win.log()
    assert win.window_field("FIRED")  # the fact, written before its log line and its start
    # It writes its last line first and disarms and exits after. Asserted at
    # once, "disarmed" raced on a CI runner (2026-12-05: the pid file was
    # still there; 1 in 40 under load on the host). That it ended is a state
    # to wait for, not a fact of the line.
    assert _wait_until(lambda: not win.armed() and not _is_deadman(pid)), "the deadman did not end"

    r = win.run("close", "X1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "deadman had-fired" in r.stdout
    assert "the deadman had fired" in r.stdout and "Was a session still running then?" in r.stdout
    assert win.holder_pids() == [DAEMON2]
    assert not (win.state / "wwand-window.state").exists()


def test_close_reports_a_deadman_whose_start_has_not_returned(win):
    """A deadman that fired is alive as well while it runs the init script.

    The first version concluded "fired" from the deadman being gone, plus a
    line in the log. A close that arrived inside that start killed the deadman
    and said "cancelled", and left out the one warning this tool exists to
    give. "Fired" is now a fact in the window file.
    """
    assert win.run("open", "X1", "480").returncode == 0
    pid = int(win.window_field("DEADMAN"))
    win.flag("hang")  # the deadman's start does not return
    win.flag("fire")  # the limit passes
    try:
        assert _wait_until(lambda: (win.stubs / "started").exists()), "the deadman did not start the daemon"
        assert _is_deadman(pid)  # and it is still inside that start
        # The daemon comes up while the start is still running. One status
        # read brings the fake one back.
        win.flag("back.after", "1")
        assert win.run("status", "X1").returncode == 0
        assert win.holder_pids() == [DAEMON2]
        assert _is_deadman(pid)

        r = win.run("close", "X1")
        assert r.returncode == 0, r.stdout + r.stderr
        assert "deadman had-fired" in r.stdout, r.stdout
        assert "the deadman had fired" in r.stdout and "Was a session still running then?" in r.stdout
        assert win.init_calls() == ["stop", "start"]  # the deadman's start; close added none
        assert _group_members(pid) == []  # the deadman, and the start it was in
        assert not (win.state / "wwand-window.state").exists()
    finally:
        win.unflag("hang")


def _own_tag() -> str:
    """A tag of this test run's own. `open` looks for a late deadman by its
    marker in the real /proc, which another run of this file on the same host
    fills with deadmen of its own. A tag the runs share lets one find, and
    cancel, the other's (2026-12-06: a leftover of a mutation run was found,
    and cancelled, by the next run under the same tag)."""
    return f"T{os.getpid()}"


def _late_stubs(dirpath: Path, kind: str) -> None:
    """Stubs, put first on PATH, that make the deadman late. Each ends without
    starting anything once the flag `stop` is set, so that a red run leaves
    nothing behind.

    `after-20-sleeps`: `setsid` starts the deadman only once the script has
    run twenty sleeps. Nineteen are its wait for the pid file; the twentieth
    is the first of its second wait. Ordered by cause, so there is no timing
    to be lucky with. (The `sleep` stub counts the calls and does what the
    fixture's does; this works under `sh` only, as the fixture's stub does.)
    `never`: `setsid` waits for `stop`. `after-the-late-flag`: `setsid` starts
    the deadman when the flag `late` is gone.
    """
    stop = '[ -f "$STUB_DIR/stop" ] && exit 0'
    if kind == "after-20-sleeps":
        _write_stub(
            dirpath,
            "sleep",
            """\
n="$(cat "$STUB_DIR/sleeps.n" 2>/dev/null)"
echo "$(( ${n:-0} + 1 ))" > "$STUB_DIR/sleeps.n"
exec "$STUB_DIR/sleep" "$@"
""",
        )
        wait_for = f'while n="$(cat "$STUB_DIR/sleeps.n" 2>/dev/null)"; [ "${{n:-0}}" -lt 20 ]; do {stop};'
    elif kind == "after-the-late-flag":
        wait_for = f'while [ -f "$STUB_DIR/late" ]; do {stop};'
    else:
        wait_for = f"while :; do {stop};"
    _write_stub(
        dirpath,
        "setsid",
        f"""\
{wait_for} {REAL_SLEEP} 0.01; done
[ -f "$STUB_DIR/stop" ] || exec {REAL_SETSID} "$@"
""",
    )


def _decoy(marker_tag: str, leader: bool) -> subprocess.Popen:
    """A process that carries a deadman's command line and is not one: a shell
    waiting inside a sleep, started under the deadman's name, in a session of
    its own so that the test can end the whole group. `leader`: it leads that
    group, as a real deadman does. Otherwise a shell without the marker
    leads, and it is a process of that group: the shape of a deadman's own
    fork, which shows the deadman's command line until it has exec'd.

    The sleep is never the last command, as in a real deadman: a shell that
    exec'd it would lose its command line, marker included. The leading
    shell's command line must not carry the marker whole, so it is split there
    and joined by the shell it starts.
    """
    body = '"sleep 30; :"'
    if leader:
        return subprocess.Popen(
            ["sh", "-c", "sleep 30; :", MARK, marker_tag],
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    split = '"wwand-window-dead""man"'
    return subprocess.Popen(
        ["sh", "-c", f'sh -c {body} {split} "$1"; :', "sh", marker_tag],
        start_new_session=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _decoy_with_marker(pgid: int, tag: str) -> list[tuple[int, str]]:
    """The members of group `pgid` whose command line ends as a deadman's does,
    armed for `tag`."""
    return [(pid, cmd) for pid, cmd in _group_members(pgid) if cmd.endswith(f"{MARK} {tag} ")]


def test_a_deadman_that_starts_after_the_test_ends_by_itself(tmp_path):
    """`open` gives up waiting for the deadman's pid and exits, but the fork is
    on its way (#994). One that writes its pid after the teardown is on nobody's
    record. The teardown ends the stub's sleep for it, so it fires at the fake
    unit and is gone. Before, it looped to the end of the pytest run.

    It starts after every wait `open` makes, so `open` says there is none
    running, and says that a late one is on nobody's record.
    """
    if REAL_SETSID is None:
        pytest.skip("the stub needs a real setsid binary")
    tag = _own_tag()
    late = tmp_path / "late"
    late.mkdir()
    _late_stubs(late, "after-the-late-flag")
    (tmp_path / "unit").mkdir()
    fixture = win.__wrapped__(tmp_path / "unit")
    unit = next(fixture)
    pid = 0
    try:
        unit.env["PATH"] = f"{late}:{unit.env['PATH']}"
        unit.flag("late")
        r = unit.run("open", tag, "480")
        assert r.returncode == 1 and "the deadman did not arm" in r.stdout + r.stderr, r.stdout + r.stderr
        assert f"no deadman for tag {tag} is running" in r.stdout, r.stdout
        assert "on nobody's record" in r.stdout, r.stdout
        unit.flag("hang")  # the daemon's start will not return: the deadman can be seen there
        with pytest.raises(StopIteration):
            next(fixture)  # the teardown of the fixture, with nothing on record
        assert not unit.armed()
        unit.unflag("late")
        assert _wait_until(lambda: (unit.stubs / "started").exists()), (
            "the deadman is still in its sleep: it outlived its test"
        )
        pid = unit.deadman_pid()
        assert _is_deadman(pid)  # held inside its start of the daemon
        unit.unflag("hang")
        assert _wait_until(lambda: not _is_deadman(pid)), "the deadman did not end"
        assert f"DEADMAN [{tag}] start rc=" in unit.log()  # it ran to its end
        assert not unit.armed()
    finally:
        unit.flag("stop")  # ends the stub if it is still waiting: nothing starts after a red run
        unit.unflag("hang")
        pid = pid or unit.deadman_pid()  # a deadman left by a red run must not outlive it either
        if pid:
            _kill_group(pid)


def test_a_deadman_that_started_late_is_found_and_cancelled(tmp_path):
    """The other half of #994. `open` gives up waiting for the pid file, and
    the deadman starts after that: armed, and on nobody's record. Left, it
    fires when its limit passes, starts the daemon under whatever window is
    open then, and marks that window fired. It is looked for by its marker,
    with a second wait, and cancelled as a group. The daemon is not stopped.
    """
    if REAL_SETSID is None:
        pytest.skip("the stub needs a real setsid binary")
    tag = _own_tag()
    late = tmp_path / "late"
    late.mkdir()
    _late_stubs(late, "after-20-sleeps")
    (tmp_path / "unit").mkdir()
    fixture = win.__wrapped__(tmp_path / "unit")
    unit = next(fixture)
    try:
        unit.env["PATH"] = f"{late}:{unit.env['PATH']}"
        r = unit.run("open", tag, "480")
        assert r.returncode == 1, r.stdout + r.stderr
        assert "the deadman did not arm: the daemon was not stopped" in r.stdout, r.stdout
        assert f"a deadman for tag {tag} had started after all (process group " in r.stdout, r.stdout
        assert "it is cancelled" in r.stdout, r.stdout
        pid = int(re.search(r"process group (\d+)", r.stdout).group(1))
        assert _group_members(pid) == []  # the deadman, and its sleep
        assert not unit.armed()  # the pid file it wrote went with it
        assert unit.init_calls() == []  # the daemon was not stopped
        assert unit.window_field("TAG") == ""  # and no window was opened
        assert "DEADMAN" not in unit.log()  # it never fired
    finally:
        unit.flag("stop")
        pid = unit.deadman_pid()
        if pid:
            _kill_group(pid)


def test_a_deadman_is_found_by_its_marker_alone(tmp_path):
    """No pid file, only the marker in the command line: that is what is
    looked for. The "deadman" here is a shell started under the deadman's
    name, leading a group of its own as a real one does."""
    tag = _own_tag()
    late = tmp_path / "late"
    late.mkdir()
    _late_stubs(late, "never")
    (tmp_path / "unit").mkdir()
    fixture = win.__wrapped__(tmp_path / "unit")
    unit = next(fixture)
    decoy = _decoy(tag, leader=True)
    try:
        # Forked is not started: until the exec it shows this process's line.
        assert _wait_until(lambda: [pid for pid, _ in _decoy_with_marker(decoy.pid, tag)] == [decoy.pid])
        unit.env["PATH"] = f"{late}:{unit.env['PATH']}"
        r = unit.run("open", tag, "480")
        assert r.returncode == 1, r.stdout + r.stderr
        assert (
            f"a deadman for tag {tag} had started after all (process group {decoy.pid}): it is cancelled" in r.stdout
        ), r.stdout
        assert decoy.wait(timeout=10) == -signal.SIGTERM
        assert _group_members(decoy.pid) == []  # with the sleep it waited in
        assert unit.init_calls() == [] and not unit.armed()
    finally:
        unit.flag("stop")
        _kill_group(decoy.pid)


def test_a_marker_that_is_not_a_group_leader_is_not_taken_for_the_deadman(tmp_path):
    """A fork of the deadman shows the deadman's command line until it has
    exec'd its sleep. Taken for the deadman, that fork's pid would have
    `open` say it cancelled something while the deadman itself stays armed.
    Only a leader of its own process group counts; a marker on anything else
    is nobody's deadman, and is left alone."""
    tag = _own_tag()
    late = tmp_path / "late"
    late.mkdir()
    _late_stubs(late, "never")
    (tmp_path / "unit").mkdir()
    fixture = win.__wrapped__(tmp_path / "unit")
    unit = next(fixture)
    holder = _decoy(tag, leader=False)
    try:
        found = _wait_until(lambda: len(_decoy_with_marker(holder.pid, tag)) == 1)
        assert found, "the decoy never showed the deadman's command line"
        carrier = _decoy_with_marker(holder.pid, tag)[0][0]
        assert carrier != holder.pid  # of the group, not its leader
        assert int(_stat_fields(carrier)[2]) == holder.pid and int(_stat_fields(carrier)[3]) == holder.pid
        unit.env["PATH"] = f"{late}:{unit.env['PATH']}"
        r = unit.run("open", tag, "480")
        assert r.returncode == 1, r.stdout + r.stderr
        assert f"no deadman for tag {tag} is running" in r.stdout, r.stdout
        assert "had started after all" not in r.stdout, r.stdout
        assert holder.poll() is None  # nothing was sent to the group
        assert len(_decoy_with_marker(holder.pid, tag)) == 1
        assert unit.init_calls() == [] and not unit.armed()
    finally:
        unit.flag("stop")
        _kill_group(holder.pid)


def test_a_deadman_of_another_tag_is_not_this_one_s(tmp_path):
    """The marker names the tag. A deadman left by an earlier `open` that
    failed under another tag is not found for this one: found, it would be
    reported as this tag's, and `open` would say it cancelled a deadman that
    is still there."""
    tag = _own_tag()
    other = "Y9"
    late = tmp_path / "late"
    late.mkdir()
    _late_stubs(late, "never")
    (tmp_path / "unit").mkdir()
    fixture = win.__wrapped__(tmp_path / "unit")
    unit = next(fixture)
    decoy = _decoy(other, leader=True)
    try:
        assert _wait_until(lambda: [pid for pid, _ in _decoy_with_marker(decoy.pid, other)] == [decoy.pid])
        unit.env["PATH"] = f"{late}:{unit.env['PATH']}"
        r = unit.run("open", tag, "480")
        assert r.returncode == 1, r.stdout + r.stderr
        assert f"no deadman for tag {tag} is running" in r.stdout, r.stdout
        assert "had started after all" not in r.stdout, r.stdout
        assert decoy.poll() is None
        assert unit.init_calls() == [] and not unit.armed()
    finally:
        unit.flag("stop")
        _kill_group(decoy.pid)


def test_status_says_a_deadman_has_fired(win):
    """While its start is still running, and after it has returned."""
    assert win.run("open", "X1", "480").returncode == 0
    win.flag("hang")
    win.flag("fire")
    try:
        assert _wait_until(lambda: (win.stubs / "started").exists()), "the deadman did not start the daemon"
        win.flag("back.after", "1")
        r = win.run("status", "X1")
        assert r.returncode == 0, r.stdout
        assert "deadman=fired,start-running" in r.stdout, r.stdout
    finally:
        win.unflag("hang")
    pid = int(win.window_field("DEADMAN"))
    assert _wait_until(lambda: not _is_deadman(pid)), "the deadman did not end"
    r = win.run("status", "X1")
    assert r.returncode == 0, r.stdout
    assert "deadman=fired " in r.stdout, r.stdout  # no longer running
    assert win.run("close", "X1").returncode == 0


def test_a_fired_deadman_marks_its_window_only(win):
    """The same tag again, after a window whose deadman fired. The log keeps
    the earlier line for good: it is not where "fired" is read from."""
    assert win.run("open", "X1", "480").returncode == 0
    win.flag("fire")
    assert _wait_until(lambda: "DEADMAN [X1] start rc=" in win.log()), "the deadman did not finish"
    r = win.run("close", "X1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "deadman had-fired" in r.stdout

    win.unflag("fire")
    assert win.run("open", "X1", "480").returncode == 0
    assert win.window_field("FIRED") == ""
    assert "DEADMAN [X1] fired" in win.log()  # the earlier window's line is still there
    r = win.run("close", "X1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "deadman cancelled" in r.stdout, r.stdout
    assert "had fired" not in r.stdout


# --------------------------------------------------------------------------
# class 6: the line is proven back
# --------------------------------------------------------------------------
def test_close_fails_while_the_line_is_not_back(win):
    assert win.run("open", "X1", "480").returncode == 0
    win.flag("back.after", "999")
    r = win.run("close", "X1")
    assert r.returncode == 1
    assert "the line is not back" in r.stdout and "modem READY=no" in r.stdout
    assert "the deadman is still armed" in r.stdout
    assert win.init_calls() == ["stop", "start"]
    assert win.armed()
    assert win.window_field("TAG") == "X1"  # the window file is kept


def test_close_fails_when_the_contexts_are_not_what_they_were(win):
    assert win.run("open", "X1", "480").returncode == 0
    win.set_line("back", contexts=(("wwan0", "DISCONNECTED"),))
    r = win.run("close", "X1")
    assert r.returncode == 1
    assert "contexts 'wwan0=DISCONNECTED' (were: wwan0=CONNECTED)" in r.stdout
    assert "the deadman is still armed" in r.stdout
    assert win.armed()


def test_close_fails_when_the_daemon_does_not_hold_the_port(win):
    """Registered, READY, and not managing this modem: the descriptor is the fact."""
    assert win.run("open", "X1", "480").returncode == 0
    win.flag("noport")
    r = win.run("close", "X1")
    assert r.returncode == 1
    assert "port held by the daemon alone=no" in r.stdout
    assert win.armed()


def test_close_needs_the_open_window(win):
    r = win.run("close", "X1")
    assert r.returncode == 1 and "nothing to close" in r.stdout
    assert win.run("open", "X1", "480").returncode == 0
    r = win.run("close", "Y")
    assert r.returncode == 1 and "the open window is X1, not Y" in r.stdout
    assert win.init_calls() == ["stop"]
    assert win.run("close", "X1").returncode == 0


def test_status_is_read_only(win):
    r = win.run("status")
    assert r.returncode == 1 and "no window is open" in r.stdout
    assert win.run("open", "X1", "240").returncode == 0

    r = win.run("status")
    assert r.returncode == 0, r.stdout
    assert "tag=X1" in r.stdout and "limit=240s" in r.stdout and "deadman=armed" in r.stdout
    assert "port=/dev/ttyUSB2 holders=[none] daemon=[none]" in r.stdout and "does not answer on ubus" in r.stdout
    assert win.run("status", "Y").returncode == 1
    assert win.run("status", "X1").returncode == 0
    assert win.init_calls() == ["stop"]
    assert win.run("close", "X1").returncode == 0
