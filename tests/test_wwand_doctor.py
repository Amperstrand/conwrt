"""Hardware-free tests for tools/nadanada/wwand-doctor.sh: the read-back list
of a unit that runs wwand, as one read-only command.

After every card session and every daemon window on 2026-12-05 the unit was
read back by hand, and the list lived in a private log. The script is that
list. Every assertion pins one of the rules its header states, or a lesson
the day's sessions paid for.

Pinned classes:

1. READ-ONLY BY CONSTRUCTION. Without ``--probe`` the script sends nothing:
   the stubs record every call, and the call set is exactly the read calls.
   With ``--probe`` the ping, the lookup and one read of the kernel's way to
   the resolver appear, and they are the only additions. Nothing is written
   anywhere. The ping goes to a public address, not to the gateway: on the
   unit's network the gateway and the resolver answer no ping while
   everything else passes (read 2026-12-05 — the first ``--probe`` run on the
   unit said "nothing passes" while a name resolved). Only the ping is bound
   to the device, so only the ping is the line's verdict: the lookup follows
   the kernel's preferred default, and a resolver that answers is never the
   line carrying traffic (conwrt#1097). A ping that cannot start — BusyBox
   says ``bad address`` for a device that is not a netdev on the unit and
   for a target that does not resolve — is UNKNOWN: the gate's error, never
   the line's verdict (conwrt#1103).
2. THE OUTPUT IS PASTEABLE. The fake unit's status carries unique fake
   identifiers (IMEI, IMSI, ICCID, EID) and addresses. None may reach the
   default output; ``--full`` is the positive control that they are there to
   be found. A holder's command line — a session's can carry an activation
   code — is withheld unless ``--full``.
3. UNKNOWN IS NEVER FREE. A blind holder scan, a daemon that logs below
   debug, a status that lists no profile: UNKNOWN, and exit 2.
4. EXIT SAYS WHICH. 0 normal, 1 a FAIL, 2 only UNKNOWN, 3 only warnings,
   4 usage.
5. THE LESSONS ARE ITS LINES. One reader per AT port (conwrt#977) · a window
   left open, a deadman alive, a deadman that fired · a taken ``+CSIM`` reply
   is a FAIL without its hex · the address sits on the l3 device: said to be
   the normal shape · the two log lines that look alarming and are not ·
   the clock against the host's, and in UTC.
6. STREAMED, NOT INSTALLED. The documented form is ``sh -s`` over ssh; the
   tests run it that way, and once more as a file: the two outputs are equal.
   Two properties keep a streamed run whole when a command reads stdin (the
   stubs all do): every external call is made with ``</dev/null``, and nothing
   runs at the top level before the last line. Both are pinned on the text,
   because the harm is a matter of luck otherwise: dash and ash read the
   script in chunks, and an input-eating command takes only what is still
   unread — often nothing.
7. UNDER THE SHELL OF THE UNIT. The script runs on BusyBox ash. Whether ash
   there runs an applet before anything on PATH is a build option
   (``FEATURE_SH_STANDALONE``), not a version: the Ubuntu build read on
   2026-12-05 does, so there the ``ip``, ``logread`` and ``date`` stubs are
   bypassed and those lines are real reads of the host; the same version
   built without it reads the stubs exactly as dash does (#1087, #1104). One
   probe says which build this host has. The test that runs the script under
   both shells asserts the behaviour the host has, and in both compares every
   line that does not read those applets: argument parsing, the /proc scans,
   every jsonfilter flow, the loops. What the applets answer is read on the
   unit itself (the script's PR records that run).

``jsonfilter`` here is a fake that answers by the rules read on the unit's
BusyBox (2026-12-05): ``[*]`` walks an object in document order; a null or a
missing path prints nothing and exits 1; a key with a hyphen must be written
``["ipv4-address"]``. It refuses what was not read there.

No router, no network, no card: the script runs under ``sh`` against a fake
unit built from stub binaries on PATH and a fake /proc.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
# WWAND_DOCTOR points the suite at another copy of the script: for the mutation
# check, several mutated copies at once. Nothing else sets it.
SCRIPT = Path(os.environ.get("WWAND_DOCTOR") or REPO / "tools" / "nadanada" / "wwand-doctor.sh")
AT_DEV = "/dev/ttyUSB2"
# Fake pids, far from the host's: the script skips its own pid in the scans.
DAEMON = 3999001
READER = 3999003
MODEM = "wwmodem_auto"
MARK = "wwand-window-deadman"
# What identifies the fake unit and its card. Unique, and none of it may
# reach the default output.
IDS = {
    "imei": "3591234567890123",
    "imsi": "242019876543210",
    "iccid": "89470000000012345678",
    "eid": "8904AB3200400000000000000000C1D1",
    "ipv4": "10.77.0.17",
    "gateway": "10.77.0.18",
    "dns": "172.30.9.9",
    "sta_gateway": "10.77.0.19",
}
# The fake unit's clock: the `date` stub answers it, so the clock lines are
# arithmetic on known inputs and not on how long a run took.
EPOCH = 1796511846  # 2026-12-05 23:04:06Z


# --------------------------------------------------------------------------
# the fake jsonfilter
# --------------------------------------------------------------------------
JSONFILTER = r'''"""jsonfilter, as the unit's BusyBox answers it (read on the unit 2026-12-05).

One line per match, in document order. `*` walks an array and an object; [N]
indexes an array; ["key"] quotes a key. A path that matches nothing, or ends
in null, prints nothing and exits 1. A key with a hyphen written bare is a
syntax error. Containers are printed as JSON on one line (the doctor reads
scalars only). What was not read on the unit is refused: exit 3.

Started by the `jsonfilter` stub without Python's site machinery: it runs
about forty times per doctor run, and its start-up is most of a test's time.
"""
import json
import sys


def bare_key(expr, pos):
    """The run of [A-Za-z0-9_] at `pos`, and where it ends."""
    end = pos
    while end < len(expr) and (expr[end].isalnum() or expr[end] == "_") and expr[end].isascii():
        end += 1
    return expr[pos:end], end


def walk(node, steps, out):
    if not steps:
        out.append(node)
        return
    kind, arg = steps[0]
    if kind == "key":
        if isinstance(node, dict) and arg in node:
            walk(node[arg], steps[1:], out)
    elif kind == "index":
        if isinstance(node, list) and -len(node) <= arg < len(node):
            walk(node[arg], steps[1:], out)
    elif kind == "star":
        items = node if isinstance(node, list) else list(node.values()) if isinstance(node, dict) else []
        for item in items:
            walk(item, steps[1:], out)


def main():
    args = sys.argv[1:]
    if len(args) != 2 or args[0] != "-e":
        sys.stderr.write("jsonfilter stub: only -e EXPR is modelled\n")
        return 3
    expr = args[1]
    try:
        data = json.load(sys.stdin)
    except ValueError:
        return 1
    if not expr.startswith("@"):
        return 3
    pos, steps = 1, []
    while pos < len(expr):
        ch = expr[pos]
        if ch == ".":
            name, end = bare_key(expr, pos + 1)
            if name and (name[0].isalpha() or name[0] == "_"):
                steps.append(("key", name))
                pos = end
                continue
            return 1  # a bare key with a hyphen, or nothing after the dot
        if ch == "[":
            end = expr.find("]", pos)
            if end < 0:
                return 3
            tok = expr[pos + 1 : end]
            if tok == "*":
                steps.append(("star", None))
            elif len(tok) >= 2 and tok.startswith('"') and tok.endswith('"'):
                steps.append(("key", tok[1:-1]))
            elif tok.isdigit() and tok.isascii():
                steps.append(("index", int(tok)))
            else:
                return 3
            pos = end + 1
            continue
        return 3
    out = []
    walk(data, steps, out)
    lines = []
    for v in out:
        if v is None:
            continue
        if isinstance(v, bool):
            lines.append("true" if v else "false")
        elif isinstance(v, (dict, list)):
            lines.append(json.dumps(v))
        else:
            lines.append(str(v))
    if not lines:
        return 1
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


sys.exit(main())
'''

# jsonfilter: a sh stub that starts the Python fake without the site machinery.
JSONFILTER_STUB = """\
exec python3 -S -E "$STUB_DIR/jsonfilter.py" "$@"
"""


# Every stub drains its standard input, as a command that reads it would. The
# script is streamed on stdin: a call to one of these without `</dev/null`
# eats the rest of the script, and the run says less than it should.
UBUS = """\
cat >/dev/null
echo "ubus $*" >> "$STUB_DIR/calls"
case "$1" in
  list) cat "$STUB_DIR/ubus-objects" 2>/dev/null ;;
  call)
    case "$2" in
      network.interface.*)
        [ "$3" = status ] || { echo "ubus stub: only status is modelled: $*" >&2; exit 2; }
        f="$STUB_DIR/netifd-${2#network.interface.}.json"
        [ -f "$f" ] && cat "$f" || { echo "Command failed: Not found" >&2; exit 2; } ;;
      wwand)
        [ "$3" = status ] || { echo "ubus stub: only status is modelled: $*" >&2; exit 2; }
        [ -f "$STUB_DIR/wwand-status.json" ] && cat "$STUB_DIR/wwand-status.json" \\
          || { echo "Command failed: Not found" >&2; exit 2; } ;;
      *) echo "ubus stub: unexpected call: $*" >&2; exit 2 ;;
    esac ;;
  *) echo "ubus stub: unexpected: $*" >&2; exit 2 ;;
esac
"""

LOGREAD = """\
cat >/dev/null
echo "logread" >> "$STUB_DIR/calls"
cat "$STUB_DIR/log.txt" 2>/dev/null
"""

DMESG = """\
cat >/dev/null
echo "dmesg" >> "$STUB_DIR/calls"
cat "$STUB_DIR/dmesg.txt" 2>/dev/null
"""

IP = """\
cat >/dev/null
echo "ip $*" >> "$STUB_DIR/calls"
if [ "$1 $2 $3 $4 $5" = "-4 -o addr show dev" ]; then
  cat "$STUB_DIR/addr-$6.txt" 2>/dev/null
fi
if [ "$1 $2 $3" = "-4 route get" ]; then
  # The kernel's way to an address that is not this unit's own: its preferred
  # default, the first line; nothing when it has none.
  line="$(head -n 1 "$STUB_DIR/route-default.txt" 2>/dev/null)"
  [ -n "$line" ] && printf '%s %s\\n' "$4" "${line#default }"
fi
if [ "$*" = "-4 route show default" ]; then
  cat "$STUB_DIR/route-default.txt" 2>/dev/null
fi
exit 0
"""

# `ping-lost`: how many of the three replies are lost. `ping-silent`: a target
# that answers nothing, as the unit's gateway and resolver do (read 2026-12-05).
# `ping-bad-dev`: the netdev named after -I is not on the unit, and `ping-bad-target`:
# the target does not resolve. BusyBox ping answers `ping: bad address '<name>'` on
# stderr to both, prints no reply and exits 1 — the status of three lost pings
# (read on the unit 2026-12-11, conwrt#1103).
PING = r"""\
cat >/dev/null
echo "ping $*" >> "$STUB_DIR/calls"
target="$(eval "printf '%s' \${$#}")"
dev=""
prev=""
for arg in "$@"; do
  [ "$prev" = "-I" ] && dev="$arg"
  prev="$arg"
done
if [ -f "$STUB_DIR/ping-bad-dev" ]; then echo "ping: bad address '$dev'" >&2; exit 1; fi
if [ -f "$STUB_DIR/ping-bad-target" ]; then echo "ping: bad address '$target'" >&2; exit 1; fi
lost="$(cat "$STUB_DIR/ping-lost" 2>/dev/null)"
[ "$target" = "$(cat "$STUB_DIR/ping-silent" 2>/dev/null)" ] && lost=3
n=$((3 - ${lost:-0}))
i=0
while [ "$i" -lt "$n" ]; do echo "64 bytes from $target: seq=$i ttl=64 time=38.1 ms"; i=$((i + 1)); done
[ "$n" -gt 0 ]
"""

DATE = """\
case "$1" in
  +%s) cat "$STUB_DIR/epoch" 2>/dev/null ;;
  +%z) cat "$STUB_DIR/zone" 2>/dev/null ;;
  *) echo "date stub: only +%s and +%z are modelled: $*" >&2; exit 2 ;;
esac
"""

NSLOOKUP = """\
cat >/dev/null
echo "nslookup $*" >> "$STUB_DIR/calls"
[ -f "$STUB_DIR/dns-fail" ] && exit 1
echo "Server:		172.30.9.9"
exit 0
"""


# --------------------------------------------------------------------------
# what the unit answers
# --------------------------------------------------------------------------
def status(
    *,
    modem: str = "READY",
    registered: int = 1,
    roaming: bool = True,
    ctx: str = "CONNECTED",
    l3: str = "wwand0",
    log_level: str = "debug",
    at_tty: str = AT_DEV,
    profiles: tuple[tuple[str, str], ...] = (("disabled", "BetterRoaming"), ("enabled", "Nadanada"), ("disabled", "IMSIM")),
    warnings: tuple[tuple[str, str, str], ...] = (("quirk", "info", "firmware self-activates PDP profile 2 on boot"),),
    qmi_errors: int = 0,
    fired: int = 0,
    last_error: str | None = None,
    ipv6: bool = False,
    detached: bool = False,
) -> dict:
    """`ubus call wwand status`, in the shape read on the unit (2026-12-05)."""
    return {
        "modems": {
            MODEM: {
                "device": "/dev/cdc-wdm0",
                "netdev": "wwan0",
                "protocol": "qmi",
                "state": modem,
                "manufacturer": "Quectel",
                "model": "RG502QEA_ZYXEL_VA",
                "imei": IDS["imei"],
                "imsi": IDS["imsi"],
                "iccid": IDS["iccid"],
                "at_tty": at_tty,
                "gps_port": "/dev/ttyUSB1",
                "diag_port": "/dev/ttyUSB0",
                "detached": detached,
                "registration": {
                    "registration": registered,
                    "roaming": roaming,
                    "plmn": {"mcc": 242, "mnc": 2, "description": "Nadanada", "mnc_digits": 2},
                },
                "rat": "LTE",
                "config_warnings": [
                    {"check": c, "severity": s, "message": m, "expected": None, "actual": None} for c, s, m in warnings
                ],
                "esim": {
                    "eid": IDS["eid"],
                    "profiles": [
                        {"iccid": f"8947000000001234{i:04d}", "state": st, "provider": pr, "name": pr, "nickname": None}
                        for i, (st, pr) in enumerate(profiles)
                    ],
                },
                "datapath": "rmnet",
                "proto_errors": 0,
                "qmi_errors": qmi_errors,
                "recovery": {"attempts": fired, "fired": fired, "armed": True},
            }
        },
        "contexts": {
            "wwan0": {
                "interface": "wwan0",
                "modem": MODEM,
                "mux_id": 1,
                "l3_device": l3,
                "state": ctx,
                "last_error": last_error,
                "ipv4": {"addr": IDS["ipv4"], "prefix": 32, "gateway": IDS["gateway"], "dns": [IDS["dns"]], "mtu": 1388},
                "ipv6": {"addr": "2001:db8::17", "prefix": 64} if ipv6 else None,
            }
        },
        "globals": {"hold_max_ms": 90000, "log_level": log_level},
        "board": {"profile": True, "has_power": False},
    }


def netifd(*, up: bool = True, uptime: int = 95967, l3: str = "wwand0", routes: tuple[int, ...] = (32, 0), dns: int = 1) -> dict:
    """netifd's answer for wwan0, in the shape read on the unit."""
    return {
        "up": up,
        "pending": False,
        "available": True,
        "autostart": True,
        "uptime": uptime,
        "l3_device": l3,
        "proto": "wwand",
        "ipv4-address": [{"address": IDS["ipv4"], "mask": 32}] if up else [],
        "ipv6-address": [],
        "route": [
            {"target": IDS["gateway"], "mask": 32, "nexthop": "0.0.0.0", "source": "0.0.0.0/0"} if m == 32
            else {"target": "0.0.0.0", "mask": 0, "nexthop": IDS["gateway"], "source": "0.0.0.0/0"}
            for m in routes
        ],
        "dns-server": [IDS["dns"]] * dns if up else [],
    }


def stamp(minute: int, second: int = 0) -> str:
    return f"Sat Dec  5 21:{minute:02d}:{second:02d} 2026"


LOG_OK = "\n".join(
    [
        f"{stamp(38, 37)} daemon.warn odhcpd[1892]: No default route present, setting ra_lifetime to 0!",
        f"{stamp(39, 57)} daemon.debug wwand[{DAEMON}]: modem {MODEM}: at2: AT+QTEMP -> +QTEMP:\"qfe_wtr_pa\"(45,45)",
        f"{stamp(40, 1)} daemon.warn ipad[7079]: eIM https://10.1.2.3:8443/gsma/rsp2/asn1: connect failed (-68)",
        f"{stamp(41, 2)} daemon.info dropbear[7332]: Pubkey auth succeeded for root from 192.168.9.9:40112",
    ]
) + "\n"


DMESG_OK = "\n".join(
    [
        "[    0.000000] Booting Linux on physical CPU 0x0000000000 [0x410fd034]",
        "[    2.845120] usb 2-1: new high-speed USB device number 2 using xhci-hcd",
        "[    2.998540] cdc_ether 2-1:1.0 usb0: register 'cdc_ether' at usb-0000:00:1c.4-1, CDC Ethernet Device, 3c:21:7a:bd:41:9e",
    ]
) + "\n"


def dmesg_cycle(boot_secs: str) -> str:
    """One USB cycle as the kernel prints it on this species: the disconnect,
    then the modem enumerating again."""
    return (
        f"[{boot_secs}] usb 2-1: USB disconnect, device number 2\n"
        f"[{boot_secs}] usb 2-1: new high-speed USB device number 3 using xhci-hcd\n"
    )


def taken_line(minute: int, second: int = 0, hexreply: str = "BF2802A0009000") -> str:
    return f"{stamp(minute, second)} daemon.debug wwand[{DAEMON}]: modem {MODEM}: urc[at]: +CSIM: 14,\"{hexreply}\""


# --------------------------------------------------------------------------
# the fake unit
# --------------------------------------------------------------------------
def _write_exec(dirpath: Path, name: str, body: str) -> None:
    p = dirpath / name
    p.write_text(body)
    p.chmod(p.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


def _write_stub(dirpath: Path, name: str, body: str) -> None:
    _write_exec(dirpath, name, "#!/bin/sh\n" + body)


def _fake_proc(proc: Path, pid: int, comm: str, cmd: bytes, holds: list[str] | None) -> None:
    """A process. `holds=None`: it shows no file descriptor at all, as a /proc the scan cannot look into."""
    d = proc / str(pid)
    shutil.rmtree(d, ignore_errors=True)
    (d / "fd").mkdir(parents=True) if holds is not None else d.mkdir(parents=True)
    (d / "comm").write_text(comm + "\n")
    (d / "cmdline").write_bytes(cmd)
    for n, target in enumerate(holds or []):
        os.symlink(target, d / "fd" / str(n))


@dataclass
class Unit:
    """A unit that runs wwand: what the script sees of it, and what it did."""

    env: dict[str, str]
    stubs: Path
    proc: Path
    state: Path
    shell: list[str] = field(default_factory=lambda: ["sh"])

    def run(self, *args: str, timeout: int = 60) -> subprocess.CompletedProcess[str]:
        """The documented form: the script on stdin, as `ssh unit 'sh -s -- …' < script` sends it."""
        cmd = [*self.shell, "-s", "--", *args]
        return subprocess.run(cmd, env=self.env, input=SCRIPT.read_text(), capture_output=True, text=True, timeout=timeout)

    def run_as_file(self, *args: str, timeout: int = 60) -> subprocess.CompletedProcess[str]:
        cmd = [*self.shell, str(SCRIPT), *args]
        return subprocess.run(cmd, env=self.env, capture_output=True, text=True, timeout=timeout)

    def set_status(self, **kw) -> None:
        self.stubs.joinpath("wwand-status.json").write_text(json.dumps(status(**kw)))

    def set_netifd(self, ifname: str = "wwan0", **kw) -> None:
        self.stubs.joinpath(f"netifd-{ifname}.json").write_text(json.dumps(netifd(**kw)))

    def set_log(self, text: str) -> None:
        self.stubs.joinpath("log.txt").write_text(text)

    def set_dmesg(self, text: str) -> None:
        self.stubs.joinpath("dmesg.txt").write_text(text)

    def set_kernel(
        self,
        *,
        default_route: bool = True,
        addr: str = "10.77.0.17/32 brd 10.77.0.17 scope global wwand0",
        dev: str = "wwand0",
    ) -> None:
        self.stubs.joinpath(f"addr-{dev}.txt").write_text(f"9: {dev}    inet {addr}\\       valid_lft forever preferred_lft forever\n")
        self.stubs.joinpath("route-default.txt").write_text(f"default via 10.77.0.18 dev {dev}  \n" if default_route else "")

    def add_daemon(self, pid: int = DAEMON, port: bool = True) -> None:
        holds = [AT_DEV, "/dev/ttyUSB0", "/dev/ttyUSB1"] if port else []
        _fake_proc(self.proc, pid, "ucode", b"ucode\0/usr/sbin/wwand\0", holds)

    def add_reader(self, pid: int = READER, cmd: bytes = b"lpac profile list\0", port: str = AT_DEV) -> None:
        _fake_proc(self.proc, pid, "lpac", cmd, [port])

    def calls(self) -> list[str]:
        f = self.stubs / "calls"
        return f.read_text().splitlines() if f.exists() else []

    def tree(self) -> dict[str, int]:
        """Every file under the fake unit and its size: to prove nothing was written."""
        out = {}
        for d in (self.stubs, self.proc, self.state):
            for p in d.rglob("*"):
                out[str(p.relative_to(d.parent))] = p.lstat().st_size
        return out

    def window(self, **fields: str) -> None:
        self.state.joinpath("wwand-window.state").write_text("".join(f"{k}={v}\n" for k, v in fields.items()))


def lines_of(result: subprocess.CompletedProcess[str], level: str) -> list[str]:
    out = []
    for line in result.stdout.splitlines():
        if line.startswith(f"[doctor] {level:<7} "):
            out.append(line[len(f"[doctor] {level:<7} ") :])
    return out


def one_line(result: subprocess.CompletedProcess[str], level: str, part: str) -> str:
    """The one line of `level` that holds `part`: a line that is not unique is a finding too."""
    found = [line for line in lines_of(result, level) if part in line]
    assert len(found) == 1, f"{len(found)} {level} lines hold {part!r}: {lines_of(result, level)}"
    return found[0]


@pytest.fixture()
def unit(tmp_path):
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    proc = tmp_path / "proc"
    proc.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    _fake_proc(proc, 1, "init", b"init\0", ["/dev/console"])
    (proc / "uptime").write_text("520515.00 2067987.84\n")
    _fake_proc(proc, DAEMON, "ucode", b"ucode\0/usr/sbin/wwand\0", [AT_DEV, "/dev/ttyUSB0", "/dev/ttyUSB1"])

    _write_stub(stubs, "ubus", UBUS)
    _write_stub(stubs, "jsonfilter", JSONFILTER_STUB)
    stubs.joinpath("jsonfilter.py").write_text(JSONFILTER)
    _write_stub(stubs, "logread", LOGREAD)
    _write_stub(stubs, "dmesg", DMESG)
    _write_stub(stubs, "ip", IP)
    _write_stub(stubs, "ping", PING)
    _write_stub(stubs, "nslookup", NSLOOKUP)
    _write_stub(stubs, "date", DATE)
    stubs.joinpath("epoch").write_text(f"{EPOCH}\n")
    stubs.joinpath("zone").write_text("+0000\n")
    stubs.joinpath("ubus-objects").write_text("network\nnetwork.interface\nnetwork.interface.wwan0\nwwand\n")

    env = dict(os.environ)
    env["PATH"] = f"{stubs}:{env.get('PATH', os.defpath)}"
    env["STUB_DIR"] = str(stubs)
    env["PROC_ROOT"] = str(proc)
    env["WINDOW_STATE_DIR"] = str(state)
    env["WWAND_INIT"] = "/tmp/fake-etc-init.d/wwand"
    env.pop("NADANADA_AT_DEVICE", None)
    env["DOCTOR_GATES"] = str(tmp_path / "no-gates-here.sh")
    env["DOCTOR_PROBE_NAME"] = "example.com"

    u = Unit(env=env, stubs=stubs, proc=proc, state=state)
    u.set_status()
    u.set_netifd()
    u.set_kernel()
    u.set_log(LOG_OK)
    u.set_dmesg(DMESG_OK)
    return u


# --------------------------------------------------------------------------
# 1. the normal shape, read and exit
# --------------------------------------------------------------------------
def test_a_unit_in_its_normal_shape_says_normal(unit):
    r = unit.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert lines_of(r, "FAIL") == [] and lines_of(r, "WARN") == [] and lines_of(r, "UNKNOWN") == [], r.stdout
    assert one_line(r, "VERDICT", "") == "normal (failed 0, unknown 0, warnings 0)"
    assert one_line(r, "PASS", "answering status") == "daemon: registered on ubus and answering status"
    assert one_line(r, "PASS", "no window") == "no window open: the daemon was not stopped for a session, or the window was closed"
    assert one_line(r, "PASS", AT_DEV) == f"port {AT_DEV}: held by the daemon alone"
    assert one_line(r, "PASS", "modem wwmodem_auto: READY") == (
        f"modem {MODEM}: READY, LTE, datapath rmnet, registration 1, roaming true, network Nadanada"
    )
    assert one_line(r, "PASS", "context wwan0") == "line: context wwan0 CONNECTED (l3_device wwand0, ipv4)"
    assert one_line(r, "PASS", "netifd wwan0") == "netifd wwan0 up for 1d2h (proto wwand, l3_device wwand0)"
    assert one_line(r, "PASS", "IPv4") == "IPv4: 1 address(es) on wwand0"
    assert one_line(r, "PASS", "default route") == "route: a default route goes through wwand0"
    assert one_line(r, "PASS", "no protocol error") == f"modem {MODEM}: no protocol error and no recovery since the daemon started"
    assert one_line(r, "PASS", "card") == f"card: 3 profile(s) on modem {MODEM}, one enabled: Nadanada (EID and ICCIDs not printed)"
    assert one_line(r, "PASS", "log:") == "log: no reply taken by the daemon's reader in the buffer"
    # The lines that are said, so nobody reads the shape as a fault.
    assert one_line(r, "NOTE", "l3_device") == (
        "the address sits on wwand0 (l3_device), not on wwan0: the normal shape of a rmnet datapath, not a fault"
    )
    assert one_line(r, "NOTE", "own note") == f"modem {MODEM}, the daemon's own note [quirk]: firmware self-activates PDP profile 2 on boot"
    assert one_line(r, "NOTE", "lines in the buffer") == "log: 4 lines in the buffer, from Sat Dec  5 21:38:37 2026 to Sat Dec  5 21:41:02 2026 (the taken-reply count covers this span only)"
    assert one_line(r, "NOTE", "local time") == "clock: local time is UTC — logread stamps are UTC, as at-session-verdict.py assumes"
    assert r.stderr == "", r.stderr


def test_what_the_unit_says_about_itself_comes_through_the_mask(unit):
    """The l3 device and the datapath are the unit's words, not constants: a bridge datapath says so."""
    unit.set_status(l3="br-wan0")
    unit.set_netifd(l3="br-wan0")
    unit.add_daemon(port=False)
    unit.stubs.joinpath("addr-br-wan0.txt").write_text("")
    r = unit.run("--probe")
    assert one_line(r, "NOTE", "l3_device") == (
        "the address sits on br-wan0 (l3_device), not on wwan0: the normal shape of a rmnet datapath, not a fault"
    )
    assert "ping -c 3 -W 2 -I br-wan0 9.9.9.9" in " ".join(unit.calls())
    assert one_line(r, "FAIL", "IPv4") == "no IPv4 address on br-wan0: the context is CONNECTED and the address did not arrive. /tmp/fake-etc-init.d/wwand restart asks for it again"


# --------------------------------------------------------------------------
# 2. read-only by construction
# --------------------------------------------------------------------------
READ_CALLS = {
    "ubus list",
    "ubus call wwand status",
    "ubus call network.interface.wwan0 status",
    "ip -4 -o addr show dev wwand0",
    "ip -4 route show default",
    "logread",
    "dmesg",
}


def test_without_probe_it_sends_nothing_and_asks_for_nothing_but_status(unit):
    before = unit.tree()
    r = unit.run()
    assert r.returncode == 0, r.stdout
    calls = set(unit.calls())
    assert calls == READ_CALLS, calls
    # Nothing was written: the fake unit is as it was, apart from the stubs' own record.
    before[str(unit.stubs.relative_to(unit.stubs.parent) / "calls")] = (unit.stubs / "calls").lstat().st_size
    assert unit.tree() == before


def test_probe_is_the_only_thing_that_adds_traffic(unit):
    r = unit.run()
    assert r.returncode == 0, r.stdout
    without = set(unit.calls())
    (unit.stubs / "calls").unlink()
    r = unit.run("--probe")
    assert r.returncode == 0, r.stdout
    assert one_line(r, "PASS", "replies") == "probe: 3 of 3 replies from <addr> through wwand0"
    assert one_line(r, "PASS", "resolves") == "probe: example.com resolves through the line's resolver"
    added = set(unit.calls()) - without
    assert added == {"ping -c 3 -W 2 -I wwand0 9.9.9.9", "nslookup example.com 172.30.9.9", "ip -4 route get 172.30.9.9"}, added
    # The kernel sends the lookup through the line here, so nothing is said about the way.
    assert [line for line in lines_of(r, "NOTE") if line.startswith("probe:")] == []


def test_probe_reports_what_did_not_pass(unit):
    # A ping lost is a warning on its own: a reply came back through the device, so the line carries traffic.
    for lost, got in ((1, 2), (2, 1)):
        unit.stubs.joinpath("ping-lost").write_text(f"{lost}\n")
        r = unit.run("--probe")
        assert r.returncode == 3, r.stdout
        assert one_line(r, "WARN", "probe") == (
            f"probe: {got} of 3 replies from <addr> through wwand0: the line carries traffic (a reply came back through the device), "
            f"but {lost} of 3 pings drew no reply"
        )
    # Nothing answers while names resolve: the ping is bound to the device, so its silence is the line's verdict.
    # The resolver answered, but its lookup goes the kernel's way: that is not the line's traffic (conwrt#1097).
    unit.stubs.joinpath("ping-lost").write_text("3\n")
    r = unit.run("--probe")
    assert r.returncode == 1, r.stdout
    assert lines_of(r, "FAIL") == [
        "probe: 0 of 3 replies from <addr> through wwand0 — no reply came back through the device. "
        "The ping is bound to the device, so this is the line's verdict whatever the resolver answered (conwrt#1097). "
        "ICMP may be blocked on this network: a TCP test bound to wwand0 as a device, not to its address, is the next rung"
    ]
    assert one_line(r, "PASS", "resolves") == "probe: example.com resolves through the line's resolver"
    assert "the line carries traffic" not in r.stdout
    # Nothing resolves and nothing answers: the context is up and nothing passes.
    unit.stubs.joinpath("dns-fail").touch()
    r = unit.run("--probe")
    assert r.returncode == 1, r.stdout
    assert one_line(r, "FAIL", "no name resolves") == (
        "probe: 0 of 3 replies from <addr> through wwand0 and no name resolves — the context is up and next to nothing passes. "
        "/tmp/fake-etc-init.d/wwand restart, then look at the modem"
    )
    assert one_line(r, "FAIL", "does not resolve") == "probe: example.com does not resolve through the line's resolver"
    assert len(lines_of(r, "FAIL")) == 2, r.stdout
    # A lost ping is the same warning whether names resolve or not: the lookup weighs on the ping either way.
    unit.stubs.joinpath("ping-lost").write_text("1\n")
    r = unit.run("--probe")
    assert r.returncode == 1, r.stdout
    assert one_line(r, "WARN", "probe").startswith("probe: 2 of 3 replies from <addr> through wwand0: the line carries traffic")
    assert lines_of(r, "FAIL") == ["probe: example.com does not resolve through the line's resolver"]


def test_a_resolver_that_answers_the_wrong_way_is_not_the_line_carrying_traffic(unit):
    """conwrt#1097: two defaults, the other one preferred, and the line itself passes nothing.

    The lookup is put to the line's own resolver but routed by the kernel's
    preferred default, so it answers while the device-bound ping gets nothing.
    The answer is reported as names resolving from this unit, with the way the
    kernel says the lookup went, and the ping alone is the line's verdict.
    """
    unit.stubs.joinpath("route-default.txt").write_text(
        f"default via {IDS['sta_gateway']} dev phy0-sta0 proto static metric 20\n"
        "default dev wwand0 proto static scope link metric 30\n"
    )
    unit.stubs.joinpath("ping-lost").write_text("3\n")
    r = unit.run("--probe")
    assert r.returncode == 1, r.stdout
    assert one_line(r, "PASS", "default route") == "route: a default route goes through wwand0"
    assert one_line(r, "PASS", "resolves") == "probe: example.com resolves through the line's resolver"
    assert one_line(r, "NOTE", "the lookup to the resolver") == (
        "probe: the lookup to the resolver goes through phy0-sta0, the kernel's preferred way, not through wwand0: "
        "the line about names is about this unit, not about the line"
    )
    assert lines_of(r, "FAIL") == [
        "probe: 0 of 3 replies from <addr> through wwand0 — no reply came back through the device. "
        "The ping is bound to the device, so this is the line's verdict whatever the resolver answered (conwrt#1097). "
        "ICMP may be blocked on this network: a TCP test bound to wwand0 as a device, not to its address, is the next rung"
    ]
    assert "the line carries traffic" not in r.stdout
    assert IDS["sta_gateway"] not in r.stdout + r.stderr
    # When the kernel cannot say which way the lookup goes, nothing is said about the way: it would be a guess.
    unit.stubs.joinpath("route-default.txt").write_text("")
    unit.stubs.joinpath("ping-lost").unlink()
    r = unit.run("--probe")
    assert "ip -4 route get 172.30.9.9" in unit.calls()
    assert one_line(r, "PASS", "resolves") == "probe: example.com resolves through the line's resolver"
    assert [line for line in lines_of(r, "NOTE") if line.startswith("probe:")] == []


def test_a_gateway_that_answers_no_ping_is_no_finding(unit):
    """The unit's own network (read 2026-12-05): the gateway and the resolver are silent, the line is fine."""
    unit.stubs.joinpath("ping-silent").write_text(IDS["gateway"] + "\n")
    r = unit.run("--probe")
    assert r.returncode == 0, r.stdout
    assert one_line(r, "PASS", "replies") == "probe: 3 of 3 replies from <addr> through wwand0"
    assert IDS["gateway"] not in " ".join(unit.calls())  # the gateway is not asked


def test_the_ping_target_and_the_name_are_the_operator_s(unit):
    unit.env["DOCTOR_PING_TARGET"] = "192.0.2.1"
    unit.env["DOCTOR_PROBE_NAME"] = "example.net"
    r = unit.run("--probe")
    assert r.returncode == 0, r.stdout
    assert "ping -c 3 -W 2 -I wwand0 192.0.2.1" in unit.calls() and "nslookup example.net 172.30.9.9" in unit.calls()
    assert one_line(r, "PASS", "replies") == "probe: 3 of 3 replies from <addr> through wwand0"
    full = unit.run("--probe", "--full").stdout  # the positive control: --full names the target
    assert "probe: 3 of 3 replies from 192.0.2.1 through wwand0" in full


@pytest.mark.parametrize("dev", ["wwand0", "usb0"])
def test_ping_bad_address_is_an_unknown_gate_error_not_packet_loss(unit, dev):
    """conwrt#1103: `ping: bad address '<name>'` is a gate error, never 0 of 3 packet loss.

    BusyBox ping says `bad address` on stderr and exits 1 for a `-I` netdev
    that is not on the unit — the ECM netdev `usb0` on one that runs wwand —
    and for a target that does not resolve: the exit status of three lost
    pings. Read as a count, that was 0 of 3 and the line's verdict. It is
    UNKNOWN: the gate could not run, which says nothing about the line.
    """
    unit.set_status(l3=dev)
    unit.set_netifd(l3=dev)
    unit.set_kernel(dev=dev)
    unknown = (
        f"probe: could not run (ping: bad address '{dev}') — {dev}, the device netifd names for the line, is not a netdev on this unit, "
        "or <addr> does not resolve. That is a gate error, not packet loss: the gate is wrong for this image, not the line. "
        "A gate that names the ECM netdev usb0 on a wwand unit says exactly this (conwrt#1103)"
    )
    unit.stubs.joinpath("ping-bad-dev").touch()
    r = unit.run("--probe")
    assert r.returncode == 2, r.stdout
    assert lines_of(r, "FAIL") == [] and lines_of(r, "WARN") == [], r.stdout
    assert lines_of(r, "UNKNOWN") == [unknown], r.stdout
    assert "0 of 3" not in r.stdout and "the line's verdict" not in r.stdout
    assert one_line(r, "VERDICT", "") == "cannot say: 1 unknown, nothing failed (failed 0, unknown 1, warnings 0)"
    assert r.stderr == "", r.stderr  # ping's own words are kept, not passed through
    assert f"ping -c 3 -W 2 -I {dev} 9.9.9.9" in unit.calls()
    # The target is the operator's, and the default output masks it; --full is the positive control.
    full = unit.run("--probe", "--full")
    assert full.returncode == 2 and one_line(full, "UNKNOWN", "could not run") == unknown.replace("<addr>", "9.9.9.9")
    # With the resolver failing too, the ping is still the gate's error: one FAIL, the resolver's own line.
    unit.stubs.joinpath("dns-fail").touch()
    r = unit.run("--probe")
    assert r.returncode == 1, r.stdout
    assert lines_of(r, "FAIL") == ["probe: example.com does not resolve through the line's resolver"]
    assert lines_of(r, "UNKNOWN") == [unknown], r.stdout
    assert "0 of 3" not in r.stdout
    # The controls: the same unit passes once ping can bind, and a ping that is lost is the line's verdict as before.
    unit.stubs.joinpath("dns-fail").unlink()
    unit.stubs.joinpath("ping-bad-dev").unlink()
    r = unit.run("--probe")
    assert r.returncode == 0, r.stdout
    assert one_line(r, "PASS", "replies") == f"probe: 3 of 3 replies from <addr> through {dev}"
    unit.stubs.joinpath("ping-lost").write_text("3\n")
    r = unit.run("--probe")
    assert r.returncode == 1, r.stdout
    assert one_line(r, "FAIL", "probe") == (
        f"probe: 0 of 3 replies from <addr> through {dev} — no reply came back through the device. "
        "The ping is bound to the device, so this is the line's verdict whatever the resolver answered (conwrt#1097). "
        f"ICMP may be blocked on this network: a TCP test bound to {dev} as a device, not to its address, is the next rung"
    )


def test_a_ping_target_that_does_not_resolve_is_the_same_gate_error(unit):
    """BusyBox ping says `bad address` for an unresolvable target too: a gate error, not a dead line."""
    unit.stubs.joinpath("ping-bad-target").touch()
    unit.env["DOCTOR_PING_TARGET"] = "no-such-host.invalid"
    r = unit.run("--probe")
    assert r.returncode == 2, r.stdout
    assert lines_of(r, "FAIL") == [], r.stdout
    assert lines_of(r, "UNKNOWN") == [
        "probe: could not run (ping: bad address 'no-such-host.invalid') — wwand0, the device netifd names for the line, "
        "is not a netdev on this unit, or no-such-host.invalid does not resolve. That is a gate error, not packet loss: "
        "the gate is wrong for this image, not the line. "
        "A gate that names the ECM netdev usb0 on a wwand unit says exactly this (conwrt#1103)"
    ]
    assert "0 of 3" not in r.stdout
    assert r.stderr == "", r.stderr


def test_the_gate_error_is_read_from_ping_s_own_words_and_writes_nothing(unit):
    """No other command is asked, and nothing is written: the verdict comes from what ping said."""
    before = unit.tree()
    r = unit.run("--probe")
    assert r.returncode == 0, r.stdout
    passing = set(unit.calls())
    marker = unit.stubs.joinpath("ping-bad-dev")
    marker.touch()
    r = unit.run("--probe")
    assert r.returncode == 2, r.stdout
    assert set(unit.calls()) == passing
    # Neither run wrote anything: the fake unit is as it was, apart from the stubs' own record and the test's marker.
    stubs = unit.stubs.relative_to(unit.stubs.parent)
    before[str(stubs / "calls")] = (unit.stubs / "calls").lstat().st_size
    before[str(stubs / "ping-bad-dev")] = marker.lstat().st_size
    assert unit.tree() == before


# --------------------------------------------------------------------------
# 3. the output is pasteable
# --------------------------------------------------------------------------
def test_the_default_output_names_nothing_that_identifies_the_unit_or_its_card(unit):
    r = unit.run()
    assert r.returncode == 0, r.stdout
    out = r.stdout + r.stderr
    for what, value in IDS.items():
        assert value not in out, what
    assert "<addr>" not in out  # counts are printed, not masked addresses
    # The positive control: with --full the address is there, so the absence above was a finding.
    full = unit.run("--full")
    assert IDS["ipv4"] in full.stdout
    for what in ("imei", "imsi", "iccid", "eid"):
        assert IDS[what] not in full.stdout, what  # --full shows addresses; the card's identity is never read


def test_a_holders_command_line_is_withheld_unless_full(unit):
    code = b"lpac profile download --activation-code LPA:1$example.example$SECRET-activation-code\0"
    unit.add_reader(cmd=code)
    r = unit.run()
    assert r.returncode == 1, r.stdout
    assert one_line(r, "FAIL", "has a reader").startswith(f"port {AT_DEV} has a reader that is not the daemon: {READER} lpac. One reader per AT port")
    out = r.stdout + r.stderr
    assert "LPA:" not in out and "SECRET" not in out
    assert sorted(line for line in lines_of(r, "NOTE") if line.startswith("holder of")) == sorted(
        [f"holder of {AT_DEV}: {DAEMON} ucode", f"holder of {AT_DEV}: {READER} lpac"]
    )
    full = unit.run("--full")
    assert f"holder of {AT_DEV}: {READER} lpac (lpac profile download --activation-code LPA:1$example.example$SECRET-activation-code)" in [
        line for line in lines_of(full, "NOTE") if line.startswith("holder of")
    ]


def test_the_mask_runs_over_what_the_daemon_says(unit):
    err = (
        f"timeout talking to {IDS['gateway']} (imei {IDS['imei']}, eid {IDS['eid']}, iccid {IDS['iccid']}); "
        f"the activation code LPA:1$example.example$SECRET-code-123 was used at 21:42:03"
    )
    unit.set_status(ctx="DISCONNECTED", last_error=err)
    unit.set_netifd(up=False)
    unit.stubs.joinpath("route-default.txt").write_text("")
    r = unit.run()
    out = r.stdout + r.stderr
    assert (
        "last_error: timeout talking to <addr> (imei <id>, eid <id>, iccid <id>); the activation code <activation-code> was used at 21:42:03"
        in out
    ), out
    for what in ("imei", "eid", "iccid", "gateway", "SECRET"):
        assert what not in out or what in ("imei", "eid", "iccid", "gateway") and IDS[what] not in out, what
    # The positive control: with --full the daemon's words come as they are.
    assert err in unit.run("--full").stdout


# --------------------------------------------------------------------------
# 4. the daemon
# --------------------------------------------------------------------------
def test_a_daemon_that_is_not_running_is_a_fail_with_the_way_back(unit):
    shutil.rmtree(unit.proc / str(DAEMON))
    r = unit.run()
    assert r.returncode == 1, r.stdout
    assert one_line(r, "FAIL", "daemon is not running") == (
        "the daemon is not running: no process runs /usr/sbin/wwand (and there is no /tmp/fake-etc-init.d/wwand). "
        "Start it: /tmp/fake-etc-init.d/wwand start"
    )
    assert one_line(r, "NOTE", "free") == f"port {AT_DEV} is free (the daemon is not running)"
    # The PASSes are the window and the kernel's USB view: neither needs the
    # daemon's answer, and what does need it is not examined, and says so.
    assert lines_of(r, "PASS") == [
        "no window open: the daemon was not stopped for a session, or the window was closed",
        "usb: no USB disconnect recorded this boot",
    ]
    assert one_line(r, "UNKNOWN", "not read") == (
        "the daemon's status was not read: modem, line, address, route, counters and card are not examined"
    )
    # The PASSes are the window and the kernel's USB view: neither needs the
    # daemon's answer, and what does need it is not examined, and says so.
    assert lines_of(r, "PASS") == [
        "no window open: the daemon was not stopped for a session, or the window was closed",
        "usb: no USB disconnect recorded this boot",
    ]


def test_a_daemon_up_and_not_serving_is_a_fail(unit):
    unit.stubs.joinpath("ubus-objects").write_text("network\nnetwork.interface\n")
    r = unit.run()
    assert r.returncode == 1, r.stdout
    assert one_line(r, "FAIL", "ubus").endswith(
        "the daemon runs, but 'wwand' is not registered on ubus: it is still starting, or it is not serving. "
        "If this lasts: /tmp/fake-etc-init.d/wwand restart"
    )
    assert [line for line in lines_of(r, "PASS") if line.startswith(("daemon:", "modem", "line:", "IPv4", "route:", "card:", "log:"))] == []


def test_a_daemon_that_answers_nothing_is_a_fail(unit):
    unit.stubs.joinpath("wwand-status.json").unlink()
    r = unit.run()
    assert r.returncode == 1, r.stdout
    assert one_line(r, "FAIL", "answers nothing").startswith("the daemon runs and is on ubus, but answers nothing to 'ubus call wwand status'")


# --------------------------------------------------------------------------
# 5. the window
# --------------------------------------------------------------------------
def test_an_open_window_is_a_fail_that_says_how_it_ends(unit):
    unit.window(TAG="night-7", OPENED=str(EPOCH - 10), OPENED_AT="2026-12-05T21:40:00Z", LIMIT="240", DEADMAN="3999009")
    r = unit.run()
    assert r.returncode == 1, r.stdout
    assert one_line(r, "FAIL", "window is open") == (
        "a window is open: the daemon was stopped for a session and not started back — tag=night-7, opened 2026-12-05T21:40:00Z, "
        "limit 240s, returns in 230s"
    )
    assert one_line(r, "NOTE", "wwand-window.sh close") == (
        "read it with: wwand-window.sh status night-7; end it with: wwand-window.sh close <tag> "
        "(starts the daemon, proves the line back)"
    )


def test_a_window_whose_deadman_has_fired_says_so(unit):
    unit.window(TAG="night-7", OPENED="1", OPENED_AT="2026-12-05T21:40:00Z", LIMIT="240", FIRED="2026-12-05T21:44:00Z")
    r = unit.run()
    assert one_line(r, "FAIL", "already fired") == (
        "a window is open and its deadman has already fired (2026-12-05T21:44:00Z): the daemon was started again "
        "under whatever was running — tag=night-7, opened 2026-12-05T21:40:00Z"
    )


def test_a_live_deadman_is_a_fail_even_with_no_window_file(unit):
    _fake_proc(unit.proc, 3999009, "sh", b"sh\0-c\0sleep 240; marker wwand-window-deadman night-7\0", ["/dev/null"])
    r = unit.run()
    assert r.returncode == 1, r.stdout
    assert one_line(r, "FAIL", "deadman is alive") == (
        "a window's deadman is alive (pid 3999009): when its limit passes it starts the daemon, under whatever is running then"
    )
    assert one_line(r, "PASS", "no window")  # the file is not what makes it a fail


def test_a_deadman_pidfile_alone_is_a_warning_and_a_lone_log_is_a_note(unit):
    unit.state.joinpath("wwand-window.deadman").write_text("3999009\n")
    r = unit.run()
    assert r.returncode == 3, r.stdout
    assert one_line(r, "WARN", "pidfile") == (
        "a deadman's pidfile is left with no window file (" + str(unit.state / "wwand-window.deadman") + "): "
        "nothing starts the daemon by itself now; be sure that pid is gone before removing the file"
    )
    unit.state.joinpath("wwand-window.deadman").unlink()
    unit.state.joinpath("wwand-window.log").write_text("earlier window\n")
    r = unit.run()
    assert r.returncode == 0, r.stdout
    assert one_line(r, "NOTE", "window's log") == "no window is open; a window's log is left under " + str(unit.state / "wwand-window.log")


# --------------------------------------------------------------------------
# 6. one reader per AT port
# --------------------------------------------------------------------------
def test_a_second_reader_on_the_at_port_is_a_fail(unit):
    unit.add_reader()
    r = unit.run()
    assert r.returncode == 1, r.stdout
    assert one_line(r, "FAIL", "has a reader") == (
        f"port {AT_DEV} has a reader that is not the daemon: {READER} lpac. One reader per AT port — two readers take each other's "
        "replies (conwrt#977). Stop that reader; to stop the daemon for a session, use tools/nadanada/wwand-window.sh"
    )
    assert len(lines_of(r, "FAIL")) == 1


def test_a_daemon_with_no_descriptor_on_the_port_is_a_warning(unit):
    unit.add_daemon(port=False)
    r = unit.run()
    assert r.returncode == 3, r.stdout
    assert one_line(r, "WARN", "descriptor") == (
        f"nobody holds {AT_DEV} while the daemon is up: it holds no descriptor on the port, so it is not managing this modem"
    )


def test_a_blind_scan_is_unknown_never_pass(unit):
    # The processes are there and no file descriptor can be seen: the scan is blind, not empty.
    _fake_proc(unit.proc, 1, "init", b"init\0", None)
    _fake_proc(unit.proc, DAEMON, "ucode", b"ucode\0/usr/sbin/wwand\0", None)
    r = unit.run()
    assert r.returncode == 2, r.stdout
    assert one_line(r, "UNKNOWN", "blind") == f"port {AT_DEV}: the holder scan is blind (the holder scan under {unit.proc} saw no file descriptors)"


def test_every_at_port_the_daemon_names_is_watched(unit):
    unit.set_status(at_tty="/dev/ttyUSB5")
    unit.add_daemon(port=False)
    unit.add_reader(port="/dev/ttyUSB5")
    _fake_proc(unit.proc, 3999002, "ucode", b"ucode\0/usr/sbin/wwand\0", ["/dev/ttyUSB5"])
    r = unit.run()
    assert r.returncode == 1, r.stdout
    assert one_line(r, "FAIL", "has a reader").startswith("port /dev/ttyUSB5 has a reader that is not the daemon: 3999003 lpac.")
    # The default port is watched as well: the daemon is up and holds nothing there.
    assert one_line(r, "WARN", "descriptor") == (
        f"nobody holds {AT_DEV} while the daemon is up: it holds no descriptor on the port, so it is not managing this modem"
    )


def test_another_process_on_a_port_the_daemon_also_uses_is_a_warning(unit):
    _fake_proc(unit.proc, 3999004, "atc", b"atc\0", ["/dev/ttyUSB0"])
    r = unit.run()
    assert r.returncode == 3, r.stdout
    assert one_line(r, "WARN", "also uses") == "port /dev/ttyUSB0, which the daemon also uses, is held by another process: 3999004 atc"


# --------------------------------------------------------------------------
# 7. the modem and the line
# --------------------------------------------------------------------------
def test_a_modem_that_is_not_ready_is_a_fail(unit):
    unit.set_status(modem="OFFLINE", registered=0, ctx="DISCONNECTED", last_error="modem not ready")
    unit.set_netifd(up=False)
    unit.stubs.joinpath("addr-wwand0.txt").write_text("")
    unit.stubs.joinpath("route-default.txt").write_text("")
    r = unit.run()
    assert r.returncode == 1, r.stdout
    m = one_line(r, "FAIL", "modem wwmodem_auto: OFFLINE")
    assert m == (
        f"modem {MODEM}: OFFLINE, LTE, datapath rmnet, registration 0, roaming true, network Nadanada. "
        "A modem that is not READY has no line; the daemon's own recovery climbs for it — if the state stays, power-cycle the modem"
    )
    assert one_line(r, "FAIL", "context wwan0 is") == (
        "line: context wwan0 is DISCONNECTED (l3_device wwand0); last_error: modem not ready. It comes back by itself once the modem "
        "is READY and registered; if it does not: /tmp/fake-etc-init.d/wwand restart"
    )
    # The interface is not judged while its context is down: one fault, one line.
    assert one_line(r, "NOTE", "not examined") == "netifd wwan0: not examined (the context is not CONNECTED)"
    assert [line for line in lines_of(r, "FAIL") if "netifd" in line or "IPv4" in line or "route" in line] == []


def test_ready_and_not_registered_is_a_warning(unit):
    unit.set_status(registered=2)
    r = unit.run()
    assert r.returncode == 3, r.stdout
    assert one_line(r, "WARN", "Not registered") == (
        f"modem {MODEM}: READY, LTE, datapath rmnet, registration 2, roaming true, network Nadanada. "
        "Not registered: the line carries nothing until it is"
    )


def test_a_modem_detached_from_usb_is_a_fail(unit):
    unit.set_status(detached=True, modem="GONE")
    r = unit.run()
    assert r.returncode == 1, r.stdout
    assert one_line(r, "FAIL", "detached") == f"modem {MODEM}: detached from USB; the daemon's recovery repowers it"


def test_no_context_at_all_is_a_fail(unit):
    s = status()
    s["contexts"] = {}
    unit.stubs.joinpath("wwand-status.json").write_text(json.dumps(s))
    r = unit.run()
    assert r.returncode == 1, r.stdout
    assert one_line(r, "FAIL", "no context") == "the daemon's status names no context: no line is configured"
    assert one_line(r, "NOTE", "with a context") == f"1 modem(s), 0 with a context (the only ones that can be named: jsonfilter prints values, not keys); states: READY"


# --------------------------------------------------------------------------
# 8. the address and the route
# --------------------------------------------------------------------------
def test_no_interface_for_a_connected_context_is_a_fail(unit):
    unit.stubs.joinpath("netifd-wwan0.json").unlink()
    r = unit.run()
    assert r.returncode == 1, r.stdout
    assert one_line(r, "FAIL", "netifd has no interface") == (
        "netifd has no interface wwan0, and the context is CONNECTED: nothing brings its address up "
        "(config interface 'wwan0', proto wwand)"
    )


def test_an_interface_that_is_down_is_a_fail(unit):
    unit.set_netifd(up=False)
    unit.stubs.joinpath("addr-wwand0.txt").write_text("")
    unit.stubs.joinpath("route-default.txt").write_text("")
    r = unit.run()
    assert r.returncode == 1, r.stdout
    assert one_line(r, "FAIL", "is down") == "netifd wwan0 is down (proto wwand), and its context is CONNECTED"


def test_a_connected_context_without_an_address_or_without_a_route_is_a_fail(unit):
    unit.stubs.joinpath("addr-wwand0.txt").write_text("")
    r = unit.run()
    assert r.returncode == 1, r.stdout
    assert one_line(r, "FAIL", "IPv4") == (
        "no IPv4 address on wwand0: the context is CONNECTED and the address did not arrive. "
        "/tmp/fake-etc-init.d/wwand restart asks for it again"
    )
    unit.set_kernel(addr="")
    unit.stubs.joinpath("route-default.txt").write_text("")
    r = unit.run()
    assert r.returncode == 1, r.stdout
    assert one_line(r, "FAIL", "default route") == (
        "no default route through wwand0: the context is up and nothing leaves the unit. /tmp/fake-etc-init.d/wwand restart sets it again"
    )
    # netifd still holds the route: said, because it names a reload that lost it.
    assert one_line(r, "NOTE", "netifd holds") == "netifd holds a default route for wwan0 and the kernel does not: the interface was reloaded and the route was lost"


def test_a_default_route_the_daemon_does_not_hold_is_a_fail(unit):
    """conwrt#1082: a leftover DHCP client on the netdev installs the default.

    The kernel then has a default through the device while netifd, for the
    wwand proto's own interface, holds none. A check that only asks "is there a
    default through this device?" passes here and calls a path the daemon does
    not carry normal — so a traffic test through the device would measure the
    other manager's path instead of the context's.
    """
    unit.set_netifd(routes=(32,))
    r = unit.run()
    assert r.returncode == 1, r.stdout
    assert one_line(r, "FAIL", "not the daemon's") == (
        "a default route through wwand0 is not the daemon's: netifd holds no default for wwan0, "
        "so another manager installed it and a traffic test through wwand0 would measure that "
        "path, not the context's"
    )
    # The device has a default; the false pass must not be printed beside it.
    assert [line for line in lines_of(r, "PASS") if line.startswith("route:")] == []


def test_no_dns_server_is_a_warning(unit):
    unit.set_netifd(dns=0)
    r = unit.run()
    assert r.returncode == 3, r.stdout
    assert one_line(r, "WARN", "DNS") == "no DNS server on wwan0: names do not resolve"


# --------------------------------------------------------------------------
# 9. the log
# --------------------------------------------------------------------------
def test_a_reply_taken_by_the_daemon_is_a_fail_without_its_hex(unit):
    hexreply = "BF2802A0009 00 00FFFFFFFF" .replace(" ", "")
    unit.set_log(LOG_OK + taken_line(42, 3, hexreply) + "\n" + taken_line(42, 19) + "\n")
    r = unit.run()
    assert r.returncode == 1, r.stdout
    assert one_line(r, "FAIL", "taken by the daemon") == (
        f"log: 2 replies to an AT+CSIM command taken by the daemon's reader (urc[at]: +CSIM, Dec  5 21:42:03 .. Dec  5 21:42:19): "
        "a second reader was asking the card, and two readers take each other's replies (conwrt#977). Nothing to repair on the unit; "
        "the session that saw starved commands was starved by this, and tools/nadanada/at-session-verdict.py says which"
    )
    out = r.stdout + r.stderr
    assert hexreply not in out and "BF2802A0" not in out
    assert "10.1.2.3" not in out and "192.168.9.9" not in out  # log lines are counted, never printed
    assert one_line(r, "NOTE", "odhcpd") == (
        "log: 1 line(s) that look alarming and are not: odhcpd 'No default route present, setting ra_lifetime to 0' — printed on every "
        "router advertisement while the context is IPv4-only"
    )
    assert one_line(r, "NOTE", "-68") == (
        "log: 1 line(s) that look alarming and are not: 'connect failed (-68)' from the IPA poll of the eIM — harmless when that eIM "
        "is not meant to be reachable; it does not touch the line or the card"
    )
    unit.set_log(taken_line(42, 3) + "\n")
    assert one_line(unit.run(), "FAIL", "taken") .startswith("log: 1 reply to an AT+CSIM command taken")


def test_below_debug_the_taken_reply_count_is_unknown(unit):
    unit.set_status(log_level="info")
    unit.set_log(LOG_OK + taken_line(42) + "\n")
    r = unit.run()
    assert r.returncode == 2, r.stdout
    assert one_line(r, "UNKNOWN", "debug level only") == (
        "log: taken replies are logged at debug level only, and log_level is 'info' — the count is not evidence"
    )
    assert lines_of(r, "FAIL") == [] and lines_of(r, "PASS") != []


def test_no_logread_is_unknown(unit):
    unit.stubs.joinpath("logread").unlink()
    r = unit.run()
    assert r.returncode == 2, r.stdout
    assert one_line(r, "UNKNOWN", "no logread") == "log: no logread on this unit"


# --------------------------------------------------------------------------
# 9b. the kernel's view of the modem: USB cycles (#1126)
# --------------------------------------------------------------------------
def test_a_modem_that_re_enumerated_is_a_warning_with_the_count_and_the_stamps(unit):
    """The daemon's recovery counters stay 0 through a USB re-enumeration, so a
    doctor that reads only wwandctl says PASS while the modem re-enumerates
    every ~6-8 h (measured 2026-12-11: six cycles in a 48.5 h boot)."""
    unit.set_status()  # nothing fired, as measured
    unit.set_dmesg(DMESG_OK + dmesg_cycle("23413.123456") + dmesg_cycle("53734.000210") + dmesg_cycle("75378.5"))
    r = unit.run()
    assert r.returncode == 3, r.stdout
    assert one_line(r, "PASS", "no protocol error") == (
        f"modem {MODEM}: no protocol error and no recovery since the daemon started"
    )
    line = one_line(r, "WARN", "usb:")
    assert line.startswith(
        "usb: 3 USB disconnect(s) this boot (usb 2-1@23413.123456 usb 2-1@53734.000210 usb 2-1@75378.5)"
    ), line
    # what it says about the modem is what was measured, not a fact about the species
    assert "on the unit measured 2026-12-11 these were the modem re-enumerating" in line
    assert "#1126" in line and "interface uptime is not session lifetime" in line


def test_the_warning_lists_six_disconnects_and_then_how_many_more(unit):
    unit.set_dmesg(DMESG_OK + "".join(dmesg_cycle(f"{1000 * i}.5") for i in range(1, 8)))
    r = unit.run()
    line = one_line(r, "WARN", "usb:")
    assert line.startswith(
        "usb: 7 USB disconnect(s) this boot (usb 2-1@1000.5 usb 2-1@2000.5 usb 2-1@3000.5 "
        "usb 2-1@4000.5 usb 2-1@5000.5 usb 2-1@6000.5 (+1 more))"
    ), line
    assert one_line(r, "VERDICT", "") == "healthy with 1 warning(s) (failed 0, unknown 0, warnings 1)"


def test_no_disconnect_in_the_kernel_log_is_a_pass(unit):
    r = unit.run()
    assert r.returncode == 0, r.stdout
    assert one_line(r, "PASS", "usb:") == "usb: no USB disconnect recorded this boot"


def test_a_kernel_log_with_no_disconnect_word_at_all_is_a_pass_not_an_error(unit):
    """BusyBox `grep -c` exits 1 when nothing matches: the count is read as a
    number, never as a status (the footgun table's `grep -c … || true` row)."""
    unit.set_dmesg("[    0.000000] Linux version 5.4\n")
    r = unit.run()
    assert r.returncode == 0, r.stdout
    assert one_line(r, "PASS", "usb:") == "usb: no USB disconnect recorded this boot"


def test_a_kernel_log_that_cannot_be_read_is_unknown_not_zero_cycles(unit):
    """An unreadable ring buffer is not a boot without cycles."""
    unit.stubs.joinpath("dmesg").unlink()
    # what an unprivileged reader of a restricted ring buffer gets: nothing on
    # stdout, the reason on stderr
    _write_stub(unit.stubs, "dmesg", 'echo "dmesg: read kernel buffer failed: Operation not permitted" >&2\nexit 1\n')
    r = unit.run()
    assert r.returncode == 2, r.stdout
    assert one_line(r, "UNKNOWN", "usb:") == "usb: dmesg read nothing — USB disconnects are not examined"


# --------------------------------------------------------------------------
# 10. the daemon's counters and its own config warnings
# --------------------------------------------------------------------------
def test_a_recovery_that_fired_and_the_daemons_config_warnings_are_warnings(unit):
    unit.set_status(
        qmi_errors=2,
        fired=1,
        warnings=(
            ("quirk", "info", "firmware self-activates PDP profile 2 on boot"),
            ("config", "warn", f"wwand_modem {MODEM}: unknown option 'apn' (ignored)"),
            ("config", "warn", "wwand_modem: option 'apn' holds 10.77.0.17, which is not a name"),
        ),
    )
    r = unit.run()
    assert r.returncode == 3, r.stdout
    assert one_line(r, "WARN", "recovery") == (
        f"modem {MODEM}, since the daemon started: qmi_errors 2, proto_errors 0, recovery fired 1. "
        "A rung that fired means the modem went away once; count on it happening again"
    )
    assert [line for line in lines_of(r, "WARN") if "config warning" in line] == [
        f"modem {MODEM}, the daemon's own config warning [config]: wwand_modem {MODEM}: unknown option 'apn' (ignored)",
        "modem wwmodem_auto, the daemon's own config warning [config]: wwand_modem: option 'apn' holds <addr>, which is not a name",
    ]
    assert len(lines_of(r, "WARN")) == 3, r.stdout


# --------------------------------------------------------------------------
# 11. the card
# --------------------------------------------------------------------------
def test_two_enabled_profiles_are_a_warning_and_none_is_too(unit):
    unit.set_status(profiles=(("enabled", "Nadanada"), ("enabled", "SilentLink")))
    r = unit.run()
    assert r.returncode == 3, r.stdout
    assert one_line(r, "WARN", "card") == f"card: 2 profile(s) on modem {MODEM}, 2 enabled: Nadanada SilentLink"
    unit.set_status(profiles=(("disabled", "Nadanada"), ("disabled", "SilentLink")))
    r = unit.run()
    assert r.returncode == 3, r.stdout
    assert one_line(r, "WARN", "card") == f"card: 2 profile(s) on modem {MODEM} and none enabled"


def test_no_profile_read_is_unknown(unit):
    unit.set_status(profiles=())
    r = unit.run()
    assert r.returncode == 2, r.stdout
    assert one_line(r, "UNKNOWN", "card") == f"card: the daemon's status lists no eSIM profile for modem {MODEM} (none read yet, or no card seated)"


# --------------------------------------------------------------------------
# 12. the clock
# --------------------------------------------------------------------------
def test_a_unit_clock_off_the_host_is_a_warning(unit):
    r = unit.run("--now", str(EPOCH - 30))
    assert r.returncode == 3, r.stdout
    assert one_line(r, "WARN", "clock: the unit") == (
        "clock: the unit is 30s ahead of the host (at the moment of the ssh). at-session-verdict.py places a reply by time with 2s of "
        "slop: read across this offset, it blames the wrong command"
    )
    r = unit.run("--now", str(EPOCH + 40))
    assert r.returncode == 3, r.stdout
    assert one_line(r, "WARN", "clock: the unit") == (
        "clock: the unit is 40s behind the host (at the moment of the ssh). at-session-verdict.py places a reply by time with 2s of "
        "slop: read across this offset, it blames the wrong command"
    )


def test_a_clock_at_the_host_is_said_with_its_offset_within_the_slop(unit):
    r = unit.run("--now", str(EPOCH - 2))
    assert r.returncode == 0, r.stdout
    assert one_line(r, "NOTE", "clock: the unit") == "clock: the unit is within 2s of the host"
    r = unit.run("--now", str(EPOCH - 3))
    assert r.returncode == 3, r.stdout
    assert one_line(r, "WARN", "clock: the unit").startswith("clock: the unit is 3s ahead of the host")


def test_without_now_the_host_comparison_is_not_made_and_not_claimed(unit):
    r = unit.run()
    assert r.returncode == 0, r.stdout
    assert [line for line in lines_of(r, "NOTE") + lines_of(r, "WARN") if "of the host" in line] == []


def test_a_unit_not_in_utc_is_a_warning(unit):
    unit.stubs.joinpath("zone").write_text("+0100\n")
    r = unit.run()
    assert r.returncode == 3, r.stdout
    assert one_line(r, "WARN", "local time") == (
        "clock: local time is +0100 — logread stamps are local time, and at-session-verdict.py assumes UTC"
    )


def test_a_bad_now_or_an_unknown_option_is_a_usage_error(unit):
    for args in (("--now", "soon"), ("--now",), ("--now", ""), ("--bogus",)):
        r = unit.run(*args)
        assert r.returncode == 4, (args, r.stdout)
    r = unit.run("--help")
    assert r.returncode == 0 and "usage: wwand-doctor.sh" in r.stdout


# --------------------------------------------------------------------------
# 13. the card tooling
# --------------------------------------------------------------------------
def _gates(unit, body: str) -> None:
    p = unit.stubs / "gates.sh"
    _write_exec(unit.stubs, "gates.sh", "#!/bin/sh\ncat >/dev/null\n" + body)
    unit.env["DOCTOR_GATES"] = str(p)


def test_installed_gates_are_run_and_their_verdict_is_the_doctors(unit):
    _gates(unit, 'echo "gates $*" >> "$STUB_DIR/calls"\necho "[gates] PASS lpac bundle closure proven"\nexit 0\n')
    r = unit.run()
    assert r.returncode == 0, r.stdout
    assert one_line(r, "PASS", "lpac bundle") == "lpac bundle: closure proven by the installed pre-flight gates (gate_closure)"
    assert "gates gate_closure" in unit.calls()  # and nothing else is asked of the gates
    _gates(
        unit,
        'echo "[gates] FAIL libatomic.so.1 is missing from /usr/lib/lpac: the bundle never loads"\necho "[gates] NOTE the loader is the arbiter"\nexit 1\n',
    )
    r = unit.run()
    assert r.returncode == 1, r.stdout
    assert one_line(r, "FAIL", "lpac bundle") == (
        "lpac bundle: the installed pre-flight gates refuse it (gate_closure, exit 1). Reinstall it: docs/NR7101-ESIM-PLAYBOOK.md"
    )
    assert [line for line in lines_of(r, "NOTE") if line.startswith("gates say: ")] == [
        "gates say: [gates] FAIL libatomic.so.1 is missing from /usr/lib/lpac: the bundle never loads",
        "gates say: [gates] NOTE the loader is the arbiter",
    ]


def test_gates_that_are_not_installed_are_a_note_not_a_fail(unit):
    r = unit.run()
    assert r.returncode == 0, r.stdout
    assert one_line(r, "NOTE", "lpac bundle") == (
        f"lpac bundle: the pre-flight gates are not installed at {unit.env['DOCTOR_GATES']}; they are streamed when a session needs them"
    )


# --------------------------------------------------------------------------
# 14. streamed, not installed
# --------------------------------------------------------------------------
def test_streamed_and_as_a_file_say_the_same_thing(unit):
    for args in (("--probe", "--now", str(EPOCH - 1)), ("--full",)):
        a = unit.run(*args)
        b = unit.run_as_file(*args)
        assert a.returncode == b.returncode and a.stdout == b.stdout, (args, a.stdout, b.stdout)


# --------------------------------------------------------------------------
# 15. under the shell of the unit
# --------------------------------------------------------------------------
def busybox_ash_takes_its_applets(busybox: str = "busybox", folder: Path | None = None) -> bool:
    """Does this host's BusyBox ash run an applet before anything on PATH?

    A build option answers that (``FEATURE_SH_STANDALONE``), not the version:
    the Ubuntu 1.36.1 read on 2026-12-05 does, and the same version built
    without it does not (#1087, #1104). One probe per host: a stub ``ip``
    first on PATH. If ash answers with it, the applets do not win.

    ``folder`` is where the stub goes: a test passes one under pytest's temp
    dir, which is how the unit tier's host guard tells the test's own
    stand-in from the host's ``ip`` (tests/host_guard.py); a scratch
    directory of its own otherwise.
    """
    if folder is not None:
        return _ash_probe(busybox, folder)
    with tempfile.TemporaryDirectory() as scratch:
        return _ash_probe(busybox, Path(scratch))


def _ash_probe(busybox: str, folder: Path) -> bool:
    folder.mkdir(parents=True, exist_ok=True)
    stub = folder / "ip"
    stub.write_text("#!/bin/sh\necho STUB\n")
    stub.chmod(0o755)
    env = {**os.environ, "PATH": f"{folder}:{os.environ.get('PATH', os.defpath)}"}
    try:
        r = subprocess.run([busybox, "sh", "-c", "ip"], env=env, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    finally:
        stub.unlink(missing_ok=True)
    return "STUB" not in r.stdout


@pytest.mark.skipif(not shutil.which("busybox"), reason="busybox is not installed")
def test_under_busybox_ash_what_does_not_read_an_applet_is_said_as_under_dash(unit):
    unit.env["TZ"] = "UTC0"  # the date applet is the host's there: POSIX form, no zone tables needed
    dash = unit.run()
    assert dash.returncode == 0, dash.stdout
    unit.shell = ["busybox", "sh"]
    (unit.stubs / "calls").unlink()
    ash = unit.run()
    probe_dir = unit.stubs.parent / "ash-probe"        # under pytest's temp dir: the guard's stand-in root
    if busybox_ash_takes_its_applets(folder=probe_dir):
        # The host's `ip` has no wwand0 and the host's logread has no syslog buffer.
        assert lines_of(ash, "FAIL") == [
            "no IPv4 address on wwand0: the context is CONNECTED and the address did not arrive. /tmp/fake-etc-init.d/wwand restart asks for it again",
            "no default route through wwand0: the context is up and nothing leaves the unit. /tmp/fake-etc-init.d/wwand restart sets it again",
        ]
        assert one_line(ash, "UNKNOWN", "log:") == "log: logread returns nothing"
        # The dmesg applet reads the HOST's ring buffer, not the stub (#1126's
        # check). What it says is whatever that buffer holds — on a host
        # where it cannot be read, the check says so as UNKNOWN; where it
        # can, it reports the host's own USB disconnects. Either way the line
        # is the host's, never the fake unit's, and is said, not skipped.
        usb = [
            line
            for level in ("UNKNOWN", "PASS", "WARN")
            for line in lines_of(ash, level)
            if "usb:" in line
        ]
        assert len(usb) == 1, ash.stdout
        host_dmesg = subprocess.run(
            ["busybox", "sh", "-c", "dmesg 2>/dev/null"], capture_output=True, text=True, timeout=30
        ).stdout
        if host_dmesg.strip() == "":
            assert usb == ["usb: dmesg read nothing — USB disconnects are not examined"], ash.stdout
            unknowns, warnings = 2, 0
        else:
            n = host_dmesg.count("USB disconnect")
            if n == 0:
                assert usb == ["usb: no USB disconnect recorded this boot"], ash.stdout
            else:
                assert usb[0].startswith(f"usb: {n} USB disconnect(s) this boot"), ash.stdout
            unknowns, warnings = 1, (1 if n else 0)
        assert one_line(ash, "VERDICT", "") == f"not normal: 2 failed (failed 2, unknown {unknowns}, warnings {warnings})"
        assert ash.returncode == 1 and ash.stderr == "", ash.stderr
    else:
        # This build's ash reads the stubs as dash does: the unit is the fake one under both shells.
        assert ash.returncode == 0 and ash.stdout == dash.stdout, ash.stdout + ash.stderr
        assert "ip -4 -o addr show dev wwand0" in unit.calls() and "logread" in unit.calls()
        assert ash.stderr == "", ash.stderr

    def read_lines(result):
        kept = []
        for line in result.stdout.splitlines():
            if any(word in line for word in ("IPv4", "default route", "log:", "usb:", "VERDICT")):
                continue
            kept.append(line)
        return kept

    assert read_lines(ash) == read_lines(dash)
    if busybox_ash_takes_its_applets(folder=probe_dir):
        # And nothing was sent: the only stubs that record are the ones ash does not take over.
        assert "ping" not in " ".join(unit.calls()) and "nslookup" not in " ".join(unit.calls())


def _fake_busybox(folder: Path, applets_win: bool) -> str:
    """A busybox whose ash answers the probe one way or the other, whatever the host's own build."""
    shim = folder / "busybox"
    if applets_win:
        shim.write_text(
            "#!/bin/sh\n"
            '[ "$1" = sh ] && shift\n'
            'case "$1 $2" in "-c ip") echo "ip: applet answered"; exit 1;; esac\n'
            'exec /bin/sh "$@"\n'
        )
    else:
        shim.write_text('#!/bin/sh\n[ "$1" = sh ] && shift\nexec /bin/sh "$@"\n')
    shim.chmod(0o755)
    return str(shim)


def test_the_probe_tells_a_busybox_whose_ash_takes_its_applets(tmp_path):
    assert busybox_ash_takes_its_applets(_fake_busybox(tmp_path, applets_win=True))


def test_the_probe_tells_a_busybox_whose_ash_reads_path_first(tmp_path):
    """The build that made the class-7 comparison fail (#1087, #1104)."""
    assert not busybox_ash_takes_its_applets(_fake_busybox(tmp_path, applets_win=False))


def script_lines():
    """The script's lines that are code: outside comments, with the function they sit in."""
    out, fn = [], None
    for n, line in enumerate(SCRIPT.read_text().split("\n"), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\(\) *\{.*", stripped)
        if m:
            fn = m.group(1) if not stripped.endswith("}") else None
            out.append((n, m.group(1), stripped))  # a definition belongs to the function it defines
            continue
        if fn and stripped == "}":
            fn = None
            continue
        out.append((n, fn, stripped))
    return out


def test_nothing_runs_at_the_top_level_before_the_last_line():
    """A streamed script is read in chunks: what is still unread when a command runs is what a
    command that reads stdin would eat. So nothing runs at the top level until the last line:
    settings, plain assignments and function definitions only (an assignment with a command
    substitution in it runs a command)."""
    lines = SCRIPT.read_text().split("\n")
    top = [(n, text) for n, fn, text in script_lines() if fn is None]
    plain = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
    bad = [
        (n, text)
        for n, text in top
        if not (
            text in ("set -u", 'main "$@"')
            or text.endswith("() {")
            or (plain.match(text) and "$(" not in text)
        )
    ]
    assert not bad, bad
    assert top[-1] == (len(lines) - 1, 'main "$@"'), top[-3:]


def test_every_external_call_reads_nothing_from_stdin():
    """Every call to a command that could read stdin is made with `</dev/null`."""
    external = re.compile(r'\b(?:ubus (?:call|list)|logread|ip -4|nslookup |ping -c|sh "\$GATES")')
    without = []
    for n, _, text in script_lines():
        # what the script says is not what it runs: the text stops at the first thing it says
        code = re.split(r"\b(?:ok|warn|bad|unk|note|emit|echo|printf|usage)\b", text, maxsplit=1)[0]
        code = re.sub(r"command -v [A-Za-z0-9_-]+", "", code)  # looked up, not run
        if external.search(code) and not code.startswith("command -v ") and "</dev/null" not in code:
            without.append((n, text))
    assert not without, without
