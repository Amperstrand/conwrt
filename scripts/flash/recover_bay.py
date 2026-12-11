# pyright: reportAttributeAccessIssue=false
"""Bench-side recovery watcher for one-request U-Boot recovery servers.

The COVR recovery httpd serves a ~5-8 min window from power-on; a POST that
arrives late hits an idle-dead server that HANGS the connection (looks
identical to an accepted upload — see chromium_upload.classify_outcome).
Every miss so far was a timing miss between the operator's power-cycle and
the upload. This tool removes the timing: it watches the bay for a FRESH
arming (link drop -> link up -> live ARP answer) and fires the local-form
POST within seconds, then verifies consumption by watching the recovery
server vanish.

Bench specifics (switch address, bay port, SVI) come from CLI args — this
file stays species-level.

Sequence: watch (until fresh arming, --watch-timeout) -> fire (local-form
Chromium POST via an ssh -L tunnel) -> gate (recovery ARP must vanish within
--gate-timeout) -> optional door watch (--door-ip, e.g. 192.168.1.1 for
lan_ip_mode=keep images; prints the door MAC so bay<->unit identity resolves).

Three transports: switch mode (ssh tunnel + SVI aliases, the default), direct
mode (``--direct-iface``: a cable between the host NIC and the unit, carrier
read from the host's own interface) and trunk mode (``--direct-iface`` plus
``--carrier-switch``/``--carrier-port``: the host sits on the switch trunk
with one VLAN subinterface per bay and the unit hangs off a bay port, so the
carrier is read from the SWITCH PORT while ARP and the upload stay on the
local subinterface). Direct mode refuses to run unless the recovery IP and
the door IP both egress the direct interface: a stale sibling subinterface
holding the same subnet makes the kernel discard valid replies "from the
wrong wire" while everything looks configured.

``--recovery-mac`` (the model's recovery MAC or its OUI prefix) makes the
arming check stricter: a live ARP answer from any other MAC is a booted OS
that happens to hold the recovery IP (stock D-Link firmware defaults to
192.168.0.1 too) and never arms the POST.
"""
from __future__ import annotations

import argparse
import ipaddress
import queue
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import nullcontext
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from flash.chromium_upload import upload

FRESH_STATES = ("REACHABLE", "DELAY", "PROBE")
UNKNOWN = -1
DOOR_SUBNET = ipaddress.ip_network("192.168.1.0/24")
DOOR_ALIAS = "192.168.1.2"


class BayPcap:
    """Record the bay wire into a local pcap file.

    The #91 rule: never blame the client without a pcap. Five recovery POSTs
    on 2026-10-19 produced five no-boots and zero wire evidence — this makes
    the evidence automatic. One file per run holds every phase: the arming
    ARP polls, the multipart POST byte stream, the server vanish, and any
    boot traffic (DHCP discovers / RAs / ARP) during the door watch.

    Two transports: switch mode streams a remote tcpdump over ssh; direct
    mode (``direct_iface``) records a locally-attached interface — the
    historically clean path (every fast clean flash of this model ran from
    a host directly on the recovery link; every tunneled attempt since
    October no-booted).
    """

    def __init__(self, switch: str, key: str, svi: str, pcap_dir: str,
                 direct_iface: str | None = None):
        self.switch, self.key, self.svi = switch, key, svi
        self.direct_iface = direct_iface
        name = direct_iface or svi
        self.path = Path(pcap_dir) / f"recover-{name}-{time.strftime('%Y%m%d-%H%M%S')}.pcap"

    def __enter__(self) -> "BayPcap":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fh = open(self.path, "wb")
        if self.direct_iface:
            cmd = ["tcpdump", "-i", self.direct_iface, "-U", "-n", "-s", "0", "-w", "-"]
        else:
            cmd = ["ssh", *ssh_opts(self.key), self.switch,
                   f"tcpdump -i {self.svi} -U -n -s 0 -w - 2>/dev/null"]
        self.proc = subprocess.Popen(cmd, stdout=self.fh, stderr=subprocess.DEVNULL)
        print(f"[pcap] recording bay wire to {self.path}")
        return self

    def __exit__(self, *exc: object) -> bool:
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.fh.close()
        size = self.path.stat().st_size if self.path.exists() else 0
        print(f"[pcap] saved {self.path} ({size} bytes)")
        return False


def ssh_opts(key: str) -> list[str]:
    return ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=8", "-i", key]


def ssh_run(switch: str, key: str, cmd: str, timeout: int = 15) -> str:
    r = subprocess.run(["ssh", *ssh_opts(key), switch, cmd],
                       capture_output=True, text=True, timeout=timeout, check=False)
    return r.stdout.strip()


def ensure_tunnel(switch: str, key: str, local_port: int, recovery_ip: str) -> None:
    probe = subprocess.run(
        ["pgrep", "-f", f"[-]L {local_port}:{recovery_ip}:80"], capture_output=True)
    if probe.returncode == 0:
        return
    subprocess.run(["ssh", "-f", "-N", *ssh_opts(key),
                    "-L", f"{local_port}:{recovery_ip}:80", switch], check=True)


def arm_alias(switch: str, key: str, svi: str, client_ip: str, present: bool) -> None:
    verb = "add" if present else "del"
    ssh_run(switch, key, f"ip addr {verb} {client_ip}/24 dev {svi} 2>/dev/null; true")


def poller_cmd(svi: str, port: str, recovery_ip: str) -> str:
    """Local/ssh poll loop for direct and switch mode.

    A carrier that cannot be read (interface gone, switch rebooting) is
    reported as ``?``, not as a link drop: only the kernel saying ``0`` may
    arm a cycle.
    """
    return (
        f"while true; do "
        f"C=$(cat /sys/class/net/{port}/carrier 2>/dev/null || echo '?'); "
        f"ping -c1 -W1 {recovery_ip} >/dev/null 2>&1; "
        f"N=$(ip neigh show {recovery_ip} dev {svi} 2>/dev/null | head -1); "
        f"echo \"POLL C=${{C:-?}} N=${{N:-none}}\"; "
        f"sleep 1; done"
    )


def parse_poll(line: str) -> tuple[int, str]:
    """Carrier (``UNKNOWN`` when the line carries none) and neigh state.

    Only a literal ``0`` is a link drop: ``wait_fresh_arming`` arms a cycle
    on it, so a garbled or missing reading must never be able to fake one.
    """
    carrier, neigh = UNKNOWN, "none"
    if "POLL C=" in line:
        rest = line.split("POLL C=", 1)[1]
        carrier = int(rest[0]) if rest[:1].isdigit() else UNKNOWN
        if " N=" in rest:
            neigh = rest.split(" N=", 1)[1].strip()
    return carrier, neigh


def route_egress(ip: str) -> str:
    """Interface the kernel would send *ip* out (``?`` when unroutable)."""
    out = subprocess.run(["ip", "route", "get", ip], capture_output=True,
                         text=True, check=False).stdout
    return out.split(" dev ", 1)[1].split()[0] if " dev " in out else "?"


def _sh(cmd: str) -> None:
    subprocess.run(["sh", "-c", cmd], capture_output=True, check=False)


def holds_alias(iface: str) -> bool:
    return DOOR_ALIAS in subprocess.run(
        ["ip", "-4", "addr", "show", "dev", iface], capture_output=True,
        text=True, check=False).stdout


def door_egress(door_ip: str, iface: str) -> str:
    """Egress device for the door IP as ``watch_door`` will see it.

    The door watch borrows ``DOOR_ALIAS`` on the interface for the default
    door subnet, so the check runs with that alias in place; an interface
    found without the alias is left without it.
    """
    temporary = not holds_alias(iface) and ipaddress.ip_address(door_ip) in DOOR_SUBNET
    if temporary:
        _sh(f"ip addr add {DOOR_ALIAS}/24 dev {iface}")
    try:
        return route_egress(door_ip)
    finally:
        if temporary:
            _sh(f"ip addr del {DOOR_ALIAS}/24 dev {iface}")


def local_neigh(iface: str, ip: str) -> str:
    """Resolve *ip* on *iface* (one ping) and return its neighbor entry."""
    return subprocess.run(
        ["sh", "-c", f"ping -c1 -W1 {ip} >/dev/null 2>&1; "
                     f"ip neigh show {ip} dev {iface} 2>/dev/null | head -1"],
        capture_output=True, text=True, check=False).stdout.strip()


class TrunkCarrierPoller:
    """POLL-line source for a unit that hangs off a switch port.

    Direct mode reads the carrier from the host's own interface, which only
    works with a cable between the host and the unit. On a bench the host
    sits on the switch trunk and the unit hangs off a bay port, so the host's
    carrier never moves: the link state is read from the SWITCH PORT over one
    persistent ssh stream while the recovery IP is resolved on the local
    subinterface, which is L2-adjacent to the unit through the switch.

    A silent or garbled stream reads as carrier ``UNKNOWN``, never as a link
    drop: only the switch reporting ``0`` may arm a cycle.
    """

    STREAM_SILENCE = 5.0

    def __init__(self, iface: str, recovery_ip: str, switch: str, port: str,
                 key: str | None = None, interval: float = 1.0,
                 carrier_lines: Callable[[], Iterator[str]] | None = None) -> None:
        self.iface, self.recovery_ip = iface, recovery_ip
        self.switch, self.port = switch, port
        self.key = str(Path.home() / ".ssh/id_ed25519") if key is None else key
        self.interval = interval
        self._carrier_lines = carrier_lines or self._ssh_carrier_lines
        self._values: queue.Queue[str] = queue.Queue()
        self._stop = threading.Event()
        self._procs: list[subprocess.Popen] = []
        self._thread = threading.Thread(target=self._pump, daemon=True)
        self._thread.start()

    def _remote_cmd(self) -> str:
        # an unreadable carrier is reported as `?` (UNKNOWN): a switch that
        # reboots or renames the port must not read as a link drop
        return (f"while :; do c=$(cat /sys/class/net/{self.port}/carrier 2>/dev/null) "
                f"|| c=; echo \"${{c:-?}}\"; sleep {self.interval:g}; done")

    def _ssh_carrier_lines(self) -> Iterator[str]:
        proc = subprocess.Popen(["ssh", *ssh_opts(self.key), self.switch, self._remote_cmd()],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                text=True)
        self._procs.append(proc)
        out = proc.stdout
        assert out is not None  # stdout=PIPE
        yield from out

    def _pump(self) -> None:
        """Feed carrier readings to the queue; a dropped stream is restarted."""
        backoff = 1.0
        while not self._stop.is_set():
            seen = 0
            try:
                for line in self._carrier_lines():
                    seen += 1
                    self._values.put(line.strip())
            except (OSError, ValueError):
                pass
            if seen:
                backoff = 1.0
            if self._stop.wait(backoff):
                return
            backoff = min(backoff * 2, 10.0)

    def lines(self) -> Iterator[str]:
        carrier, seen = UNKNOWN, time.monotonic()
        while True:
            try:
                while True:
                    value = self._values.get_nowait()
                    seen = time.monotonic()
                    carrier = int(value) if value in ("0", "1") else UNKNOWN
            except queue.Empty:
                pass
            if time.monotonic() - seen > self.STREAM_SILENCE:
                carrier = UNKNOWN
            neigh = local_neigh(self.iface, self.recovery_ip) or "none"
            yield f"POLL C={carrier} N={neigh}\n"

    @property
    def stdout(self) -> Iterator[str]:
        return self.lines()

    def terminate(self) -> None:
        self._stop.set()
        for proc in self._procs:
            if proc.poll() is None:
                proc.terminate()


def _terminate(signum: int, frame: object) -> None:
    """Turn SIGTERM into an unwind so the pcap and ssh children are reaped."""
    raise SystemExit(128 + signum)


def wait_fresh_arming(proc, deadline: float, expect_mac: str | None = None,
                      accept_armed: bool = False) -> bool:
    """True when the bay shows link drop -> link up -> live ARP answer.

    With *expect_mac* (full address or OUI prefix) the answer must come from
    the recovery server itself; another MAC at the recovery IP is a booted
    OS and is reported, never armed.

    A recovery server that is already answering when the watch starts is
    NOT an arming: this watcher did not see the unit enter recovery, so it
    cannot tell a fresh power-cycle from one that sat there for an hour
    (bench, 2026-12-07: two windows expired on a unit armed before the
    first one, each heartbeat reading only "waiting for power-cycle").
    That state is named as such while it lasts and again when the window
    ends.

    *accept_armed* is the operator's override for exactly that state: the
    POST goes to the arming that is already answering, as soon as it does,
    and the console says so. It needs *expect_mac* — without a link cycle
    the recovery server's MAC is the only thing telling it from a booted
    OS at the recovery IP — so one without the other arms nothing.
    """
    saw_drop_at: float | None = None
    heartbeat = time.monotonic()
    stale_note, stale_seen = float("-inf"), False
    reported = False
    override = accept_armed and expect_mac is not None

    def window_ended() -> bool:
        if stale_seen:
            print("[watch] window ended with the recovery server answering and no arming "
                  "this watcher can date — power-cycle the unit into recovery and rerun")
        return False

    for raw in proc.stdout:
        if time.monotonic() > deadline:
            return window_ended()
        carrier, neigh = parse_poll(raw)
        now = time.monotonic()
        cycle_pending = saw_drop_at is not None and (now - saw_drop_at) < 240
        from_recovery_server = any(s in neigh for s in FRESH_STATES) and (
            not expect_mac or expect_mac.lower() in neigh.lower())
        if carrier == 0:
            saw_drop_at, reported, stale_seen = now, False, False
        elif carrier == 1 and cycle_pending and any(s in neigh for s in FRESH_STATES):
            if expect_mac and expect_mac.lower() not in neigh.lower():
                if not reported:
                    print(f"[watch] {neigh[:60]} — not the recovery server (expected "
                          f"{expect_mac}): a booted OS holds the recovery IP, NOT arming")
                    reported = True
            else:
                print(f"[watch] fresh arming detected: link cycle + live ARP ({neigh})")
                return True
        elif carrier == 1 and from_recovery_server:
            stale_seen = True
            if override:
                print(f"[watch] OPERATOR OVERRIDE (--accept-armed): no link drop seen, using the "
                      f"arming that is already answering ({neigh})")
                return True
            if now - stale_note > 60:
                print(f"[watch] the recovery server is ALREADY answering ({neigh[:60]}) but no "
                      "link drop was seen just before it: this watcher cannot date that arming "
                      "and does NOT use it — power-cycle the unit into recovery again")
                stale_note = now
        if now - heartbeat > 10:
            shown = "unknown" if carrier == UNKNOWN else carrier
            print(f"[watch] waiting for power-cycle (carrier={shown}, "
                  f"neigh={neigh[:60] or 'none'})")
            heartbeat = now
    return window_ended()


def wait_consumption(proc, gate_timeout: float) -> bool:
    """True when the recovery server stops answering ARP (POST consumed)."""
    deadline = time.monotonic() + gate_timeout
    for raw in proc.stdout:
        if time.monotonic() > deadline:
            return False
        _, neigh = parse_poll(raw)
        if "FAILED" in neigh or "INCOMPLETE" in neigh or neigh == "none":
            print("[gate] recovery server vanished — POST consumed, flashing")
            return True
        if any(s in neigh for s in FRESH_STATES):
            print(f"[gate] server still answering ({neigh})")
    return False


def watch_door(switch: str, key: str, svi: str, door_ip: str, timeout: float,
               direct_iface: str | None = None) -> str | None:
    iface = direct_iface or svi
    print(f"[door] watching {door_ip} on {iface} for up to {int(timeout / 60)} min "
          f"(dual-image boot: expect two reboots)")
    borrowed = False
    if direct_iface:
        def ssh_or_local(cmd: str) -> str:
            return subprocess.run(["sh", "-c", cmd], capture_output=True,
                                  text=True, check=False).stdout.strip()
        # the alias exists for the default door subnet only, and is borrowed
        # (never taken from an interface that already holds it)
        borrowed = not holds_alias(iface) and ipaddress.ip_address(door_ip) in DOOR_SUBNET
        if borrowed:
            ssh_or_local(f"ip addr add {DOOR_ALIAS}/24 dev {iface} 2>/dev/null; true")
        dev = route_egress(door_ip)
        if dev != iface:
            print(f"[door] WARNING: {door_ip} routes via {dev}, not {iface} — this watch "
                  f"is BLIND (route shadow); never read its silence as a no-boot")
    else:
        def ssh_or_local(cmd: str) -> str:
            return ssh_run(switch, key, cmd)
        ssh_or_local("ip addr del 192.168.1.254/24 dev switch.1 2>/dev/null; true")
        ssh_or_local(f"ip addr add {DOOR_ALIAS}/24 dev {svi} 2>/dev/null; true")
    deadline = time.monotonic() + timeout
    started = heartbeat = time.monotonic()
    mac = None
    try:
        while time.monotonic() < deadline:
            out = ssh_or_local(
                f"ping -c1 -W1 {door_ip} >/dev/null 2>&1; "
                f"ip neigh show {door_ip} dev {iface} 2>/dev/null | head -1")
            if out and "FAILED" not in out and "INCOMPLETE" not in out:
                mac = out.split("lladdr")[1].split()[0] if "lladdr" in out else "?"
                print(f"[door] UP: {out}")
                break
            if time.monotonic() - heartbeat > 60:
                print(f"[door] still waiting ({int(time.monotonic() - started)}s of "
                      f"{int(timeout)}s) — hands off the unit: a red LED for minutes "
                      f"is the backup copy, not a failure")
                heartbeat = time.monotonic()
            time.sleep(5)
    finally:
        if direct_iface:
            if borrowed:
                ssh_or_local(f"ip addr del {DOOR_ALIAS}/24 dev {iface} 2>/dev/null; true")
        else:
            ssh_or_local(f"ip addr del {DOOR_ALIAS}/24 dev {svi} 2>/dev/null; true")
            ssh_or_local("ip addr add 192.168.1.254/24 dev switch.1 2>/dev/null; true")
    return mac


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Watch one bay; auto-fire on fresh arming.")
    p.add_argument("--image", required=True)
    p.add_argument("--switch", default="root@192.168.104.1")
    p.add_argument("--key", default=str(Path.home() / ".ssh/id_ed25519"))
    p.add_argument("--svi", help="bay SVI on the switch, e.g. switch.1003 (switch mode)")
    p.add_argument("--port", help="bay switch port, e.g. lan3 (switch mode)")
    p.add_argument("--recovery-ip", default="192.168.0.1")
    p.add_argument("--client-ip", default="192.168.0.2")
    p.add_argument("--local-port", type=int, default=18080)
    p.add_argument("--watch-timeout", type=int, default=900)
    p.add_argument("--gate-timeout", type=int, default=150)
    p.add_argument("--door-ip", default="192.168.1.1")
    p.add_argument("--door-timeout", type=int, default=1500)
    p.add_argument("--max-cycles", type=int, default=3,
                   help="door-watch rounds across power cycles — boots on marginal "
                        "units are nondeterministic (bench_observations."
                        "recovery_boot_nondeterminism_2026_10_19); after each round "
                        "with no door, the operator power-cycles and watching continues")
    p.add_argument("--pcap-dir", default="/tmp/conwrt-recovery-pcaps",
                   help="where bay-wire pcaps land (default-on; see BayPcap)")
    p.add_argument("--no-pcap", action="store_true", help="disable the wire recording")
    p.add_argument("--direct-iface", default=None,
                   help="direct mode: IFACE is locally attached to the unit "
                        "(recovery subnet pre-configured, e.g. 192.168.0.10/24). "
                        "No switch, no tunnel, no SVI aliases — the historically "
                        "clean path. Overrides --switch/--svi/--port transport.")
    p.add_argument("--carrier-switch", default=None,
                   help="trunk mode (needs --direct-iface): SWITCH the unit's bay "
                        "port belongs to, e.g. root@<bench-switch> — the link state is "
                        "read from --carrier-port while ARP and the upload stay on "
                        "--direct-iface")
    p.add_argument("--carrier-port", default=None,
                    help="trunk mode: switch port the unit is cabled to, e.g. lan6")
    p.add_argument("--recovery-mac", default=None,
                    help="MAC (or OUI prefix) the recovery server must answer with — "
                         "the model's recovery_mac_prefix; another MAC at the recovery "
                         "IP is a booted OS and never arms the POST")
    p.add_argument("--accept-armed", action="store_true",
                   help="OPERATOR OVERRIDE (needs --recovery-mac): the unit is in recovery "
                        "right now but this watcher cannot see the link drop that dates "
                        "it — it was armed before the watch started (bench 2026-12-07: "
                        "two windows expired on a unit already answering). The POST then "
                        "goes to the arming that is already answering, as soon as it "
                        "answers ARP with the recovery MAC. The operator owns the claim "
                        "that nothing was sent to the unit before")
    args = p.parse_args(argv)
    if args.accept_armed and not args.recovery_mac:
        p.error("--accept-armed needs --recovery-mac: without a link cycle the recovery "
                "server's MAC is the only thing telling it from a booted OS at the "
                "recovery IP")
    signal.signal(signal.SIGTERM, _terminate)
    direct = args.direct_iface
    trunk = bool(args.carrier_switch or args.carrier_port)
    if (trunk and not (direct and args.carrier_switch and args.carrier_port)) \
            or (not direct and (args.svi is None or args.port is None)):
        p.error("trunk mode needs --direct-iface, --carrier-switch and --carrier-port "
                "together; switch mode needs --svi and --port")

    if direct:
        have = subprocess.run(["sh", "-c", f"ip -4 addr show dev {direct} | grep -c 'inet '"],
                              capture_output=True, text=True).stdout.strip()
        for label, ip, dev in (
                ("recovery IP", args.recovery_ip, route_egress(args.recovery_ip)),
                ("door IP", args.door_ip, door_egress(args.door_ip, direct))):
            if dev != direct:
                print(f"[verdict] REFUSED — {label} {ip} routes via {dev}, not {direct}: "
                      f"a sibling interface shadows the subnet and would eat the "
                      f"replies (ip route get {ip}; 2026-10-19 host-side failure class 1)")
                return 5
        print(f"[setup] direct mode on {direct} (IPv4 addrs: {have}; recovery + door "
              f"IPs egress it); endpoint http://{args.recovery_ip}/upload")
        if trunk:
            print(f"[setup] trunk mode: carrier from {args.carrier_switch} port "
                  f"{args.carrier_port}")
    else:
        ensure_tunnel(args.switch, args.key, args.local_port, args.recovery_ip)
        arm_alias(args.switch, args.key, args.svi, args.client_ip, present=True)
        print(f"[setup] tunnel :{args.local_port} + alias {args.client_ip} on {args.svi}")
    print("[watch] waiting for a fresh arming — power-cycle the unit into recovery "
          "whenever ready (how it enters recovery is the model's recipe, not this tool's)")
    if args.recovery_mac:
        print(f"[watch] arming counts only when the recovery IP answers with {args.recovery_mac}")
    if args.accept_armed:
        print("[watch] --accept-armed: OPERATOR OVERRIDE — the link cycle is not required; "
              "the first live ARP answer from the recovery server arms the POST")

    capture = nullcontext() if args.no_pcap else \
        BayPcap(args.switch, args.key, args.svi, args.pcap_dir, direct_iface=direct)
    with capture:
        if trunk:
            proc = TrunkCarrierPoller(direct, args.recovery_ip, args.carrier_switch,
                                      args.carrier_port, args.key)
        elif direct:
            proc = subprocess.Popen(["sh", "-c", poller_cmd(direct, direct, args.recovery_ip)],
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    text=True, bufsize=1)
        else:
            proc = subprocess.Popen(
                ["ssh", *ssh_opts(args.key), args.switch,
                 poller_cmd(args.svi, args.port, args.recovery_ip)],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
        try:
            if not wait_fresh_arming(proc, time.monotonic() + args.watch_timeout,
                                     args.recovery_mac, args.accept_armed):
                if args.accept_armed:
                    print(f"[verdict] WINDOW TIMEOUT — the recovery IP never answered with "
                          f"{args.recovery_mac}; rerun after a power-cycle")
                else:
                    print("[verdict] WINDOW TIMEOUT — no fresh arming seen; rerun after a power-cycle")
                return 2
            endpoint = (f"http://{args.recovery_ip}/upload" if direct
                        else f"http://127.0.0.1:{args.local_port}/upload")
            accepted, verdict = upload(args.image, endpoint, "firmware", 300)
            print(f"[fire] {verdict}")
            if not wait_consumption(proc, args.gate_timeout):
                print("[verdict] NOT CONSUMED — server never vanished (idle-dead or rejected); "
                      "power-cycle and rerun")
                return 3
        finally:
            proc.terminate()
            if not direct:
                arm_alias(args.switch, args.key, args.svi, args.client_ip, present=False)

        mac = None
        for cycle in range(1, args.max_cycles + 1):
            mac = watch_door(args.switch, args.key, args.svi, args.door_ip, args.door_timeout,
                             direct_iface=direct)
            if mac:
                break
            if cycle < args.max_cycles:
                print(f"[door] no door after round {cycle}/{args.max_cycles} — boots are "
                      f"nondeterministic on marginal units; POWER-CYCLE the unit now, "
                      f"watching continues")
        if mac:
            print(f"[verdict] RECOVERED — door {args.door_ip} MAC {mac} "
                  f"(record it: this settles bay<->unit identity)")
            return 0
        print(f"[verdict] CONSUMED but no door across {args.max_cycles} door-watch rounds — "
              f"capture the pcap, do not blind-retry")
        return 4


if __name__ == "__main__":
    sys.exit(main())
