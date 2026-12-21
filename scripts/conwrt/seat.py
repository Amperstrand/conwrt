#!/usr/bin/env python3
"""seat — what is plugged into this switch port, and is it alive?

Layer 0 of the dark-device playbook, before a single packet is captured
(docs/DARK-DEVICE-PLAYBOOK.md): a READ-ONLY census of a bench switch port —
the PoE admin flag AND what the daemon is actually delivering, the link and
its flap history from the kernel log, the frame counters across a window,
and the access VLAN — resolved into one verdict per port in the
docs/DEVICE-TRANSITIONS.md vocabulary:

  off       nothing is drawing power and the link never came up
  dark      powered, link up at some point, not one frame arrived
  l2-alive  frames arrived through the port but carry no boot signature
  alive     frames with a signature: an address exists for this unit
  unprobed  the evidence is not in (single sample, no link, no telemetry)

Every claim rests on a re-read, never on a command's return code. The rules
this encodes were each paid for (AGENTS.md):

- `--control-port` is the positive control (rule 11): a `dark` verdict is
  only trusted when a port known to carry traffic ticked in the same window.
- The PoE daemon is proven live by its snapshot CHANGING: the 2026-09-25
  wedge answered every command rc 0 while byte-identical for 145 hours.
- `uci commit poe` does not reach the daemon (the procd trigger does not
  fire): a config change is committed AND reloaded, then the runtime is
  re-read until it follows.
- One untagged VLAN per host-facing port (2026-11-05): two `u*` memberships
  are not rejected by netifd; they are flagged here.
- Frames are attributed per port by its own rx counter. A capture on the
  access VLAN (`--probe-iface`) supplies the boot signature, never the
  count: the VLAN also carries the uplink and the trunk.

`--poe on|off` is the only thing in this file that writes, and it is
fenced: never a trunk, never against a silent daemon, every value read back
before it is committed — and the runtime re-read afterwards. Nothing here
restarts the PoE service, and nothing here calls it wedged: an unchanged
snapshot is NOT evidence (see poe_liveness).
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

from conwrt.sshbench import ssh_opts

PORT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,15}$")
# `conwrt listen` next actions that mean "this unit has an address"
ALIVE_ACTIONS = ("v6door", "alias-probe", "dhcp-adopt")
DEFINITIVE = ("off", "dark", "l2-alive", "alive")
# There is no "frozen daemon" verdict on purpose: six idle PDs gave a byte-identical
# snapshot across 30 s AND across 180 s on 2026-12-05 with a healthy daemon — the same
# picture as the 2026-09-25 wedge. Only a commanded change and its re-read tell them apart.
MIN_DARK_WINDOW_S = 120     # nor does silence on a cycling link
CENSUS_S = 300               # kernel-log span searched for link drops
LONG_WINDOW_S = 180         # what `seat` suggests: longer than a boot window (playbook rule 3)
# a port in this many VLANs is a trunk, not a seat
TRUNK_MIN_VLANS = 4
DESCRIPTION = ("census of a bench switch port: PoE, link, frames, access VLAN -> "
               "off | dark | l2-alive | alive | unprobed (read-only unless --poe)")

# Read-only. Run as `sh -s <ports>` on the switch; sections are cut by "--- ".
PROBE = r"""echo "--- uptime"; cut -d' ' -f1 /proc/uptime
for p in "$@"; do
	echo "--- port $p"
	for f in carrier speed duplex carrier_changes; do echo "$f=$(cat /sys/class/net/$p/$f 2>/dev/null)"; done
	for f in rx_packets tx_packets rx_errors tx_errors; do echo "$f=$(cat /sys/class/net/$p/statistics/$f 2>/dev/null)"; done
done
echo "--- poe"; ubus -t 5 call poe info 2>&1
echo "--- poe-uci"; uci -q show poe 2>&1
echo "--- bridge-vlans"; uci -q show network 2>&1 | grep -E '\.(ports|vlan)='
echo "--- svi"; ip -o -4 addr show 2>&1
echo "--- neigh"; ip neigh show 2>&1
echo "--- links"; dmesg | grep -E 'Link is (Up|Down)' | tail -n 600
echo "--- end"
"""
# the same without the kernel log and the config tables — for status polling
PROBE_LIGHT = r"""echo "--- uptime"; cut -d' ' -f1 /proc/uptime
for p in "$@"; do
	echo "--- port $p"
	for f in carrier speed duplex carrier_changes; do echo "$f=$(cat /sys/class/net/$p/$f 2>/dev/null)"; done
	for f in rx_packets tx_packets rx_errors tx_errors; do echo "$f=$(cat /sys/class/net/$p/statistics/$f 2>/dev/null)"; done
done
echo "--- poe"; ubus -t 5 call poe info 2>&1
echo "--- end"
"""

_COUNTERS = ("carrier", "speed", "duplex", "carrier_changes", "rx_packets", "tx_packets", "rx_errors", "tx_errors")


class SeatError(RuntimeError):
    """The switch could not be read (the census has nothing to stand on)."""


@dataclass
class DoorResult:
    rc: int
    out: str
    err: str = ""


class Door:
    """Run one shell script on the switch that owns the seats."""

    def run(self, script: str, *args: str, timeout: int = 30) -> DoorResult:  # pragma: no cover
        raise NotImplementedError


@dataclass
class SwitchDoor(Door):
    switch: str

    def run(self, script: str, *args: str, timeout: int = 30) -> DoorResult:
        remote = "sh -s" + "".join(f" {shlex.quote(a)}" for a in args)
        proc = subprocess.run(
            ["ssh", *ssh_opts(timeout=8, batch=True), f"root@{self.switch}", remote],
            input=script, capture_output=True, text=True, timeout=timeout + 15,
        )
        return DoorResult(proc.returncode, proc.stdout, proc.stderr)


@dataclass
class PortCounters:
    carrier: int | None = None          # 1 link up, 0 down
    speed: int | None = None            # Mb/s, -1 while down
    duplex: str = ""
    carrier_changes: int | None = None  # since switch boot
    rx_packets: int | None = None
    tx_packets: int | None = None
    rx_errors: int | None = None
    tx_errors: int | None = None


@dataclass
class LinkEvent:
    at: float      # seconds since switch boot
    port: str
    up: bool
    speed: str     # as the driver logged it ("1Gbps"), "" when unknown


@dataclass
class Neigh:
    ip: str
    dev: str
    lladdr: str
    state: str
    router: bool = False


@dataclass
class Sample:
    uptime: float = 0.0
    ports: dict[str, PortCounters] = field(default_factory=dict)
    poe: dict[str, Any] | None = None       # decoded `ubus call poe info`
    poe_text: str = ""                      # verbatim — compared between the two samples
    poe_error: str = ""
    poe_uci: dict[str, tuple[str, bool | None]] = field(default_factory=dict)  # port -> (section, enabled)
    vlans: dict[int, list[tuple[str, str]]] = field(default_factory=dict)      # vid -> [(port, modifier)]
    svi: dict[str, str] = field(default_factory=dict)                         # device -> "a.b.c.d/n"
    neigh: list[Neigh] = field(default_factory=list)
    links: list[LinkEvent] = field(default_factory=list)


def _int(value: str | None) -> int | None:
    try:
        return int(value) if value not in (None, "") else None
    except ValueError:
        return None


def parse_sample(text: str) -> Sample:
    """One probe transcript -> a Sample. Lines that fit no section are ignored."""
    s = Sample()
    section = ""
    current: PortCounters | None = None
    poe_lines: list[str] = []
    names: dict[str, str] = {}
    enables: dict[str, bool] = {}
    vlan_secs: dict[str, int | None] = {}
    vlan_ports: dict[str, list[str]] = {}
    for line in text.splitlines():
        if line.startswith("--- "):
            if section == "poe":
                s.poe_text = "\n".join(poe_lines).strip()
                try:
                    decoded = json.loads(s.poe_text)
                    s.poe = decoded if isinstance(decoded, dict) else None
                except ValueError:
                    s.poe_error = s.poe_text[:200]
            current = None
            name = line[4:].strip()
            if name.startswith("port "):
                section = "port"
                current = s.ports[name[5:]] = PortCounters()
            else:
                section = name
            continue
        if section == "uptime":
            m = re.match(r"(\d+(?:\.\d+)?)", line)
            if m:
                s.uptime = float(m.group(1))
        elif section == "port" and current is not None:
            key, _, val = line.partition("=")
            if key == "duplex":
                current.duplex = val
            elif key in _COUNTERS:
                setattr(current, key, _int(val))
        elif section == "poe":
            poe_lines.append(line)
        elif section == "poe-uci":
            m = re.match(r"(poe\.[^=]+)\.(name|enable)='([^']*)'", line)
            if m:
                if m.group(2) == "name":
                    names[m.group(1)] = m.group(3)
                else:
                    enables[m.group(1)] = m.group(3) == "1"
        elif section == "bridge-vlans":
            m = re.match(r"network\.([^.]+)\.(ports|vlan)=(.*)$", line)
            if m:
                sec, key, rest = m.groups()
                if key == "vlan":
                    vlan_secs[sec] = _int(rest.strip("'"))
                else:
                    quoted = re.findall(r"'([^']*)'", rest)
                    vlan_ports[sec] = [t for q in quoted for t in q.split()] or rest.split()
        elif section == "svi":
            ip = re.search(r"inet ((?:\d{1,3}\.){3}\d{1,3}/\d+)", line)
            dev = re.search(r"scope global (secondary )?(\S+)", line)
            if ip and dev and not dev.group(1):   # a device's primary address, never its secondary
                s.svi[dev.group(2).rstrip("\\")] = ip.group(1)
        elif section == "neigh":
            m = re.match(r"(\S+) dev (\S+)(.*)", line)
            if m:
                rest = m.group(3)
                ll = re.search(r"lladdr (\S+)", rest)
                words = rest.split()
                s.neigh.append(Neigh(m.group(1), m.group(2), ll.group(1) if ll else "",
                                     words[-1] if words else "", " router " in f" {rest}"))
        elif section == "links":
            m = re.match(r"\[\s*(\d+(?:\.\d+)?)\]\s+(.*?): Link is (Up|Down)(?: - (\S+?)/)?", line)
            if m:
                s.links.append(LinkEvent(float(m.group(1)), m.group(2).split()[-1], m.group(3) == "Up",
                                         m.group(4) or ""))
    for sec, name in names.items():
        s.poe_uci[name] = (sec, enables.get(sec))
    for sec, tokens in vlan_ports.items():
        vid = vlan_secs.get(sec)
        if vid is None:
            m = re.fullmatch(r"v(?:lan)?(\d+)", sec)
            if not m:
                continue  # a device's port list, not a bridge-vlan
            vid = int(m.group(1))
        s.vlans[vid] = [(p[0], p[1] if len(p) > 1 else "") for p in (t.split(":", 1) for t in tokens)]
    return s


def fetch(door: Door, ports: list[str], light: bool = False) -> Sample:
    r = door.run(PROBE_LIGHT if light else PROBE, *ports, timeout=40)
    if r.rc != 0 and "--- uptime" not in r.out:
        raise SeatError(f"switch probe failed (rc {r.rc}): {(r.err or r.out).strip()[:300]}")
    return parse_sample(r.out)


def vlans_for(s: Sample, port: str) -> list[tuple[int, str]]:
    """[(vid, modifier)] for every bridge-vlan the port is a member of."""
    return [(vid, mod) for vid, members in s.vlans.items() for name, mod in members if name == port]


def access_vlan(s: Sample, port: str) -> tuple[int | None, list[str]]:
    """The one untagged/primary VLAN of the port, plus any rule warnings."""
    if not s.vlans:
        return None, []  # no bridge-vlans reported: nothing to say
    untagged = [vid for vid, mod in vlans_for(s, port) if "u" in mod or "*" in mod]
    warnings: list[str] = []
    if len(untagged) > 1:
        warnings.append(f"PVID conflict: untagged/primary in VLANs {', '.join(map(str, sorted(untagged)))}"
                        " — netifd accepts both and the port keeps only one (2026-11-05)")
    elif not untagged:
        warnings.append("no untagged VLAN: a bare device on this port has no L2 neighbours")
    return (untagged[0] if len(untagged) == 1 else None), warnings


def svi_for(s: Sample, vid: int | None) -> str:
    return next((cidr for dev, cidr in s.svi.items()
                 if vid is not None and dev.rsplit(".", 1)[-1] == str(vid)), "")


def port_status(s: Sample, port: str) -> tuple[str, Any]:
    """(status, consumption) as the PoE daemon reports them right now."""
    info = (s.poe or {}).get("ports", {}).get(port) if isinstance(s.poe, dict) else None
    if not isinstance(info, dict):
        return "", None
    return str(info.get("status", "")), info.get("consumption")


def _is_delivering(status: str, watts: Any) -> bool:
    return status.startswith("Delivering") or watts is not None


@dataclass
class SeatVerdict:
    port: str
    state: str = "unprobed"
    boot_looping: bool = False
    poe_enabled: bool | None = None
    poe_status: str = ""
    watts: float | None = None
    carrier: bool | None = None
    speed: str = ""
    rx_delta: int | None = None
    tx_delta: int | None = None
    rx_total: int | None = None
    flaps: int | None = None       # link changes inside the window
    downs_in_census: int = 0       # link drops in the kernel log's last `census` s
    cycle_s: int | None = None     # link-drop period, from the kernel log (only when the gaps agree)
    reset_gaps: list[int] = field(default_factory=list)  # seconds between the recent drops, oldest first
    access_vlan: int | None = None
    svi: str = ""
    listen: dict[str, Any] | None = None
    reasons: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    next_action: str = ""


def resets_at(events: list[float], gap: float = 5.0) -> list[float]:
    """Collapse a reset's double bounce (Down, Up +6 ms, Down) to one mark."""
    groups: list[float] = []
    for t in events:  # sorted, oldest first
        if not groups or t - groups[-1] > gap:
            groups.append(t)
    return groups


def judge(port: str, a: Sample, b: Sample | None, *, window: int = 0, census: int = CENSUS_S,
          listen: dict[str, Any] | None = None) -> SeatVerdict:
    """One port's verdict from up to two samples (b = None: single sample)."""
    v = SeatVerdict(port=port)
    pa = a.ports.get(port)
    if pa is None:
        v.reasons.append("no such port on this switch")
        v.next_action = "check the port name (`ip -o link show` on the switch)"
        return v
    pb = b.ports.get(port) if b else None
    if b is not None and pb is None:
        b = None  # the port vanished between the samples: no window to judge
    entry = a.poe_uci.get(port)
    v.poe_enabled = entry[1] if entry else None
    v.poe_status, v.watts = port_status(b or a, port)   # what the daemon says NOW
    poe_known = entry is not None or bool(port_status(a, port)[0]) or bool(v.poe_status)
    delivering = _is_delivering(v.poe_status, v.watts)
    last = pb or pa
    v.carrier = last.carrier == 1 if last.carrier is not None else None
    ups = [e for e in a.links if e.port == port and e.up]
    v.speed = (f"{last.speed}Mb/s" if last.speed is not None and last.speed > 0
               else (ups[-1].speed if ups else ""))
    v.rx_total = pa.rx_packets
    if pb is not None:
        for name, x, y in (("rx_delta", pa.rx_packets, pb.rx_packets),
                           ("tx_delta", pa.tx_packets, pb.tx_packets),
                           ("flaps", pa.carrier_changes, pb.carrier_changes)):
            if x is not None and y is not None:
                setattr(v, name, y - x)
    downs = resets_at(sorted(e.at for e in a.links if e.port == port and not e.up and a.uptime - e.at <= census))
    v.downs_in_census = len(downs)
    gaps = [y - x for x, y in zip(downs, downs[1:], strict=False)]
    v.reset_gaps = [round(g) for g in gaps[-6:]]
    if len(gaps) >= 2 and max(gaps) <= 1.25 * min(gaps):
        v.cycle_s = round(sum(gaps) / len(gaps))   # the gaps agree: one number says it
    # cycling = the link changed more than once inside the window, or the log shows repeated
    # resets in the last few windows. One reset is an event (an operator's reboot), not a loop.
    recent = [t for t in downs if a.uptime - t <= max(3 * window, MIN_DARK_WINDOW_S)]
    cycling = (v.flaps or 0) >= 2 or len(recent) >= 2
    v.boot_looping = cycling
    v.access_vlan, v.warnings = access_vlan(a, port)
    v.svi = svi_for(a, v.access_vlan)
    v.listen = listen

    # the link counts as seen if it was up at either sample, or came up in
    # the kernel log inside the window
    link_seen = (pa.carrier == 1 or (pb is not None and pb.carrier == 1)
                 or any(a.uptime - e.at <= window for e in ups))
    listen_frames = (listen or {}).get("frames") or 0
    if b is None and pa.carrier == 0 and poe_known and not delivering:
        v.state = "off"  # readable from one sample: no power offered, no link now
        v.reasons.append("PoE is disabled and the link is down" if v.poe_enabled is False
                         else f"nothing is drawing power ({v.poe_status or 'off'}), link down: empty seat")
    elif b is None:
        v.state = "unprobed"
        v.reasons.append("single sample: no frame counter window")
    elif v.rx_delta is None:
        v.state = "unprobed"
        v.reasons.append("no frame counter for this port")
    elif poe_known and not delivering and not link_seen:
        v.state = "off"
        v.reasons.append("PoE is disabled and the link never came up" if v.poe_enabled is False
                         else f"nothing is drawing power ({v.poe_status or 'off'}) and the link never came up:"
                              " empty seat")
    elif delivering and not link_seen:
        v.state = "dark"
        v.reasons.append("PoE is delivering but the PHY never came up: dead ethernet, a bad cable, or pre-boot")
    elif v.rx_delta > 0:
        action = (listen or {}).get("next_action", "")
        v.state = "alive" if action in ALIVE_ACTIONS else "l2-alive"
        v.reasons.append(f"{v.rx_delta} frame{'s' if v.rx_delta != 1 else ''} arrived through the port in {window}s"
                         + (f" — listen says {action}" if action else " — no boot signature yet"))
    elif link_seen and cycling and window < MIN_DARK_WINDOW_S:
        v.state = "unprobed"   # NOT dark: silence for one short window proves nothing on a cycling link
        v.reasons.append(f"the link is cycling and {window}s cannot call it dark: a unit that is up most of"
                         " the time can be silent for a whole window and still have a working door"
                         " (2026-12-05, stock AP3915i)")
    elif link_seen:
        v.state = "dark"
        v.reasons.append(f"link came up but not one frame arrived in {window}s"
                         + (" — none since the switch booted" if v.rx_total == 0 else ""))
        if listen_frames:
            v.reasons.append(f"{listen_frames} frames crossed the VLAN from elsewhere: none through this port")
    else:
        v.state = "unprobed"
        v.reasons.append("no link and no PoE telemetry for this port")
    if cycling:
        period = (f"every ~{v.cycle_s}s" if v.cycle_s else
                  f"at irregular gaps ({', '.join(f'{g}s' for g in v.reset_gaps)})" if v.reset_gaps else "")
        v.reasons.append(f"link is cycling {period}: the device resets itself (boot loop, or stock firmware"
                         " without a controller)")
    if v.state == "unprobed" and b is None:
        v.next_action = f"conwrt seat --via <switch> --window {LONG_WINDOW_S} {port}"
    elif v.state == "unprobed" and cycling and v.rx_delta == 0:
        v.next_action = (f"conwrt seat --via <switch> --window {LONG_WINDOW_S} --control-port <busy port>"
                         f" {port} (or `conwrt seat --poe on {port}` first if PoE is off)")
    elif v.state == "off":
        v.next_action = (f"conwrt seat --via <switch> --poe on {port}"
                         if v.poe_enabled is False or v.poe_status == "Disabled"
                         else "plug something in, or check the cable")
    elif v.state == "dark" and cycling:
        v.next_action = ("resets without ever reaching the network: one boot-window capture is the last network"
                         " chance (`conwrt listen --iface <on-link iface> --seconds 180`), then serial"
                         " (DARK-DEVICE-PLAYBOOK ruled-out classes)")
    elif v.state == "dark":
        v.next_action = ("silent on a stable link: a static-configured device emits nothing — watch longer"
                         " (`conwrt listen --iface <on-link iface> --seconds 180`) and sweep candidate subnets"
                         " (`conwrt discover`) before calling it dead")
    elif v.state == "l2-alive":
        v.next_action = "conwrt listen --iface <on-link iface> --seconds 180 (watch longer than the boot window)"
    elif v.state == "alive" and listen and listen.get("next_action_reason"):
        v.next_action = str(listen["next_action_reason"])
        if v.boot_looping:
            v.next_action += (" — but it resets itself: reach it inside its up-window, one attempt per cycle,"
                              " and stop the reboot first (stock firmware does this without a controller)")
    return v


@dataclass
class Census:
    switch: str
    window: int
    control: dict[str, Any] | None = None
    poe_daemon: dict[str, Any] = field(default_factory=dict)
    listen: dict[str, Any] | None = None
    seats: list[SeatVerdict] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    sample: Sample | None = None     # the latest full sample, for --poe
    poe: dict[str, Any] | None = None  # the --poe result

    def to_dict(self) -> dict[str, Any]:
        return {"switch": self.switch, "window": self.window, "control": self.control,
                "poe_daemon": self.poe_daemon, "listen": self.listen, "poe": self.poe,
                "warnings": self.warnings, "seats": [asdict(s) for s in self.seats]}

    def trusted(self) -> bool:
        """A `dark` verdict is a negative made through the capture path: it
        needs a positive control. Nothing else here is."""
        return not any(s.state == "dark" for s in self.seats) or \
            bool(self.control and self.control.get("state") == "ok")


def poe_liveness(a: Sample, b: Sample | None, window: int) -> dict[str, Any]:
    """live / unknown / silent. A changed snapshot proves a live daemon; an unchanged
    one proves nothing at any window length (2026-12-05: false "frozen" at 30 s and 180 s)."""
    if a.poe is None:
        return {"state": "silent", "detail": a.poe_error or "no reply from `ubus call poe info`"}
    if b is None or b.poe is None:
        return {"state": "unknown", "detail": "one sample: nothing to compare"}
    drawing = [p for p, i in a.poe.get("ports", {}).items() if isinstance(i, dict) and "consumption" in i]
    if not drawing:
        return {"state": "unknown", "detail": "no port is drawing power: nothing to compare"}
    if a.poe_text != b.poe_text:
        return {"state": "live", "detail": ""}
    return {"state": "unknown", "detail": f"snapshot unchanged across {window}s: idle PDs look exactly like the"
            " 2026-09-25 wedge, so this is not a verdict — only a commanded change (--poe) and its re-read"
            " tell them apart"}


def run_census(door: Door, ports: list[str], *, window: int = 30, control: str | None = None,
               listen_iface: str = "", exclude_macs: tuple[str, ...] = (), switch: str = "", census: int = CENSUS_S,
               sleep: Callable[[float], None] | None = None) -> Census:
    """Sample the switch twice `window` seconds apart and judge every port."""
    sleep = sleep or time.sleep
    if control and control not in ports:
        raise SeatError(f"--control-port {control} must be one of the censused ports")
    out = Census(switch=switch, window=window)
    capture: dict[str, Any] = {}

    def _capture() -> None:
        try:
            from conwrt.bootlisten import _capture_live, classify
            capture["verdict"] = asdict(classify(_capture_live(listen_iface, max(window, 5)),
                                                 exclude_macs=exclude_macs))
        except (OSError, RuntimeError) as exc:
            capture["error"] = str(exc)

    watcher = None
    if window > 0 and listen_iface:
        watcher = threading.Thread(target=_capture, daemon=True)
        watcher.start()
    a = fetch(door, ports)
    if window > 0:
        sleep(window)
    b = fetch(door, ports) if window > 0 else None
    if watcher:
        watcher.join()
    out.listen = capture.get("verdict")
    out.sample = b or a

    if control:
        ca, cb = a.ports.get(control), b.ports.get(control) if b else None
        if ca is None or cb is None or ca.rx_packets is None or cb.rx_packets is None:
            out.control = {"port": control, "state": "unprobed"}
        else:
            delta = cb.rx_packets - ca.rx_packets
            state = "ok" if delta > 0 else ("silent" if ca.carrier == 1 else "down")
            out.control = {"port": control, "rx_delta": delta, "carrier": ca.carrier == 1, "state": state}
    out.poe_daemon = poe_liveness(a, b, window)
    if out.poe_daemon["state"] == "silent":   # actionable; `unknown` is stated on the daemon line, not warned
        out.warnings.append(f"PoE daemon silent: {out.poe_daemon['detail']}")
    if capture.get("error"):
        out.warnings.append(f"capture on {listen_iface} failed: {capture['error']}")
    out.seats = [judge(p, a, b, window=window, census=census, listen=out.listen) for p in ports]
    if any(s.state == "dark" for s in out.seats) and not control:
        out.warnings.append("a `dark` verdict rests on counters alone: pass --control-port (rule 11)")
    return out


# ------------------------------------------------------------------ --poe

@dataclass
class PoeResult:
    port: str
    wanted: bool
    outcome: str = "refused"       # applied | already | unverified | refused | failed
    detail: str = ""
    status: str = ""
    watts: float | None = None
    delivered: bool | None = None
    config_changed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _poll(door: Door, port: str, wanted: bool, timeout: int,
          sleep: Callable[[float], None]) -> tuple[str, Any]:
    """Re-read until the runtime follows, or `timeout` passes."""
    deadline = time.monotonic() + timeout
    settled: float | None = None
    status, watts = port_status(fetch(door, [port], light=True), port)
    while _is_delivering(status, watts) != wanted:
        if wanted and status not in ("", "Disabled"):
            # the daemon let go of "Disabled"; an empty seat stays "Searching"
            settled = time.monotonic() if settled is None else settled
            if time.monotonic() - settled >= 10:
                break
        now = time.monotonic()
        if now >= deadline:
            break
        sleep(min(3, deadline - now))
        status, watts = port_status(fetch(door, [port], light=True), port)
    return status, watts


def _reload_would_power(a: Sample, port: str) -> list[str]:
    """Ports that are enabled in config but 'Disabled' at runtime: a reload
    re-reads every port and would power them."""
    return [p for p, (_, enabled) in a.poe_uci.items()
            if p != port and enabled and port_status(a, p)[0] == "Disabled"]


def _manage(door: Door, port: str, wanted: bool) -> None:
    # both spellings, one message: the feeds daemon reads `enable`, the
    # Amperstrand fork reads `action`; ubus ignores attributes it was not told about
    payload = shlex.quote(json.dumps({"port": port, "enable": wanted, "action": wanted}))
    door.run(f"ubus call poe manage {payload}", timeout=15)


def _satisfied(status: str, watts: Any, wanted: bool) -> tuple[bool, bool]:
    """(the ask took effect, power is delivered) — an enabled empty seat counts as took effect."""
    delivering = _is_delivering(status, watts)
    return delivering == wanted or (wanted and status not in ("", "Disabled")), delivering


def set_poe(door: Door, a: Sample, port: str, wanted: bool, *, force_reload: bool = False,
            timeout: int = 60, sleep: Callable[[float], None] | None = None) -> PoeResult:
    """Make config AND runtime say on/off for one seat port. Verified by re-read."""
    sleep = sleep or time.sleep
    res = PoeResult(port, wanted)
    entry = a.poe_uci.get(port)
    if entry is None:
        res.detail = f"no poe config entry for {port} on this switch"
        return res
    section, admin = entry
    res.status, res.watts = port_status(a, port)
    trunk = vlans_for(a, port)
    if len(trunk) >= TRUNK_MIN_VLANS:
        res.detail = f"{port} sits in {len(trunk)} VLANs ({', '.join(str(v) for v, _ in trunk)}): a trunk, not a seat"
        return res
    if a.poe is None:
        res.detail = f"the PoE daemon is silent: {a.poe_error or 'no reply from `ubus call poe info`'}"
        return res
    delivering = _is_delivering(res.status, res.watts)
    if admin == wanted and delivering == wanted:
        res.outcome, res.delivered = "already", delivering
        res.detail = (f"config says {'on' if wanted else 'off'} and the port "
                      f"{'is delivering' if delivering else 'is not delivering'}: nothing to do")
        return res
    via_config = admin != wanted
    if via_config:
        wants = "1" if wanted else "0"
        staged = door.run(f'uci set {section}.enable={wants} && echo "readback=$(uci get {section}.enable)"', timeout=15)
        if f"readback={wants}" not in staged.out:
            door.run(f"uci revert {section}", timeout=15)
            res.outcome = "failed"
            res.detail = (f"readback did not echo {wants} "
                          f"({(staged.out or staged.err).strip()[:200] or staged.rc}): "
                          "nothing committed, staged change reverted")
            return res
        others = _reload_would_power(a, port)
        if others and not force_reload:
            door.run("uci revert poe", timeout=15)
            res.detail = (f"a reload re-reads EVERY port: {', '.join(others)} is enabled in config but "
                          "'Disabled' at runtime and would be powered — pass --force-reload to accept that "
                          "(nothing committed)")
            return res
        applied = door.run('uci commit poe && echo COMMITTED; ubus call poe reload; echo "reload_rc=$?"', timeout=20)
        res.config_changed = True
        if "COMMITTED" not in applied.out or "reload_rc=0" not in applied.out:
            res.outcome = "failed"
            res.detail = ("config committed, but the daemon reload did not acknowledge: "
                          f"{(applied.out or applied.err).strip()[:200]}")
            return res
    else:
        # config already says what is asked; only the runtime is stale
        _manage(door, port, wanted)
    res.status, res.watts = _poll(door, port, wanted, timeout, sleep)
    took, res.delivered = _satisfied(res.status, res.watts, wanted)
    if not took and via_config:
        # the reload did not reach this port: one runtime-only nudge
        _manage(door, port, wanted)
        res.status, res.watts = _poll(door, port, wanted, min(timeout, 30), sleep)
        took, res.delivered = _satisfied(res.status, res.watts, wanted)
    res.outcome = "applied" if took else "unverified"
    watts_text = f" {res.watts:.1f} W" if res.watts is not None else ""
    if not took:
        res.detail = (f"runtime still says {res.status or 'nothing'} after "
                      + ("config + reload + manage" if via_config else "manage")
                      + "; commands that return rc 0 and change nothing are the 2026-09-25 wedge class"
                        " — a daemon restart is an owner decision")
    elif res.delivered != wanted:
        res.detail = f"enabled, nothing is drawing power yet (status: {res.status})"
    else:
        res.detail = f"the daemon followed: {res.status or 'no consumption'}{watts_text}"
    return res


# ------------------------------------------------------------------ CLI

def _render(c: Census) -> str:
    out: list[str] = []
    for s in c.seats:
        period = f", resets every ~{s.cycle_s}s" if s.cycle_s else ""
        if not s.cycle_s and s.reset_gaps:
            period = f", {len(s.reset_gaps) + 1} resets in {CENSUS_S}s (gaps {', '.join(f'{g}s' for g in s.reset_gaps)})"
        out.append(f"seat {s.port}: {s.state}{period}")
        admin = "not in poe config" if s.poe_enabled is None else ("enabled" if s.poe_enabled else "disabled")
        watts = f" {s.watts:.1f} W" if s.watts is not None else ""
        out.append(f"  PoE:  {admin} in config, {s.poe_status or 'no status'}{watts}")
        link = "up" if s.carrier else "down"
        speed = s.speed if s.carrier else (f"(last up {s.speed})" if s.speed else "")
        deltas = (f"rx +{s.rx_delta} tx +{s.tx_delta} in {c.window}s, {s.flaps} link change(s)"
                  if s.rx_delta is not None else f"single sample (rx total {s.rx_total})")
        out.append(f"  link: {link} {speed}".rstrip() + f" — {deltas}")
        vlan = f"untagged in VLAN {s.access_vlan}" + (f" ({s.svi})" if s.svi else "") \
            if s.access_vlan is not None else "no untagged VLAN"
        out.append(f"  VLAN: {vlan}")
        for r in s.reasons:
            out.append(f"  why:  {r}")
        for w in s.warnings:
            out.append(f"  WARN: {w}")
        if s.next_action:
            out.append(f"  next: {s.next_action}")
    if c.control:
        out.append(f"control {c.control['port']}: {c.control['state']}"
                   + (f" (rx +{c.control['rx_delta']})" if "rx_delta" in c.control else ""))
    daemon = c.poe_daemon.get("state", "?")
    out.append(f"PoE daemon: {daemon}" + (f" — {c.poe_daemon['detail']}" if c.poe_daemon.get("detail") else ""))
    for w in c.warnings:
        out.append(f"warning: {w}")
    return "\n".join(out)


def _add_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("ports", nargs="+", metavar="PORT", help="switch port(s), e.g. lan6 lan7")
    p.add_argument("--via", required=True, help="the on-link OpenWrt switch (ssh host) that owns the seats")
    p.add_argument("--window", type=int, default=30,
                   help=f"seconds between the two samples: 0 = one sample, no liveness claim; 30 = quick"
                        f" census; {MIN_DARK_WINDOW_S}+ = long enough to call a cycling port dark (default 30)")
    p.add_argument("--control-port", help="a port known to carry traffic: the positive control for `dark` (rule 11)")
    p.add_argument("--probe-iface", help="local on-link interface to run a `conwrt listen` capture on in parallel")
    p.add_argument("--exclude-mac", action="append", default=[], help="ignore frames from this MAC (your own probes)")
    p.add_argument("--poe", choices=("on", "off"), help="turn PoE on/off for ONE port, then verify by re-read")
    p.add_argument("--force-reload", action="store_true",
                   help="allow the config reload even if it would re-power another port that is 'Disabled' at runtime")
    p.add_argument("--timeout", type=int, default=60, help="seconds to wait for the runtime to follow a PoE change")
    p.add_argument("--json", action="store_true", help="emit the census as JSON")


def add_parser(subparsers: Any) -> None:
    """Register `conwrt seat` on the main parser (cli.py wiring)."""
    p = subparsers.add_parser("seat", help=DESCRIPTION, description=DESCRIPTION)
    _add_arguments(p)
    p.set_defaults(func=cmd_seat)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="conwrt seat", description=DESCRIPTION)
    _add_arguments(p)
    return p


def cmd_seat(args: argparse.Namespace, door: Door | None = None) -> int:
    ports = list(args.ports)
    bad = [p for p in ports if not PORT_NAME.match(p)]
    if bad:
        print(f"not a port name: {' '.join(bad)}", file=sys.stderr)
        return 2
    if args.poe and len(ports) != 1:
        print("--poe takes exactly one port", file=sys.stderr)
        return 2
    door = door or SwitchDoor(args.via)
    censused = ports + ([args.control_port] if args.control_port else [])
    result = None
    try:
        census = run_census(door, censused, window=args.window, control=args.control_port,
                            listen_iface=args.probe_iface, exclude_macs=tuple(args.exclude_mac), switch=args.via)
        if args.poe and census.sample is not None:
            result = set_poe(door, census.sample, ports[0], args.poe == "on",
                             force_reload=args.force_reload, timeout=args.timeout)
            census.poe = result.to_dict()
    except SeatError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    census.seats = [s for s in census.seats if s.port in ports]
    print(json.dumps(census.to_dict(), indent=2, sort_keys=True) if args.json else _render(census))
    if result is not None:
        print(f"poe {args.poe} {result.port}: {result.outcome} — {result.detail}")
        return {"applied": 0, "already": 0, "unverified": 1}.get(result.outcome, 2)
    settled = all(s.state in DEFINITIVE for s in census.seats)
    return 0 if settled and census.trusted() else 1


def main(argv: list[str] | None = None, door: Door | None = None) -> int:
    return cmd_seat(build_parser().parse_args(argv), door)


if __name__ == "__main__":
    raise SystemExit(main())
