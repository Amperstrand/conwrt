#!/usr/bin/env python3
"""erx_device_schedule — time-based "no internet" windows for LAN devices, on the house ERX.

WHAT
    One nftables include on the router, /etc/nftables.d/90-device-schedule.nft
    (firewall4 pulls every *.nft in that directory into `table inet fw4`), holding a
    base chain that hooks `forward` at priority -1. While a device's wall-clock
    window is open, every packet that device sends to, or receives from, the WAN
    interface is rejected — IPv4 and IPv6 alike, because the match is on the MAC.
    LAN and lab traffic are untouched.

    The router is named by --router or $ERX_SSH; nothing about any one network is
    in this file.

    On a box that only bridges (a dumb AP, a mesh node) there is no WAN interface
    and the frames it passes never reach the inet forward hook. There the same
    rules go into a table of their own in the nftables bridge family, matched on
    `ether saddr` / `ether daddr` and dropped: /etc/device-schedule-bridge.nft,
    loaded with `nft -f`, and /etc/init.d/device-schedule loads it at boot.
    A box that only bridges has no WAN interface to match on and cannot tell an
    internet destination from a local one, so in a window it cuts EVERY frame the
    device sends or receives through it: the internet, and the LAN too — a
    printer, a NAS, the gateway's own LuCI behind the same box. Use router mode
    where LAN access must survive the window.
    `--mode` picks (default auto: where a schedule already is, else router when
    the box has a WAN interface and bridge when it has none).

      erx_device_schedule.py --router root@<ap> set --device kid-pc --block 21:00-00:00

      erx_device_schedule.py set --device kid-pc --block 21:00-00:00 --days mon-thu
      erx_device_schedule.py set --device kid-pc --block 21:00-00:00 --days mon-thu --block 23:00-01:00 --days fri-sun
      erx_device_schedule.py status
      erx_device_schedule.py sync             # re-render after a DST change (daily timer)
      erx_device_schedule.py extend --device kid-pc --minutes 15   # bonus time: allowed until then, tonight only
      erx_device_schedule.py pause --device kid-pc                # no internet now, until `resume`
      erx_device_schedule.py pause --device teen-phone           # no hours yet: paused until `resume`, then its entry goes
      erx_device_schedule.py pause --mac <mac> --device games-console
      erx_device_schedule.py resume --device kid-pc              # back on its hours — says whether they block it NOW
      erx_device_schedule.py clear --device kid-pc
      erx_device_schedule.py render --mac <mac> --block 21:00-00:00   # offline, no router

ON THE MANAGING HOST
    `install` (needs root) puts a copy of this file where the daily timer's unit
    expects it (/usr/local/lib/erx-device-schedule/), a launcher
    /usr/local/bin/erx-device-schedule that reads the router's address from
    /etc/default/erx-device-schedule, and that config file itself (from --router,
    else from the address the timer's unit already bakes in). After that there is
    nothing to type but:

      erx-device-schedule pause --device kid-pc

    One copy per host matters: the copy behind the timer re-renders the schedule
    every night, and an older one there refuses, or undoes, what a newer one
    writes. `status` says when the two differ; `install` makes them one again.

WHY NOT A LUCI TRAFFIC RULE WITH "TIME RESTRICTIONS"
    (this section also lives, expanded and user-facing, in
    docs/DEVICE-SCHEDULE.md — the usage guide for this tool; the remote-
    control design — LuCI, an HTTP API, Home Assistant, voice — is
    docs/design/device-schedule-remote-control.md)
    Both facts below were measured on the ERX (OpenWrt 25.12.4, fw4 2025.03.17,
    nftables 1.1.6) on 2026-12-07.

    1. Established flows never reach a traffic rule. fw4's `chain forward` begins
       with
           ct state vmap { established : accept, related : accept }
       so everything rendered after it — every UCI rule — is evaluated for NEW
       connections only. A QUIC video, a game or a download already running at
       21:00 keeps flowing. Experiment: a reject inserted at the top of
       `accept_to_wan` (where a lan->wan traffic rule lands) blocked a new ping
       from the bench switch while a running 45-echo ping carried on; the same
       reject in this pre-forward chain cut the running flow on its next packet.
    2. nftables parses `meta hour "HH:MM:SS"` in the LOCAL timezone of the `nft`
       process that loads the ruleset ("20:00" was stored as 19:00 under
       TZ=CET), and the house ERX runs every process in UTC (no zoneinfo
       installed, /etc/localtime dangling). fw4 additionally freezes the offset
       at render time. So the hours are computed HERE, in the schedule's own
       zone, expressed in the router's current offset, and `sync` re-renders when
       that offset changes. A daily timer on this host is what keeps them right
       across a DST change.
    3. A file is declarative: it survives reboot, needs no cron or runtime state,
       and `fw4 check` validates it as part of the whole ruleset before it loads.

SAFETY MODEL  (AGENTS.md "Network-Gear Config Discipline": the ERX is the house's
single DNS / DHCP / forwarding point)
    - Before anything is touched, the router's /tmp must have room for the
      deadman flag and for firewall4's own lock and state files (they live in
      /var/run, which is /tmp). A long-lived ERX was found with a full /tmp —
      odhcpd failing its flushes — and a reload on such a box is a gamble.
    - Every write goes: render -> `nft -c` on the include alone -> write -> `fw4
      check` of the full ruleset (on failure the previous include is put back and
      nothing is reloaded) -> arm a deadman -> `fw4 reload` -> verify -> disarm.
    - The deadman (300 s) restores the previous include and reloads; it reboots
      only if that reload fails. Any failure after arming tries the same revert at
      once and says plainly whether the router is back on its old include or the
      deadman still has to do it.
    - Verification compares against a baseline taken BEFORE the change: the live
      chain must hold exactly the rendered rules, router DNS and THIS host's
      internet must not have regressed, and other devices' new flows to the WAN
      must still be accepted. A service that was already failing is reported, not
      blamed on the change.
    - SSH failure is an error, never "nothing to do": every negative answer comes
      from a command that ran.
    - It refuses to schedule the MAC of the machine it runs on (that would cut
      this host's own uplink) and never touches the DHCP config.
    - Bridge mode needs no deadman: the bridge forward hook never sees the box's
      own traffic (management cannot be cut) and `nft -f` is all or nothing. What
      it does need is proof that the KERNEL takes bridge-family rules — `nft -c`
      passes on a kernel that then refuses the load — so a throwaway table is
      loaded and removed before anything is written.

LIMITS
    - The hours are only as current as the last render. Without the timer they
      drift by one hour after the first DST change (`status` shows the date).
    - A pause has no end of its own: it lasts until `resume`. `extend` gives a
      scheduled device a bonus INSIDE a window; it refuses a paused one.
    - A device that changes its MAC (Windows "random hardware addresses", a
      spoofed NIC) is not matched. Nothing here stops a phone hotspot or a VPN.
    - Flow offloading (not enabled on the ERX) would let established flows skip
      netfilter altogether; re-check this chain before enabling it.
    - Bridge mode cannot tell internet from LAN. In a window the device reaches
      nothing through that box, local devices included; router mode leaves the
      LAN alone.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping
import json
from dataclasses import dataclass, replace
import os
import re
import socket
import subprocess
import sys
import textwrap
import time
from datetime import date, datetime, time as dtime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

ROUTER_ENV = "ERX_SSH"  # the router's ssh target: the operator's environment, not this file
FILE = "/etc/nftables.d/90-device-schedule.nft"
CHAIN = "device_schedule_pre_forward"
MARK = "!sched:"
SPEC_PREFIX = "# spec-v1: "
RENDERED_FOR = "# rendered-for-offset: "
ABSENT = "__device-schedule-absent__"
WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
NFT_DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
DEADMAN_FLAG = "/tmp/device-schedule-deadman"
DEADMAN_MARK = "erx_device_schedule_deadman=1"  # the loop's first statement: how its process is recognised
DEADMAN_ALIVE = "pgrep -f 'erx_device_schedule_deadman=[1]'"  # the [1] keeps this line from matching itself
DEADMAN_PREV = "/etc/erx-device-schedule.prev"  # the previous include, on the overlay: /tmp must not be needed
DEADMAN_SECS = 300
MIN_TMP_KB = 1024  # the deadman flag and firewall4's own lock and state files live in the router's /tmp
ACCEPT_CHAIN = "accept_to_wan"
ACCEPT_RULE = "accept wan IPv4/IPv6 traffic"
TIMER = "erx-device-schedule-sync"
UNIT_DIR = "/etc/systemd/system"
# `install` (below): where the daily timer's unit and the launcher expect this tool, on the managing host
INSTALL_NAME = "erx_device_schedule.py"
INSTALL_DIR = "/usr/local/lib/erx-device-schedule"
BIN_DIR = "/usr/local/bin"
LAUNCHER = "erx-device-schedule"  # the short command `install` puts on PATH
CONFIG = "/etc/default/erx-device-schedule"  # its ERX_SSH=root@<address> (and ERX_WAN=ifname, where the WAN is not network.wan.device)
NAME_RE = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}"  # what an entry may be called
DEFAULT_BLOCK = "21:00-00:00"
MAX_BONUS_MINUTES = 720  # "a few more minutes": beyond half a day is a schedule change, not a bonus
MAX_CLOCK_SKEW = 120  # seconds the router's clock may differ from this host's for an absolute bonus time
BONUS_START = "2000-01-01 00:00:00"  # a bonus rule covers "from the beginning of time until allow_until"
MODES = ("router", "bridge")
WHAT_CUTS = {"bridge": "nothing through this box"}  # a bridge has no WAN to match on: the LAN is cut too
WAN_RE = r"[A-Za-z0-9_.-]{1,15}"
# ---- bridge mode: a device that only bridges (a dumb AP, a mesh node) has no WAN interface; its
# forwarded frames are switched between bridge ports and never reach the inet forward hook.
BRIDGE_FILE = "/etc/device-schedule-bridge.nft"  # a whole ruleset of its own: fw4 includes only inet-family fragments
BRIDGE_TABLE = "device_schedule"
BRIDGE_CHAIN = "device_schedule_bridge_forward"
BRIDGE_PROBE_TABLE = "device_schedule_probe"  # a throwaway table: proves the kernel loads bridge-family rules
INIT_SCRIPT = "/etc/init.d/device-schedule"  # the boot-time loader; firewall4 never sees the bridge file
INIT_TEXT = """\
#!/bin/sh /etc/rc.common
# device-schedule: loads the bridge-family ruleset kept in /etc/device-schedule-bridge.nft.
# Managed by conwrt scripts/erx_device_schedule.py - DO NOT EDIT BY HAND.
START=21

start() {
	[ -e /etc/device-schedule-bridge.nft ] || return 0
	nft -f /etc/device-schedule-bridge.nft
}
"""

LIVE_RULE = re.compile(r"counter packets (\d+) bytes (\d+).*comment \"" + re.escape(MARK) + r' ([^"]+)"')


class ScheduleError(RuntimeError):
    """A schedule operation failed. The message states what the router is left on."""


class RouterUnreachable(ScheduleError):
    """SSH to the router failed (rc 255 / timeout). Nothing about the router is known."""


# --------------------------------------------------------------------------- pure helpers


def resolve_router(given: str | None) -> str:
    """--router, else $ERX_SSH. There is no built-in default: addresses are the operator's, not the repo's."""
    router = given or os.environ.get(ROUTER_ENV)
    if not router:
        raise ScheduleError(f"no router given: --router root@<address>, or {ROUTER_ENV} in the environment")
    if not re.fullmatch(r"[A-Za-z0-9_.@:\[\]-]+", router):
        raise ScheduleError(f"bad router address {router!r}")
    return router


def normalize_mac(text: str) -> str | None:
    """First token as aa:bb:cc:dd:ee:ff (accepts AA-BB-CC-DD-EE-FF, aabb.ccdd.eeff); else None."""
    token = text.strip().split()[0] if text.strip() else ""
    digits = re.sub(r"[^0-9a-fA-F]", "", token)
    if len(digits) != 12:
        return None
    return ":".join(digits[i : i + 2].lower() for i in range(0, 12, 2))


def parse_days(text: str) -> tuple[str, ...]:
    """'' / 'all' / '*' -> () (every day); else 'mon-fri' ranges and comma lists, in week order."""
    t = text.strip().lower()
    if t in ("", "all", "*"):
        return ()
    picked: list[str] = []
    for part in t.split(","):
        part = part.strip()
        if "-" in part:
            first, _, last = part.partition("-")
            if first not in WEEKDAYS or last not in WEEKDAYS:
                raise ScheduleError(f"bad weekday range {part!r} (use mon-fri)")
            lo, hi = WEEKDAYS.index(first), WEEKDAYS.index(last)
            if hi < lo:
                raise ScheduleError(f"bad weekday range {part!r} (runs backwards)")
            picked.extend(WEEKDAYS[lo : hi + 1])
        elif part in WEEKDAYS:
            picked.append(part)
        else:
            raise ScheduleError(f"bad weekday {part!r} (use mon,tue,... or mon-fri)")
    return tuple(d for d in WEEKDAYS if d in picked)


def parse_hm(text: str, what: str) -> dtime:
    m = re.fullmatch(r"(\d{1,2}):(\d{2})", text.strip())
    if not m:
        raise ScheduleError(f"{what} must be HH:MM, got {text!r}")
    hour, minute = int(m[1]), int(m[2])
    if hour > 24 or minute > 59 or (hour == 24 and minute):
        raise ScheduleError(f"{what} is not a valid time of day: {text!r}")
    return dtime(hour % 24, minute)


def split_block(text: str) -> tuple[str, str]:
    """'21:00-00:00' -> ('21:00', '00:00')."""
    start, sep, stop = text.strip().partition("-")
    if not sep or not stop:
        raise ScheduleError(f"--block must be HH:MM-HH:MM, got {text!r}")
    return start, stop


def parse_offset(text: str) -> timedelta:
    """'+0000', '+0100', '-0530' (a colon is allowed) -> timedelta."""
    m = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", text.strip())
    if not m:
        raise ScheduleError(f"bad clock offset {text!r} (expected +HHMM)")
    sign = -1 if m[1] == "-" else 1
    return sign * timedelta(hours=int(m[2]), minutes=int(m[3]))


def parse_instant(text: str, what: str) -> datetime:
    """An ISO instant that says which offset it is in ('2026-12-07T20:15:00+00:00')."""
    try:
        instant = datetime.fromisoformat(text)
    except (TypeError, ValueError) as exc:
        raise ScheduleError(f"{what} is not an ISO instant: {text!r}") from exc
    if instant.utcoffset() is None:
        raise ScheduleError(f"{what} does not say its offset: {text!r}")
    return instant


def bonus_until(block: Block, now: datetime) -> datetime | None:
    """The instant a still-running bonus ends, or None."""
    if not block.allow_until:
        return None
    until = parse_instant(block.allow_until, f"{block.name}: allow_until")
    return until if until > now else None


def expire_bonuses(blocks: list[Block], now: datetime) -> list[Block]:
    """The same devices with bonuses that have run out taken out of the spec."""
    return [replace(b, allow_until=None) if b.allow_until and not bonus_until(b, now) else b for b in blocks]


def now_line(block: Block, tz_name: str, now: datetime) -> str:
    """What the clock means for this device right now."""
    if block.paused:
        return "PAUSED: no internet until `resume`"
    bonus = bonus_until(block, now)
    zone = load_zone(tz_name)
    bonus_text = f" (bonus until {bonus.astimezone(zone).strftime('%H:%M')})" if bonus else ""
    hold = blocked_until(block, tz_name, now)
    if not hold:
        return "allowed now" + bonus_text
    window, end = hold
    if bonus:  # the bonus's accept sits ahead of the drops, so for as long as it runs the device IS allowed
        return f"allowed now{bonus_text}, inside its window {window.start}-{window.stop}"
    return f"BLOCKED NOW by its window {window.start}-{window.stop} until {end.astimezone(zone).strftime('%H:%M')} {tz_name}"


def load_zone(name: str) -> ZoneInfo:
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, KeyError) as exc:
        raise ScheduleError(f"unknown timezone {name!r}") from exc


def local_zone_name() -> str:
    """This host's IANA zone (what `set` assumes when --tz is not given)."""
    try:
        name = Path("/etc/timezone").read_text().strip()
    except OSError:
        found = re.search(r"zoneinfo/(.+)$", os.path.realpath("/etc/localtime"))
        name = found[1] if found else ""
    try:
        ZoneInfo(name)
    except Exception:
        return "UTC"
    return name


def local_macs() -> set[str]:
    macs: set[str] = set()
    for path in Path("/sys/class/net").glob("*/address"):
        try:
            mac = normalize_mac(path.read_text())
        except OSError:
            continue
        if mac:
            macs.add(mac)
    return macs


def local_internet() -> bool:
    """Can THIS host open a TCP connection to the internet (through the router)?"""
    try:
        with socket.create_connection(("1.1.1.1", 443), timeout=5):
            return True
    except OSError:
        return False


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def next_offset_change(tz_name: str, now: datetime) -> datetime | None:
    """The first instant within a year at which the zone's UTC offset differs from now's."""
    zone = load_zone(tz_name)
    current = now.astimezone(zone).utcoffset()
    lo = now
    for _ in range(370):  # day by day: a year can hold two switches, and +365d is the "same" season
        hi = lo + timedelta(days=1)
        if hi.astimezone(zone).utcoffset() != current:
            while hi - lo > timedelta(minutes=1):  # then to the minute
                mid = lo + (hi - lo) / 2
                if mid.astimezone(zone).utcoffset() == current:
                    lo = mid
                else:
                    hi = mid
            return hi
        lo = hi
    return None


# --------------------------------------------------------------------------- model + render


@dataclass(frozen=True)
class Window:
    """No internet from `start` until `stop` on the given weekdays.

    `stop` is exclusive. A stop that is not later than the start (00:00 is the
    usual case) ends the window on the following day.
    """

    start: str
    stop: str
    days: tuple[str, ...] = ()  # () = every day

    @property
    def start_min(self) -> int:
        hour, _, minute = self.start.partition(":")
        return int(hour) * 60 + int(minute)

    @property
    def stop_min(self) -> int:
        hour, _, minute = self.stop.partition(":")
        return int(hour) * 60 + int(minute)

    def to_dict(self) -> dict:
        return {"start": self.start, "stop": self.stop, "days": list(self.days)}

    def text(self) -> str:
        return f"{self.start}-{self.stop} {','.join(self.days) if self.days else 'every day'}"


@dataclass(frozen=True)
class Block:
    """One device and its windows. The first is `start`/`stop`/`days` (so an entry
    with one window reads exactly as it always did); any others are in `more`.

    A device paused by hand before it ever had hours has no window at all: `start`
    and `stop` are None and `paused` is set (`make_block` enforces both). `resume`
    then takes the entry out of the schedule instead of putting the device on hours
    nobody asked for.
    """

    name: str
    mac: str
    start: str | None = None
    stop: str | None = None
    days: tuple[str, ...] = ()  # () = every day
    paused: bool = False  # no internet now, whatever the clock says, until `resume`
    allow_until: str | None = None  # ISO instant (UTC) a bonus runs until: internet allowed even inside a window
    more: tuple[Window, ...] = ()  # further windows, e.g. later nights at the weekend

    @property
    def windows(self) -> tuple[Window, ...]:
        if self.start is None or self.stop is None:
            return ()
        return (Window(self.start, self.stop, self.days), *self.more)

    def to_dict(self) -> dict:
        d: dict = {"name": self.name, "mac": self.mac}
        if self.windows:  # a pause-only entry carries no start/stop/days at all
            first = self.windows[0]
            d.update(start=first.start, stop=first.stop, days=list(first.days))
        if self.paused:
            d["paused"] = True  # only when set: an ordinary entry reads exactly as it did before pauses existed
        if self.allow_until:
            d["allow_until"] = self.allow_until
        if self.more:
            d["more"] = [w.to_dict() for w in self.more]
        return d

    def describe(self, tz_name: str, what: str = "no internet") -> str:
        if not self.windows:
            return f"{self.name} ({self.mac}): paused by hand — {what} until `resume`; no schedule, so `resume` removes the entry"
        days = ",".join(self.days) if self.days else "every day"
        if self.more:
            return f"{self.name} ({self.mac}): {1 + len(self.more)} windows ({tz_name})"
        return f"{self.name} ({self.mac}): {what} {self.start}-{self.stop} {tz_name}, {days}"


def make_block(
    name: str,
    mac: str | None,
    start: str | None,
    stop: str | None,
    days: str | tuple[str, ...],
    *,
    paused: bool = False,
    allow_until: str | None = None,
    more: tuple[tuple[str, str, str | tuple[str, ...]], ...] = (),
) -> Block:
    if not re.fullmatch(NAME_RE, name):
        raise ScheduleError(f"bad device name {name!r} (letters, digits, _ . - only)")
    normalized = normalize_mac(mac or "")
    if not normalized:
        raise ScheduleError(f"bad MAC {mac!r} for {name}")
    if allow_until:
        parse_instant(allow_until, f"{name}: allow_until")
    extra = tuple(make_window(start_, stop_, days_, f"{name}: window {i + 2}") for i, (start_, stop_, days_) in enumerate(more))
    if start is None and stop is None:
        # A pause with no hours behind it. Nothing to put the device back on, so `resume` removes the entry —
        # and every copy of this tool older than pause-only entries refuses the entry for lacking a start,
        # which changes nothing, rather than re-rendering the schedule its own way.
        if not paused:
            raise ScheduleError(f"{name}: an entry with no window is a pause, and must be paused")
        if days:
            raise ScheduleError(f"{name}: a pause-only entry has no window, so no days either")
        if extra:
            raise ScheduleError(f"{name}: further windows need a first one")
        if allow_until:
            raise ScheduleError(f"{name}: a bonus lifts a window, and a pause-only entry has none")
        return Block(name=name, mac=normalized, start=None, stop=None, paused=True)
    if start is None or stop is None:
        raise ScheduleError(f"{name}: a window needs both a start and a stop")
    return Block(
        name=name,
        mac=normalized,
        start=parse_hm(start, "start").strftime("%H:%M"),
        stop=parse_hm(stop, "stop").strftime("%H:%M"),
        days=parse_days(days) if isinstance(days, str) else tuple(d for d in WEEKDAYS if d in days),
        paused=bool(paused),
        allow_until=allow_until,
        more=extra,
    )


def make_window(start: str, stop: str, days: str | tuple[str, ...], what: str = "window") -> Window:
    return Window(
        start=parse_hm(start, f"{what} start").strftime("%H:%M"),
        stop=parse_hm(stop, f"{what} stop").strftime("%H:%M"),
        days=parse_days(days) if isinstance(days, str) else tuple(d for d in WEEKDAYS if d in days),
    )


def _hm(dt: datetime) -> str:
    return dt.strftime("%H:%M:%S")


def _window(window: Window, day0: date, zone: ZoneInfo) -> tuple[datetime, datetime]:
    """Absolute [start, end) of the window that BEGINS on the zone-local date day0."""
    end_day = day0 + timedelta(days=1 if window.stop_min <= window.start_min else 0)
    start = datetime.combine(day0, parse_hm(window.start, "start"), tzinfo=zone)
    end = datetime.combine(end_day, parse_hm(window.stop, "stop"), tzinfo=zone)
    return start, end


def ranges(window: Window, *, tz_name: str, router_offset: str, now: datetime, name: str = "device") -> dict[tuple[str, str], set[int]]:
    """Map (first second, last second) strings in ROUTER-clock time -> weekdays (0 = Monday).

    Each weekday's window is resolved to its next real occurrence in the schedule
    zone, then expressed in the router's current offset. A window that crosses
    router-clock midnight is split; each half carries its own weekday set.
    """
    zone = load_zone(tz_name)
    router_tz = timezone(parse_offset(router_offset))
    today = now.astimezone(zone).date()
    groups: dict[tuple[str, str], set[int]] = {}
    for weekday in window.days or WEEKDAYS:
        day0 = today + timedelta(days=(WEEKDAYS.index(weekday) - today.weekday()) % 7)
        start, end = _window(window, day0, zone)
        if end <= start:  # a window swallowed whole by a spring-forward gap: skip that day
            continue
        cur = start.astimezone(router_tz)
        end = end.astimezone(router_tz)
        while cur < end:
            midnight = datetime.combine(cur.date(), dtime(0), tzinfo=router_tz) + timedelta(days=1)
            seg_end = min(end, midnight)
            groups.setdefault((_hm(cur), _hm(seg_end - timedelta(seconds=1))), set()).add(cur.weekday())
            cur = seg_end
    if not groups:
        raise ScheduleError(f"{name}: the window {window.start}-{window.stop} is empty")
    return groups


def describe_ranges(groups: dict[tuple[str, str], set[int]]) -> str:
    return "; ".join(
        f"{first}-{last} on " + ("every day" if len(days) == 7 else ",".join(NFT_DAYS[i][:3] for i in sorted(days)))
        for (first, last), days in sorted(groups.items())
    )


def blocked_until(block: Block, tz_name: str, instant: datetime) -> tuple[Window, datetime] | None:
    """The window that holds `instant` and when it ends, or None when no window does.

    Like `is_blocked`, it looks at today's and yesterday's start of each window. A pause
    is not a window: it has no end of its own, and `now_line` speaks for it.
    """
    zone = load_zone(tz_name)
    today = instant.astimezone(zone).date()
    holding: list[tuple[datetime, Window]] = []
    for window in block.windows:
        for day0 in (today, today - timedelta(days=1)):
            if window.days and WEEKDAYS[day0.weekday()] not in window.days:
                continue
            start, end = _window(window, day0, zone)
            if start <= instant < end:
                holding.append((end, window))
    if not holding:
        return None
    end, window = min(holding, key=lambda pair: pair[0])
    return window, end


def is_blocked(block: Block, tz_name: str, instant: datetime) -> bool:
    """Is `instant` inside one of the block's windows (today's or yesterday's start), or under a pause?"""
    if block.paused:
        return True
    return blocked_until(block, tz_name, instant) is not None


def render(
    blocks: list[Block],
    *,
    tz_name: str,
    router_offset: str,
    wan: str,
    now: datetime,
    rendered_at: datetime | None = None,
    mode: str = "router",
) -> str | None:
    """The schedule for `blocks` — an fw4 include in router mode, a whole ruleset in bridge mode —
    or None when nothing is scheduled."""
    load_zone(tz_name)
    parse_offset(router_offset)
    if mode not in MODES:
        raise ScheduleError(f"unknown mode {mode!r}: one of {', '.join(MODES)}")
    if mode == "router" and not (wan and re.fullmatch(WAN_RE, wan)):
        raise ScheduleError(f"bad WAN interface name {wan!r}")
    blocks = sorted(blocks, key=lambda b: b.name.lower())
    if not blocks:
        return None
    if mode == "bridge":
        # Everything the device bridges for this device, both ways. `drop`, not `reject`: the bridge
        # family's reject is not in every kernel, while `nft -c` accepts it all the same.
        tab, to, back, cut, going, coming = "\t\t", "ether saddr", "ether daddr", "drop", "to-any", "from-any"
    else:
        tab, to, back, cut, going, coming = (
            "\t", f'oifname "{wan}" ether saddr', f'iifname "{wan}" ether daddr', "reject", "to-wan", "from-wan",
        )
    rules: list[str] = []
    for block in blocks:
        if block.paused:  # first in the chain: a pause wins over any bonus time and over the clock
            rules.append(f'{tab}{to} {block.mac} counter {cut} comment "{MARK} {block.name} paused {going}"')
            rules.append(f'{tab}{back} {block.mac} counter drop comment "{MARK} {block.name} paused {coming}"')
        bonus = bonus_until(block, now)
        if bonus:  # then the bonus: an accept here ends the chain, so the window drops below never run
            router_tz = timezone(parse_offset(router_offset))
            span = f'meta time "{BONUS_START}"-"{bonus.astimezone(router_tz).strftime("%Y-%m-%d %H:%M:%S")}"'
            rules.append(f'{tab}{to} {block.mac} {span} counter accept comment "{MARK} {block.name} bonus {going}"')
            rules.append(f'{tab}{back} {block.mac} {span} counter accept comment "{MARK} {block.name} bonus {coming}"')
        for window in block.windows:
            found = ranges(window, tz_name=tz_name, router_offset=router_offset, now=now, name=block.name)
            for (first, last), weekdays in sorted(found.items()):
                day = ""
                if len(weekdays) < 7:
                    day = " meta day { " + ", ".join(NFT_DAYS[i] for i in sorted(weekdays)) + " }"
                hour = f' meta hour "{first}"-"{last}"'
                rules.append(f'{tab}{to} {block.mac}{day}{hour} counter {cut} comment "{MARK} {block.name} {going}"')
                rules.append(f'{tab}{back} {block.mac}{day}{hour} counter drop comment "{MARK} {block.name} {coming}"')
    spec = {"tz": tz_name, "devices": [b.to_dict() for b in blocks]}
    if mode == "bridge":
        spec["mode"] = mode
    else:
        spec["wan"] = wan
    head = [
        "# device-schedule: managed by conwrt scripts/erx_device_schedule.py - DO NOT EDIT BY HAND.",
        SPEC_PREFIX + json.dumps(spec, separators=(",", ":")),
        f"{RENDERED_FOR}{router_offset}  (the clock nftables parses `meta hour` in)",
        f"# rendered-at: {(rendered_at or now).isoformat(timespec='seconds')}",
        "#",
        *(f"# {b.describe(tz_name, WHAT_CUTS.get(mode, 'no internet'))}" for b in blocks),
        "#",
    ]
    tail = ["# The hours are router-clock time; re-render after a DST change with", "# `erx_device_schedule.py sync`.", ""]
    if mode == "bridge":
        head += [
            "# A table of its own in the bridge family, for a device that only bridges (a dumb AP, a",
            "# mesh node): the frames it passes between ports never reach the inet forward hook, and",
            "# its own traffic never crosses this one. It is loaded by /etc/init.d/device-schedule at",
            "# boot and by `erx_device_schedule.py sync`; firewall4 flushes only `table inet fw4`, so",
            "# a firewall reload leaves it in place. A drop cuts an already-open flow on its next frame.",
            "# In a window every frame the box bridges for a device is dropped, whatever its destination:",
            "# the internet and the LAN alike — a bridge has no WAN interface to tell them apart.",
            *tail,
        ]
        body = (
            f"destroy table bridge {BRIDGE_TABLE}\n"
            f"table bridge {BRIDGE_TABLE} {{\n"
            f"\tchain {BRIDGE_CHAIN} {{\n\t\ttype filter hook forward priority -1; policy accept;\n\n"
            + "".join(line + "\n" for line in rules)
            + "\t}\n}\n"
        )
    else:
        head += [
            "# A raw include, not a LuCI traffic rule: this chain runs BEFORE fw4's",
            "# `ct state established -> accept` shortcut, so an already-open flow is cut too.",
            *tail,
        ]
        body = f"chain {CHAIN} {{\n\ttype filter hook forward priority -1; policy accept;\n\n" + "\n".join(rules) + "\n}\n"
    return "\n".join(head) + body


def rule_lines(text: str | None) -> list[str]:
    """The schedule rules in an include, stripped: what `sync` and `status` compare."""
    if text is None:
        return []
    return [line.strip() for line in text.splitlines() if MARK in line and not line.lstrip().startswith("#")]


def rule_count(text: str | None) -> int:
    return len(rule_lines(text))


def parse_spec(text: str) -> dict:
    for line in text.splitlines():
        if line.startswith(SPEC_PREFIX):
            try:
                spec = json.loads(line[len(SPEC_PREFIX) :])
            except ValueError as exc:
                raise ScheduleError(f"{FILE}: unreadable spec line ({exc})") from exc
            if not isinstance(spec, dict) or not isinstance(spec.get("devices"), list) or not spec.get("tz"):
                raise ScheduleError(f"{FILE}: spec line lacks tz/devices")
            return spec
    raise ScheduleError(f"{FILE} exists but carries no '{SPEC_PREFIX}' header — not managed by this tool; refusing")


def blocks_from_file(text: str) -> list[Block]:
    spec = parse_spec(text)
    blocks = []
    for dev in spec["devices"]:
        try:
            blocks.append(
                make_block(
                    dev["name"],
                    dev.get("mac"),
                    dev.get("start"),
                    dev.get("stop"),
                    tuple(dev.get("days") or ()),
                    paused=dev.get("paused"),
                    allow_until=dev.get("allow_until"),
                    more=tuple((m["start"], m["stop"], tuple(m.get("days") or ())) for m in dev.get("more") or ()),
                )
            )
        except KeyError as exc:
            raise ScheduleError(f"{FILE}: device entry lacks {exc}") from exc
    return blocks


def rendered_for(text: str) -> str:
    for line in text.splitlines():
        if line.startswith(RENDERED_FOR):
            return line[len(RENDERED_FOR) :].split()[0]
    return "n/a (hand-applied layout)"


# --------------------------------------------------------------------------- router surface


def deadman_command(restore: str) -> str:
    """The one remote command that starts the countdown.

    The loop exits the moment its flag disappears; after DEADMAN_SECS it runs
    `restore`, reloads (rebooting only if the reload fails) and cleans up after itself.
    It is single-quoted on the router, so `restore` must not contain a quote.
    Whether it is running is read from its command line (DEADMAN_MARK), not from a
    pidfile: writing a pidfile is one more thing a full /tmp refuses to do.
    """
    loop = (
        f"{DEADMAN_MARK}; i=0; while [ $i -lt {DEADMAN_SECS} ]; do [ -e {DEADMAN_FLAG} ] || exit 0; "
        f"sleep 1; i=$((i+1)); done; {restore}; logger -t device-schedule deadman-fired-restoring-previous-include; "
        f"fw4 reload || reboot; rm -f {DEADMAN_FLAG} {DEADMAN_PREV}"
    )
    return f"if touch {DEADMAN_FLAG}; then setsid sh -c '{loop}' >/dev/null 2>&1 & fi"


class Router:
    """The remote command surface, one method per command, so tests can stand in
    for the router without any network (`run` is injectable: run(cmd, stdin) -> (rc, out))."""

    def __init__(self, addr: str = "", run=None, sleep=time.sleep, wan: str | None = None) -> None:
        self.addr = addr  # "" for the stand-ins in tests
        self.run = run or self._ssh
        self.sleep = sleep
        self.wan = wan  # --wan: the interface internet leaves by, when network.wan.device is not it

    def clock(self) -> int:
        """The router's idea of now, in seconds since the epoch (for absolute-time rules)."""
        rc, out = self.sh("date +%s")
        if rc or not re.fullmatch(r"\d+", out.strip()):
            raise ScheduleError(f"cannot read the router clock: {out.strip()!r}")
        return int(out.strip())

    def _ssh(self, cmd: str, stdin: str | None) -> tuple[int, str]:
        try:
            r = subprocess.run(
                ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", self.addr, cmd],
                input="" if stdin is None else stdin,
                capture_output=True,
                text=True,
                timeout=60,
            )
        except subprocess.TimeoutExpired as exc:
            raise RouterUnreachable(f"ssh {self.addr} timed out: {cmd[:60]}") from exc
        if r.returncode == 255:  # OpenSSH's own failure code: no route, auth, DNS
            detail = (r.stderr or r.stdout).strip().splitlines()
            raise RouterUnreachable(f"ssh {self.addr} failed: {detail[0][:160] if detail else 'no output'}")
        return r.returncode, r.stdout + r.stderr

    def sh(self, cmd: str, stdin: str | None = None) -> tuple[int, str]:
        return self.run(cmd, stdin)

    # ---- reads
    def offset(self) -> str:
        rc, out = self.sh("date +%z")
        if rc or not re.fullmatch(r"[+-]\d{4}", out.strip()):
            raise ScheduleError(f"cannot read the router clock offset: {out.strip()!r}")
        return out.strip()

    def wan_device(self) -> str:
        if self.wan:
            return self.wan
        rc, out = self.sh("uci -q get network.wan.device")
        if rc or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", out.strip()):
            raise ScheduleError(
                "cannot resolve network.wan.device on the router"
                f" ({out.strip() or 'not set'!r}): an AP or mesh node has no WAN interface, and on a router with a"
                " differently named uplink the rules would never match — give --wan IFNAME"
            )
        return out.strip()

    def mac_for(self, name: str) -> str | None:
        """MAC of a device by DHCP hostname: the static lease, else an active lease."""
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", name):
            raise ScheduleError(f"bad device name {name!r}")
        rc, out = self.sh(f"uci -q get dhcp.{name}.mac")
        mac = normalize_mac(out) if rc == 0 else None
        if not mac:
            rc, out = self.sh(f"grep -i -m1 ' {name} ' /tmp/dhcp.leases | awk '{{print $2}}'")
            mac = normalize_mac(out) if rc == 0 else None
        return mac

    def read_file(self, path: str = FILE) -> str | None:
        rc, out = self.sh(f"test -e {path} && cat {path} || echo {ABSENT}")
        if rc or not out.strip():
            raise ScheduleError(f"cannot read {path} on the router (rc={rc})")
        return None if out.strip() == ABSENT else out

    def chain(self, name: str) -> str:
        rc, out = self.sh(f"nft list chain inet fw4 {name}")
        return out if rc == 0 else ""

    def schedule_chain(self, mode: str) -> str:
        """The listing of the chain the schedule lives in, empty when there is none."""
        return self.chain(CHAIN) if mode == "router" else self.bridge_chain()

    def deadman_armed(self) -> bool:
        rc, _ = self.sh(f"test -e {DEADMAN_FLAG} || {DEADMAN_ALIVE}")
        return rc == 0

    def tmp_free_kb(self) -> int:
        """Free kilobytes on the router's /tmp (a tmpfs that every long-running service writes to)."""
        rc, out = self.sh("df -k /tmp | tail -1 | awk '{print $4}'")
        if rc or not out.strip().isdigit():
            raise ScheduleError(f"cannot read the free space on the router's /tmp: {out.strip()!r}")
        return int(out)

    # ---- writes
    def check_standalone(self, text: str) -> None:
        """`nft -c` the include inside a throwaway table: syntax and semantics, applied nowhere."""
        rc, out = self.sh("nft -c -f -", stdin=f"table inet device_schedule_check {{\n{text}\n}}\n")
        if rc:
            raise ScheduleError(f"nftables rejects the rendered include: {out.strip()[:300]}")

    def write_file(self, text: str, path: str = FILE) -> None:
        # ".new" never matches fw4's *.nft glob, so the include appears in one piece
        rc, out = self.sh(f"cat > {path}.new && mv {path}.new {path}", stdin=text)
        if rc:
            raise ScheduleError(f"cannot write {path}: {out.strip()[:200]}")

    def remove_file(self, path: str = FILE) -> None:
        rc, out = self.sh(f"rm -f {path}")
        if rc:
            raise ScheduleError(f"cannot remove {path}: {out.strip()[:200]}")

    def backup(self, exists: bool) -> None:
        self.sh(f"test -e {FILE} && cp {FILE} {DEADMAN_PREV} || rm -f {DEADMAN_PREV}")
        rc, _ = self.sh(f"test -e {DEADMAN_PREV}")
        if exists and rc:
            raise ScheduleError(f"cannot back up {FILE} to {DEADMAN_PREV}")

    def fw4_check(self) -> tuple[bool, str]:
        rc, out = self.sh("fw4 check")
        return rc == 0, out.strip()

    def reload(self) -> tuple[int, str]:
        return self.sh("fw4 reload")

    # ---- bridge mode
    def bridge_chain(self) -> str:
        rc, out = self.sh(f"nft list chain bridge {BRIDGE_TABLE} {BRIDGE_CHAIN}")
        return out if rc == 0 else ""

    def check_bridge(self, text: str) -> None:
        """`nft -c` the whole ruleset file as it will be loaded."""
        rc, out = self.sh("nft -c -f -", stdin=text)
        if rc:
            raise ScheduleError(f"nftables rejects the rendered bridge ruleset: {out.strip()[:300]}")

    def bridge_probe(self) -> None:
        """Prove that the KERNEL loads bridge-family rules: a throwaway table, then gone again.

        `nft -c` only checks syntax. A kernel without bridge-family nftables passes the check and
        refuses the load ("Operation not supported"), so that is what has to be tried.
        """
        text = f"table bridge {BRIDGE_PROBE_TABLE} {{\n\tchain probe {{\n\t\ttype filter hook forward priority -1; policy accept;\n\t}}\n}}\n"
        rc, out = self.sh("nft -f -", stdin=text)
        if rc:
            raise ScheduleError(
                "this device's kernel does not load nftables bridge-family rules "
                f"({out.strip()[:160] or 'no output'}): is kmod-nft-bridge installed? — nothing was changed"
            )
        self.sh(f"nft delete table bridge {BRIDGE_PROBE_TABLE}")

    def bridge_load(self) -> tuple[int, str]:
        """All or nothing: on failure the running ruleset is exactly what it was."""
        return self.sh(f"nft -f {BRIDGE_FILE}")

    def bridge_unload(self) -> None:
        self.sh(f"nft delete table bridge {BRIDGE_TABLE}")

    def init_present(self) -> bool:
        rc, _ = self.sh(f"test -e {INIT_SCRIPT}")
        return rc == 0

    def install_init(self) -> None:
        """The boot-time loader, written and enabled: without it the schedule ends at the next reboot."""
        rc, out = self.sh(f"cat > {INIT_SCRIPT} && chmod +x {INIT_SCRIPT}", stdin=INIT_TEXT)
        if rc:
            raise ScheduleError(f"cannot write {INIT_SCRIPT}: {out.strip()[:200]}")
        rc, out = self.sh(f"{INIT_SCRIPT} enable")
        if rc:
            raise ScheduleError(f"cannot enable {INIT_SCRIPT}: {out.strip()[:200]}")

    def remove_init(self) -> None:
        self.sh(f"{INIT_SCRIPT} disable; rm -f {INIT_SCRIPT}")

    # ---- deadman
    def arm_deadman(self, restore: str) -> None:
        """Start the 300 s countdown. `restore` is the shell that puts the previous include back."""
        rc, out = self.sh(deadman_command(restore))
        # In a separate session: this one's own command line carries the plain marker
        rc_alive, _ = self.sh(f"sleep 1; {DEADMAN_ALIVE}")
        if rc or rc_alive:
            self.sh(f"rm -f {DEADMAN_FLAG}")
            reason = f" ({out.strip()[:160]})" if out.strip() else ""
            raise ScheduleError(f"deadman did not arm{reason} — nothing was reloaded")  # apply() puts the disk back

    def disarm_deadman(self) -> None:
        self.sh(f"rm -f {DEADMAN_FLAG}")
        for _ in range(8):  # the loop looks at its flag once a second
            rc, _ = self.sh(DEADMAN_ALIVE)
            if rc:
                return
            self.sleep(1)
        raise ScheduleError(f"deadman still running — it restores the previous include within {DEADMAN_SECS}s")


# --------------------------------------------------------------------------- health + apply


@dataclass(frozen=True)
class Health:
    rules: int  # schedule rules live in the chain
    dns: bool  # the router resolves through its own dnsmasq
    forward: int | None  # other devices' new-flow packets to the WAN over the sample window
    local: bool  # THIS host can reach the internet


def _accept_packets(rt: Router) -> int | None:
    for line in rt.chain(ACCEPT_CHAIN).splitlines():
        if ACCEPT_RULE in line:
            m = re.search(r"counter packets (\d+)", line)
            return int(m[1]) if m else None
    return None


def health(rt: Router, sample: float = 2.0, mode: str = "router") -> Health:
    """Router + this-host health. `forward` is the growth of fw4's accept-wan counter over `sample` seconds.

    A bridge-mode device only switches frames: its own DNS and other devices' WAN flows are not
    its to answer for, so only the rules and this host's internet are judged there.
    """
    rules = sum(1 for line in rt.schedule_chain(mode).splitlines() if f'"{MARK}' in line)
    if mode == "bridge":
        return Health(rules=rules, dns=True, forward=None, local=local_internet())
    rc, _ = rt.sh("nslookup openwrt.org 127.0.0.1 >/dev/null 2>&1")
    before = _accept_packets(rt)
    rt.sleep(sample)
    after = _accept_packets(rt)
    return Health(
        rules=rules,
        dns=rc == 0,
        forward=None if before is None or after is None else after - before,
        local=local_internet(),
    )


def regressions(before: Health, after: Health, want_rules: int, mode: str = "router") -> list[str]:
    """What got worse. A service already down BEFORE the change is not blamed on it."""
    bad = []
    if after.rules != want_rules:
        bad.append(f"chain {CHAIN if mode == 'router' else BRIDGE_CHAIN} holds {after.rules} schedule rules, expected {want_rules}")
    if before.dns and not after.dns:
        bad.append("router DNS stopped answering after the reload")
    if before.local and not after.local:
        bad.append("this host lost its internet after the reload")
    if before.forward and after.forward == 0:
        bad.append("no new WAN flows from other devices got through in the sample window")
    return bad


def _notes(h: Health, mode: str = "router") -> list[str]:
    notes = []
    if not h.dns:
        notes.append("router DNS is already failing — not judged")
    if not h.local:
        notes.append("this host has no internet via the router — not judged")
    if mode == "router" and not h.forward:
        notes.append("no WAN traffic from other devices sampled — not judged")
    return notes


def _restore_disk(rt: Router, prev: str | None) -> None:
    if prev is None:
        rt.remove_file()
    else:
        rt.write_file(prev)


def apply(rt: Router, new: str | None, log=print) -> None:
    """Install the include `new` on the router, or remove it (None).

    On any failure the router is left on its previous include and ruleset — either
    reverted here, or by the deadman when the router can no longer be reached —
    and the message says which.
    """
    if rt.deadman_armed():
        raise ScheduleError(
            f"a deadman is armed on the router ({DEADMAN_FLAG} exists; it clears within {DEADMAN_SECS}s) — retry shortly"
        )
    prev = rt.read_file()
    if prev == new:
        log("no change: the router already carries exactly this include")
        return
    free = rt.tmp_free_kb()
    if free < MIN_TMP_KB:
        raise ScheduleError(
            f"the router's /tmp has {free} KB free; {MIN_TMP_KB} KB are needed for the deadman flag and "
            "firewall4's own lock and state files — nothing was changed. Free space on the router and retry."
        )
    before = health(rt)
    if new is not None:
        rt.check_standalone(new)
    rt.backup(prev is not None)
    if new is None:
        rt.remove_file()
    else:
        rt.write_file(new)
    ok, out = rt.fw4_check()
    if not ok:
        _restore_disk(rt, prev)  # the running ruleset was never touched: nothing to reload
        raise ScheduleError(
            f"fw4 check rejected the new ruleset — previous include restored on disk, running ruleset untouched: {out[:300]}"
        )

    restore_cmd = f"cp {DEADMAN_PREV} {FILE}" if prev is not None else f"rm -f {FILE}"
    try:
        rt.arm_deadman(restore_cmd)
    except ScheduleError as exc:
        # Without a deadman the new include must not sit on disk waiting for
        # somebody else's reload to pick it up unprotected.
        try:
            _restore_disk(rt, prev)
        except ScheduleError as restore_exc:
            raise ScheduleError(f"{exc} — RESTORE FAILED ({restore_exc}): the NEW include is on disk, unapplied") from exc
        raise ScheduleError(f"{exc}; previous include restored on disk") from exc

    reloaded = False
    try:
        rc, out = rt.reload()
        if rc:
            raise ScheduleError(f"fw4 reload failed, the old ruleset stays: {out.strip()[:300]}")
        reloaded = True
        after = health(rt)
        bad = regressions(before, after, rule_count(new))
        if bad:
            raise ScheduleError("post-reload verification failed: " + "; ".join(bad))
    except Exception as exc:
        try:
            _restore_disk(rt, prev)
            if reloaded:
                rc, out = rt.reload()
                if rc:
                    raise ScheduleError(f"revert reload failed: {out.strip()[:200]}")
            rt.disarm_deadman()
        except Exception as revert_exc:
            raise ScheduleError(
                f"{exc} — REVERT FAILED ({revert_exc}): the deadman restores the previous include within {DEADMAN_SECS}s"
            ) from exc
        raise ScheduleError(f"{exc} — previous include restored") from exc

    rt.disarm_deadman()
    rt.sh(f"rm -f {DEADMAN_PREV}")  # only a fired deadman needs the backup
    for note in _notes(after):
        log(f"note: {note}")
    what = "include removed" if new is None else f"{rule_count(new)} schedule rule(s) live in {CHAIN}"
    log(f"applied: {what}; verified against the pre-change baseline")


DROP_NOW = f"nft delete table bridge {BRIDGE_TABLE}"  # drops every bridge-mode rule at once, whatever is on disk


def apply_bridge(rt: Router, new: str | None, log=print) -> None:
    """Install the bridge ruleset `new` on the device, or remove it (None).

    No deadman on this path. Nothing here can take the device's management away — the bridge
    forward hook never sees the device's own traffic — and `nft -f` is all or nothing, so a load
    that fails leaves the running ruleset as it was. The one thing `nft -c` cannot tell — whether
    the KERNEL takes bridge-family rules at all — is proven with a throwaway table first.
    """
    prev = rt.read_file(BRIDGE_FILE)
    if prev == new:
        log("no change: the device already carries exactly this ruleset")
        return
    had_init = rt.init_present()
    before = health(rt, mode="bridge")
    if new is not None:
        rt.check_bridge(new)
        rt.bridge_probe()

    def put_back() -> None:
        if prev is None:
            rt.remove_file(BRIDGE_FILE)
            rt.bridge_unload()
        else:
            rt.write_file(prev, BRIDGE_FILE)
            rc, out = rt.bridge_load()
            if rc:
                raise ScheduleError(f"revert load failed: {out.strip()[:200]}")

    try:
        if new is None:
            rt.remove_file(BRIDGE_FILE)
            rt.bridge_unload()
        else:
            rt.write_file(new, BRIDGE_FILE)
            rt.install_init()  # before the load: a schedule that would not survive a reboot is not installed
            rc, out = rt.bridge_load()
            if rc:
                raise ScheduleError(f"the bridge ruleset did not load: {out.strip()[:300]}")
        after = health(rt, mode="bridge")
        bad = regressions(before, after, rule_count(new), "bridge")
        if bad:
            raise ScheduleError("post-load verification failed: " + "; ".join(bad))
    except Exception as exc:
        try:
            put_back()
            if prev is None and not had_init:
                rt.remove_init()
        except Exception as revert_exc:
            raise ScheduleError(
                f"{exc} — REVERT FAILED ({revert_exc}): to drop the new rules now run `{DROP_NOW}` on the device"
            ) from exc
        raise ScheduleError(f"{exc} — previous ruleset restored") from exc
    if new is None:
        if had_init:
            rt.remove_init()
        log(f"applied: bridge ruleset removed (table {BRIDGE_TABLE} gone); verified against the pre-change baseline")
        return
    for note in _notes(after, "bridge"):
        log(f"note: {note}")
    log(f"applied: {rule_count(new)} schedule rule(s) live in {BRIDGE_CHAIN}; verified against the pre-change baseline")


def _apply(rt: Router, new: str | None, log=print, mode: str = "router") -> None:
    if mode == "bridge":
        apply_bridge(rt, new, log)
    else:
        apply(rt, new, log)


# --------------------------------------------------------------------------- commands


def _chosen(mode: str | None) -> str | None:
    """--mode as given: None for auto (the default)."""
    return None if mode in (None, "auto") else mode


def _other(mode: str) -> str:
    return "bridge" if mode == "router" else "router"


def _fresh(rt: Router, blocks: list[Block], tz_name: str, mode: str = "router") -> str | None:
    """Re-render for the router's offset as it is right now, without bonuses that have run out."""
    now = utcnow()
    wan = rt.wan_device() if mode == "router" else None
    return render(expire_bonuses(blocks, now), tz_name=tz_name, router_offset=rt.offset(), wan=wan, now=now, rendered_at=now, mode=mode)


def _context(rt: Router, text: str | None, tz_arg: str | None, mode: str = "router") -> tuple[str, str | None]:
    """(zone, WAN device): --tz, else the spec's zone, else this host's; the WAN device, router mode only."""
    tz_name = tz_arg or (str(parse_spec(text)["tz"]) if text is not None else local_zone_name())
    load_zone(tz_name)
    return tz_name, rt.wan_device() if mode == "router" else None


def _schedule(rt: Router, given: str | None) -> tuple[str, str | None, str | None]:
    """(mode, that mode's file on the device, the other mode's file).

    Without --mode the schedule is wherever one file exists. A device that carries both is
    refused: the two never see each other's devices.
    """
    texts = {"router": rt.read_file(FILE), "bridge": rt.read_file(BRIDGE_FILE)}
    if given:
        return given, texts[given], texts[_other(given)]
    if texts["router"] is not None and texts["bridge"] is not None:
        raise ScheduleError(
            f"this device carries two schedules, {FILE} (router mode) and {BRIDGE_FILE} (bridge mode): "
            "keep it to one — `clear --all --mode router` or `clear --all --mode bridge` removes one"
        )
    mode = "bridge" if texts["bridge"] is not None else "router"
    return mode, texts[mode], None


def _fresh_mode(rt: Router, given: str | None) -> str:
    """The mode for a device that has no schedule yet: --mode, else — a device with a WAN
    interface routes, and one without only bridges."""
    if given:
        return given
    try:
        rt.wan_device()
    except ScheduleError:
        return "bridge"
    return "router"


def _windows_from_args(args, old: Block | None) -> tuple[Window, ...]:
    """The device's windows after this `set`: what the command line says, in full.

    No window options at all keeps the entry's windows as they are. Anything else
    replaces them: each `--block` is one window, and the Nth `--days` belongs to
    the Nth `--block`. `--days` on its own re-dates the first window and drops the rest.
    """
    specs: list[str] = list(getattr(args, "block", None) or [])
    days: list[str] = list(getattr(args, "days", None) or [])
    if not specs:
        first_days = days[0] if days else None
        if old is None or not old.windows:  # not scheduled yet, or paused by hand with no hours: the default window
            start, stop = split_block(DEFAULT_BLOCK)
            return (make_window(start, stop, first_days or "all", "window 1"),)
        first = old.windows[0]
        if first_days is None:
            return old.windows
        return (Window(first.start, first.stop, parse_days(first_days)),)
    out = []
    for i, spec in enumerate(specs):
        start, stop = split_block(spec)
        out.append(make_window(start, stop, days[i] if i < len(days) else "all", f"window {i + 1}"))
    return tuple(out)


def _device_mac(rt: Router, name: str, mac: str | None) -> str:
    """The device's MAC: --mac, else its lease (the static dhcp.<name>, else an active one). Never this host's own."""
    if mac is None:
        mac = rt.mac_for(name)
    if mac is None:
        raise ScheduleError(f"no MAC for {name!r}: no static lease dhcp.{name} and no active lease — use --mac")
    if mac in local_macs():
        raise ScheduleError(f"{mac} belongs to the machine this tool runs on — refusing to cut its own uplink")
    return mac


def cmd_set(args, rt: Router, log=print) -> int:
    now = utcnow()
    mode, text, other = _schedule(rt, _chosen(args.mode))
    if other is not None:
        that = _other(mode)
        raise ScheduleError(
            f"a {that}-mode schedule already exists on this device, and one device keeps one mode: "
            f"`clear --all --mode {that}` first, or drop --mode"
        )
    if text is None:
        mode = _fresh_mode(rt, _chosen(args.mode))
    tz_name, wan = _context(rt, text, args.tz, mode)
    existing = blocks_from_file(text) if text is not None else []
    mac = normalize_mac(args.mac) if args.mac else None
    name = args.device or (f"device-{mac.replace(':', '')[-4:]}" if mac else "")
    if not name:
        raise ScheduleError("give --device NAME (a DHCP hostname) or --mac")
    mac = _device_mac(rt, name, mac)
    old = next((b for b in existing if b.name == name or b.mac == mac), None)
    windows = _windows_from_args(args, old)
    # the pause and the bonus belong to the device, not to its hours: a new window does not lift them
    block = make_block(
        name,
        mac,
        windows[0].start,
        windows[0].stop,
        windows[0].days,
        paused=old.paused if old else False,
        allow_until=old.allow_until if old else None,
        more=tuple((w.start, w.stop, w.days) for w in windows[1:]),
    )
    others = [b for b in existing if b is not old and b.name != name and b.mac != mac]
    offset = rt.offset()
    new = render(others + [block], tz_name=tz_name, router_offset=offset, wan=wan, now=now, mode=mode)
    log(block.describe(tz_name, WHAT_CUTS.get(mode, "no internet")))
    for window in block.windows:
        found = ranges(window, tz_name=tz_name, router_offset=offset, now=now, name=block.name)
        label = "router clock" if len(block.windows) == 1 else f"{window.text()}, router clock"
        log(f"  {label} {offset}: {describe_ranges(found)}")
    log(f"  {now_line(block, tz_name, now)}")
    log(f"  mode {mode}: {_path(mode)}" + ("" if mode == "bridge" else f", WAN interface {wan}"))
    if mode == "bridge":
        log("  note: bridge mode cuts the device off from the LAN too, not only from the internet")
    if old and old.name != name:
        log(f"  replaces the entry formerly listed as {old.name}")
    if args.dry_run:
        log("--- file that would be written ---")
        log(new or "(none)")
        log("--- end (dry run: nothing written, nothing reloaded) ---")
        return 0
    _apply(rt, new, log, mode)
    return 0


def _path(mode: str) -> str:
    return BRIDGE_FILE if mode == "bridge" else FILE


def cmd_clear(args, rt: Router, log=print) -> int:
    mode, text, other = _schedule(rt, _chosen(args.mode))
    if text is None:
        log("nothing is scheduled")
        return 0
    blocks = blocks_from_file(text)
    if args.all:
        remaining: list[Block] = []
    elif args.device:
        remaining = [b for b in blocks if b.name != args.device]
        if len(remaining) == len(blocks):
            names = ", ".join(b.name for b in blocks) or "none"
            raise ScheduleError(f"no device {args.device!r} in the schedule (have: {names})")
    else:
        raise ScheduleError("clear needs --device NAME or --all")
    new = _fresh(rt, remaining, _context(rt, text, None, mode)[0], mode)
    log(f"removing {args.device or 'every device'}; {len(remaining)} remain")
    if other is not None:
        log(f"note: a {_other(mode)}-mode schedule also exists on this device; it is left alone")
    if args.dry_run:
        log("--- file that would be written ---")
        log(new or "(file would be removed)")
        return 0
    _apply(rt, new, log, mode)
    return 0


def _entry(blocks: list[Block], name: str | None, mac: str | None) -> Block | None:
    """The entry a command means: the one listed under `name`, or the one that owns `mac`.

    Both given and they are two different devices: refused, since either could be meant.
    """
    by_mac = next((b for b in blocks if mac and b.mac == mac), None)
    by_name = next((b for b in blocks if name and b.name == name), None)
    if by_mac is not None and by_name is not None and by_mac is not by_name:
        raise ScheduleError(f"{mac} is scheduled as {by_mac.name!r}, not as {name!r} — name one device")
    return by_name or by_mac


def _new_pause(rt: Router, name: str | None, mac: str | None) -> Block:
    """A device that has no entry, paused: its MAC from --mac, else from its lease."""
    if not name and not mac:
        raise ScheduleError("name the device: --device NAME or --mac AA:BB:CC:DD:EE:FF")
    if name and not re.fullmatch(NAME_RE, name):
        raise ScheduleError(f"{name!r} cannot go in the schedule as it is (letters, digits, _ . -, at most 32): pause it under a shorter --device NAME, with --mac")
    mac = _device_mac(rt, name or "", mac)
    return make_block(name or f"device-{mac.replace(':', '')[-4:]}", mac, None, None, (), paused=True)


def _set_paused(args, rt: Router, log, *, paused: bool, unit_dir: str = UNIT_DIR) -> int:
    mode, text, other = _schedule(rt, _chosen(args.mode))
    if other is not None:
        that = _other(mode)
        raise ScheduleError(
            f"a {that}-mode schedule already exists on this device, and one device keeps one mode: "
            f"`clear --all --mode {that}` first, or drop --mode"
        )
    if text is None:
        mode = _fresh_mode(rt, _chosen(args.mode))
    tz_name, wan = _context(rt, text, None, mode)
    blocks = blocks_from_file(text) if text is not None else []
    mac = normalize_mac(args.mac) if args.mac else None
    if args.mac and not mac:
        raise ScheduleError(f"bad MAC {args.mac!r}")
    hit = _entry(blocks, args.device, mac)
    fresh = False
    if hit is None:
        if not paused:
            names = ", ".join(b.name for b in blocks) or "none"
            raise ScheduleError(f"no device {args.device or mac!r} in the schedule (have: {names})")
        hit, fresh = _new_pause(rt, args.device, mac), True
        blocks = [*blocks, hit]
    if hit.mac in local_macs():
        raise ScheduleError(f"{hit.mac} belongs to the machine this tool runs on — refusing to cut its own uplink")
    if not fresh and hit.paused == paused:
        log(f"{hit.name} is already {'paused' if paused else 'on its schedule'}: nothing to do")
        return 0
    now = utcnow()
    if paused:
        after = replace(hit, paused=True)
        changed = [replace(b, paused=True) if b is hit else b for b in blocks]
        log(f"{hit.name}: PAUSED — no internet until `resume`" + (" (no schedule: `resume` removes the entry)" if not hit.windows else ""))
    elif hit.windows:
        after = replace(hit, paused=False)
        changed = [replace(b, paused=False) if b is hit else b for b in blocks]
        log(f"{hit.name}: back on its schedule")
        log(f"  {now_line(after, tz_name, now)}")
        if bonus_until(after, now) is None and blocked_until(after, tz_name, now):
            # resumed into a window with no bonus running: the hours say no internet now, and a bonus is the way out
            log(f"  to allow it until a time of day: `extend --device {after.name} --until HH:MM`")
    else:
        changed = [b for b in blocks if b is not hit]  # a pause with no hours behind it: lifted means gone
        log(f"{hit.name}: pause lifted — it has no schedule, so its entry is removed")
    if mode == "bridge":
        log("  note: bridge mode cuts the device off from the LAN too, not only from the internet")
    if fresh:
        drift = timer_drift(unit_dir)
        if drift:
            log(f"  note: {drift}")
    new = render(changed, tz_name=tz_name, router_offset=rt.offset(), wan=wan, now=now, rendered_at=now, mode=mode)
    if args.dry_run:
        log("--- file that would be written ---")
        log(new or "(none)")
        log("--- end (dry run: nothing written, nothing reloaded) ---")
        return 0
    _apply(rt, new, log=log, mode=mode)
    return 0


def cmd_pause(args, rt: Router, log=print, unit_dir: str = UNIT_DIR) -> int:
    return _set_paused(args, rt, log, paused=True, unit_dir=unit_dir)


def cmd_resume(args, rt: Router, log=print, unit_dir: str = UNIT_DIR) -> int:
    return _set_paused(args, rt, log, paused=False, unit_dir=unit_dir)


def cmd_extend(args, rt: Router, log=print) -> int:
    """Bonus time: internet allowed until an absolute instant, even inside a window."""
    mode, text, _ = _schedule(rt, _chosen(args.mode))
    if text is None:
        raise ScheduleError("nothing is scheduled — `set --device NAME` first")
    tz_name, wan = _context(rt, text, args.tz, mode)
    blocks = blocks_from_file(text)
    hit = next((b for b in blocks if b.name == args.device), None)
    if hit is None:
        names = ", ".join(b.name for b in blocks) or "none"
        raise ScheduleError(f"no device {args.device!r} in the schedule (have: {names})")
    if hit.mac in local_macs():
        raise ScheduleError(f"{hit.mac} belongs to the machine this tool runs on — refusing to cut its own uplink")
    if hit.paused:
        raise ScheduleError(f"{hit.name} is paused, so a bonus would do nothing — `resume` it first")
    now = utcnow()
    # The rule is absolute time on the router; it is only right if the router agrees on what time it is.
    skew = rt.clock() - int(now.timestamp())
    if abs(skew) > MAX_CLOCK_SKEW:
        raise ScheduleError(
            f"the router's clock is {skew:+d} s from this host's: a bonus would start or end at the wrong moment. "
            "Fix the router's clock and retry — nothing was changed."
        )
    zone = load_zone(tz_name)
    if args.until:
        until = datetime.combine(now.astimezone(zone).date(), parse_hm(args.until, "--until"), tzinfo=zone)
        if until <= now:
            raise ScheduleError(f"--until {args.until} is already past (it is {now.astimezone(zone).strftime('%H:%M')} {tz_name})")
    else:
        if not 1 <= args.minutes <= MAX_BONUS_MINUTES:
            raise ScheduleError(f"--minutes must be 1..{MAX_BONUS_MINUTES}, got {args.minutes}")
        until = now + timedelta(minutes=args.minutes)
    changed = [replace(hit, allow_until=until.isoformat(timespec="seconds")) if b is hit else b for b in blocks]
    new = render(changed, tz_name=tz_name, router_offset=rt.offset(), wan=wan, now=now, rendered_at=now, mode=mode)
    shown = until.astimezone(zone).strftime("%H:%M")
    log(f"{hit.name}: bonus until {shown} {tz_name}")
    log(f"  {now_line(changed[blocks.index(hit)], tz_name, now)}")
    if args.dry_run:
        log("--- file that would be written ---")
        log(new or "(none)")
        log("--- end (dry run: nothing written, nothing reloaded) ---")
        return 0
    _apply(rt, new, log=log, mode=mode)
    return 0


def cmd_sync(args, rt: Router, log=print) -> int:
    """Re-render when the router's offset against the schedule zone has moved (DST)."""
    mode, text, _ = _schedule(rt, _chosen(args.mode))
    if text is None:
        log("device-schedule: no schedule on the router — nothing to sync")
        return 0
    tz_name = str(parse_spec(text)["tz"])
    fresh = _fresh(rt, blocks_from_file(text), tz_name, mode)
    if fresh is not None and rule_lines(fresh) == rule_lines(text):
        offset = rt.offset()
        zone_now = utcnow().astimezone(load_zone(tz_name)).strftime("%z")
        log(f"device-schedule: in sync (router clock {offset}, {tz_name} {zone_now})")
        return 0
    log("device-schedule: render is stale (clock offset moved, or a bonus ran out) — re-rendering")
    if args.dry_run:
        log(fresh or "(file would be removed)")
        return 0
    _apply(rt, fresh, log=log, mode=mode)
    return 0


def cmd_status(args, rt: Router, log=print, unit_dir: str = UNIT_DIR) -> int:
    now = utcnow()
    offset = rt.offset()
    log(f"router {rt.addr}: clock offset {offset} (nftables parses `meta hour` in this clock)")
    mode, text, other = _schedule(rt, _chosen(args.mode))
    if text is None:
        log(f"no schedule installed ({FILE} for router mode, {BRIDGE_FILE} for bridge mode: both absent)")
        return 0
    tz_name = str(parse_spec(text)["tz"])
    blocks = blocks_from_file(text)
    wan = rt.wan_device() if mode == "router" else None
    fresh = render(expire_bonuses(blocks, now), tz_name=tz_name, router_offset=offset, wan=wan, now=now, rendered_at=now, mode=mode)
    stale = fresh is None or rule_lines(fresh) != rule_lines(text)
    spent = [b for b in blocks if b.allow_until and not bonus_until(b, now)]
    chain = rt.schedule_chain(mode)
    live = [(int(m[1]), m[3]) for m in LIVE_RULE.finditer(chain)]
    log(f"mode {mode}: {_path(mode)}; {len(blocks)} device(s); rendered for router offset {rendered_for(text)}")
    zone_now = now.astimezone(load_zone(tz_name)).strftime("%z")
    change = next_offset_change(tz_name, now)
    change_text = change.isoformat(timespec="minutes") if change else "not within a year"
    log(f"zone {tz_name}: {zone_now} now; next offset change {change_text}")
    log("state: " + ("STALE — the clock offset moved, run `sync`" if stale else "IN SYNC"))
    for block in spent:
        log(f"  {block.name}: its bonus ran out — the rule is inert; `sync` tidies the file")
    for block in blocks:
        log(f"  {block.describe(tz_name, WHAT_CUTS.get(mode, 'no internet'))}")
        for window in block.windows[1:]:
            log(f"     also {window.text()}")
        log(f"     {now_line(block, tz_name, now)}")
        for packets, label in live:
            if label.startswith(block.name + " "):
                log(f"     {label:10s} {packets} packet(s) hit since the last reload")
    if Path(unit_dir, f"{TIMER}.timer").exists():
        log(f"DST re-render timer ({TIMER}.timer): installed")
        drift = timer_drift(unit_dir)
        if drift:
            log(f"  note: {drift}")
    elif change is None:
        log(f"DST re-render timer ({TIMER}.timer): NOT installed, and not needed yet: {tz_name} keeps this offset for a year")
    else:
        log(f"DST re-render timer ({TIMER}.timer): NOT installed — the hours go stale after {change_text} (`install-timer`)")
    return 1 if stale else 0


def cmd_render(args, log=print) -> int:
    """Offline: print the schedule for one device, no router contact."""
    at = datetime.fromisoformat(args.at) if args.at else utcnow()
    start, stop = split_block(args.block)
    mac = normalize_mac(args.mac)
    name = args.device or f"device-{mac.replace(':', '')[-4:] if mac else 'xxxx'}"
    block = make_block(name, args.mac, start, stop, args.days)
    wan = args.wan if args.mode == "router" else None
    log(render([block], tz_name=args.tz, router_offset=args.router_offset, wan=wan, now=at, rendered_at=at, mode=args.mode) or "(nothing)")
    return 0


def timer_units(script: str, python: str, router: str) -> tuple[str, str]:
    """(service, timer) unit texts for the daily `sync`."""
    if not re.fullmatch(r"[A-Za-z0-9_.@/-]+", router):
        raise ScheduleError(f"bad router address {router!r}")
    service = textwrap.dedent(
        f"""\
        [Unit]
        Description=Re-render the ERX device-schedule include after a DST change
        Wants=network-online.target
        After=network-online.target

        [Service]
        Type=oneshot
        ExecStart="{python}" "{script}" sync --router {router}
        """
    )
    timer = textwrap.dedent(
        f"""\
        [Unit]
        Description=Daily check that the ERX device-schedule hours still match the clock

        [Timer]
        OnCalendar=*-*-* 04:17:00
        RandomizedDelaySec=15m
        Persistent=true

        [Install]
        WantedBy=timers.target
        """
    )
    return service, timer


def install_timer(
    run=subprocess.run, unit_dir: str = UNIT_DIR, *, script: str | None = None, router: str | None = None, euid: int | None = None
) -> None:
    if (os.geteuid() if euid is None else euid) != 0:
        raise ScheduleError("install-timer needs root (writes to /etc/systemd/system)")
    if not router:
        raise ScheduleError("install-timer bakes the router's address into the unit: give --router")
    script = script or str(Path(__file__).resolve())
    service, timer = timer_units(script, sys.executable, router)
    Path(unit_dir).mkdir(parents=True, exist_ok=True)
    (Path(unit_dir) / f"{TIMER}.service").write_text(service)
    (Path(unit_dir) / f"{TIMER}.timer").write_text(timer)
    for cmd in (["systemctl", "daemon-reload"], ["systemctl", "enable", "--now", f"{TIMER}.timer"]):
        r = run(cmd, capture_output=True, text=True)
        if r.returncode:
            raise ScheduleError(f"{' '.join(cmd)} failed: {(r.stderr or '').strip()[:200]}")


def uninstall_timer(run=subprocess.run, unit_dir: str = UNIT_DIR, *, euid: int | None = None) -> None:
    if (os.geteuid() if euid is None else euid) != 0:
        raise ScheduleError("uninstall-timer needs root")
    run(["systemctl", "disable", "--now", f"{TIMER}.timer"], capture_output=True, text=True)
    for ext in ("timer", "service"):
        Path(unit_dir, f"{TIMER}.{ext}").unlink(missing_ok=True)
    run(["systemctl", "daemon-reload"], capture_output=True, text=True)


EXEC_START = re.compile(r'^ExecStart=(?:"([^"]+)"|(\S+))\s+(?:"([^"]+)"|(\S+))', re.M)


def _timer_unit(unit_dir: str) -> str | None:
    try:
        return Path(unit_dir, f"{TIMER}.service").read_text()
    except OSError:
        return None


def timer_script(unit_dir: str = UNIT_DIR) -> str | None:
    """The script path the daily timer's ExecStart names: None when there is no unit, or none in it."""
    unit = _timer_unit(unit_dir)
    m = EXEC_START.search(unit) if unit else None
    return (m[3] or m[4]) if m else None


def timer_router(unit_dir: str = UNIT_DIR) -> str | None:
    """The router address the daily timer's unit bakes in (`install-timer` puts it there)."""
    unit = _timer_unit(unit_dir)
    m = re.search(r"--router[= ](\S+)", unit) if unit else None
    return m[1] if m else None


def timer_drift(unit_dir: str = UNIT_DIR, me: str | None = None) -> str | None:
    """What to say when the daily timer does not run THIS copy of the tool; None when it does, or there is no timer.

    Two copies that differ render differently, and the one behind the timer re-renders the schedule every
    night: an older one there refuses, or undoes, what a newer one wrote.
    """
    script = timer_script(unit_dir)
    if script is None:
        return None
    here = Path(me or __file__).resolve()
    there = Path(script).resolve()
    try:
        if there == here or there.read_bytes() == here.read_bytes():
            return None
    except OSError:
        pass
    return f"the daily timer runs {script}, not this copy of the tool — every night its `sync` renders the schedule its own way; if this copy is the newer one, `install` (as root) puts it there"


def launcher_text(script: str, config: str = CONFIG) -> str:
    return (
        "#!/bin/sh\n"
        f"# erx-device-schedule: the device-schedule tool from anywhere. Written by `{INSTALL_NAME} install` - DO NOT EDIT BY HAND.\n"
        f"# The router's address is the operator's, not the repository's: it comes from {config}.\n"
        f"if [ -r {config} ]; then\n"
        "\tset -a\n"
        f"\t. {config}\n"
        "\tset +a\n"
        "fi\n"
        f'exec python3 {script} "$@"\n'
    )


def config_text(router: str, launcher: str = f"{BIN_DIR}/{LAUNCHER}") -> str:
    return (
        f"# erx-device-schedule: the router this host manages, read by {launcher}.\n"
        f"# Written by `{INSTALL_NAME} install`; --router on a command line overrides it for that command.\n"
        f"ERX_SSH={router}\n"
    )


CONFIG_LINE = re.compile(r"^\s*(?:export\s+)?ERX_SSH=(.*)$", re.M)


def config_router(config: str = CONFIG) -> tuple[bool, str | None]:
    """(the config file exists, the router address it names)."""
    try:
        text = Path(config).read_text()
    except OSError:
        return False, None
    m = CONFIG_LINE.search(text)
    return True, (m[1].strip().strip("'\"") or None) if m else None


def _install_file(path: Path, data: bytes, mode: int) -> str:
    """Write `data` to `path` in one piece (a reader never sees half of it): 'unchanged', 'written' or 'replaced'."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.read_bytes() == data:
            path.chmod(mode)
            return "unchanged"
        what = "replaced"
    else:
        what = "written"
    staged = path.with_name(path.name + ".new")
    staged.write_bytes(data)
    staged.chmod(mode)
    staged.replace(path)
    return what


def install_tool(
    *,
    router: str | None = None,
    environ: Mapping[str, str] | None = None,
    source: str | None = None,
    lib_dir: str = INSTALL_DIR,
    bin_dir: str = BIN_DIR,
    config: str = CONFIG,
    unit_dir: str = UNIT_DIR,
    euid: int | None = None,
) -> list[str]:
    """Put this tool where the daily timer and a short command can rely on it. Returns what was done.

    - a copy of this file at `lib_dir/erx_device_schedule.py`, the path the timer's unit names, replaced in one piece;
    - `bin_dir/erx-device-schedule`, a launcher that reads the config before it runs the copy;
    - `config` (ERX_SSH=<router>): written when the file does not exist yet, from --router / $ERX_SSH, else from
      the address the timer's unit already bakes in. An existing config is never rewritten: to change the router,
      edit the file.
    """
    if (os.geteuid() if euid is None else euid) != 0:
        raise ScheduleError(f"install needs root (writes under {lib_dir}, {bin_dir} and {config})")
    env = os.environ if environ is None else environ
    baked = timer_router(unit_dir)
    given, origin = (
        (router, "--router") if router else (env.get(ROUTER_ENV), f"${ROUTER_ENV}") if env.get(ROUTER_ENV) else (baked, "the daily timer")
    )
    if given:
        resolve_router(given)  # checked the way every command checks it
    exists, stored = config_router(config)
    notes = []
    if stored is not None:
        if given and given != stored:
            notes.append(f"config {config} keeps {stored}; this run named {given} — edit the file to change it")
    else:
        if exists:
            raise ScheduleError(f"{config} exists but sets no ERX_SSH — add the line `ERX_SSH=root@<address>`")
        if not given:
            raise ScheduleError(f"no router address for {config}: give --router root@<address>")
        what = _install_file(Path(config), config_text(given).encode(), 0o644)
        notes.append(f"{what} {config} (ERX_SSH={given}, from {origin})")
    me = Path(source or __file__).resolve()
    target = Path(lib_dir) / INSTALL_NAME
    notes.append(f"{_install_file(target, me.read_bytes(), 0o755)} {target}")
    notes.append(f"{_install_file(Path(bin_dir) / LAUNCHER, launcher_text(target, config).encode(), 0o755)} {bin_dir}/{LAUNCHER}")
    script = timer_script(unit_dir)
    if script and Path(script).resolve() != target.resolve():
        notes.append(
            f"the daily timer runs {script}, not the installed copy — `{LAUNCHER} install-timer` points it at {target}"
        )
    return notes


# --------------------------------------------------------------------------- CLI


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--router", default=argparse.SUPPRESS, help="ssh target of the router (default: $ERX_SSH)")
    common.add_argument(
        "--mode",
        default=argparse.SUPPRESS,
        choices=("auto", *MODES),
        help="where the rules hook: router (the inet forward path, default for a device with a WAN interface) or bridge (a dumb AP, a mesh node)",
    )
    p = argparse.ArgumentParser(
        prog="erx_device_schedule", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("--router", default=os.environ.get(ROUTER_ENV), help="ssh target of the router (default: $ERX_SSH)")
    p.add_argument(
        "--wan",
        default=os.environ.get("ERX_WAN"),
        help="the WAN interface the rules match on in router mode (default: the router's network.wan.device)",
    )
    p.add_argument(
        "--mode",
        default="auto",
        choices=("auto", *MODES),
        help="where the rules hook: router (inet forward, for a device with a WAN interface) or bridge (a dumb AP, a mesh node); "
        "auto = where a schedule already exists, else router when the device has a WAN interface and bridge when it has none",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name: str, help_: str, *parents: argparse.ArgumentParser) -> argparse.ArgumentParser:
        return sub.add_parser(name, help=help_, parents=list(parents))

    one = argparse.ArgumentParser(add_help=False)
    one.add_argument("--dry-run", action="store_true", help="print the include; write nothing, reload nothing")

    s = add("set", "block a device's internet on a schedule", common, one)
    s.add_argument("--device", help="DHCP hostname (static lease dhcp.<name>, else an active lease)")
    s.add_argument("--mac", help="explicit MAC, for a device with no lease")
    s.add_argument(
        "--block",
        action="append",
        help=f"HH:MM-HH:MM wall clock, stop exclusive; 00:00 = end of day (default {DEFAULT_BLOCK}); repeat for more windows",
    )
    s.add_argument("--days", action="append", help="all (default) | mon-fri | mon,tue,... ; the Nth --days belongs to the Nth --block")
    s.add_argument("--tz", help="IANA zone the hours are given in (default: the spec's, else this host's)")

    c = add("clear", "remove a device (or all) from the schedule", common, one)
    c.add_argument("--device")
    c.add_argument("--all", action="store_true")

    y = add("sync", "re-render if the router's clock offset moved (DST); run daily", common, one)

    x = add("extend", "bonus time: internet allowed until an instant, even inside a window", common, one)
    x.add_argument("--device", required=True, help="the name it is scheduled under")
    x.add_argument("--minutes", type=int, help=f"from now (1..{MAX_BONUS_MINUTES})")
    x.add_argument("--until", help="a wall-clock time HH:MM in the schedule zone, today")
    x.add_argument("--tz", help="IANA zone the hours are given in (default: the spec's, else this host's)")

    for name, help_ in (
        ("pause", "no internet for a device right now, whatever the clock says — scheduled or not"),
        ("resume", "lift a pause: the device's schedule applies again (and says whether it blocks it now)"),
    ):
        x = add(name, help_, common, one)
        x.add_argument("--device", help="the name it is scheduled under, or the DHCP hostname of a device with no entry")
        x.add_argument("--mac", help="the device by MAC: the entry that has it, or — for a pause — a device with no lease")

    add("status", "spec, live rules + counters, sync state", common)

    r = add("render", "print the include for one device; no router contact")
    r.add_argument("--mac", required=True)
    r.add_argument("--device")
    r.add_argument("--block", default=DEFAULT_BLOCK)
    r.add_argument("--days", default="all")
    r.add_argument("--tz", default=local_zone_name())
    r.add_argument("--router-offset", default="+0000", help="the router clock's offset (default +0000: the ERX runs UTC)")
    r.add_argument("--wan", default="eth0")
    r.add_argument("--mode", default="router", choices=MODES, help="router: an fw4 include; bridge: a whole bridge-family ruleset")
    r.add_argument("--at", help="ISO instant to render for (DST demos, tests)")

    t = add("install-timer", "systemd timer on THIS host running `sync` daily (needs root)", common)
    add("uninstall-timer", "remove that timer", common)
    add("install", "put this tool where the daily timer and the `erx-device-schedule` command expect it (needs root)", common)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "render":
        return cmd_render(args)  # offline: needs no router
    if args.cmd == "install":
        try:  # on THIS host only: the router's address may come from the config or the timer's unit, so none is required
            for line in install_tool(router=args.router):
                print(line)
        except ScheduleError as exc:
            print(f"\nFAIL: {exc}", file=sys.stderr)
            return 1
        return 0
    try:
        rt = Router(resolve_router(args.router), wan=args.wan or None)
        if args.cmd == "set":
            return cmd_set(args, rt)
        if args.cmd == "clear":
            return cmd_clear(args, rt)
        if args.cmd == "extend":
            return cmd_extend(args, rt)
        if args.cmd == "pause":
            return cmd_pause(args, rt)
        if args.cmd == "resume":
            return cmd_resume(args, rt)
        if args.cmd == "sync":
            return cmd_sync(args, rt)
        if args.cmd == "status":
            return cmd_status(args, rt)
        if args.cmd == "install-timer":
            install_timer(router=args.router)
            print(f"installed {TIMER}.timer (daily sync against {args.router})")
            return 0
        if args.cmd == "uninstall-timer":
            uninstall_timer()
            print(f"removed {TIMER}.timer")
            return 0
    except ScheduleError as exc:
        print(f"\nFAIL: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
