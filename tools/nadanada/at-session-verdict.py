#!/usr/bin/env python3
"""at-session-verdict.py — did this lpac card session lose a reply?

On a unit where another reader holds the same AT port (a wwand daemon, a second
lpac, a probe), the reply to an lpac command can be read by the other reader.
lpac then waits to its deadline and prints `AT command timeout (N ms)`. This
tool reads what the session left behind and says, for every AT+CSIM command
lpac sent, whether an answer came back, and when one did not, what became of it.

Inputs (offline; nothing is sent anywhere):
  --trace FILE       lpac's output for one card session (stdout and stderr
                     merged; the relay's output is that), taken with
                     LPAC_APDU_AT_DEBUG=1 on the unit. `-`, the default, reads
                     stdin. Several sessions in one input are read one by one:
                     a session begins at the relay's `lpac <subcommand>` line
                     or at the AT driver's WARNING banner.
  --daemon-log FILE  a `logread` capture from the unit. A line like
                     `urc[at]: +CSIM: 4,"6121"` is a reply the daemon's reader
                     took from the port: at debug level it logs every +CSIM
                     line it did not ask for.
  --start TIME       when lpac started, wall clock, with a zone (`Z` or
                     `+HH:MM`). lpac's AT_DEBUG stamps count time from its AT
                     driver start, so the two clocks meet only through this.
                     It belongs to the first session in the input.

Exit status:
  0  every command was answered (a modem error is an answer: the report
     names it)
  1  at least one command got no reply
  2  cannot say: the trace has no AT_DEBUG line and shows no timeout (lpac ran
     without LPAC_APDU_AT_DEBUG=1), or it ends inside a command
  3  usage or input error

What it prints is safe to paste into evidence: command headers and status
words, the first eight hex characters of a reply, the lpac subcommand without
its arguments. `--full-hex` prints whole replies. `--json` prints the structure.

How to read it:
  - `no line reached lpac`: neither the echo nor the answer arrived. On this
    modem family they travel together, so a reader that took one took both.
  - `reply taken`: a +CSIM reply is in the daemon's log inside that command's
    wait. That is the answer lpac was waiting for.
  - `no +CSIM line in that second`: the daemon's log covers that second and
    shows nothing. The modem did not answer in time, or a reader without a log
    took it.
  - channel state. `none left open` means each close was answered 9000. After
    a MANAGE CHANNEL open with no reply, lpac never learns the number and
    nothing closes it: compare the next session's channel id (rung 1).
  - `shifted`: a reply that belongs to an earlier command was read while lpac
    waited for this one. lpac takes the first +CSIM line it sees, so its result
    for this command may be the answer to another.
  - `MODEM ERROR +CME ERROR: 13`: the modem's final result for that command,
    an error with a cause where the answer was to be. It is an answer, so it is
    not a lost reply. With `the driver read it and waited N ms to its deadline`
    in brackets, lpac's AT driver took the line for data and waited to its
    deadline before giving up; without it, the driver ended the command there
    (Amperstrand/lpac#24).

The stamp. `AT_DEBUG_TX(30.14810768)` is 30 s and 14810768 ns: 30.015 s. The
part after the dot is nanoseconds printed without its leading zeros
(Amperstrand/lpac#18), so `0.14124524` is 14 ms, not 0.14 s. It counts from the
moment lpac's AT driver started, on the unit's monotonic clock.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from typing import Any

ISD_R_AID = "A0000005591010FFFFFFFF8900000100"
BANNER = "WARNING: AT driver is for demo purposes only."
HEX_SHOWN = 8
SLOP_S = 2.0

RE_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
RE_BODY = re.compile(r"^\s*(?:\[(?:lpac|relay)\]\s?)?(.*)$")
RE_TX = re.compile(r"^AT_DEBUG_TX\((\d+)\.(\d+)\):\s?(.*)$")
RE_RX = re.compile(r"^AT_DEBUG_RX\((\d+)\.(\d+)\):\s?(.*)$")
RE_TIMEOUT = re.compile(r"^AT command timeout \((\d+) ms\)$")
# The modem's final results, where ERROR would be (ETSI TS 127 007). The
# whole word: a line the modem prefixes that way carries data.
RE_MODEM_ERROR = re.compile(r"^\+CM[ES] ERROR(?::|\s|$)")
# What the AT driver prints when it ends a command on one (Amperstrand/lpac#24).
RE_FINAL = re.compile(r"^AT final result: (\+CM[ES] ERROR.*)$")
RE_AT_CSIM = re.compile(r'^AT\+CSIM=(\d+),"([0-9A-Fa-f]*)"\s*$')
RE_CSIM = re.compile(r'^\+CSIM:\s*(\d+),"([0-9A-Fa-f]*)"\s*$', re.I)
RE_LPA_CODE = re.compile(r'"code":(-?\d+),"message":"([^"]*)"')
RE_RELAY_EXIT = re.compile(r"^lpac exited rc=(\d+)$")
RE_TAKEN = re.compile(r"\burc\[at\]:\s*\+CSIM:\s*(\d+),\"([0-9A-Fa-f]*)\"")
RE_SYSLOG_STAMP = re.compile(
    r"^(?:(Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+)?(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(\d{1,2})\s+(\d{1,2}):(\d{2}):(\d{2})(?:\s+(\d{4}))?\b")
RE_ISO_STAMP = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?")
MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
INS_NAMES = {0xC0: "GET RESPONSE", 0xE2: "STORE DATA", 0x82: "EXTERNAL AUTHENTICATE",
             0x84: "GET CHALLENGE", 0x88: "INTERNAL AUTHENTICATE"}

EXIT_CLEAN, EXIT_LOST, EXIT_UNSAYABLE, EXIT_USAGE = 0, 1, 2, 3


# ---------------------------------------------------------------- the trace
class Cmd:
    """One AT command as the trace shows it."""

    def __init__(self, n: int, text: str, at: float | None) -> None:
        self.n = n
        self.text = text
        self.at = at
        self.rx: list[str] = []
        self.outcome = "open"  # open | ok | error | timeout
        self.waited_ms: int | None = None
        self.modem_error: str | None = None  # the final result the modem gave
        self.waited_past_final = False  # ...which the driver read and waited past
        self.notes: list[str] = []


class Session:
    def __init__(self, command: str | None = None) -> None:
        self.command = command
        self.exit_rc: int | None = None
        self.result_code: int | None = None
        self.result_message: str | None = None
        self.cmds: list[Cmd] = []
        self.orphan_timeouts: list[int] = []
        self.orphan_rx = 0
        self.clock_dips: list[int] = []  # commands whose stamps go backwards
        self.split_at_dip = False  # opened where the stamps started over
        self.banner = False  # the AT driver started in this session


def parse_stamp(seconds: str, fraction: str) -> float:
    """`30` `.14810768` is 30 s and 14810768 ns. The fraction is nanoseconds
    with its leading zeros not printed (Amperstrand/lpac#18), so its length
    says nothing."""
    return int(seconds) + int(fraction) / 1e9


def classify(text: str) -> tuple[str, int | None]:
    """(what the command is, the logical channel it speaks on)."""
    m = RE_AT_CSIM.match(text)
    if not m:
        if text == "AT":
            return "AT", None
        if text.startswith("AT+CSIM=?"):
            return "AT+CSIM=?", None
        return "AT command", None
    h = m.group(2).upper()
    if len(h) < 8:
        return "short APDU", None
    cla, ins, p1, p2 = (int(h[i:i + 2], 16) for i in (0, 2, 4, 6))
    if ins == 0x70:
        if p1 == 0x00:
            return "MANAGE CHANNEL open", None
        if p1 == 0x80:
            return "MANAGE CHANNEL close", p2
    # Channels 0..3 sit in the low three bits of CLA 0n, channels 4..19 in CLA 4n.
    channel = cla & 0x0F if cla & 0xF0 in (0x00, 0x40) else None
    if ins == 0xA4 and p1 == 0x04:
        # CLA INS P1 P2 Lc, then the AID.
        return ("SELECT ISD-R" if h[10:].startswith(ISD_R_AID) else "SELECT AID"), channel
    return INS_NAMES.get(ins, f"APDU {h[:8]}"), channel


def _is_reply(line: str) -> bool:
    return bool(RE_CSIM.match(line)) or line in ("OK", "ERROR")


def response(cmd: Cmd) -> tuple[str | None, str | None]:
    """(the first +CSIM payload lpac saw for this command, its status word)."""
    for line in cmd.rx:
        m = RE_CSIM.match(line)
        if m:
            hx = m.group(2).upper()
            return hx, (hx[-4:] if len(hx) >= 4 else None)
    return None, None


def reply_flags(cmd: Cmd, echoes: bool) -> list[str]:
    """What is off about the reply. `echoes` says whether this modem echoes a
    command before answering it (the NR7101's modem does). Where it does, a
    reply-like line ahead of a command's own echo, or a reply with no echo at
    all, is the answer to an earlier command, read while lpac waited for this
    one."""
    if cmd.outcome not in ("ok", "error"):
        return []
    replies = [line for line in cmd.rx if _is_reply(line)]
    if not echoes or not any(RE_CSIM.match(line) for line in replies):
        return []
    echo = cmd.rx.index(cmd.text) if cmd.text in cmd.rx else len(cmd.rx)
    before = [line for line in cmd.rx[:echo] if _is_reply(line)]
    if before or sum(1 for line in replies if RE_CSIM.match(line)) > 1:
        return ["shifted"]
    return []


def parse_trace(text: str) -> list[Session]:
    """Split the input into sessions and read each one's commands."""
    sessions: list[Session] = []
    cur: Session | None = None
    cmd: Cmd | None = None
    fresh = False  # the current session is a bare relay header so far
    last_stamp: float | None = None

    def start(command: str | None) -> Session:
        nonlocal cur, cmd, fresh, last_stamp
        cur = Session(command)
        sessions.append(cur)
        cmd = None
        fresh = False
        last_stamp = None
        return cur

    def session() -> Session:
        return cur if cur is not None else start(None)

    for raw in text.splitlines():
        body_match = RE_BODY.match(RE_ANSI.sub("", raw).rstrip("\r"))
        if not body_match:
            continue
        body = body_match.group(1).strip()
        from_relay = raw.lstrip().startswith("[relay]")
        m = RE_RELAY_EXIT.match(body)
        if from_relay and m:
            session().exit_rc = int(m.group(1))
            continue
        if from_relay and body.startswith("lpac "):
            # The subcommand only: its arguments carry a matching ID, an IMEI.
            words = body.split()
            start(" ".join(words[1:3]))
            fresh = True
            continue
        if body.startswith(BANNER):
            if not fresh:
                start(None)
            fresh = False
            cur.banner = True
            continue
        if not body:
            continue
        m = RE_TX.match(body)
        if m:
            s = session()
            # A command still open here lost the end of its reply in the trace.
            at = parse_stamp(m.group(1), m.group(2))
            if last_stamp is not None and at < last_stamp and s.cmds:
                # lpac's clock only runs forwards: a TX stamped before the line
                # before it is the first command of another lpac run (an input
                # with neither relay header nor driver banner).
                s = start(None)
                s.split_at_dip = True
            cmd = Cmd(n=len(s.cmds) + 1, text=m.group(3), at=at)
            last_stamp = at
            s.cmds.append(cmd)
            continue
        m = RE_RX.match(body)
        if m:
            if cmd is None or cmd.outcome != "open":
                # A line that arrived while lpac waited for nothing.
                session().orphan_rx += 1
                continue
            at = parse_stamp(m.group(1), m.group(2))
            if last_stamp is not None and at < last_stamp:
                session().clock_dips.append(cmd.n)
            last_stamp = at
            line = m.group(3)
            cmd.rx.append(line)
            if line == "OK":
                cmd.outcome = "ok"
            elif line == "ERROR":
                cmd.outcome = "error"
            elif RE_MODEM_ERROR.match(line):
                # An answer. The next lines say what the driver made of it:
                # `AT final result:` ends the command; a timeout means the
                # driver took it for data and waited.
                cmd.modem_error = line
            continue
        m = RE_FINAL.match(body)
        if m:
            if cmd is not None and cmd.outcome == "open":
                cmd.outcome = "error"
                cmd.modem_error = m.group(1)
            else:
                # A line that arrived while lpac waited for nothing.
                session().orphan_rx += 1
            continue
        m = RE_TIMEOUT.match(body)
        if m:
            if cmd is not None and cmd.outcome == "open":
                cmd.waited_ms = int(m.group(1))
                if cmd.modem_error:
                    # The modem had answered. The reply was not lost: the
                    # driver read it as data and waited to its deadline.
                    cmd.outcome = "error"
                    cmd.waited_past_final = True
                else:
                    cmd.outcome = "timeout"
            else:
                session().orphan_timeouts.append(int(m.group(1)))
            continue
        if body.startswith("at_csim "):
            notes = cmd.notes if cmd is not None else (
                session().cmds[-1].notes if session().cmds else [])
            notes.append(body)
            continue
        if '"type":"lpa"' in body:
            m = RE_LPA_CODE.search(body)
            if m:
                s = session()
                s.result_code = int(m.group(1))
                s.result_message = m.group(2)
    return sessions


# ------------------------------------------------------------ the daemon log
class Taken:
    """A +CSIM reply the daemon's reader took, with the log's time."""

    def __init__(self, at: dt.datetime, length: int, hex_: str) -> None:
        self.at = at
        self.length = length
        self.hex_ = hex_


def _stamp(line: str, default_year: int) -> dt.datetime | None:
    m = RE_ISO_STAMP.match(line)
    if m:
        zone = m.group(8) or ""
        if zone in ("", "Z"):
            tzinfo: dt.timezone | None = dt.timezone.utc
        else:
            sign = 1 if zone[0] == "+" else -1
            minutes = int(zone[1:3]) * 60 + int(zone[4:6])
            tzinfo = dt.timezone(sign * dt.timedelta(minutes=minutes))
        micro = int((m.group(7) or "0").ljust(6, "0")[:6])
        return dt.datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)),
                           int(m.group(5)), int(m.group(6)), micro, tzinfo)
    m = RE_SYSLOG_STAMP.match(line)
    if m and m.group(2) in MONTHS:
        year = int(m.group(7)) if m.group(7) else default_year
        try:
            return dt.datetime(year, MONTHS[m.group(2)], int(m.group(3)), int(m.group(4)),
                               int(m.group(5)), int(m.group(6)), tzinfo=dt.timezone.utc)
        except ValueError:
            return None
    return None


def parse_daemon_log(text: str, default_year: int | None = None) -> tuple[list[Taken], int]:
    """(the +CSIM replies the daemon's reader took, in order; how many such
    lines carry no readable stamp). The log is read as UTC: on these units
    logread's stamps equal `date -u` there. A syslog stamp without a year gets
    `default_year`."""
    year = default_year if default_year is not None else dt.datetime.now(dt.timezone.utc).year
    taken: list[Taken] = []
    unstamped = 0
    for line in text.splitlines():
        m = RE_TAKEN.search(line)
        if not m:
            continue
        when = _stamp(line, year)
        if when is None:
            unstamped += 1
            continue
        taken.append(Taken(when.astimezone(dt.timezone.utc), int(m.group(1)), m.group(2).upper()))
    return taken, unstamped


# ---------------------------------------------------------------- the verdict
def short_hex(hx: str, full: bool = False) -> str:
    return hx if (full or len(hx) <= HEX_SHOWN) else hx[:HEX_SHOWN] + "…"


def _shorten(rx: list[str], echo: str, full_hex: bool) -> list[str]:
    """The lines lpac read for one command, its own echo left out, +CSIM
    payloads cut to their head."""
    out: list[str] = []
    for line in rx:
        if line == echo:
            continue
        m = RE_CSIM.match(line)
        out.append(f'+CSIM: {m.group(1)},"{short_hex(m.group(2).upper(), full_hex)}"' if m else line)
    return out


def analyze(sessions: list[Session], taken: list[Taken] = (), start: dt.datetime | None = None,
            full_hex: bool = False, unstamped: int = 0) -> dict[str, Any]:
    out: dict[str, Any] = {"sessions": [], "daemon_log": None}
    used: set[int] = set()
    for index, s in enumerate(sessions, 1):
        rep: dict[str, Any] = {"n": index, "command": s.command, "exit_rc": s.exit_rc,
                               "result_code": s.result_code, "result_message": s.result_message,
                               "commands": [], "orphan_timeouts": list(s.orphan_timeouts),
                               "modem_errors": sum(1 for c in s.cmds if c.modem_error),
                               "unsolicited_lines": s.orphan_rx, "clock_dips": list(s.clock_dips),
                               "split_at_dip": s.split_at_dip, "no_commands": not s.cmds and s.banner}
        opened: list[int] = []
        closed: list[int] = []
        open_unconfirmed = False
        refused_open: str | None = None  # the modem's error on a MANAGE CHANNEL open
        unfinished = 0
        echoes = any(c.text in c.rx for c in s.cmds if c.outcome in ("ok", "error"))
        for c in s.cmds:
            kind, channel = classify(c.text)
            hx, sw = response(c)
            item: dict[str, Any] = {"n": c.n, "at": c.at, "kind": kind, "outcome": c.outcome,
                                    "sw": sw, "flags": reply_flags(c, echoes), "notes": list(c.notes)}
            if channel is not None:
                item["channel"] = channel
            if c.modem_error:
                item["modem_error"] = c.modem_error
            if c.waited_past_final:
                item["waited_ms"] = c.waited_ms
                item["waited_past_final"] = True
            if hx:
                item["reply"] = f'+CSIM: "{short_hex(hx, full_hex)}"'
            saw = _shorten(c.rx, c.text, full_hex)
            if saw and (c.outcome in ("timeout", "open") or item["flags"] or c.modem_error):
                item["saw"] = saw
            if c.waited_past_final:
                # How many lines reached lpac before the modem's answer.
                item["reached_lpac"] = len(c.rx)
            if c.outcome == "timeout":
                item["waited_ms"] = c.waited_ms
                item["reached_lpac"] = len(c.rx)
                # Only the first session is on --start's clock.
                if index == 1 and start is not None and c.at is not None and c.waited_ms is not None:
                    t0 = start + dt.timedelta(seconds=c.at)
                    t1 = t0 + dt.timedelta(milliseconds=c.waited_ms)
                    hits = [i for i, t in enumerate(taken) if i not in used
                            and t.at + dt.timedelta(seconds=1) >= t0 - dt.timedelta(seconds=SLOP_S)
                            and t.at <= t1 + dt.timedelta(seconds=SLOP_S)]
                    used.update(hits)
                    item["taken"] = [{"at": taken[i].at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                      "reply": f'+CSIM: {taken[i].length},"{short_hex(taken[i].hex_, full_hex)}"'}
                                     for i in hits]
            if c.outcome == "open":
                unfinished += 1
            if kind == "MANAGE CHANNEL open":
                if c.outcome == "ok" and hx and len(hx) == 6 and hx.endswith("9000"):
                    opened.append(int(hx[1:2], 16))
                    item["opened"] = opened[-1]
                elif c.outcome in ("timeout", "open") or c.modem_error:
                    # No number came back: the open went unanswered, was cut
                    # off, or the modem refused it with a final result. lpac
                    # never learned whether a channel is open. (A plain ERROR
                    # keeps its reading of 2026-12-05: not marked.)
                    open_unconfirmed = True
                    if c.modem_error:
                        refused_open = c.modem_error
            if kind == "MANAGE CHANNEL close" and c.outcome == "ok" and sw == "9000" and channel:
                closed.append(channel)
            rep["commands"].append(item)
        rep["lost"] = sum(1 for c in s.cmds if c.outcome == "timeout") + len(s.orphan_timeouts)
        rep["unfinished"] = unfinished
        # Without a command there are two readings. The driver's banner in the
        # trace means the debug lines would be there had one gone out: none
        # did. No banner and no command means lpac ran without the debug switch.
        rep["unreadable"] = not s.cmds and not s.banner
        left = [ch for ch in opened if ch not in closed]
        rep["channels"] = {"opened": opened, "closed": closed, "left_open": left,
                           "open_unconfirmed": open_unconfirmed}
        if refused_open:
            rep["channels"]["refused_open"] = refused_open
        if rep["lost"]:
            rep["verdict"] = "lost"
        elif rep["unreadable"] or unfinished:
            rep["verdict"] = "unreadable"
        else:
            rep["verdict"] = "clean"
        out["sessions"].append(rep)
    if taken or unstamped:
        out["daemon_log"] = {
            "taken": len(taken), "unstamped": unstamped,
            "span": [taken[0].at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                     taken[-1].at.strftime("%Y-%m-%dT%H:%M:%SZ")] if taken else None,
            "placed": len(used), "start": start.isoformat() if start else None}
    return out


def exit_code(report: dict[str, Any]) -> int:
    states = [s["verdict"] for s in report["sessions"]]
    if "lost" in states:
        return EXIT_LOST
    if not states or "unreadable" in states:
        return EXIT_UNSAYABLE
    return EXIT_CLEAN


# ---------------------------------------------------------------- the report
def _fmt_at(t: float | None) -> str:
    if t is None:
        return "+?s"
    return f"+{t * 1000:.2f}ms" if t < 1 else f"+{t:.3f}s"


def _plural(n: int, word: str, plural: str | None = None) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {plural or word + 's'}"


def _command_line(item: dict[str, Any]) -> str:
    where = f" (channel {item['channel']})" if item.get("channel") else ""
    head = f"     #{item['n']:<3} {_fmt_at(item.get('at')):>11}  {item['kind']}{where}"
    flags = "".join(f"   [{f}]" for f in item["flags"])
    outcome = item["outcome"]
    if outcome == "timeout":
        seen = "no line reached lpac" if item["reached_lpac"] == 0 else \
            f"{_plural(item['reached_lpac'], 'line')} reached it, none ended the command"
        return f"{head} -> NO REPLY within {item['waited_ms']} ms ({seen})"
    if outcome == "ok" and item.get("sw"):
        tail = f"OK   SW {item['sw']}" + (f"   channel {item['opened']}" if item.get("opened") else "")
    elif outcome == "ok":
        tail = "OK"
    elif item.get("modem_error"):
        tail = f"MODEM ERROR {item['modem_error']}"
        if item.get("waited_past_final"):
            tail += f"   (the driver read it and waited {item['waited_ms']} ms to its deadline)"
    elif outcome == "error":
        tail = "ERROR"
    else:
        tail = "(no end of this command in the trace)"
    return f"{head} -> {tail}{flags}"


def _channel_state(ch: dict[str, Any]) -> str:
    if ch.get("refused_open"):
        return f"unknown: the modem refused an open ({ch['refused_open']}), so lpac never learned its number"
    if ch["open_unconfirmed"]:
        return "unknown: an open got no reply, so lpac never learned its number"
    if ch["left_open"]:
        return f"left open: {ch['left_open']}"
    return "none left open"


def _verdict_text(s: dict[str, Any], report: dict[str, Any]) -> str:
    if s["unreadable"]:
        if s["lost"]:
            return (f"{_plural(s['lost'], 'command')} got no reply, and which is not visible: "
                    "the trace has no AT_DEBUG line")
        return "cannot say"
    if s["no_commands"]:
        return "no AT command was sent: lpac did not reach the card, and nothing could be lost"
    state = _channel_state(s["channels"])
    if s["verdict"] == "clean" and not s["no_commands"]:
        causes = sorted({c["modem_error"] for c in s["commands"] if c.get("modem_error")})
        if causes:
            return (f"clean: every command was answered, {_plural(s['modem_errors'], 'with a modem error')}"
                    f" ({', '.join(causes)}); channel state: {state}")
        return f"clean: every command was answered; channel state: {state}"
    if s["unfinished"] and not s["lost"]:
        return (f"cannot say: {_plural(s['unfinished'], 'command')} with no end in the trace "
                "(the capture lost lines, or lpac was killed)")
    placed = sum(len(c.get("taken", [])) for c in s["commands"])
    d = report["daemon_log"]
    if d and d["start"] and s is report["sessions"][0]:
        how = f"{placed} seen taken by the daemon's reader, {s['lost'] - placed} not in the daemon log"
    elif d:
        how = "the daemon log was read, but it has no clock in common with the trace (no --start for this session)"
    else:
        how = "no daemon log was read"
    return f"lost {_plural(s['lost'], 'reply', 'replies')}: {how}; channel state: {state}"


def render(report: dict[str, Any], source: str | None = None) -> str:
    lines: list[str] = []
    if not report["sessions"]:
        return "no lpac session in the input"
    for s in report["sessions"]:
        name = s["command"] or "lpac (no relay header)"
        if s["split_at_dip"]:
            name += ", split where the stamps start over"
        lines.append(f"== session {s['n']}: {name}" + (f"   ({source})" if source else ""))
        result = "no result line" if s["result_code"] is None else \
            f"code {s['result_code']} ({s['result_message']})"
        lines.append(f"   lpac result: {result}"
                     + (f"; exited rc={s['exit_rc']}" if s["exit_rc"] is not None else ""))
        if s["unreadable"]:
            shown = f" ({', '.join(str(ms) for ms in s['orphan_timeouts'])} ms)" if s["orphan_timeouts"] else ""
            lines.append("   cannot say which command: the trace has no AT_DEBUG line, so lpac ran "
                         f"without LPAC_APDU_AT_DEBUG=1. Timeouts visible: {len(s['orphan_timeouts'])}{shown}.")
        else:
            answered = sum(1 for c in s["commands"] if c["outcome"] in ("ok", "error"))
            lines.append(f"   commands {len(s['commands'])}: answered {answered}, "
                         f"timed out {sum(1 for c in s['commands'] if c['outcome'] == 'timeout')}"
                         + (f", with a modem error {s['modem_errors']}" if s["modem_errors"] else "")
                         + (f", no end in the trace {s['unfinished']}" if s["unfinished"] else ""))
            for c in s["commands"]:
                lines.append(_command_line(c))
                if c.get("saw"):
                    lines.append("          lpac saw: " + " | ".join(c["saw"]))
                for note in c["notes"]:
                    lines.append(f"          lpac said: {note}")
                if c["outcome"] == "timeout" and s is report["sessions"][0]:
                    if c.get("taken"):
                        for t in c["taken"]:
                            lines.append(f"          daemon log: reply taken {t['at']} {t['reply']}"
                                         "   <- the answer lpac was waiting for")
                    elif report["daemon_log"] and report["daemon_log"]["start"]:
                        lines.append("          daemon log: no +CSIM line in that second")
        if s["clock_dips"]:
            lines.append(f"   stamps go backwards at {_plural(len(s['clock_dips']), 'command')}: "
                         "another lpac run inside this session, or a clock that is not sound")
        if s["unreadable"]:
            lines.append("   channels: not visible (no AT_DEBUG line in the trace)")
        else:
            lines.append(f"   channels: opened {s['channels']['opened'] or 'none'}, "
                         f"closed {s['channels']['closed'] or 'none'} -> {_channel_state(s['channels'])}")
        lines.append("   VERDICT " + _verdict_text(s, report))
    d = report["daemon_log"]
    if d:
        span = f" ({d['span'][0]} .. {d['span'][1]})" if d["span"] else ""
        lines.append(f"== daemon log: {_plural(d['taken'], 'taken +CSIM reply', 'taken +CSIM replies')}{span}"
                     + (f", {d['unstamped']} without a readable stamp" if d["unstamped"] else "")
                     + (f"; {d['placed']} placed at a command" if d["start"] else
                        "; no --start, so none is placed at a command"))
    return "\n".join(lines)


def parse_start(text: str) -> dt.datetime:
    """`--start`: ISO 8601 with a zone. A time without one is refused: it is
    read against the unit's log, which is UTC, and a host's local hour is not."""
    t = text.strip()
    if t.endswith(("Z", "z")):
        t = t[:-1] + "+00:00"
    # Python 3.10 reads a fraction of exactly 3 or 6 digits: make it 6 and cut
    # at microseconds, which is what 3.11+ does by itself.
    t = re.sub(r"(?<=:\d\d)\.(\d{1,9})(?=$|[+-]\d\d(?::?\d\d){1,2}$)",
               lambda m: "." + (m.group(1) + "000000")[:6], t)
    try:
        when = dt.datetime.fromisoformat(t)
    except ValueError as e:
        raise ValueError(f"--start is not a time I can read: {text!r} ({e})") from None
    if when.tzinfo is None:
        raise ValueError(f"--start needs a zone, Z or +HH:MM: {text!r}")
    return when.astimezone(dt.timezone.utc)


class _Parser(argparse.ArgumentParser):
    """argparse exits 2 on a usage error. Here 2 means "cannot say"."""

    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        print(f"{self.prog}: {message}", file=sys.stderr)
        sys.exit(EXIT_USAGE)


def main(argv: list[str] | None = None) -> int:
    ap = _Parser(
        prog="at-session-verdict.py",
        description="Did this lpac card session lose a reply? Reads lpac's output for a "
                    "session and, optionally, the unit's logread.")
    ap.add_argument("--trace", default="-", help="lpac's output for a session; - reads stdin")
    ap.add_argument("--daemon-log", default=None, help="a logread capture from the unit")
    ap.add_argument("--start", default=None, help="when lpac started, with a zone: 2026-12-05T11:05:02Z")
    ap.add_argument("--json", action="store_true", help="print the structure")
    ap.add_argument("--full-hex", action="store_true", help="print whole replies")
    args = ap.parse_args(argv)
    try:
        text = sys.stdin.read() if args.trace == "-" else \
            open(args.trace, encoding="utf-8", errors="replace").read()
        log = open(args.daemon_log, encoding="utf-8", errors="replace").read() if args.daemon_log else ""
    except OSError as e:
        print(f"cannot read an input: {e}", file=sys.stderr)
        return EXIT_USAGE
    start = None
    if args.start:
        try:
            start = parse_start(args.start)
        except ValueError as e:
            print(e, file=sys.stderr)
            return EXIT_USAGE
    taken: list[Taken] = []
    unstamped = 0
    if args.daemon_log:
        taken, unstamped = parse_daemon_log(log, default_year=start.year if start else None)
    report = analyze(parse_trace(text), taken, start, args.full_hex, unstamped)
    if args.json:
        print(json.dumps(report, indent=1))
    else:
        print(render(report, None if args.trace == "-" else args.trace))
    return exit_code(report)


if __name__ == "__main__":
    sys.exit(main())
