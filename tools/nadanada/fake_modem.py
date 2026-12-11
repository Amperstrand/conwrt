#!/usr/bin/env python3
"""fake_modem.py — a modem's AT port on the host, for the tests a unit cannot sit still for.

Why. The faults this tooling is written around are faults of an AT port: a
final result that a driver built before Amperstrand/lpac#24 does not treat
as an end (#967), a reply the modem
gives to someone else (#977), a reply that comes late or not at all (#994).
Each was read on a unit, and a unit is a poor harness: it is one specimen,
it is in production, and a fault has to be waited for. This is the port
itself on a pty: lpac opens it as its AT device, and the fault is an option.

What it is. The modem's side of the wire, with a card behind it that knows
the few commands a session starts with. It is not an eUICC: the responses
of a real card to STORE DATA are not modelled, and the tool says so by
answering 6D00 (instruction not supported).

Rules (each has a pin in tests/test_fake_modem.py):

1. THE FRAMING IS THE UNIT'S. A command is echoed, then answered, then
   ended with OK — or answered with `+CME ERROR: <n>` and nothing else.
   The answer shapes were read on the unit (2026-12-05): `+CSIM: <n>,"<hex>"`
   with the data first and the status word last; `+CCHO: <channel>`;
   `+CGLA: <n>,"<hex>"`. The driver sends `AT+CSIM=<n>,"<hex>"` (the fork's
   at_csim driver) or `AT+CCHO=` / `AT+CGLA=` (the stock at driver); both are
   answered, so the harness serves either. `ATE0` turns the echo off,
   as a modem's does; `--no-echo` starts that way.
2. THE CARD IS A TABLE. MANAGE CHANNEL open (0070000001) answers with the
   channel and 9000; MANAGE CHANNEL close (007080NN00, whatever the channel
   number) with 9000; SELECT ISD-R with 9000; anything else with 6D00 — or
   with what --table says. What a real card says to a close of a channel it
   never opened is not modelled: the fake says 9000.
3. A FAULT IS AN OPTION. --no-card: every command that opens a channel or
   talks through one gets `+CME ERROR: 0`, as the bench unit with no SIM
   seated did (#967). --cme-error MATCH[:CODE]: the matching command gets
   the error instead of the card's answer, and wins over --no-card where
   both match. --drop MATCH: no line at all reaches lpac, the echo included;
   it wins over both.
   --delay SEC:MATCH — the echo comes at once, the answer after SEC seconds.
   A MATCH is a substring of the command line, or #N for the Nth command —
   numbered as at-session-verdict.py numbers a session, so a report's #N can
   be given to the fake as it is.
4. ONE LOG, ONE CLOCK. Every line both ways goes to --log, in lpac's terms
   as its driver prints them: AT_DEBUG_TX(stamp) for a command that arrived,
   AT_DEBUG_RX(stamp) for a line the fake sent back (the echo included). The
   stamp is seconds.nanoseconds of one monotonic clock. This is the shape
   at-session-verdict.py reads, so a fake's session gets the same report a
   unit's gets.
5. IT IS A PTY. The slave's path is the first line on stdout (or is written
   to --port). When the peer goes away and nothing returns for --idle
   seconds, the tool exits 0. Keep --idle above the driver's deadline when a
   starved command is under test: the deadline is waited for in silence.

Usage:
  fake_modem.py [--log FILE] [--port FILE] [--idle SEC] [--no-card]
                [--no-echo] [--cme-error MATCH[:CODE]] [--drop MATCH]
                [--delay SEC:MATCH] [--table FILE]
"""

import argparse
import json
import os
import re
import select
import sys
import termios
import time
from pathlib import Path

ISDR_AID = "A0000005591010FFFFFFFF8900000100"
NO_INSTRUCTION = "6D00"  # what a card says to an APDU it does not know
RE_CSIM = re.compile(r'AT\+CSIM=(\d+),"([0-9A-Fa-f]+)"')
RE_CGLA = re.compile(r'AT\+CGLA=(\d+),(\d+),"([0-9A-Fa-f]+)"')
RE_CCHO = re.compile(r'AT\+CCHO="?([0-9A-Fa-f]+)"?')  # the stock driver quotes the AID
RE_CCHC = re.compile(r"AT\+CCHC=\d+")  # the stock driver's channel close
PLAIN = ("AT", "AT+CSIM=?", "AT+CCHO=?", "AT+CCHC=?", "AT+CGLA=?", "ATE0", "ATE1")


def card_answer(apdu: str, state: dict) -> str:
    """The card's answer to an APDU given in upper case: the data, then the status word, as one hex string."""
    a = apdu
    if a.startswith("00700000"):  # MANAGE CHANNEL open
        state["channel"] = state.get("channel", 0) % 3 + 1
        return f"{state['channel']:02X}9000"
    if a.startswith("007080"):  # MANAGE CHANNEL close, whatever the channel number
        return "9000"
    if len(a) >= 8 and a[2:4] == "A4" and ISDR_AID in a:  # SELECT ISD-R
        return "9000"
    return NO_INSTRUCTION


class Command:
    """A line the DTE sent, read as the modem reads it."""

    def __init__(self, text: str) -> None:
        self.text = text
        cmd = text.strip().upper()  # the fold to upper case happens here, once: the pieces come from cmd
        m = RE_CSIM.match(cmd)
        self.csim = m.group(2) if m else None
        m = RE_CGLA.match(cmd)
        self.cgla = m.group(3) if m else None
        m = RE_CCHO.match(cmd)
        self.ccho = m.group(1) if m else None
        self.cchc = bool(RE_CCHC.match(cmd))
        # Opening a channel or talking through one needs a card seated; closing a
        # channel that was never open does not.
        self.opens = self.csim is not None or self.cgla is not None or self.ccho is not None
        self.family = "CSIM" if self.csim is not None else "CGLA"

    @property
    def apdu(self) -> str:
        return self.csim or self.cgla or ""


class Fake:
    """The modem: what it was asked, what it answered, and the faults it was told to have."""

    def __init__(self, args, log) -> None:
        self.args = args
        self.log = log
        self.state: dict = {}
        self.n = 0  # commands answered so far: the #N of a MATCH
        self.echo = args.echo
        self.table: dict = {}
        if args.table:
            raw = json.loads(Path(args.table).read_text())
            self.table = {k.upper(): v for k, v in raw.items()}

    def stamp(self) -> str:
        return f"{time.monotonic():.9f}"

    def say(self, line: str, master: int) -> None:
        """A line from the modem to the DTE: logged, then sent."""
        self.log.write(f"AT_DEBUG_RX({self.stamp()}): {line}\n")
        self.log.flush()
        os.write(master, line.encode() + b"\r\n")

    def matches(self, spec: str, cmd: Command, n: int) -> bool:
        if spec.startswith("#"):
            return int(spec[1:]) == n
        return spec.lower() in cmd.text.lower()

    def answer(self, cmd: Command, n: int) -> list | None:
        """The lines the modem says back, echo excluded. None: no line at all."""
        for spec in self.args.cme_error:
            match, sep, code = spec.rpartition(":")
            if not sep:
                match, code = spec, "0"
            if self.matches(match, cmd, n):
                return [f"+CME ERROR: {int(code)}"]
        if self.args.no_card and cmd.opens:
            return ["+CME ERROR: 0"]
        if cmd.csim is not None or cmd.cgla is not None:
            for prefix, value in self.table.items():
                if cmd.apdu.startswith(prefix):
                    if value is None:
                        return None
                    if str(value).startswith("CME:"):
                        return [f"+CME ERROR: {str(value)[4:]}"]
                    return [f'+{cmd.family}: {len(value)},"{value}"', "OK"]
            data = card_answer(cmd.apdu, self.state)
            return [f'+{cmd.family}: {len(data)},"{data}"', "OK"]
        if cmd.ccho is not None:
            self.state["channel"] = self.state.get("channel", 0) % 3 + 1
            return [f"+CCHO: {self.state['channel']}", "OK"]
        if cmd.cchc:
            return ["OK"]
        plain = cmd.text.upper()
        if plain == "ATE0":
            self.echo = False
        elif plain == "ATE1":
            self.echo = True
        if plain in PLAIN:
            return ["OK"]
        return ["ERROR"]

    def respond(self, cmd: Command, master: int) -> None:
        """The echo, then the answer — unless the command was told to starve."""
        self.n += 1
        n = self.n
        if any(self.matches(spec, cmd, n) for spec in self.args.drop):
            return
        echo = self.echo  # read before the answer: ATE0 is itself echoed
        out = self.answer(cmd, n)
        if out is None:
            return
        if echo:
            self.say(cmd.text, master)
        for spec in self.args.delay:
            sec, _, match = spec.partition(":")
            if self.matches(match, cmd, n):
                time.sleep(float(sec))
        for text in out:
            self.say(text, master)


def main() -> int:
    ap = argparse.ArgumentParser(description="a modem's AT port on a host pty")
    ap.add_argument("--log", help="where every line both ways is written")
    ap.add_argument("--port", help="where the slave's path is written instead of stdout")
    ap.add_argument("--idle", type=float, default=30.0, help="exit when nothing arrived for this long (default 30)")
    ap.add_argument(
        "--no-card", action="store_true", help="every command that opens or uses a channel gets +CME ERROR: 0"
    )
    ap.add_argument(
        "--no-echo", dest="echo", action="store_false", help="start with the echo off (ATE1 brings it back)"
    )
    ap.add_argument("--cme-error", action="append", default=[], metavar="MATCH[:CODE]")
    ap.add_argument("--drop", action="append", default=[], metavar="MATCH")
    ap.add_argument("--delay", action="append", default=[], metavar="SEC:MATCH")
    ap.add_argument("--table", help="JSON: an APDU prefix to its answer (hex, null = no answer, CME:<n>)")
    args = ap.parse_args()
    log = open(args.log or os.devnull, "w", encoding="utf-8")
    master, slave = os.openpty()
    path = os.ttyname(slave)
    # The slave stays open here for the session's life: the last close on that side is a
    # hang-up the master reports at once, and the tool would be gone before its peer came.
    # The echo is the fake's own (the modem's, on a unit): the line discipline's is off.
    attrs = termios.tcgetattr(slave)
    attrs[3] &= ~termios.ECHO
    termios.tcsetattr(slave, termios.TCSANOW, attrs)
    if args.port:
        with open(args.port, "w", encoding="utf-8") as f:
            f.write(path + "\n")
    else:
        print(path, flush=True)
    fake = Fake(args, log)
    buf = b""
    last = time.monotonic()
    nap = min(1.0, args.idle / 4 or 1.0)  # the idle timer is looked at once per nap
    try:
        while True:
            ready, _, _ = select.select([master], [], [], nap)
            if not ready:
                if time.monotonic() - last >= args.idle:
                    return 0
                continue
            try:
                chunk = os.read(master, 4096)
            except OSError:  # the master's side is gone: the session is over
                return 0
            if not chunk:
                return 0
            last = time.monotonic()
            buf += chunk
            while b"\r" in buf or b"\n" in buf:
                m = re.search(rb"\r\n|\r|\n", buf)
                line, buf = buf[: m.start()], buf[m.end() :]
                text = line.decode("ascii", "replace").strip()
                if not text:
                    continue
                log.write(f"AT_DEBUG_TX({fake.stamp()}): {text}\n")
                log.flush()
                fake.respond(Command(text), master)
    except KeyboardInterrupt:
        return 0
    finally:
        log.close()
        os.close(slave)
        os.close(master)


if __name__ == "__main__":
    sys.exit(main())
