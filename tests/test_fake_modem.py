"""The fake modem, with and without a driver: no unit, no network.

A pty is all the fake needs. The peer here stands in for lpac: it opens the
slave, writes a command with CR, and reads what comes back; the fake's own log
is read as well, since the log is a product too.

By hand, the real driver goes on the port: an lpac built from the
Amperstrand/lpac fork, which carries the `at_csim` driver the unit runs.

    cmake -S <fork> -B <build> -DLPAC_WITH_APDU_AT=ON && cmake --build <build>
    LPAC_BIN=<build>/src/lpac python3 -m pytest tests/test_fake_modem.py -k lpac

Those runs take seconds each (the driver's deadline is shortened with
LPAC_APDU_AT_TIMEOUT_MS) and pin what the harness is for: a fault read on a
unit (#967, #977) is reproduced on the host, and at-session-verdict.py reads
the session and says so.

Mutation check, 2026-12-06: 42 one-behaviour changes to the fake (the echo
left to the line discipline, a starved command keeping its echo, #N counted
another way, a CR no longer ending a command, the log read in another
order...) were each caught by a test here. The one that survived had changed
a fold to upper case that was made twice; the second was removed.

Nothing here is from a unit: the APDUs are the public SGP.22 shapes and the
ISD-R AID is a published constant.
"""

from __future__ import annotations

import json
import os
import re
import select
import shutil
import subprocess
import sys
import termios
import threading
import time
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(not os.path.exists("/dev/ptmx"), reason="needs a pty")

REPO = Path(__file__).resolve().parents[1]
# FAKE_MODEM points the file at another copy of the fake: the mutation check's hook
SCRIPT = (
    Path(os.environ["FAKE_MODEM"]) if os.environ.get("FAKE_MODEM") else REPO / "tools" / "nadanada" / "fake_modem.py"
)
VERDICT = REPO / "tools" / "nadanada" / "at-session-verdict.py"
AID = "A0000005591010FFFFFFFF8900000100"
OPEN = 'AT+CSIM=10,"0070000001"'
CLOSE = 'AT+CSIM=10,"0070800100"'  # what the driver sends: 00 70 80 <channel> 00
SELECT = f'AT+CSIM=42,"02A4040010{AID}"'  # the shape the unit's driver sent: 42 hex characters
STAMPED = re.compile(r"^(AT_DEBUG_TX|AT_DEBUG_RX)\((\d+)\.(\d{9})\): (.*)$")


class Fake:
    """The fake as a process, and a peer holding the slave's other end."""

    def __init__(self, tmp_path: Path, *args: str, idle: float = 1.0, port_as_found: bool = False):
        self.log = tmp_path / "log.txt"
        self.port = tmp_path / "port"
        self.proc = subprocess.Popen(
            [sys.executable, str(SCRIPT), "--log", str(self.log), "--port", str(self.port), "--idle", str(idle), *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.time() + 15
        while not (self.port.exists() and self.port.read_text().strip()):
            if time.time() > deadline or self.proc.poll() is not None:
                raise AssertionError(f"the fake named no port: rc={self.proc.poll()} err={self.proc.stderr.read()}")
            time.sleep(0.02)
        self.path = self.port.read_text().strip()
        self.fd: int | None = os.open(self.path, os.O_RDWR | os.O_NOCTTY)
        attrs = termios.tcgetattr(self.fd)
        if port_as_found:
            # the port as the fake left it, but with a CR that stays a CR (a fresh pty's
            # line discipline turns one into a NL): only then is the framing readable
            attrs[0] &= ~termios.ICRNL
        else:
            attrs[3] &= ~termios.ECHO  # the peer does not echo: the fake does, as a modem does
            attrs[1] &= ~termios.OPOST
        termios.tcsetattr(self.fd, termios.TCSANOW, attrs)

    def send(self, line: str) -> None:
        assert self.fd is not None
        os.write(self.fd, line.encode() + b"\r")

    def read_bytes(self, wait: float = 0.3) -> bytes:
        assert self.fd is not None
        out = b""
        end = time.time() + wait
        while time.time() < end:
            if select.select([self.fd], [], [], 0.02)[0]:
                out += os.read(self.fd, 4096)
        return out

    def read(self, wait: float = 0.3) -> list:
        """What came back, as lines, after waiting for them."""
        return [line for line in self.read_bytes(wait).decode("ascii", "replace").splitlines() if line]

    def logged(self) -> list:
        """The log as (direction, seconds, line)."""
        text = self.log.read_text()
        if text and not text.endswith("\n"):
            text = text.rsplit("\n", 1)[0]  # a line still being written
        rows = []
        for line in text.splitlines():
            m = STAMPED.match(line)
            assert m, line
            rows.append((m.group(1), int(m.group(2)) + int(m.group(3)) / 1e9, m.group(4)))
        return rows

    def sent(self) -> list:
        """The commands that reached the modem, in order."""
        return [line for d, _, line in self.logged() if d == "AT_DEBUG_TX"]

    def said(self) -> list:
        """The lines the modem sent back, the echoes included, in order."""
        return [line for d, _, line in self.logged() if d == "AT_DEBUG_RX"]

    def _leave(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def close(self) -> int:
        """The peer leaves; the fake leaves by its idle timer."""
        self._leave()
        try:
            return self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()  # our own child, by its pid
            raise

    def kill(self) -> None:
        """The fake is stopped where it stands: our own child, by its pid."""
        self._leave()
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait(timeout=10)


@pytest.fixture
def fake(tmp_path):
    f = Fake(tmp_path)
    yield f
    assert f.close() == 0


def talk(f: Fake, line: str, wait: float = 0.3) -> list:
    f.send(line)
    return f.read(wait)


# ---- rule 1: the framing is the unit's ----


def test_a_command_is_echoed_then_answered_then_ok(fake):
    assert talk(fake, "AT") == ["AT", "OK"]
    assert talk(fake, OPEN) == [OPEN, '+CSIM: 6,"019000"', "OK"]
    assert talk(fake, "AT+CSIM=?") == ["AT+CSIM=?", "OK"]


def test_the_stock_drivers_commands_are_answered_too(fake):
    assert talk(fake, "AT+CCHO=?") == ["AT+CCHO=?", "OK"]
    assert talk(fake, "AT+CCHC=?") == ["AT+CCHC=?", "OK"]
    assert talk(fake, "AT+CGLA=?") == ["AT+CGLA=?", "OK"]
    assert talk(fake, "AT+CCHC=1") == ["AT+CCHC=1", "OK"]
    assert talk(fake, f'AT+CCHO="{AID}"') == [f'AT+CCHO="{AID}"', "+CCHO: 1", "OK"]
    assert talk(fake, f"AT+CCHO={AID}") == [f"AT+CCHO={AID}", "+CCHO: 2", "OK"]
    assert talk(fake, 'AT+CGLA=1,8,"80E291000A"') == ['AT+CGLA=1,8,"80E291000A"', '+CGLA: 4,"6D00"', "OK"]


def test_the_forks_lowercase_hex_is_the_same_apdu(fake):
    lower = SELECT.lower()  # the fork's driver sends its hex in lower case
    assert talk(fake, lower) == [lower, '+CSIM: 4,"9000"', "OK"]


def test_an_unknown_command_is_an_error(fake):
    assert talk(fake, "AT+CFUN?") == ["AT+CFUN?", "ERROR"]


def test_the_echo_is_the_modems_to_switch_off(fake):
    assert talk(fake, "ATE0") == ["ATE0", "OK"]  # the line that switches it off is itself echoed
    assert talk(fake, OPEN) == ['+CSIM: 6,"019000"', "OK"]
    assert talk(fake, "ATE1") == ["OK"]
    assert talk(fake, "AT") == ["AT", "OK"]


def test_no_echo_starts_silent(tmp_path):
    f = Fake(tmp_path, "--no-echo")
    try:
        assert talk(f, OPEN) == ['+CSIM: 6,"019000"', "OK"]
    finally:
        assert f.close() == 0


def test_on_a_port_nobody_else_touched_each_line_comes_once_ended_with_crlf(tmp_path):
    # A fresh pty echoes what is written to it. The fake turns that off, or lpac would
    # read its command twice: once from the line discipline and once from the modem.
    f = Fake(tmp_path, port_as_found=True)
    try:
        f.send(OPEN)
        raw = f.read_bytes()
    finally:
        assert f.close() == 0
    assert raw == f'{OPEN}\r\n+CSIM: 6,"019000"\r\nOK\r\n'.encode()


# ---- rule 2: the card is a table ----


def test_the_card_knows_what_a_session_starts_with(fake):
    assert talk(fake, OPEN) == [OPEN, '+CSIM: 6,"019000"', "OK"]
    assert talk(fake, CLOSE) == [CLOSE, '+CSIM: 4,"9000"', "OK"]
    assert talk(fake, SELECT) == [SELECT, '+CSIM: 4,"9000"', "OK"]


def test_the_card_opens_the_next_channel_each_time(fake):
    for n, want in ((1, "01"), (2, "02"), (3, "03"), (4, "01")):
        assert talk(fake, OPEN)[1] == f'+CSIM: 6,"{want}9000"', n


def test_the_card_closes_whatever_channel_it_opened(fake):
    # The driver closes channel N as 007080NN00 (at_etsi_csim.c, manage_close:
    # 00 70 80 N 00). Channel 1's close used to be the only one answered: a close
    # of 2 or 3 got 6D00, and the reader called that a channel left open.
    seen = []
    for _ in range(3):
        reply = talk(fake, OPEN)[1]  # '+CSIM: 6,"NN9000": NN is the channel the card opened
        opened = re.search(r'\+CSIM: 6,"([0-9A-F]{2})9000"', reply)
        assert opened is not None, reply
        seen.append(int(opened[1], 16))
        close = f'AT+CSIM=10,"007080{seen[-1]:02X}00"'
        assert talk(fake, close) == [close, '+CSIM: 4,"9000"', "OK"], seen[-1]
    assert len(set(seen)) == 3  # three different channels were opened, and closed


def test_anything_else_is_not_an_instruction(fake):
    assert talk(fake, 'AT+CSIM=8,"00A4040002"')[1:] == ['+CSIM: 4,"6D00"', "OK"]
    assert talk(fake, 'AT+CSIM=12,"80E291000A00"')[1:] == ['+CSIM: 4,"6D00"', "OK"]


def test_a_table_says_what_the_card_answers(tmp_path):
    table = tmp_path / "table.json"
    # the first prefix that matches, in the file's order; 14 is the count of hex characters
    table.write_text(json.dumps({"80E291000A": "BF3019AABB9000", "80E2": None, "00A404": "CME:10"}))
    f = Fake(tmp_path, "--table", str(table))
    try:
        assert talk(f, 'AT+CSIM=12,"80E291000A00"') == [
            'AT+CSIM=12,"80E291000A00"',
            '+CSIM: 14,"BF3019AABB9000"',
            "OK",
        ]
        assert talk(f, 'at+csim=8,"80e29101"') == []  # a prefix matches in either case
        assert talk(f, 'AT+CSIM=8,"00A40400"') == ['AT+CSIM=8,"00A40400"', "+CME ERROR: 10"]
    finally:
        assert f.close() == 0


# ---- rule 3: a fault is an option ----


def test_no_card_is_a_cme_error_and_nothing_else(tmp_path):
    f = Fake(tmp_path, "--no-card")
    try:
        assert talk(f, OPEN) == [OPEN, "+CME ERROR: 0"]
        assert talk(f, SELECT) == [SELECT, "+CME ERROR: 0"]
        assert talk(f, f'AT+CCHO="{AID}"') == [f'AT+CCHO="{AID}"', "+CME ERROR: 0"]
        assert talk(f, 'AT+CGLA=1,8,"80E291000A"') == ['AT+CGLA=1,8,"80E291000A"', "+CME ERROR: 0"]
        # the stock driver closes channels before it opens one: with no card that still works
        assert talk(f, "AT+CCHC=1") == ["AT+CCHC=1", "OK"]
        assert talk(f, "AT") == ["AT", "OK"]
    finally:
        assert f.close() == 0


def test_one_command_gets_the_error_by_its_place_or_its_text(tmp_path):
    f = Fake(tmp_path, "--cme-error", "#2", "--cme-error", "80E291:10")
    try:
        assert talk(f, OPEN)[-1] == "OK"
        assert talk(f, SELECT) == [SELECT, "+CME ERROR: 0"]
        assert talk(f, 'AT+CSIM=12,"80E291000A00"') == ['AT+CSIM=12,"80E291000A00"', "+CME ERROR: 10"]
        assert talk(f, CLOSE)[-1] == "OK"
    finally:
        assert f.close() == 0


def test_the_error_named_for_one_command_wins_over_no_card(tmp_path):
    f = Fake(tmp_path, "--no-card", "--cme-error", "#2:10")
    try:
        assert talk(f, OPEN)[-1] == "+CME ERROR: 0"
        assert talk(f, SELECT)[-1] == "+CME ERROR: 10"
    finally:
        assert f.close() == 0


def test_a_place_is_counted_as_the_verdict_counts_it(tmp_path):
    # at-session-verdict.py numbers every line lpac sent, `AT` included: so does #N here
    f = Fake(tmp_path, "--drop", "#2")
    try:
        assert talk(f, "AT") == ["AT", "OK"]
        assert talk(f, OPEN) == []
    finally:
        assert f.close() == 0


def test_a_dropped_command_gets_no_line_at_all(tmp_path):
    f = Fake(tmp_path, "--drop", "a404")  # a MATCH pays no regard to case: the fork sends lower case
    try:
        assert talk(f, OPEN)[-1] == "OK"
        assert talk(f, SELECT) == []  # the echo included: no line reached lpac
        assert talk(f, CLOSE)[-1] == "OK"
    finally:
        assert f.close() == 0


def test_a_late_answer_is_late(tmp_path):
    f = Fake(tmp_path, "--delay", "0.6:A404")
    try:
        talk(f, OPEN)
        f.send(SELECT)
        time.sleep(0.9)
        rows = f.logged()
    finally:
        assert f.close() == 0

    def stamps(direction: str, text: str) -> list:
        return [t for d, t, line in rows if d == direction and line == text]

    asked = stamps("AT_DEBUG_TX", SELECT)
    echoed = stamps("AT_DEBUG_RX", SELECT)
    answered = stamps("AT_DEBUG_RX", '+CSIM: 4,"9000"')
    assert len(asked) == len(echoed) == len(answered) == 1
    assert echoed[0] - asked[0] < 0.45  # the echo is the modem's own: it comes at once
    assert answered[0] - asked[0] >= 0.6  # the card's answer is what was late


# ---- rule 4: one log, one clock ----


def test_the_log_is_what_lpac_would_have_printed(fake):
    talk(fake, OPEN)
    rows = fake.logged()
    assert [(d, line) for d, _, line in rows] == [
        ("AT_DEBUG_TX", OPEN),
        ("AT_DEBUG_RX", OPEN),
        ("AT_DEBUG_RX", '+CSIM: 6,"019000"'),
        ("AT_DEBUG_RX", "OK"),
    ]
    stamps = [t for _, t, _ in rows]
    assert stamps == sorted(stamps)
    # and it is a session at-session-verdict.py can read as it is: exit 0, the command answered
    verdict = subprocess.run(
        [sys.executable, str(VERDICT), "--trace", str(fake.log)], capture_output=True, text=True, timeout=60
    )
    assert verdict.returncode == 0, verdict.stdout + verdict.stderr
    assert "commands 1: answered 1, timed out 0" in verdict.stdout, verdict.stdout
    assert "MANAGE CHANNEL open -> OK" in verdict.stdout, verdict.stdout


# ---- rule 5: it is a pty ----


def test_the_slave_path_is_the_first_line_on_stdout_and_the_log_is_the_only_file(tmp_path):
    proc = subprocess.Popen(
        [sys.executable, str(SCRIPT), "--log", str(tmp_path / "log.txt"), "--idle", "1"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        path = proc.stdout.readline().strip()
        assert path.startswith("/dev/pts/") and os.path.exists(path)
    finally:
        proc.kill()  # our own child, by its pid
        proc.wait(timeout=10)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["log.txt"]


def test_with_no_peer_it_leaves_by_itself(tmp_path):
    start = time.time()
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--idle", "0.5"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.startswith("/dev/pts/")  # it named its port before leaving
    assert time.time() - start < 10


def test_it_needs_nothing_from_the_network_or_the_unit(fake):
    talk(fake, OPEN)
    # a plain Python process: it holds its log, its pty and the pipes to this test
    fds = Path(f"/proc/{fake.proc.pid}/fd")
    if not fds.is_dir():
        pytest.skip("no /proc/<pid>/fd on this system")
    held = sorted(os.readlink(p) for p in fds.iterdir())
    assert not any("socket" in h or "/dev/ttyUSB" in h or "/dev/bus/usb" in h for h in held), held


# ---- the fork's at_csim driver itself: LPAC_BIN=<build>/src/lpac pytest ... -k lpac ----

DEADLINE_MS = "2000"  # LPAC_APDU_AT_TIMEOUT_MS: the driver's deadline, shortened for the run


def fork_lpac() -> str:
    """The lpac the environment names, if it carries the fork's at_csim driver."""
    named = os.environ.get("LPAC_BIN")
    if not named:
        pytest.skip("set LPAC_BIN to an lpac built from the Amperstrand/lpac fork")
    path = shutil.which(named)
    if not path:
        pytest.skip(f"LPAC_BIN={named} is not a program")
    listed = subprocess.run([path, "driver", "list"], capture_output=True, text=True, timeout=60)
    try:
        drivers = json.loads(listed.stdout)["payload"]["LPAC_APDU"]
    except (ValueError, KeyError, TypeError):
        drivers = []
    if "at_csim" not in drivers:
        pytest.skip(f"{path} has no at_csim driver: it is not the fork's build ({drivers})")
    return path


def run_lpac(lpac: str, port: str, *args: str, cap: int = 200_000) -> tuple[int | None, str, float]:
    """lpac on the fake's port: (its rc, stdout and stderr merged and capped, the seconds taken)."""
    env = dict(
        os.environ,
        LPAC_APDU="at_csim",
        LPAC_APDU_AT_DEVICE=port,
        LPAC_APDU_AT_DEBUG="1",
        LPAC_APDU_AT_TIMEOUT_MS=DEADLINE_MS,
    )
    started = time.time()
    proc = subprocess.Popen(
        [lpac, *args], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )
    assert proc.stdout is not None
    kept: list[str] = []
    size = 0

    def drain() -> None:
        nonlocal size
        for line in proc.stdout:  # pyright: ignore[reportOptionalIterable]  # a driver that spins floods the pipe
            if size < cap:
                kept.append(line)
                size += len(line)

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    try:
        rc: int | None = proc.wait(timeout=60)
    except subprocess.TimeoutExpired:
        proc.kill()  # our own child, by its pid
        rc = None
    reader.join(10)
    return rc, "".join(kept), time.time() - started


def verdict_on(trace: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(VERDICT), "--trace", str(trace)], capture_output=True, text=True, timeout=60
    )


def test_lpac_the_modems_final_result_is_an_answer_on_both_generations(tmp_path):
    """A modem that answers +CME ERROR: 0 to every command (what the unit did
    with no SIM seated, conwrt#967), run through the fork's real at_csim driver.

    Two generations of build share the run, and each is held to its own facts:
      - before Amperstrand/lpac#24 (a78a498: the r3 and r4 bundles; b790592:
        the line's tip before the fix, same AT driver source): the error
        reaches lpac at once, and the driver still takes it for data and
        waits out its deadline.
      - from 568ca9e on: the driver ends the command on it and says so.
    The verdict is the same on both: the modem answered, nothing was lost."""
    lpac = fork_lpac()
    f = Fake(tmp_path, "--no-card", idle=60)
    try:
        rc, trace, took = run_lpac(lpac, f.path, "chip", "info")
        sent, said = f.sent(), f.said()
    finally:
        f.kill()
    trace_file = tmp_path / "trace.txt"
    trace_file.write_text(trace)
    assert sent == ["AT", "AT+CSIM=?", OPEN]
    assert said[-2:] == [OPEN, "+CME ERROR: 0"]  # the echo, then the modem's error: the last line said
    assert rc == 255, trace[-600:]
    waited = f"AT command timeout ({DEADLINE_MS} ms)" in trace
    if "AT final result: +CME ERROR: 0" in trace:
        assert not waited, trace[-600:]
        assert took < int(DEADLINE_MS) / 1000, took
    else:
        assert waited, trace[-600:]
        assert took >= int(DEADLINE_MS) / 1000, took
    # and the verdict on that session says what became of the command
    verdict = verdict_on(trace_file)
    assert verdict.returncode == 0, verdict.stdout + verdict.stderr
    tail = f"   (the driver read it and waited {DEADLINE_MS} ms to its deadline)" if waited else ""
    assert f"MANAGE CHANNEL open -> MODEM ERROR +CME ERROR: 0{tail}" in verdict.stdout, verdict.stdout
    assert "lpac saw: +CME ERROR: 0" in verdict.stdout, verdict.stdout
    assert ("VERDICT clean: every command was answered, 1 with a modem error (+CME ERROR: 0); "
            "channel state: unknown: the modem refused an open (+CME ERROR: 0)") in verdict.stdout, verdict.stdout
    assert "NO REPLY" not in verdict.stdout, verdict.stdout


def test_lpac_977_a_reply_that_went_to_another_reader_leaves_no_line(tmp_path):
    """On this modem family the echo and the answer travel together: a reply another
    reader took leaves lpac nothing at all (conwrt#977)."""
    lpac = fork_lpac()
    f = Fake(tmp_path, "--drop", "#4", idle=60)  # #4 is the SELECT: counted as the verdict counts
    try:
        rc, trace, took = run_lpac(lpac, f.path, "chip", "info")
        sent, said = f.sent(), f.said()
    finally:
        f.kill()
    trace_file = tmp_path / "trace.txt"
    trace_file.write_text(trace)
    select = [line for line in sent if "A4040010" in line.upper()]
    assert len(select) == 1 and sent.index(select[0]) == 3, sent
    assert select[0] not in said, said
    assert rc == 255, trace[-600:]
    assert took >= int(DEADLINE_MS) / 1000, took
    verdict = verdict_on(trace_file)
    assert verdict.returncode == 1, verdict.stdout + verdict.stderr
    line = [text for text in verdict.stdout.splitlines() if "SELECT ISD-R" in text]
    assert len(line) == 1 and line[0].split()[0] == "#4", verdict.stdout
    assert "no line reached lpac" in line[0], line[0]
