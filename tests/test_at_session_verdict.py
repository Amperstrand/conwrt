"""Hardware-free tests for at-session-verdict.py: did this lpac card session
lose a reply?

The tool reads two things an operator already has, and sends nothing: the
relay's output for one lpac session (its AT_DEBUG lines, printed when
LPAC_APDU_AT_DEBUG=1 is set on the unit) and, optionally, a `logread` capture
in which the daemon logs the +CSIM replies its reader took. These tests feed
it traces in the exact line shapes lpac prints and pin what it concludes.

Everything here is synthetic. The APDUs are the public SGP.22 shapes (the
ISD-R AID is a published constant); the payloads are filler hex; the relay
headers carry placeholder arguments. No ICCID, EID, matching ID or IMEI from
any unit appears in this file.

Pins the classes we hit on 2026-12-05:
- the stamp. lpac prints nanoseconds without their leading zeros
  (Amperstrand/lpac#18): `0.14124524` is 14 ms. Read as a decimal fraction
  every session's times run backwards; that is how the wrong reading was
  caught, and the first test pins the right one.
- a starved command shows no RX at all on this modem family (echo and answer
  travel together), so "no line reached lpac" is the shape, not "reply lost
  in transit".
- a reply the daemon took is placed at the starved command only through
  --start, and only for the first session in the input.
- a session with no AT_DEBUG line is not called clean (exit 2), with a
  timeout in it is not called clean either (exit 1).
- the SELECT AID starts after the Lc byte (a first draft looked two bytes
  early and never recognised the ISD-R).
- an unsolicited RX line (one that arrives while lpac waits for nothing) is
  counted, not crashed on.
- what the tool prints carries no argument of the lpac subcommand: those
  are matching IDs and IMEIs.
"""

from __future__ import annotations

import ast
import datetime as dt
import importlib.machinery
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parent.parent / "tools" / "nadanada"
TOOL = TOOLS / "at-session-verdict.py"


def _load():
    """The way every hyphenated tool in this directory is loaded: by path."""
    loader = importlib.machinery.SourceFileLoader("at_session_verdict", str(TOOL))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


V = _load()

AID = "A0000005591010FFFFFFFF8900000100"  # ISD-R, SGP.22
BANNER = "[lpac] WARNING: AT driver is for demo purposes only. (some text)"
SECRET = "PLACEHOLDER-NOT-A-REAL-ID-0001"
START = "2026-12-05T11:05:02.5Z"


# ------------------------------------------------------------- the traces
def stamp(t: float) -> str:
    """lpac's stamp: seconds, a dot, nanoseconds without leading zeros."""
    whole = int(t)
    return f"{whole}.{int(round((t - whole) * 1e9))}"


def csim(apdu: str) -> str:
    return f'AT+CSIM={len(apdu)},"{apdu}"'


OPEN = csim("0070000001")


def select(channel: int) -> str:
    return csim(f"{channel:02X}A4040010" + AID)


def close(channel: int) -> str:
    return csim(f"007080{channel:02X}00")


def get_response(channel: int, le: int = 0x12) -> str:
    return csim(f"{channel:02X}C00000{le:02X}")


STORE = csim("83E2910003")
PROFILE_LIST = "BF2D" + "00" * 40 + "9000"


class Trace:
    """Writes an lpac trace line by line, with stamps that run forwards."""

    def __init__(self, subcommand: str | None = "profile list", header: str = "relay") -> None:
        self.t = 0.001
        self.lines: list[str] = []
        if header == "relay":
            self.lines.append(f"[relay] lpac {subcommand} {SECRET}")
            self.lines.append(BANNER)
        elif header == "banner":
            self.lines.append(BANNER)

    def tx(self, text: str) -> None:
        self.lines.append(f"[lpac] AT_DEBUG_TX({stamp(self.t)}): {text}")

    def rx(self, line: str) -> None:
        self.t += 0.0002
        self.lines.append(f"[lpac] AT_DEBUG_RX({stamp(self.t)}): {line}")

    def answered(self, text: str, reply: str | None = None, echo: bool = True) -> None:
        self.tx(text)
        self.t += 0.003
        if echo:
            self.rx(text)
        if reply is not None:
            self.rx(reply)
        self.rx("OK")

    def starved(self, text: str, ms: int, note: str | None = None) -> None:
        self.tx(text)
        self.lines.append(f"[lpac] AT command timeout ({ms} ms)")
        self.t += ms / 1000
        if note:
            self.lines.append(f"[lpac] {note}")

    def raw(self, *lines: str) -> None:
        self.lines.extend(lines)

    def result(self, code: int, message: str, rc: int | None = 0) -> None:
        self.raw(f'[lpac] {{"type":"lpa","code":{code},"message":"{message}"}}')
        if rc is not None:
            self.raw(f"[relay] lpac exited rc={rc}")

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


def healthy(channel: int = 3, echo: bool = True, subcommand: str = "profile list") -> Trace:
    tr = Trace(subcommand)
    tr.answered("AT", echo=echo)
    tr.answered("AT+CSIM=?", echo=echo)
    tr.answered(OPEN, f'+CSIM: 6,"{channel:02X}9000"', echo=echo)
    tr.answered(select(channel), '+CSIM: 4,"6121"', echo=echo)
    tr.answered(STORE, '+CSIM: 4,"6100"', echo=echo)
    tr.answered(get_response(channel), f'+CSIM: {len(PROFILE_LIST)},"{PROFILE_LIST}"', echo=echo)
    tr.answered(close(channel), '+CSIM: 4,"9000"', echo=echo)
    tr.result(0, "success")
    return tr


def starved_at_select(channel: int = 2, close_starved: bool = False, echo: bool = True,
                      waited: int = 30000) -> Trace:
    """The shape of 2026-12-05: `AT` and `AT+CSIM=?` are answered, the SELECT
    is not; lpac writes the close when its deadline passes."""
    tr = Trace()
    tr.answered("AT", echo=echo)
    tr.answered("AT+CSIM=?", echo=echo)
    tr.answered(OPEN, f'+CSIM: 6,"{channel:02X}9000"', echo=echo)
    tr.starved(select(channel), waited,
               "at_csim logic_channel_open: SELECT by AID: no +CSIM response (AT-level failure)")
    if close_starved:
        tr.starved(close(channel), 3000)
    else:
        tr.answered(close(channel), '+CSIM: 4,"9000"', echo=echo)
    tr.result(-1, "euicc_init", 255)
    return tr


def logline(hms: str, reply: str, *, weekday: bool = True, year: bool = True) -> str:
    day = "Sat " if weekday else ""
    yr = " 2026" if year else ""
    return f"{day}Dec  5 {hms}{yr} daemon.debug wwand[1708]: modem wwmodem_auto: urc[at]: +CSIM: {reply}"


def run(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(TOOL), *args], input=stdin if stdin is not None else "",
                          capture_output=True, text=True, timeout=60)


def run_text(trace: str, *args: str) -> tuple[int, str]:
    r = run("--trace", "-", *args, stdin=trace)
    return r.returncode, r.stdout


# ------------------------------------------------------------- the stamp
def test_stamp_is_seconds_and_nanoseconds_without_leading_zeros():
    # `0.14124524` is 0 s and 14124524 ns. As a decimal fraction it is 141 ms,
    # and then a session's times run backwards.
    assert V.parse_stamp("0", "14124524") == pytest.approx(0.014124524)
    assert V.parse_stamp("30", "14810768") == pytest.approx(30.014810768)
    assert V.parse_stamp("0", "10024870") == pytest.approx(0.010024870)
    assert V.parse_stamp("0", "1") == pytest.approx(1e-9)


def test_stamp_the_way_a_padded_printer_would_show_it_reads_the_same():
    assert V.parse_stamp("0", "100000000") == pytest.approx(0.1)
    assert V.parse_stamp("0", "1") == pytest.approx(V.parse_stamp("0", "000000001"))


def test_times_run_forwards_through_a_real_shaped_session():
    s = V.parse_trace(healthy().text())[0]
    stamps = [c.at for c in s.cmds]
    assert stamps == sorted(stamps)
    assert s.clock_dips == []


# ------------------------------------------------------- reading a trace
def test_healthy_session_is_clean_with_every_command_named():
    s = V.parse_trace(healthy().text())
    assert len(s) == 1
    assert s[0].command == "profile list"
    assert [c.outcome for c in s[0].cmds] == ["ok"] * 7
    assert [V.classify(c.text)[0] for c in s[0].cmds] == [
        "AT", "AT+CSIM=?", "MANAGE CHANNEL open", "SELECT ISD-R", "STORE DATA", "GET RESPONSE",
        "MANAGE CHANNEL close"]
    assert s[0].exit_rc == 0 and s[0].result_code == 0 and s[0].result_message == "success"


def test_classify_names_channels_from_the_cla_and_the_close_from_p2():
    assert V.classify("AT") == ("AT", None)
    assert V.classify("AT+CSIM=?") == ("AT+CSIM=?", None)
    assert V.classify(OPEN) == ("MANAGE CHANNEL open", None)
    assert V.classify(close(3)) == ("MANAGE CHANNEL close", 3)
    assert V.classify(select(3)) == ("SELECT ISD-R", 3)
    assert V.classify(select(0)) == ("SELECT ISD-R", 0)
    assert V.classify(csim("02A4040010" + "A000000001" + "00" * 10)) == ("SELECT AID", 2)
    assert V.classify(get_response(0x4A)) == ("GET RESPONSE", 10)  # channels 4..19: CLA = 4n
    assert V.classify(csim("0084000008")) == ("GET CHALLENGE", 0)


def test_channels_opened_and_closed_are_followed():
    rep = V.analyze(V.parse_trace(healthy(channel=3).text()))["sessions"][0]
    assert rep["channels"] == {"opened": [3], "closed": [3], "left_open": [], "open_unconfirmed": False}
    assert rep["verdict"] == "clean" and rep["lost"] == 0
    assert rep["commands"][2]["opened"] == 3


def test_starved_command_shows_no_line_reached_lpac():
    s = V.parse_trace(starved_at_select().text())[0]
    sel = s.cmds[3]
    assert V.classify(sel.text) == ("SELECT ISD-R", 2)
    assert (sel.outcome, sel.waited_ms, sel.rx) == ("timeout", 30000, [])
    assert sel.notes == ["at_csim logic_channel_open: SELECT by AID: no +CSIM response (AT-level failure)"]


def test_a_starved_command_whose_close_is_answered_leaves_no_channel_open():
    rep = V.analyze(V.parse_trace(starved_at_select(channel=2).text()))["sessions"][0]
    assert rep["lost"] == 1
    assert rep["channels"]["left_open"] == [] and rep["channels"]["closed"] == [2]
    assert rep["verdict"] == "lost"


def test_a_starved_close_leaves_the_channel_open():
    rep = V.analyze(V.parse_trace(starved_at_select(channel=3, close_starved=True).text()))["sessions"][0]
    assert rep["lost"] == 2
    assert rep["channels"]["opened"] == [3] and rep["channels"]["left_open"] == [3]
    assert rep["verdict"] == "lost"


def test_an_open_that_got_no_reply_leaves_the_channel_number_unknown():
    tr = Trace()
    tr.answered("AT")
    tr.answered("AT+CSIM=?")
    tr.starved(OPEN, 3000, "at_csim logic_channel_open: MANAGE CHANNEL open: no +CSIM response")
    tr.result(-1, "euicc_init", 255)
    rep = V.analyze(V.parse_trace(tr.text()))["sessions"][0]
    assert rep["channels"]["open_unconfirmed"] is True
    assert rep["channels"]["opened"] == []
    out = V.render(V.analyze(V.parse_trace(tr.text())))
    assert "channels: opened none, closed none -> unknown: an open got no reply" in out
    assert "VERDICT lost 1 reply: no daemon log was read; channel state: unknown" in out


def test_an_open_the_modem_refused_is_still_unconfirmed():
    """Read again on 2026-12-06. Until then this trace (a +CME ERROR reaches
    lpac, the command runs to its deadline anyway) counted as a lost reply:
    nothing was lost, the driver took the answer for data. No channel number
    was learned, so the channel state is still unknown."""
    tr = Trace()
    tr.tx(OPEN)
    tr.rx(OPEN)
    tr.rx("+CME ERROR: 0")
    tr.raw("[lpac] AT command timeout (3000 ms)")
    sessions = V.parse_trace(tr.text())
    rep = V.analyze(sessions)["sessions"][0]
    item = rep["commands"][0]
    assert item["outcome"] == "error" and item["modem_error"] == "+CME ERROR: 0"
    assert (item["waited_ms"], item["waited_past_final"], item["reached_lpac"]) == (3000, True, 2)
    assert item["saw"] == ["+CME ERROR: 0"]
    assert rep["channels"]["open_unconfirmed"] is True and rep["channels"]["refused_open"] == "+CME ERROR: 0"
    assert (rep["verdict"], rep["lost"], rep["modem_errors"]) == ("clean", 0, 1)
    out = V.render(V.analyze(V.parse_trace(tr.text())))
    assert ("MANAGE CHANNEL open -> MODEM ERROR +CME ERROR: 0   "
            "(the driver read it and waited 3000 ms to its deadline)") in out
    assert ("VERDICT clean: every command was answered, 1 with a modem error (+CME ERROR: 0); "
            "channel state: unknown: the modem refused an open (+CME ERROR: 0), "
            "so lpac never learned its number") in out


def test_a_reply_that_belongs_to_an_earlier_command_is_flagged_shifted():
    # The SELECT starved; its answer arrives while lpac waits for the close.
    tr = Trace()
    tr.answered("AT")
    tr.answered("AT+CSIM=?")
    tr.answered(OPEN, '+CSIM: 6,"029000"')
    tr.starved(select(2), 30000)
    tr.tx(close(2))
    tr.rx(select(2))               # the SELECT's own echo, late
    tr.rx('+CSIM: 4,"6121"')       # the SELECT's answer: lpac takes it for the close's
    tr.rx("OK")
    tr.result(-1, "euicc_init", 255)
    rep = V.analyze(V.parse_trace(tr.text()))["sessions"][0]
    assert rep["commands"][4]["flags"] == ["shifted"]
    assert rep["commands"][4]["sw"] == "6121"
    assert rep["commands"][0]["flags"] == [] and rep["commands"][3]["flags"] == []


def test_on_a_modem_that_does_not_echo_a_reply_without_echo_is_not_flagged():
    rep = V.analyze(V.parse_trace(starved_at_select(channel=2, echo=False).text()))["sessions"][0]
    assert all(c["flags"] == [] for c in rep["commands"])
    rep = V.analyze(V.parse_trace(healthy(echo=False).text()))["sessions"][0]
    assert rep["verdict"] == "clean" and all(c["flags"] == [] for c in rep["commands"])


def test_two_replies_in_one_command_are_flagged_shifted():
    tr = Trace()
    tr.tx(OPEN)
    tr.rx(OPEN)
    tr.rx('+CSIM: 4,"9000"')
    tr.rx('+CSIM: 6,"039000"')
    tr.rx("OK")
    rep = V.analyze(V.parse_trace(tr.text()))["sessions"][0]
    assert rep["commands"][0]["flags"] == ["shifted"]


def test_an_unsolicited_line_is_counted_not_crashed_on():
    tr = healthy()
    tr.lines.insert(len(tr.lines) - 2, f"[lpac] AT_DEBUG_RX({stamp(5.0)}): +CSIM: 4,\"9000\"")
    s = V.parse_trace(tr.text())[0]
    assert s.orphan_rx == 1
    rep = V.analyze(V.parse_trace(tr.text()))["sessions"][0]
    assert rep["unsolicited_lines"] == 1 and rep["verdict"] == "clean"


def test_notes_after_a_timeout_belong_to_the_command_that_timed_out():
    rep = V.analyze(V.parse_trace(starved_at_select().text()))["sessions"][0]
    assert rep["commands"][3]["notes"] and not rep["commands"][4]["notes"]


def test_ansi_colour_codes_and_crlf_are_tolerated():
    text = healthy().text().replace("\n", "\r\n").replace("[lpac] AT_DEBUG", "\x1b[0m[lpac] AT_DEBUG")
    assert V.parse_trace(text)[0].cmds[3].outcome == "ok"


def test_a_direct_capture_without_the_lpac_prefix_is_read():
    text = "\n".join(line.replace("[lpac] ", "") for line in healthy().lines) + "\n"
    rep = V.analyze(V.parse_trace(text))["sessions"][0]
    assert rep["verdict"] == "clean" and rep["command"] == "profile list"


def test_error_ends_a_command_as_answered_with_error():
    tr = Trace()
    tr.tx("AT+CSIM=10,\"0070000001\"")
    tr.rx("AT+CSIM=10,\"0070000001\"")
    tr.rx("ERROR")
    rep = V.analyze(V.parse_trace(tr.text()))["sessions"][0]
    assert rep["commands"][0]["outcome"] == "error" and rep["verdict"] == "clean"


# ------------------------------------------- the modem's final result
def refused(echo: bool = True, driver_end: str = "timeout") -> Trace:
    """A command the modem refuses: `+CME ERROR: 13` where the answer was to
    be. `driver_end` is how the driver ended it: `final` names the line and
    ends at once (Amperstrand/lpac#24); `timeout` read it as data and waited
    to the deadline, as every bundle before that did."""
    tr = Trace()
    tr.answered("AT", echo=echo)
    tr.tx(select(3))
    if echo:
        tr.rx(select(3))
    tr.rx("+CME ERROR: 13")
    if driver_end == "final":
        tr.raw("[lpac] AT final result: +CME ERROR: 13")
    else:
        tr.raw("[lpac] AT command timeout (10000 ms)")
        tr.raw("[lpac] at_csim logic_channel_open: SELECT by AID: no +CSIM response (AT-level failure)")
    tr.result(-1, "euicc_init", 255)
    return tr


@pytest.mark.parametrize("driver_end", ["final", "timeout"])
def test_a_modem_final_result_is_an_answer_not_a_lost_reply(driver_end):
    rep = V.analyze(V.parse_trace(refused(driver_end=driver_end).text()))["sessions"][0]
    cmd = rep["commands"][1]
    assert cmd["outcome"] == "error" and cmd["modem_error"] == "+CME ERROR: 13"
    assert (rep["verdict"], rep["lost"], rep["unfinished"]) == ("clean", 0, 0)
    if driver_end == "timeout":
        # The driver read the line and still waited: said, and dated.
        assert (cmd["waited_ms"], cmd["waited_past_final"]) == (10000, True)
    else:
        assert "waited_ms" not in cmd and "waited_past_final" not in cmd


def test_a_modem_final_result_ends_the_command_at_once_and_the_session_goes_on():
    tr = Trace()
    tr.answered(OPEN, f'+CSIM: 6,"039000"', echo=False)
    tr.tx(select(3))
    tr.rx("+CME ERROR: 13")
    tr.raw("[lpac] AT final result: +CME ERROR: 13")
    # Whatever lpac did next is the next command: nothing is left open.
    tr.answered(close(3), '+CSIM: 4,"9000"', echo=False)
    rep = V.analyze(V.parse_trace(tr.text()))["sessions"][0]
    assert [c["outcome"] for c in rep["commands"]] == ["ok", "error", "ok"]
    assert rep["commands"][1]["modem_error"] == "+CME ERROR: 13"
    assert (rep["verdict"], rep["unfinished"], rep["channels"]["left_open"]) == ("clean", 0, [])


def test_a_cms_error_is_a_final_result_too():
    tr = Trace()
    tr.tx("AT")
    tr.rx("+CMS ERROR: 500")
    tr.raw("[lpac] AT final result: +CMS ERROR: 500")
    cmd = V.analyze(V.parse_trace(tr.text()))["sessions"][0]["commands"][0]
    assert (cmd["outcome"], cmd["modem_error"]) == ("error", "+CMS ERROR: 500")


def test_a_line_that_only_starts_like_a_final_result_is_data():
    """The match is on the whole word: a line the modem prefixes that way
    carries data, and must not end the command."""
    tr = Trace()
    tr.tx("AT")
    tr.rx("+CME ERRORS: 2")
    tr.rx("OK")
    cmd = V.analyze(V.parse_trace(tr.text()))["sessions"][0]["commands"][0]
    assert cmd["outcome"] == "ok"
    assert "modem_error" not in cmd


def test_a_named_final_result_with_no_command_open_is_counted_not_crashed_on():
    tr = Trace()
    tr.answered("AT")
    tr.raw("[lpac] AT final result: +CME ERROR: 13")
    rep = V.analyze(V.parse_trace(tr.text()))["sessions"][0]
    assert rep["commands"][0]["outcome"] == "ok" and rep["unsolicited_lines"] == 1
    assert rep["verdict"] == "clean"


def test_a_final_result_line_alone_ends_the_command():
    """The debug line of the answer was lost from the trace; the driver's own
    line is still there and says what it ended on."""
    tr = Trace()
    tr.tx(select(3))
    tr.raw("[lpac] AT final result: +CME ERROR: 13")
    cmd = V.analyze(V.parse_trace(tr.text()))["sessions"][0]["commands"][0]
    assert (cmd["outcome"], cmd["modem_error"]) == ("error", "+CME ERROR: 13")


def test_the_text_report_names_a_modem_final_result():
    for end, tail in [("timeout", "   (the driver read it and waited 10000 ms to its deadline)"),
                      ("final", "")]:
        code, out = run_text(refused(driver_end=end).text())
        assert code == 0, end
        assert "commands 2: answered 2, timed out 0, with a modem error 1" in out, end
        assert f"SELECT ISD-R (channel 3) -> MODEM ERROR +CME ERROR: 13{tail}" in out, end
        assert ("VERDICT clean: every command was answered, 1 with a modem error "
                "(+CME ERROR: 13); channel state: none left open") in out, end
        assert "NO REPLY" not in out and "lost" not in out.lower(), end


def test_a_plain_error_on_an_open_is_not_marked_unconfirmed_as_before():
    """Not changed on 2026-12-06, and pinned so that it is a choice: a plain
    ERROR to a MANAGE CHANNEL open leaves `open_unconfirmed` False, as it has
    since 2026-12-05. A refused open (`+CME ERROR`) is marked. The two are
    alike in what lpac knows; if they are to read the same, change it here."""
    tr = Trace()
    tr.answered("AT")
    tr.tx(OPEN)
    tr.rx(OPEN)
    tr.rx("ERROR")
    tr.result(-1, "euicc_init", 255)
    rep = V.analyze(V.parse_trace(tr.text()))["sessions"][0]
    assert rep["commands"][1]["outcome"] == "error" and "modem_error" not in rep["commands"][1]
    assert rep["channels"]["open_unconfirmed"] is False and "refused_open" not in rep["channels"]


def test_a_lost_reply_and_a_modem_error_in_one_session_are_told_apart():
    """The starved command is still lost; the refused one is not."""
    tr = Trace()
    tr.answered("AT")
    tr.starved(OPEN, 30000)
    tr.tx("AT")
    tr.rx("+CME ERROR: 13")
    tr.raw("[lpac] AT final result: +CME ERROR: 13")
    rep = V.analyze(V.parse_trace(tr.text()))["sessions"][0]
    assert [(c["outcome"], c.get("modem_error")) for c in rep["commands"]] == [
        ("ok", None), ("timeout", None), ("error", "+CME ERROR: 13")]
    assert (rep["verdict"], rep["lost"]) == ("lost", 1)
    code, out = run_text(tr.text())
    assert code == 1 and "NO REPLY within 30000 ms (no line reached lpac)" in out
    assert "AT -> MODEM ERROR +CME ERROR: 13" in out


# ------------------------------------------------- sessions and their edges
def test_relay_header_then_banner_is_one_session():
    assert len(V.parse_trace(healthy().text())) == 1


def test_two_relay_runs_in_one_input_are_two_sessions():
    text = healthy().text() + healthy(subcommand="notification list").text()
    ss = V.parse_trace(text)
    assert [s.command for s in ss] == ["profile list", "notification list"]
    assert all(s.clock_dips == [] for s in ss)


def test_runs_with_neither_header_nor_banner_split_where_the_stamps_start_over():
    a = "\n".join(line.replace("[lpac] ", "") for line in healthy().lines[2:]) + "\n"
    b = "\n".join(line.replace("[lpac] ", "") for line in healthy().lines[2:]) + "\n"
    ss = V.parse_trace(a + b)
    assert len(ss) == 2
    assert ss[0].split_at_dip is False and ss[1].split_at_dip is True
    out = V.render(V.analyze(ss))
    assert out.count("split where the stamps start over") == 1
    assert all(s.clock_dips == [] for s in ss)


def test_a_stamp_that_goes_backwards_inside_a_reply_is_noted():
    tr = healthy()
    i = next(i for i, line in enumerate(tr.lines) if "AT_DEBUG_RX" in line and line.endswith(": OK"))
    tr.lines.insert(i, f"[lpac] AT_DEBUG_RX({stamp(0.0005)}): OK")
    # the inserted OK ends the first command early; the real OK is then unsolicited
    s = V.parse_trace(tr.text())[0]
    assert s.clock_dips and "stamps go backwards" in V.render(V.analyze([s]))


def test_a_trace_that_ends_inside_a_command_is_not_called_clean():
    tr = healthy()
    tr.lines = tr.lines[:-6]            # before the close
    tr.tx(close(3))                     # the close goes out, and the trace ends
    s = V.parse_trace(tr.text())[0]
    assert s.cmds[-1].outcome == "open"
    rep = V.analyze([s])["sessions"][0]
    assert rep["unfinished"] == 1 and rep["verdict"] == "unreadable"
    out = V.render(V.analyze([s]))
    assert "cannot say: 1 command with no end in the trace" in out
    assert "(no end of this command in the trace)" in out


def test_no_debug_line_and_no_timeout_cannot_say():
    text = "\n".join([f"[relay] lpac profile list {SECRET}",
                      '[lpac] {"type":"lpa","code":0,"message":"success"}', "[relay] lpac exited rc=0"]) + "\n"
    rep = V.analyze(V.parse_trace(text))["sessions"][0]
    assert rep["unreadable"] is True and rep["verdict"] == "unreadable"
    assert "without LPAC_APDU_AT_DEBUG=1" in V.render(V.analyze(V.parse_trace(text)))


def test_no_debug_line_with_timeouts_is_lost_not_clean():
    text = "\n".join([f"[relay] lpac profile list {SECRET}", "[lpac] AT command timeout (10000 ms)",
                      "[lpac] AT command timeout (10000 ms)",
                      '[lpac] {"type":"lpa","code":-1,"message":"es10c_get_profiles_info"}',
                      "[relay] lpac exited rc=255"]) + "\n"
    rep = V.analyze(V.parse_trace(text))["sessions"][0]
    assert rep["unreadable"] is True and rep["lost"] == 2 and rep["verdict"] == "lost"
    out = V.render(V.analyze(V.parse_trace(text)))
    assert "VERDICT 2 commands got no reply, and which is not visible" in out
    assert "channels: not visible" in out


def test_banner_without_any_command_means_no_card_access():
    text = BANNER + "\n" + '[lpac] {"type":"lpa","code":-1,"message":"euicc_init"}\n'
    rep = V.analyze(V.parse_trace(text))["sessions"][0]
    assert rep["no_commands"] is True and rep["unreadable"] is False and rep["verdict"] == "clean"
    assert "VERDICT no AT command was sent" in V.render(V.analyze(V.parse_trace(text)))


def test_a_timeout_with_no_command_open_is_still_a_loss():
    text = BANNER + "\n[lpac] AT command timeout (10000 ms)\n"
    rep = V.analyze(V.parse_trace(text))["sessions"][0]
    assert rep["orphan_timeouts"] == [10000] and rep["lost"] == 1


# ------------------------------------------------------- the daemon log
def test_daemon_log_reads_busybox_and_iso_stamps_as_utc():
    text = "\n".join([
        "Sat Dec  5 11:05:03 2026 daemon.debug wwand[1708]: modem wwmodem_auto: urc[at]: +CSIM: 4,\"6121\"",
        "Dec  5 11:12:16 daemon.debug wwand[1708]: modem wwmodem_auto: urc[at]: +CSIM: 14,\"BF2802A0009000\"",
        "2026-12-05T12:05:18+01:00 daemon.debug wwand[1708]: urc[at]: +CSIM: 516,\"BF2D009000\"",
        "Sat Dec  5 11:12:20 2026 daemon.info wwand[1708]: modem wwmodem_auto: at2: AT+QTEMP",
        "Sat Dec  5 11:12:21 2026 daemon.debug wwand[1708]: modem wwmodem_auto: at2: +CSIM: 4,\"9000\"",
        "daemon.debug wwand[1708]: urc[at]: +CSIM: 4,\"9000\"",   # a log with no stamps at all
    ]) + "\n"
    taken, unstamped = V.parse_daemon_log(text, default_year=2026)
    assert unstamped == 1                       # a taken line with no readable stamp
    assert [t.at.strftime("%H:%M:%S") for t in taken] == ["11:05:03", "11:12:16", "11:05:18"]
    assert [t.length for t in taken] == [4, 14, 516]
    assert taken[2].at.utcoffset().total_seconds() == 0


def test_a_yearless_syslog_stamp_gets_the_year_of_start():
    text = "Sat Dec  5 11:05:03 daemon.debug wwand[1708]: urc[at]: +CSIM: 4,\"6121\"\n"
    taken, unstamped = V.parse_daemon_log(text, default_year=2026)
    assert taken[0].at.year == 2026 and unstamped == 0


def test_taken_reply_is_placed_at_the_starved_command_through_start():
    tr = starved_at_select(channel=2)
    log = logline("11:05:03", '4,"6121"') + "\n"
    out = V.render(V.analyze(V.parse_trace(tr.text()), *V.parse_daemon_log(log, 2026)[:1],
                             start=V.parse_start(START)))
    assert "daemon log: reply taken 2026-12-05T11:05:03Z +CSIM: 4,\"6121\"   <- the answer lpac was waiting for" in out
    assert "VERDICT lost 1 reply: 1 seen taken by the daemon's reader, 0 not in the daemon log" in out


def test_a_taken_reply_from_another_minute_is_not_placed():
    tr = starved_at_select(channel=2)
    log = logline("10:45:03", '4,"6121"') + "\n"
    out = V.render(V.analyze(V.parse_trace(tr.text()), *V.parse_daemon_log(log, 2026)[:1],
                             start=V.parse_start(START)))
    assert "reply taken" not in out
    assert "daemon log: no +CSIM line in that second" in out
    assert "VERDICT lost 1 reply: 0 seen taken by the daemon's reader, 1 not in the daemon log" in out


def test_without_start_the_log_is_read_but_nothing_is_placed():
    tr = starved_at_select(channel=2)
    log = logline("11:05:03", '4,"6121"') + "\n"
    out = V.render(V.analyze(V.parse_trace(tr.text()), *V.parse_daemon_log(log, 2026)[:1]))
    assert "reply taken" not in out and "no +CSIM line in that second" not in out
    assert "the daemon log was read, but it has no clock in common with the trace (no --start" in out
    assert "== daemon log: 1 taken +CSIM reply" in out and "no --start, so none is placed" in out


def test_start_belongs_to_the_first_session_only():
    text = healthy().text() + starved_at_select(channel=2).text()
    log = logline("11:05:03", '4,"6121"') + "\n"
    report = V.analyze(V.parse_trace(text), *V.parse_daemon_log(log, 2026)[:1], start=V.parse_start(START))
    assert [s["verdict"] for s in report["sessions"]] == ["clean", "lost"]
    assert "taken" not in report["sessions"][1]["commands"][3]
    out = V.render(report)
    assert out.count("reply taken") <= 1 and "no clock in common" in out


def test_start_needs_a_zone():
    assert V.parse_start("2026-12-05T11:05:02.5Z") == V.parse_start("2026-12-05T12:05:02.5+01:00")
    with pytest.raises(ValueError, match="needs a zone"):
        V.parse_start("2026-12-05T11:05:02")
    with pytest.raises(ValueError, match="not a time I can read"):
        V.parse_start("yesterday")


@pytest.mark.parametrize("text, micros", [
    ("2026-12-05T11:05:02Z", 0),
    ("2026-12-05T11:05:02.500Z", 500000),
    ("2026-12-05T11:05:02.123456Z", 123456),
    ("2026-12-05T11:05:02.5+00:00", 500000),
    ("2026-12-05T12:05:02.5+01:00", 500000),
    ("2026-12-05T10:05:02.5-01:00", 500000),
    ("2026-12-05T11:05:02.5Z", 500000),
    ("2026-12-05T11:05:02.5z", 500000),
    ("2026-12-05T11:05:02.123456789Z", 123456),
])
def test_start_shapes_the_oldest_supported_python_reads(text, micros):
    """`--start` in every fraction length a stamp can carry. Python 3.10's
    fromisoformat takes a fraction of exactly 3 or 6 digits: the first push of
    this tool refused its own documented example, `02.5Z`, on the 3.10 leg of
    CI (2026-12-05) while 3.12 was green."""
    assert V.parse_start(text) == dt.datetime(2026, 12, 5, 11, 5, 2, micros, tzinfo=dt.timezone.utc)


# --------------------------------------------------------- the exit status
def test_exit_codes():
    assert V.EXIT_CLEAN == 0 and V.EXIT_LOST == 1 and V.EXIT_UNSAYABLE == 2 and V.EXIT_USAGE == 3


@pytest.mark.parametrize("builder, code", [
    (lambda: healthy(), 0),
    (lambda: starved_at_select(), 1),
    (lambda: starved_at_select(close_starved=True), 1),
])
def test_exit_status_of_a_trace_on_stdin(builder, code):
    assert run_text(builder().text())[0] == code


def test_exit_2_when_nothing_can_be_said_and_1_when_a_timeout_is_visible_without_debug_lines():
    bare = "[relay] lpac profile list\n"
    assert run_text(bare)[0] == 2
    assert run_text(bare + "[lpac] AT command timeout (10000 ms)\n")[0] == 1


def test_exit_3_for_usage_and_input_errors():
    assert run("--no-such-flag").returncode == 3
    assert run("--start", "2026-12-05T11:05:02").returncode == 3
    assert "needs a zone" in run("--start", "2026-12-05T11:05:02").stderr
    assert run("--trace", "/nonexistent/file").returncode == 3


def test_exit_0_when_lpac_sent_no_at_command():
    assert run_text(BANNER + "\n")[0] == 0


# ---------------------------------------------------------- what is printed
def test_text_report_of_a_healthy_session():
    code, out = run_text(healthy().text())
    assert code == 0
    assert "== session 1: profile list" in out
    assert "lpac result: code 0 (success); exited rc=0" in out
    assert "commands 7: answered 7, timed out 0" in out
    assert "MANAGE CHANNEL open -> OK   SW 9000   channel 3" in out
    assert "SELECT ISD-R (channel 3) -> OK   SW 6121" in out
    assert "channels: opened [3], closed [3] -> none left open" in out
    assert "VERDICT clean: every command was answered; channel state: none left open" in out


def test_text_report_of_a_starved_session():
    code, out = run_text(starved_at_select(channel=3, close_starved=True).text())
    assert code == 1
    assert "commands 5: answered 3, timed out 2" in out
    assert out.count("NO REPLY within 30000 ms (no line reached lpac)") == 1
    assert out.count("NO REPLY within 3000 ms (no line reached lpac)") == 1
    assert "lpac said: at_csim logic_channel_open: SELECT by AID" in out
    assert "channels: opened [3], closed none -> left open: [3]" in out
    assert "VERDICT lost 2 replies: no daemon log was read; channel state: left open: [3]" in out


def test_replies_are_cut_to_eight_hex_characters_unless_full_hex():
    def reply(*extra: str) -> str:
        r = run("--trace", "-", "--json", *extra, stdin=healthy().text())
        assert r.returncode == 0
        return json.loads(r.stdout)["sessions"][0]["commands"][5]["reply"]

    assert reply() == '+CSIM: "BF2D0000…"'
    assert reply("--full-hex") == f'+CSIM: "{PROFILE_LIST}"'
    assert PROFILE_LIST not in run_text(healthy().text())[1]


def test_json_report():
    r = run("--trace", "-", "--json", stdin=starved_at_select().text())
    report = json.loads(r.stdout)
    assert r.returncode == 1
    assert sorted(report) == ["daemon_log", "sessions"]
    s = report["sessions"][0]
    assert s["command"] == "profile list" and s["exit_rc"] == 255
    assert (s["result_code"], s["result_message"]) == (-1, "euicc_init")
    sel = s["commands"][3]
    assert sel["n"] == 4 and sel["kind"] == "SELECT ISD-R" and sel["channel"] == 2
    assert sel["outcome"] == "timeout" and (sel["waited_ms"], sel["reached_lpac"]) == (30000, 0)
    assert s["channels"] == {"opened": [2], "closed": [2], "left_open": [], "open_unconfirmed": False}
    assert (s["verdict"], s["lost"], s["unfinished"], s["unreadable"]) == ("lost", 1, 0, False)
    assert report["daemon_log"] is None


def test_trace_file_and_daemon_log_file_as_arguments(tmp_path):
    tr = starved_at_select(channel=2)
    (tmp_path / "trace.txt").write_text(tr.text())
    (tmp_path / "logread.txt").write_text(logline("11:05:03", '4,"6121"') + "\n")
    r = run("--trace", str(tmp_path / "trace.txt"), "--daemon-log", str(tmp_path / "logread.txt"),
            "--start", START)
    assert r.returncode == 1
    assert "<- the answer lpac was waiting for" in r.stdout
    assert "== daemon log: 1 taken +CSIM reply (2026-12-05T11:05:03Z .. 2026-12-05T11:05:03Z); 1 placed" in r.stdout


def test_input_that_is_not_lpac_output_says_so():
    code, out = run_text("hello\nworld\n")
    assert (code, out.strip()) == (2, "no lpac session in the input")


def test_usage_error_goes_to_stderr_and_prints_no_report():
    r = run("--start", "2026-12-05T11:05:02")
    assert r.stdout == "" and "needs a zone" in r.stderr


# --------------------------------------------------------------- privacy
@pytest.mark.parametrize("extra", [[], ["--json"], ["--full-hex"]])
def test_the_subcommand_arguments_never_appear_in_the_output(extra):
    """A relay header carries a matching ID, an IMEI, an activation code."""
    code, out = run_text(starved_at_select().text(), *extra)
    assert code == 1
    assert "profile list" in out
    assert SECRET not in out


def test_a_long_matching_id_shape_never_appears_in_the_output():
    matching_id = "99" * 10 + "PLACEHOLDER"
    text = starved_at_select().text().replace(SECRET, f"--matching-id {matching_id} --imei 000000000000000")
    for extra in ([], ["--json"]):
        out = run_text(text, *extra)[1]
        assert matching_id not in out and "000000000000000" not in out
        assert "profile list" in out


# ------------------------------------------------------------ the tool itself
def test_the_tool_needs_only_the_standard_library():
    tree = ast.parse(TOOL.read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= {"argparse", "datetime", "json", "re", "sys", "typing", "__future__"}


def test_the_tool_only_ever_opens_a_file_to_read_it():
    """It is a reader. With the imports pinned to the standard library, the
    one call through which it could write is open(); it never opens for
    writing."""
    tree = ast.parse(TOOL.read_text())
    opened = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
              and isinstance(node.func, ast.Name) and node.func.id == "open"]
    assert opened
    for node in opened:
        modes = [kw.value.value for kw in node.keywords if kw.arg == "mode"]
        modes += [ast.literal_eval(a) for a in node.args[1:2]]
        assert all(m in ("r", "rb") for m in modes), modes
