"""Unit tests for the eSIM card writer (CI-safe: no reader, no card, no lpac).

Every card interaction goes through ``card_writer._run``, which the
``card`` fixture replaces with a stateful model of stock lpac v2.3.0:
JSON-lines output, the ECP enable quirk (refresh flag 1 fails, flag 0 works)
and a notification that can survive its own successful ``process``.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from esim import card_writer as cw

# Real ATR shapes: a removable eUICC that comes up T=0, and a T=1 JavaCard.
ATR_T0 = "3B 9F 96 80 1F C7 80 31 E0 73 FE 21 1B 57 AA 86 60 F3 03 00 07 5B"
ATR_T1 = "3B D5 18 FF 81 91 FE 1F C3 80 73 C8 21 10 0A"

EID = "89000000000000000000000000000001"
OTHER_EID = "89000000000000000000000000000002"
OLD_ICCID, NEW_ICCID = "89000000000000000001", "89000000000000000002"
OLD_AID, NEW_AID = "A0000005591010FFFFFFFF8900001200", "A0000005591010FFFFFFFF8900001300"
HOST, MATCHING_ID = "esim.example.invalid", "ABCDEFGH0123456789ABCDEFGH"
CODE = f"LPA:1${HOST}${MATCHING_ID}"

# (name, card present, ATR): two readers, the card in the second one.
READERS = [("Example Reader A 00 00", False, None), ("Example Reader B 01 00", True, ATR_T0)]


def _profile(iccid: str, aid: str, state: str = "disabled", nick: str | None = None) -> dict:
    return {"iccid": iccid, "isdpAid": aid, "profileState": state, "profileNickname": nick,
            "serviceProviderName": "Example", "profileName": "Example eSIM"}


def _note(seq: int, op: str, iccid: str, host: str = "smdp.example.invalid") -> dict:
    return {"seqNumber": seq, "profileManagementOperation": op, "notificationAddress": host, "iccid": iccid}


class FakeCard:
    """What ``_run`` sees: records every call and answers like lpac + pcsc_scan."""

    def __init__(self, readers=None, download_ok=True, ecp_quirk=True, sticky=(), fail_notify=()):
        self.readers = list(readers if readers is not None else READERS)
        self.download_ok = download_ok
        self.ecp_quirk = ecp_quirk
        self.sticky, self.fail_notify = set(sticky), set(fail_notify)
        self.fail_notify_list = False
        self.stderr_leak = ""  # what debug switches in the environment make lpac print
        self.eid = EID
        self.profiles = [_profile(OLD_ICCID, OLD_AID, "enabled")]
        self.notifications = [_note(0, "install", OLD_ICCID)]
        self.calls: list[dict] = []

    def lpac_calls(self, *prefix: str) -> list[list[str]]:
        """Recorded lpac argvs (binary name stripped) starting with `prefix`."""
        return [c["cmd"][1:] for c in self.calls
                if c["cmd"][0] != "pcsc_scan" and c["cmd"][1:1 + len(prefix)] == list(prefix)]

    def run(self, cmd, env=None, timeout=cw.READ_TIMEOUT):
        env = env or {}
        self.calls.append({"cmd": list(cmd), "ifid": env.get(cw.ENV_IFID), "name": env.get(cw.ENV_NAME),
                           "timeout": timeout, "apdu": env.get("LPAC_APDU"), "http": env.get("LPAC_HTTP"),
                           "ignore": env.get("LPAC_APDU_PCSC_DRV_IGNORE_NAME")})
        out = self._scan_text() if cmd[0] == "pcsc_scan" else self._lpac(cmd[1:])
        # HTTP debug output appears for the two commands that talk to a server.
        http = cmd[1:3] in (["profile", "download"], ["notification", "process"])
        return subprocess.CompletedProcess(cmd, 0, out, self.stderr_leak if http else "")

    def _scan_text(self) -> str:
        out = ["PC/SC device scanner", "Scanning present readers..."]
        for i, (name, present, atr) in enumerate(self.readers):
            out += [f" Reader {i}: {name}", "  Event number: 0",
                    f"  Card state: Card {'inserted' if present else 'removed'}, "]
            if present and atr:
                out.append(f"  ATR: {atr}")
        return "\n".join(out) + "\n"

    def _lines(self, progress=(), final=None, kind="lpa"):
        rows = [{"type": "progress", "payload": {"code": 0, "message": m}} for m in progress]
        rows.append({"type": kind, "payload": final or {"code": 0, "message": "success", "data": None}})
        return "\n".join(json.dumps(r) for r in rows) + "\n"

    def _fail(self, message):
        return self._lines(final={"code": -1, "message": message, "data": "unknown"})

    def _lpac(self, a: list[str]) -> str:
        if a[:3] == ["driver", "apdu", "list"]:
            data = [{"env": str(i), "name": n} for i, (n, _, _) in enumerate(self.readers)]
            return self._lines(final={"code": 0, "message": "success", "data": data}, kind="driver")
        if a == ["chip", "info"]:
            return self._lines(final={"code": 0, "message": "success", "data": {
                "eidValue": self.eid, "EUICCInfo2": {"svn": "2.2.2", "euiccFirmwareVer": "4.2.0",
                                                     "extCardResource": {"freeNonVolatileMemory": 1}}}})
        if a == ["profile", "list"]:
            return self._lines(final={"code": 0, "message": "success", "data": list(self.profiles)})
        if a == ["notification", "list"]:
            if self.fail_notify_list:
                return self._fail("es10c_list_notification")
            return self._lines(final={"code": 0, "message": "success", "data": list(self.notifications)})
        if a[:2] == ["profile", "download"]:
            if not self.download_ok:
                return self._lines(["es9p_initiate_authentication"],
                                   {"code": -1, "message": "es10b_authenticate_server", "data": ""})
            self.profiles.append(_profile(NEW_ICCID, NEW_AID))
            self.notifications.append(_note(2, "install", NEW_ICCID, HOST))
            return self._lines(["es10b_get_euicc_challenge_and_info", "es10b_load_bound_profile_package"])
        if a[:2] == ["profile", "nickname"]:
            for p in self.profiles:
                if p["iccid"] == a[2]:
                    p["profileNickname"] = a[3]
            return self._lines()
        if a[:2] == ["profile", "enable"]:
            if self.ecp_quirk and a[3] == "1":
                return self._fail("es10c_enable_profile")
            chosen = next(p for p in self.profiles if a[2] in (p["iccid"], p["isdpAid"]))
            for p in self.profiles:
                if p is not chosen and p["profileState"] == "enabled":
                    p["profileState"] = "disabled"
                    self.notifications.append(_note(10, "disable", p["iccid"]))
            chosen["profileState"] = "enabled"
            self.notifications.append(_note(11, "enable", chosen["iccid"], HOST))
            return self._lines()
        if a[:2] == ["notification", "process"]:
            seq = int(a[2])
            if seq in self.fail_notify:
                return self._fail("es9p_handle_notification")
            if seq not in self.sticky:
                self.notifications = [n for n in self.notifications if n["seqNumber"] != seq]
            return self._lines()
        if a == ["notification", "remove", "-a"]:
            self.notifications.clear()
            return self._lines()
        raise AssertionError(f"unexpected lpac call {a}")


@pytest.fixture
def card(monkeypatch):
    fake = FakeCard()
    monkeypatch.setattr(cw, "_run", fake.run)
    monkeypatch.setattr(cw, "_isatty", lambda: False)
    monkeypatch.setattr(cw.shutil, "which", lambda name: name)  # pretend every tool is installed
    monkeypatch.setenv("LPAC", sys.executable)
    monkeypatch.delenv(cw.ENV_MSS, raising=False)
    monkeypatch.delenv(cw.ENV_FIXED_LPAC, raising=False)
    return fake


def _code_file(workdir, text=CODE) -> str:
    path = Path(workdir) / "lpa.txt"
    path.write_text(text + "\n")
    return str(path)


def _install(workdir, *extra, code_file=None):
    return cw.main(["install", "--lpa-file", code_file or _code_file(workdir), "--expect-eid", EID,
                    "--workdir", str(workdir), *extra])


def _exit(argv, code):
    with pytest.raises(SystemExit) as e:
        cw.main(argv)
    assert e.value.code == code


# ---------------------------------------------------------------- pure


def test_parse_lpa_shapes():
    assert cw.parse_lpa(CODE) == (HOST, MATCHING_ID, None)
    assert cw.parse_lpa("LPA:1$h.example$id$1234") == ("h.example", "id", "1234")
    assert cw.parse_lpa("LPA:1$h.example$id$") == ("h.example", "id", None)
    for bad in ("https://example.invalid/x", "LPA:2$h$id", "LPA:1$h", "", "LPA:1$$id"):
        with pytest.raises(ValueError):
            cw.parse_lpa(bad)


def test_mask_lpa_never_shows_the_code():
    text = cw.mask_lpa(HOST, MATCHING_ID, None)
    assert MATCHING_ID not in text and "…" + MATCHING_ID[-4:] in text


def test_atr_protocol_reads_td1():
    assert cw.atr_protocol(ATR_T0) == 0
    assert cw.atr_protocol(ATR_T1) == 1
    assert cw.atr_protocol("3B 00") == 0  # no TD1: T=0 by default
    assert cw.atr_protocol("zz") is None and cw.atr_protocol("") is None


def test_parse_pcsc_scan_takes_the_last_state_per_reader():
    text = (" Reader 0: A 00 00\n  Card state: Card inserted, \n Reader 1: B 01 00\n"
            "  Card state: Card removed, \n  ATR: 3B 00\n Reader 0: A 00 00\n  Card state: Card removed, \n")
    assert cw.parse_pcsc_scan(text) == {"A 00 00": {"present": False}, "B 01 00": {"present": False, "atr": "3B 00"}}


@pytest.mark.parametrize("env,refused", [
    ({}, False), ({cw.ENV_MSS: "120"}, False), ({cw.ENV_MSS: "250"}, False),
    ({cw.ENV_MSS: "255"}, True), ({cw.ENV_MSS: "255", cw.ENV_FIXED_LPAC: "1"}, False),
    ({cw.ENV_MSS: "abc"}, True),
])
def test_mss_guard(env, refused):
    assert (cw.mss_guard(env) is not None) is refused


def test_eid_gate():
    assert cw.eid_gate(EID, EID) is None
    assert cw.eid_gate(EID, EID.lower()) is None
    refusal = cw.eid_gate(EID, OTHER_EID)
    assert refusal and OTHER_EID not in refusal and EID in refusal
    no_expect = cw.eid_gate(EID, None)
    assert no_expect and "Nothing was spent" in no_expect


def test_confirm_matches_needs_the_tail():
    assert cw.confirm_matches(EID, EID[-4:]) and cw.confirm_matches(EID, EID)
    assert not cw.confirm_matches(EID, EID[-3:]) and not cw.confirm_matches(EID, "yes")


def test_enable_variants_and_notification_order():
    variants = cw.enable_variants(_profile(NEW_ICCID, NEW_AID))
    assert variants == [(NEW_ICCID, "1"), (NEW_ICCID, "0"), (NEW_AID, "1"), (NEW_AID, "0")]
    pending = [_note(1, "install", "x"), _note(3, "enable", NEW_ICCID), _note(2, "install", NEW_ICCID)]
    assert [n["seqNumber"] for n in cw.notification_order(pending, NEW_ICCID)] == [2, 3, 1]


def test_new_profile_iccid_and_redact():
    before, after = [_profile("1", "a")], [_profile("1", "a"), _profile("2", "b")]
    found = cw.new_profile_iccid(before, after)
    assert found is not None and found["iccid"] == "2"
    assert cw.new_profile_iccid(after, after) is None
    assert cw.redact_args(["profile", "download", "-a", CODE, "-c", "x"], [CODE]) == \
        ["profile", "download", "-a", cw.REDACTED, "-c", cw.REDACTED]
    assert cw.redact_args(["-m", MATCHING_ID], [MATCHING_ID]) == ["-m", cw.REDACTED]


def test_select_reader_rules():
    def readers(spec):
        return [cw.Reader(i, n, present, atr) for i, (n, present, atr) in enumerate(spec)]

    picked, why = cw.select_reader(readers(READERS))
    assert picked is not None and picked.index == 1 and "T=0" in why
    assert cw.select_reader([])[1].startswith("no PC/SC readers")
    assert "no reader holds a card" in cw.select_reader(readers([("A", False, None)]))[1]
    assert "presence unknown" in cw.select_reader(readers([("A", None, None)]))[1]
    assert "T=1" in cw.select_reader(readers([("A", True, ATR_T1)]))[1]
    assert "pass --reader" in cw.select_reader(readers([("A", True, ATR_T0), ("B", True, ATR_T0)]))[1]
    by_name = cw.select_reader(readers(READERS), "Reader A")[0]
    assert by_name is not None and by_name.index == 0
    assert cw.select_reader(readers(READERS), "9")[0] is None


def test_diagnose_names_the_failure():
    assert "no card" in cw.diagnose(cw.LpacResult("chip info", [], -1, None, [], "SCardConnect() failed: 8010000C"))
    assert "T=1" in cw.diagnose(cw.LpacResult("chip info", [], -1, None, [], "SCardConnect() failed: 8010000F"))
    assert "crashed" in cw.diagnose(cw.LpacResult("chip info", [], -11, None, [], ""))


# ---------------------------------------------------------------- through the CLI


def test_readers_picks_the_card(card, capsys):
    assert cw.main(["readers"]) == cw.EXIT_OK
    assert "[1] Example Reader B 01 00: card inserted T=0" in capsys.readouterr().out


def test_every_card_call_carries_both_reader_variables(card, capsys, tmp_path):
    assert cw.main(["info", "--workdir", str(tmp_path)]) == cw.EXIT_OK
    out = capsys.readouterr().out
    assert f"EID {EID}" in out and OLD_ICCID in out and "notifications pending: 1" in out
    assert (tmp_path / "info.json").exists()
    card_calls = [c for c in card.calls if c["cmd"][1:3] == ["chip", "info"]]
    assert card_calls and all(c["ifid"] == "1" and c["name"] == "Example Reader B 01 00" for c in card_calls)
    assert card.calls[0]["ifid"] is None  # the reader listing itself carries no selection


def test_install_refuses_a_foreign_eid_before_spending(card, tmp_path):
    _exit(["install", "--lpa-file", _code_file(tmp_path), "--expect-eid", OTHER_EID], cw.EXIT_EID)
    assert card.lpac_calls("profile", "download") == []


def test_lpac_pins_its_drivers_and_ignores_an_inherited_reader_choice(card, monkeypatch):
    monkeypatch.setenv("LPAC_APDU", "at")  # exported for router work
    monkeypatch.setenv(cw.ENV_IFID, "0")  # left in a profile
    monkeypatch.setenv("LPAC_APDU_PCSC_DRV_IGNORE_NAME", "Example Reader B")
    assert cw.main(["info", "--json"]) == cw.EXIT_OK
    lpac_calls = [c for c in card.calls if c["cmd"][0] != "pcsc_scan"]
    assert {c["apdu"] for c in lpac_calls} == {"pcsc"} and {c["http"] for c in lpac_calls} == {"curl"}
    assert all(c["ignore"] is None for c in lpac_calls)
    assert [c["ifid"] for c in lpac_calls if c["cmd"][1:3] == ["chip", "info"]] == ["1"]


def test_secrets_are_scrubbed_from_stderr_and_the_evidence(card, capsys, tmp_path):
    card.download_ok = False
    card.stderr_leak = f"[DEBUG] authenticate {CODE} id {MATCHING_ID}\n"
    _exit(["install", "--lpa-file", _code_file(tmp_path), "--expect-eid", EID, "--workdir", str(tmp_path)],
          cw.EXIT_DOWNLOAD)
    err = capsys.readouterr().err
    assert CODE not in err and MATCHING_ID not in err and cw.REDACTED in err
    logs = "".join(p.read_text() for p in tmp_path.iterdir() if p.name != "lpa.txt")
    assert CODE not in logs and MATCHING_ID not in logs


def test_debug_output_on_later_calls_never_reaches_the_log(card, capsys, tmp_path):
    card.stderr_leak = f"[DEBUG] {CODE} id {MATCHING_ID}\n"
    assert _install(tmp_path) == cw.EXIT_OK
    assert card.lpac_calls("notification", "process")  # the calls whose stderr leaks all ran
    out = capsys.readouterr().out
    logs = "".join(p.read_text() for p in tmp_path.iterdir() if p.name != "lpa.txt")
    assert CODE not in logs and MATCHING_ID not in logs and CODE not in out


def test_info_json_is_one_document(card, capsys, tmp_path):
    assert cw.main(["info", "--json", "--workdir", str(tmp_path)]) == cw.EXIT_OK
    doc = json.loads(capsys.readouterr().out)
    assert doc["eid"] == EID and doc["evidence"] == str(tmp_path)


def test_enable_exits_6_when_notifications_cannot_be_read_afterwards(card, tmp_path):
    card.fail_notify_list = True
    _exit(["enable", OLD_ICCID, "--workdir", str(tmp_path)], cw.EXIT_POST)
    assert card.lpac_calls("profile", "enable") == \
        [["profile", "enable", OLD_ICCID, "1"], ["profile", "enable", OLD_ICCID, "0"]]


def test_readers_tolerate_an_unexpected_listing_shape(monkeypatch):
    odd = cw.LpacResult("driver apdu list", [], 0, {"code": 0, "data": {"env": "0"}}, [], "")
    monkeypatch.setattr(cw, "lpac", lambda *a, **k: odd)
    assert cw.lpac_readers() == []


def test_install_without_expect_eid_needs_a_terminal(card, tmp_path):
    _exit(["install", "--lpa-file", _code_file(tmp_path)], cw.EXIT_EID)
    assert card.lpac_calls("profile", "download") == []


def test_install_with_a_terminal_confirms_on_the_eid_tail(card, monkeypatch, tmp_path):
    answers = iter(["nope", EID[-4:]])
    monkeypatch.setattr(cw, "_isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
    assert _install(tmp_path) == cw.EXIT_OK
    assert card.lpac_calls("profile", "download")


def test_install_dry_run_stops_before_the_download(card, capsys, tmp_path):
    assert _install(tmp_path, "--label", "U", "--dry-run") == cw.EXIT_OK
    assert card.lpac_calls("profile", "download") == []
    assert "stopping before the download" in capsys.readouterr().out


def test_install_happy_path_with_the_ecp_enable_quirk(card, capsys, tmp_path):
    assert _install(tmp_path, "--label", "U") == cw.EXIT_OK
    out = capsys.readouterr().out
    assert f"label: {NEW_ICCID} -> U" in out and f"enable {NEW_ICCID} 0" in out
    assert card.lpac_calls("profile", "enable") == \
        [["profile", "enable", NEW_ICCID, "1"], ["profile", "enable", NEW_ICCID, "0"]]
    # the new profile's notifications first, then the rest, oldest first
    assert [c[2] for c in card.lpac_calls("notification", "process")] == ["2", "11", "0", "10"]
    assert card.notifications == []
    assert [(p["profileState"], p["profileNickname"]) for p in card.profiles] == [("disabled", None), ("enabled", "U")]
    # the secrets reach lpac and nothing else: not the terminal, not the evidence
    assert MATCHING_ID not in out and CODE not in out
    logs = "".join(p.read_text() for p in tmp_path.iterdir() if p.name != "lpa.txt")
    assert MATCHING_ID not in logs and CODE not in logs and cw.REDACTED in logs


def test_install_failure_exits_5_and_touches_nothing_else(card, capsys, tmp_path):
    card.download_ok = False
    _exit(["install", "--lpa-file", _code_file(tmp_path), "--expect-eid", EID, "--workdir", str(tmp_path)],
          cw.EXIT_DOWNLOAD)
    assert "es10b_authenticate_server" in capsys.readouterr().err
    assert card.lpac_calls("profile", "nickname") == [] and card.lpac_calls("profile", "enable") == []
    assert (tmp_path / "lpa.txt").exists()  # a failed download keeps the code for the diagnosis


def test_sticky_notification_is_cleared_once_every_entry_was_delivered(card, tmp_path):
    card.sticky = {0}
    assert _install(tmp_path) == cw.EXIT_OK
    assert card.lpac_calls("notification", "remove") == [["notification", "remove", "-a"]]


def test_undelivered_notification_keeps_the_queue_and_exits_6(card, capsys, tmp_path):
    card.fail_notify = {0}
    assert _install(tmp_path) == cw.EXIT_POST
    assert card.lpac_calls("notification", "remove") == []
    assert [n["seqNumber"] for n in card.notifications] == [0]
    assert "1 notification(s) undelivered" in capsys.readouterr().err


def test_unsafe_mss_blocks_the_install(card, monkeypatch, tmp_path):
    monkeypatch.setenv(cw.ENV_MSS, "255")
    _exit(["install", "--lpa-file", _code_file(tmp_path), "--expect-eid", EID], cw.EXIT_USAGE)
    assert card.calls == []


def test_bad_qr_text_never_reaches_lpac(card, tmp_path):
    _exit(["install", "--lpa-file", _code_file(tmp_path, "https://example.invalid/not-a-code"),
           "--expect-eid", EID, "--workdir", str(tmp_path)], cw.EXIT_USAGE)
    assert card.lpac_calls("profile", "download") == []


def test_explicit_smdp_and_matching_id_are_redacted(card, tmp_path):
    assert cw.main(["install", "--smdp", HOST, "--matching-id", MATCHING_ID, "--expect-eid", EID,
                    "--workdir", str(tmp_path)]) == cw.EXIT_OK
    assert card.lpac_calls("profile", "download") == [["profile", "download", "-s", HOST, "-m", MATCHING_ID]]
    logs = "".join(p.read_text() for p in tmp_path.iterdir())
    assert MATCHING_ID not in logs


def test_scan_writes_a_0600_file_and_deletes_frames(monkeypatch, tmp_path):
    calls = []

    def run(cmd, env=None, timeout=cw.READ_TIMEOUT):
        calls.append(cmd)
        if cmd[0] == "ffmpeg":
            (tmp_path / "frame.jpg").write_bytes(b"x")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 0, CODE + "\n", "")

    monkeypatch.setattr(cw, "_run", run)
    monkeypatch.setattr(cw.shutil, "which", lambda name: name)
    assert cw.main(["scan", "--frames", "2", "--workdir", str(tmp_path)]) == cw.EXIT_OK
    out = tmp_path / "lpa.txt"
    assert out.read_text().strip() == CODE and (out.stat().st_mode & 0o777) == 0o600
    assert not (tmp_path / "frame.jpg").exists()


def test_command_is_wired_into_the_conwrt_cli(monkeypatch, capsys):
    from conwrt import cli
    args = cli._build_parser().parse_args(["esim-card", "info", "--json"])
    assert args.card_command == "info" and args.func is cw.cmd_esim_card
    # through the package entry point: a known command dispatches instead of falling back to flash
    monkeypatch.setattr(cw, "lpac_bin", lambda: sys.executable)  # CI has no lpac on PATH
    monkeypatch.setattr(cw, "lpac_readers", lambda: [])
    monkeypatch.setattr(sys, "argv", ["conwrt", "esim-card", "readers"])
    import conwrt
    assert conwrt.main() == cw.EXIT_OK
    assert "no PC/SC readers" in capsys.readouterr().out


def test_the_cli_builds_without_the_esim_package(monkeypatch):
    """The ipk ships conwrt/ alone; its CLI must still come up."""
    from conwrt import cli
    monkeypatch.setitem(sys.modules, "esim", None)  # importing `esim` now raises ImportError
    parser = cli._build_parser()
    assert "esim-card" not in [a.dest for a in parser._actions]  # simply absent, no crash
    assert parser.parse_args(["list"]).command == "list"
