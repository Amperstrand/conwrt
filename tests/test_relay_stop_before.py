"""tools/nadanada/esim-http-relay/relay.py — NADANADA_RELAY_STOP_BEFORE.

`lpac profile download` has no "is this order still alive?" mode: on an alive order it
fetches the package and runs the load, which is the paid attempt. The relay can answer one
ES9+ request itself and never send it to the SM-DP+; with getBoundProfilePackage that
leaves authenticateClient as the last thing that reaches the server.

The relay is run here against an `ssh` stand-in and a stand-in urlopen; nothing touches
the network or a unit.
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

RELAY = Path(__file__).resolve().parents[1] / "tools" / "nadanada" / "esim-http-relay" / "relay.py"
DP = "https://smdp.example/gsma/rsp2/es9plus"
AUTH = f"{DP}/authenticateClient"
GBP = f"{DP}/getBoundProfilePackage"
STOP = {"NADANADA_RELAY_STOP_BEFORE": "getBoundProfilePackage"}


def _relay(monkeypatch):
    """The relay module, loaded without running it: import must not start a transport."""
    def _refuse(*_args, **_kwargs):
        raise AssertionError("relay.py started a transport on import")

    monkeypatch.setattr(subprocess, "Popen", _refuse)
    spec = importlib.util.spec_from_file_location("relay", RELAY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(subprocess, "Popen", _REAL_POPEN)   # … then lets main() start the stand-in
    return mod


_REAL_POPEN = subprocess.Popen


def _unit(tmp_path, monkeypatch, urls, echo="'[unit-side] ' + line"):
    """An `ssh` stand-in on PATH: the unit's lpac asks for URLS in turn and prints ECHO applied
    to each answer it is fed (the real unit's lpac reads it and says nothing). Exits 3."""
    fake_ssh = tmp_path / "ssh"
    asks = ""
    for u in urls:
        asks += ("print(json.dumps({'type': 'http', 'payload': {'url': %r, 'tx': '0102', "
                 "'headers': ['X-User-Identity: abc']}}), flush=True)\n" % u)
        asks += f"line = sys.stdin.readline().rstrip()\nprint({echo}, flush=True)\n"
    fake_ssh.write_text("#!/usr/bin/env python3\nimport json, sys\n" + asks + "sys.exit(3)\n")
    fake_ssh.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")


def _server(monkeypatch, mod, sent):
    """A stand-in urlopen: records each URL it is asked for and answers 'server-answer'."""
    def _urlopen(req, context, timeout):
        sent.append(req.full_url)
        return SimpleNamespace(read=lambda: b"server-answer", status=200)
    monkeypatch.setattr(mod.urllib.request, "urlopen", _urlopen)


def _run(monkeypatch, argv, **environ):
    for key, value in environ.items():
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    monkeypatch.setattr(sys, "argv", ["relay.py", "--", *argv])


def _fed(out):
    """The answers the unit was fed on stdin, decoded: [(rcode, body)] in order."""
    rows = []
    for line in out.splitlines():
        if line.startswith("[lpac] [unit-side] "):
            j = json.loads(line[len("[lpac] [unit-side] "):])
            rows.append((j["payload"]["rcode"], bytes.fromhex(j["payload"]["rx"])))
    return rows


def test_the_stopped_request_is_never_sent_and_the_unit_gets_the_relay_s_failure(monkeypatch, capsys, tmp_path):
    mod = _relay(monkeypatch)
    _unit(tmp_path, monkeypatch, [GBP])
    sent = []
    _server(monkeypatch, mod, sent)
    _run(monkeypatch, ["profile", "download", "-s", "smdp.example", "-m", "1234"], **STOP)
    with pytest.raises(SystemExit) as stopped:
        mod.main()
    assert stopped.value.code == 3

    assert sent == [], "the stopped request reached the SM-DP+"
    out = capsys.readouterr().out
    assert f"[relay] {GBP} -> not sent: stopped before getBoundProfilePackage" in out
    assert len(_fed(out)) == 1
    rcode, raw = _fed(out)[0]
    assert rcode == 200
    status = json.loads(raw)["header"]["functionExecutionStatus"]
    assert status["status"] == "Failed"
    assert status["statusCodeData"]["message"] == \
        "stopped by the relay before getBoundProfilePackage (NADANADA_RELAY_STOP_BEFORE)"
    assert "[relay] lpac exited rc=3" in out


def test_everything_before_the_stop_still_reaches_the_server(monkeypatch, capsys, tmp_path):
    """The point of the stop: authenticateClient is the last thing the SM-DP+ sees."""
    mod = _relay(monkeypatch)
    _unit(tmp_path, monkeypatch, [AUTH, GBP])
    sent = []
    _server(monkeypatch, mod, sent)
    _run(monkeypatch, ["profile", "download", "-s", "smdp.example", "-m", "1234"], **STOP)
    with pytest.raises(SystemExit) as stopped:
        mod.main()
    assert stopped.value.code == 3

    assert sent == [AUTH]
    out = capsys.readouterr().out
    assert f"[relay] {AUTH} -> 200 (13B)" in out
    assert f"[relay] {GBP} -> not sent: stopped before getBoundProfilePackage" in out
    assert _fed(out)[0] == (200, b"server-answer")


def test_without_the_variable_the_same_request_is_sent_and_relayed(monkeypatch, capsys, tmp_path):
    mod = _relay(monkeypatch)
    _unit(tmp_path, monkeypatch, [GBP])
    sent = []
    _server(monkeypatch, mod, sent)
    _run(monkeypatch, ["profile", "download"], NADANADA_RELAY_STOP_BEFORE=None)
    with pytest.raises(SystemExit) as stopped:
        mod.main()
    assert stopped.value.code == 3

    assert sent == [GBP]
    out = capsys.readouterr().out
    assert f"[relay] {GBP} -> 200 (13B)" in out
    assert _fed(out) == [(200, b"server-answer")]


def test_an_empty_value_means_not_set(monkeypatch, capsys, tmp_path):
    mod = _relay(monkeypatch)
    _unit(tmp_path, monkeypatch, [GBP])
    sent = []
    _server(monkeypatch, mod, sent)
    _run(monkeypatch, ["profile", "download"], NADANADA_RELAY_STOP_BEFORE="")
    with pytest.raises(SystemExit) as stopped:
        mod.main()
    assert stopped.value.code == 3

    assert sent == [GBP]


def test_the_stop_is_the_last_path_element_not_a_prefix(monkeypatch, capsys, tmp_path):
    mod = _relay(monkeypatch)
    other = f"{DP}/authenticateClientExtra"
    _unit(tmp_path, monkeypatch, [other])
    sent = []
    _server(monkeypatch, mod, sent)
    _run(monkeypatch, ["profile", "download"], NADANADA_RELAY_STOP_BEFORE="authenticateClient")
    with pytest.raises(SystemExit) as stopped:
        mod.main()
    assert stopped.value.code == 3

    assert sent == [other]
    assert "not sent" not in capsys.readouterr().out


def test_a_line_that_is_json_but_not_an_object_is_ignored(monkeypatch, capsys, tmp_path):
    """The relay used to call .get() on anything json.loads accepted, so one such line on the
    unit's stdout crashed it — and with it the only HTTP path the unit's lpac has. (An earlier
    stand-in for these tests echoed each answer as a JSON string and found it.)"""
    mod = _relay(monkeypatch)
    _unit(tmp_path, monkeypatch, [GBP], echo="json.dumps(line)")
    sent = []
    _server(monkeypatch, mod, sent)
    _run(monkeypatch, ["profile", "download"], **STOP)
    with pytest.raises(SystemExit) as stopped:
        mod.main()
    assert stopped.value.code == 3

    assert sent == []
    assert "[relay] lpac exited rc=3" in capsys.readouterr().out


@pytest.mark.parametrize("value", ["getBoundProfilePackage/..", "a b", "  ", "8.2.6", "x;y"])
def test_a_stop_that_is_not_a_function_name_is_refused_before_any_transport(monkeypatch, value):
    """Popen is still the refusing stub here: nothing may start."""
    def _refuse(*_args, **_kwargs):
        raise AssertionError("the relay started a transport with a refused stop name")

    monkeypatch.setattr(subprocess, "Popen", _refuse)
    spec = importlib.util.spec_from_file_location("relay", RELAY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(sys, "argv", ["relay.py", "--", "chip", "info"])
    monkeypatch.setenv("NADANADA_RELAY_STOP_BEFORE", value)
    with pytest.raises(SystemExit) as stopped:
        mod.main()
    assert stopped.value.code == 2
