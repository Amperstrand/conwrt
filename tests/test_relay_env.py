"""tools/nadanada/esim-http-relay/relay.py — what reaches the router, and what comes back.

The relay joins the lpac environment into ONE remote shell command line, so what it
forwards is both a behaviour (a diagnostic switch that is not forwarded is a silent
no-op on the unit) and an injection surface (a value the remote shell would split).
Two tests run the whole relay against a stand-in `ssh`; nothing touches the network.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

RELAY = Path(__file__).resolve().parents[1] / "tools" / "nadanada" / "esim-http-relay" / "relay.py"
BASE_WORDS = [
    "LPAC_APDU=at_csim",
    "LPAC_APDU_AT_HEX=UPPER",
    "LPAC_APDU_AT_DEVICE=/dev/ttyUSB2",
    "LPAC_HTTP=stdio",
]


def _relay(monkeypatch):
    """The relay module, loaded without running it: import must not start a transport."""
    def _refuse(*_args, **_kwargs):
        raise AssertionError("relay.py started a transport on import")

    monkeypatch.setattr(subprocess, "Popen", _refuse)
    spec = importlib.util.spec_from_file_location("relay", RELAY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_nothing_but_the_transport_words_when_no_diagnostic_variable_is_set(monkeypatch):
    mod = _relay(monkeypatch)
    assert mod.remote_env({}) == BASE_WORDS


def test_the_at_port_comes_from_the_host_variable(monkeypatch):
    mod = _relay(monkeypatch)
    words = mod.remote_env({"NADANADA_AT_DEVICE": "/dev/ttyUSB3"})
    assert "LPAC_APDU_AT_DEVICE=/dev/ttyUSB3" in words
    assert "LPAC_APDU_AT_DEVICE=/dev/ttyUSB2" not in words


@pytest.mark.parametrize("name", [
    "LPAC_APDU_AT_TIMEOUT_MS", "LPAC_APDU_AT_DEBUG", "LPAC_APDU_DEBUG", "LPAC_HTTP_DEBUG", "LPAC_DEBUG_ES10B",
])
def test_a_diagnostic_variable_set_on_the_host_is_forwarded(monkeypatch, name):
    mod = _relay(monkeypatch)
    assert mod.remote_env({name: "1"}) == BASE_WORDS + [f"{name}=1"]


def test_an_empty_diagnostic_variable_is_not_forwarded(monkeypatch):
    mod = _relay(monkeypatch)
    assert mod.remote_env({"LPAC_APDU_AT_DEBUG": ""}) == BASE_WORDS


def _stand_in_ssh(tmp_path, lines, rc=255):
    """An `ssh` stand-in: records its argv, prints LINES on stderr like the unit's lpac does, exits RC."""
    seen = tmp_path / "ssh-argv.json"
    fake_ssh = tmp_path / "ssh"
    body = "".join(f"print({line!r}, file=sys.stderr, flush=True)\n" for line in lines)
    fake_ssh.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "with open(os.environ['RELAY_TEST_SEEN'], 'w') as f:\n"
        "    f.write(json.dumps(sys.argv[1:]))\n"
        + body +
        f"sys.exit({rc})\n")
    fake_ssh.chmod(0o755)
    return seen


def test_the_at_wire_dump_reaches_the_relay_output(monkeypatch, capsys, tmp_path):
    """The raw AT lines are printed by the unit's lpac under LPAC_APDU_AT_DEBUG, on stderr.

    Lines as captured from a bench unit (2026-12-04, r3 bundle, no eUICC seated): the
    modem answers MANAGE CHANNEL with +CME ERROR and lpac then waits out its deadline.
    A relay that forwards LPAC_APDU_DEBUG alone shows none of this: that switch logs
    APDUs as hex once a card session is up, and this exchange never gets that far.
    """
    real_popen = subprocess.Popen
    mod = _relay(monkeypatch)   # proves import starts nothing …
    monkeypatch.setattr(subprocess, "Popen", real_popen)   # … then lets main() start the stand-in

    def _no_http(*_args, **_kwargs):
        raise AssertionError("an AT debug line was taken for an HTTP frame")

    monkeypatch.setattr(mod.urllib.request, "urlopen", _no_http)
    lines = [
        'WARNING: AT driver is for demo purposes only.',
        'AT_DEBUG_TX(0.6299485): AT+CSIM=10,"0070000001"',
        'AT_DEBUG_RX(0.7829557): +CME ERROR: 0',
        'AT command timeout (10000 ms)',
        '{"type":"lpa","payload":{"code":-1,"message":"euicc_init","data":""}}',
    ]
    seen = _stand_in_ssh(tmp_path, lines)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setenv("RELAY_TEST_SEEN", str(seen))
    monkeypatch.setenv("LPAC_APDU_AT_DEBUG", "1")
    monkeypatch.setattr(sys, "argv", ["relay.py", "--", "chip", "info"])

    with pytest.raises(SystemExit) as stopped:
        mod.main()
    assert stopped.value.code == 255

    remote = shlex.split(json.loads(seen.read_text())[-1])
    assert remote[:6] == BASE_WORDS + ["LPAC_APDU_AT_DEBUG=1", "lpac"]
    assert remote[6:] == ["chip", "info"]
    out = capsys.readouterr().out
    assert '[lpac] AT_DEBUG_TX(0.6299485): AT+CSIM=10,"0070000001"' in out
    assert "[lpac] AT_DEBUG_RX(0.7829557): +CME ERROR: 0" in out
    assert "[relay] lpac exited rc=255" in out


def _refusal(monkeypatch, capsys, environ):
    """Run remote_env for ENVIRON, expecting a refusal; returns what it printed on stderr."""
    mod = _relay(monkeypatch)
    with pytest.raises(SystemExit) as stopped:
        mod.remote_env(environ)
    assert stopped.value.code == 1
    err = capsys.readouterr().err
    assert err.startswith("relay: refusing to forward ")
    return err


@pytest.mark.parametrize("value", ["1; reboot", "1 lpac", "$(id)", "a'b", "1\n2", "../x y"])
def test_a_value_the_remote_shell_would_interpret_is_refused(monkeypatch, capsys, value):
    err = _refusal(monkeypatch, capsys, {"LPAC_APDU_DEBUG": value})
    assert "LPAC_APDU_DEBUG" in err


def test_the_same_guard_covers_the_at_port(monkeypatch, capsys):
    err = _refusal(monkeypatch, capsys, {"NADANADA_AT_DEVICE": "/dev/ttyUSB2; reboot"})
    assert "LPAC_APDU_AT_DEVICE" in err


def test_the_router_command_line_parses_back_into_the_words_it_was_built_from(monkeypatch):
    mod = _relay(monkeypatch)
    args = ["profile", "download", "-s", "smdp.example", "-m", "31 12 41 12", "-c", "it's"]
    ssh_argv = mod.remote_cmd(args, {"LPAC_DEBUG_ES10B": "1"})
    assert ssh_argv[:-1] == ["ssh", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=no",
                             "root@192.168.1.1"]
    assert shlex.split(ssh_argv[-1]) == BASE_WORDS + ["LPAC_DEBUG_ES10B=1", "lpac", *args]


def test_the_http_request_of_the_unit_is_answered_on_its_stdin(monkeypatch, capsys, tmp_path):
    """The whole relay, against an `ssh` stand-in: one request out, one JSON answer back."""
    real_popen = subprocess.Popen
    mod = _relay(monkeypatch)   # proves import starts nothing …
    monkeypatch.setattr(subprocess, "Popen", real_popen)   # … then lets main() start the stand-in
    seen = tmp_path / "ssh-argv.json"
    fake_ssh = tmp_path / "ssh"
    fake_ssh.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "with open(os.environ['RELAY_TEST_SEEN'], 'w') as f:\n"
        "    f.write(json.dumps(sys.argv[1:]))\n"
        "print('WARNING: AT driver is for demo purposes only.')\n"
        "print(json.dumps({'type': 'http', 'payload': {'url': 'https://smdp.example/es9plus/initiate',\n"
        "                                                'tx': '0102', 'headers': ['X-User-Identity: abc']}}), flush=True)\n"
        "print('[unit-side] ' + sys.stdin.readline().rstrip())\n"
        "sys.exit(3)\n")
    fake_ssh.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setenv("RELAY_TEST_SEEN", str(seen))
    monkeypatch.setenv("LPAC_DEBUG_ES10B", "1")
    monkeypatch.setattr(mod.urllib.request, "urlopen",
                        lambda req, context, timeout: SimpleNamespace(read=lambda: b"ok", status=200))
    monkeypatch.setattr(sys, "argv", ["relay.py", "--", "profile", "list"])

    with pytest.raises(SystemExit) as stopped:
        mod.main()
    assert stopped.value.code == 3

    out = capsys.readouterr().out
    assert "[lpac] WARNING: AT driver is for demo purposes only." in out
    assert "[relay] https://smdp.example/es9plus/initiate -> 200 (2B)" in out
    assert '[lpac] [unit-side] {"type": "http", "payload": {"rcode": 200, "rx": "6f6b"}}' in out
    assert "[relay] lpac exited rc=3" in out
    remote = shlex.split(json.loads(seen.read_text())[-1])
    assert remote[:6] == BASE_WORDS + ["LPAC_DEBUG_ES10B=1", "lpac"]
    assert remote[6:] == ["profile", "list"]


def test_no_arguments_is_a_usage_error(monkeypatch, capsys):
    mod = _relay(monkeypatch)
    monkeypatch.setattr(sys, "argv", ["relay.py"])
    with pytest.raises(SystemExit) as stopped:
        mod.main()
    assert stopped.value.code == 2
    assert "usage:" in capsys.readouterr().out


def test_relay_is_executable_as_committed():
    """The provisioner refuses a relay it cannot run (``[ -x "$RELAY" ]``, Phase 2).

    relay.py was committed as 100644 while every other entry point in
    tools/nadanada is 100755, so a fresh checkout stopped the provisioner
    before any card session with ``missing relay tool`` (2026-12-07).
    """
    assert os.access(RELAY, os.X_OK), "relay.py must carry the executable bit in git"


@pytest.mark.parametrize(
    ("lines", "rc"),
    [
        (['{"type":"lpa","payload":{"code":-1,"message":"euicc_init","data":""}}'], 255),
        (["ssh: connect to host 192.0.2.1 port 22: Connection timed out"], 255),
        (['{"type":"lpa","payload":{"code":0,"message":"success","data":[]}}'], 0),
    ],
    ids=["lpac-failure-255", "ssh-connect-failure-255", "lpac-success-0"],
)
def test_relay_propagates_child_exit_status(monkeypatch, capsys, tmp_path, lines, rc):
    """relay.py must exit with ssh/lpac's return code, never silently 0 on failure (#961)."""
    real_popen = subprocess.Popen
    mod = _relay(monkeypatch)
    monkeypatch.setattr(subprocess, "Popen", real_popen)
    seen = _stand_in_ssh(tmp_path, lines, rc=rc)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setenv("RELAY_TEST_SEEN", str(seen))
    monkeypatch.setattr(sys, "argv", ["relay.py", "--", "profile", "list"])

    with pytest.raises(SystemExit) as stopped:
        mod.main()

    assert stopped.value.code == rc
    assert f"[relay] lpac exited rc={rc}" in capsys.readouterr().out


def test_relay_docstring_documents_host_side_contract(monkeypatch):
    """Module docstring keeps the five host-side / pre-spend operational facts (#1041)."""
    mod = _relay(monkeypatch)
    doc = mod.__doc__ or ""
    low = doc.lower()

    assert "host-side" in low and "no wan" in low
    assert "es9p_initiate_authentication: HTTP transport failed" in doc
    assert "prerequisite" in low
    assert "GET" in doc and "make esim-dp-reach" in doc
    assert "bogus" in low and "make esim-bogus-proof" in doc and "Refused" in doc
    assert '{"type":"http","payload":{"url","tx","headers"}}' in doc
    assert '{"type":"http","payload":{"rcode","rx"}}' in doc
    assert "StrictHostKeyChecking=no" in mod.SSH
    assert "StrictHostKeyChecking=no" in doc and "shared L2" in doc
