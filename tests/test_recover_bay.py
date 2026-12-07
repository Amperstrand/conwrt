"""Tests for recover_bay's watch plumbing: POLL parsing, the trunk-mode
carrier poller and the direct-mode route preflight. No ssh, no Chromium, no
device — the switch stream and the local neighbor lookup are injected.
"""

from __future__ import annotations

import subprocess
import time
import types

import pytest

from flash import recover_bay

REACHABLE = "192.168.0.1 dev eth0.1006 lladdr 3e:85:be:87:55:42 REACHABLE"
CLOSED_STREAM = lambda: iter(())  # noqa: E731


def _lines(*lines: str):
    return types.SimpleNamespace(stdout=iter(lines))


def _poller(**kw) -> recover_bay.TrunkCarrierPoller:
    kw.setdefault("carrier_lines", CLOSED_STREAM)
    poller = recover_bay.TrunkCarrierPoller("eth0.1006", "192.168.0.1", "root@switch", "lan6", **kw)
    return poller


def test_parse_poll_reads_carrier_and_neigh():
    carrier, neigh = recover_bay.parse_poll(f"POLL C=1 N={REACHABLE}\n")
    assert carrier == 1
    assert neigh == REACHABLE


@pytest.mark.parametrize(
    "line", ["", "ssh: connect to host switch port 22: timed out\n", "POLL C= N=none\n", "POLL C=? N=none\n"]
)
def test_garbled_line_is_unknown_never_a_drop(line):
    assert recover_bay.parse_poll(line)[0] == recover_bay.UNKNOWN


def test_literal_zero_is_the_only_drop_reading():
    assert recover_bay.parse_poll("POLL C=0 N=none\n") == (0, "none")


def test_fresh_arming_needs_a_real_drop():
    assert not recover_bay.wait_fresh_arming(
        _lines(f"POLL C={recover_bay.UNKNOWN} N={REACHABLE}", f"POLL C=1 N={REACHABLE}"), time.monotonic() + 60
    )


def test_fresh_arming_on_drop_then_live_arp(capsys):
    assert recover_bay.wait_fresh_arming(_lines("POLL C=0 N=none", f"POLL C=1 N={REACHABLE}"), time.monotonic() + 60)
    assert "fresh arming detected" in capsys.readouterr().out


SOFT_MAC = "3e:85:be:87:55:42"
STOCK_OS = "192.168.0.1 dev eth0.1006 lladdr 02:11:22:33:44:55 REACHABLE"


@pytest.mark.parametrize("expect", [SOFT_MAC, "3e:85:be", "3E:85:BE:87:55:42"])
def test_expected_mac_accepts_the_recovery_server(expect):
    lines = _lines("POLL C=0 N=none", f"POLL C=1 N={REACHABLE}")
    assert recover_bay.wait_fresh_arming(lines, time.monotonic() + 60, expect)


def test_expected_mac_refuses_a_booted_os_at_the_recovery_ip(capsys):
    """Stock firmware also lives at 192.168.0.1: a plain power-cycle that
    boots it must never arm the POST."""
    lines = _lines("POLL C=0 N=none", f"POLL C=1 N={STOCK_OS}", f"POLL C=1 N={STOCK_OS}")
    assert not recover_bay.wait_fresh_arming(lines, time.monotonic() + 60, SOFT_MAC)
    out = capsys.readouterr().out
    assert "NOT arming" in out
    assert "fresh arming detected" not in out


def test_expected_mac_report_resets_on_the_next_cycle(capsys):
    lines = _lines("POLL C=0 N=none", f"POLL C=1 N={STOCK_OS}", "POLL C=0 N=none", f"POLL C=1 N={STOCK_OS}")
    assert not recover_bay.wait_fresh_arming(lines, time.monotonic() + 60, SOFT_MAC)
    assert capsys.readouterr().out.count("NOT arming") == 2


def test_sigterm_unwinds_instead_of_orphaning_the_pcap():
    with pytest.raises(SystemExit) as info:
        recover_bay._terminate(15, None)
    assert info.value.code == 143


FAKES = {
    # every external the watcher touches, replaced: nothing leaves the test
    "ssh": 'import time\nwhile True:\n    print("1", flush=True)\n    time.sleep(1)\n',
    "tcpdump": "import time\ntime.sleep(300)\n",
    "ping": "import sys\nsys.exit(0)\n",
    "ip": (
        "import sys\n"
        "a = sys.argv[1:]\n"
        "if a[:2] == ['route', 'get']:\n"
        "    print(f'{a[2]} dev eth9 src 192.168.0.10')\n"
        "elif 'neigh' in a:\n"
        "    print('192.168.0.1 dev eth9 lladdr 3e:85:be:87:55:42 STALE')\n"
        "elif 'addr' in a:\n"
        "    print('    inet 192.168.0.10/24 scope global eth9')\n"
    ),
}


def _wait_for(pred, timeout=20.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(0.2)
    return False


def test_sigterm_reaps_the_capture_and_stream_children(tmp_path):
    """Stopping an armed watcher must take its tcpdump and ssh with it.

    2026-12-07: an armed watcher was stopped to re-arm it and left the
    capture process behind, writing into a pipe nobody read.
    """
    import os
    import signal
    import sys
    from pathlib import Path

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    for name, body in FAKES.items():
        tool = fake_bin / name
        tool.write_text(f"#!/usr/bin/env python3\n{body}")
        tool.chmod(0o755)
    repo = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PATH": f"{fake_bin}{os.pathsep}{os.environ['PATH']}"}
    watcher = subprocess.Popen(
        [
            sys.executable,
            "-u",
            str(repo / "scripts" / "flash" / "recover_bay.py"),
            "--image",
            str(tmp_path / "image.bin"),
            "--direct-iface",
            "eth9",
            "--carrier-switch",
            "root@switch",
            "--carrier-port",
            "lan6",
            "--door-ip",
            "192.168.106.62",
            "--watch-timeout",
            "120",
            "--pcap-dir",
            str(tmp_path / "pcap"),
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    marker = f"{fake_bin}/"
    try:
        assert _wait_for(
            lambda: subprocess.run(["pgrep", "-f", f"{marker}tcpdump"], capture_output=True).returncode == 0
        ), "capture child never started"
    finally:
        watcher.send_signal(signal.SIGTERM)
        out = watcher.communicate(timeout=30)[0]
    assert watcher.returncode == 143, out
    assert "[pcap] saved" in out
    assert _wait_for(lambda: subprocess.run(["pgrep", "-f", marker], capture_output=True).returncode != 0), (
        "a child of the stopped watcher is still running"
    )


def test_trunk_poller_pairs_switch_carrier_with_local_neigh(monkeypatch):
    monkeypatch.setattr(recover_bay, "local_neigh", lambda iface, ip: REACHABLE)
    poller = _poller()
    try:
        poller._values.put("1")
        line = next(poller.stdout)
        assert line == f"POLL C=1 N={REACHABLE}\n"
    finally:
        poller.terminate()


def test_trunk_poller_silent_stream_reads_unknown(monkeypatch):
    monkeypatch.setattr(recover_bay, "local_neigh", lambda iface, ip: "")
    poller = _poller()
    poller.STREAM_SILENCE = 0.05
    try:
        poller._values.put("1")
        assert recover_bay.parse_poll(next(poller.stdout))[0] == 1
        time.sleep(0.1)
        assert recover_bay.parse_poll(next(poller.stdout))[0] == recover_bay.UNKNOWN
    finally:
        poller.terminate()


def test_trunk_poller_restarts_a_dropped_stream(monkeypatch):
    monkeypatch.setattr(recover_bay, "local_neigh", lambda iface, ip: "")
    sources = []

    def source():
        sources.append(1)
        yield "0"
        yield "1"

    poller = recover_bay.TrunkCarrierPoller("eth0.1006", "192.168.0.1", "root@switch", "lan6", carrier_lines=source)
    try:
        deadline = time.monotonic() + 5
        while len(sources) < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert len(sources) >= 2
        assert [poller._values.get_nowait(), poller._values.get_nowait()] == ["0", "1"]
    finally:
        poller.terminate()


def _fake_ip(monkeypatch, stdout_for):
    calls: list = []

    def run(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout_for(cmd), stderr="")

    monkeypatch.setattr(recover_bay.subprocess, "run", run)
    return calls


@pytest.mark.parametrize(
    "out, dev",
    [
        ("192.168.0.1 dev enp2s0.1006 src 192.168.0.10 uid 0\ncache\n", "enp2s0.1006"),
        ("192.168.0.1 via 192.168.13.1 dev wlo1 src 192.168.13.208 uid 0\ncache\n", "wlo1"),
        ("RTNETLINK answers: Network is unreachable\n", "?"),
    ],
)
def test_route_egress_names_the_kernel_device(monkeypatch, out, dev):
    _fake_ip(monkeypatch, lambda cmd: out)
    assert recover_bay.route_egress("192.168.0.1") == dev


def test_door_egress_borrows_the_door_alias_and_gives_it_back(monkeypatch):
    state = {"alias": False}

    def run(cmd, **kw):
        text = " ".join(cmd)
        if "addr show" in text:
            out = "inet 192.168.1.2/24 brd 192.168.1.255 scope global eth0.1006\n" if state["alias"] else ""
        elif "addr add" in text:
            state["alias"] = True
            out = ""
        elif "addr del" in text:
            state["alias"] = False
            out = ""
        else:
            out = f"192.168.1.1 dev {'eth0.1006' if state['alias'] else 'wlo1'} uid 0\n"
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

    calls = _fake_ip(monkeypatch, lambda cmd: "")
    monkeypatch.setattr(recover_bay.subprocess, "run", run)
    assert recover_bay.door_egress("192.168.1.1", "eth0.1006") == "eth0.1006"
    assert not state["alias"], "a borrowed alias must be removed again"
    del calls


def test_door_egress_leaves_an_alias_it_did_not_add(monkeypatch):
    calls = _fake_ip(
        monkeypatch,
        lambda cmd: (
            "inet 192.168.1.2/24 scope global eth0.1006\n"
            if "addr show" in " ".join(cmd)
            else "192.168.1.1 dev wlo1 uid 0\n"
        ),
    )
    assert recover_bay.door_egress("192.168.1.1", "eth0.1006") == "wlo1"
    assert not any("addr add" in " ".join(c) or "addr del" in " ".join(c) for c in calls)


def test_direct_mode_refuses_a_shadowed_recovery_ip(monkeypatch, capsys):
    monkeypatch.setattr(recover_bay, "route_egress", lambda ip: "enp2s0.999")
    rc = recover_bay.main(["--image", "x.bin", "--direct-iface", "eth0.1006"])
    assert rc == 5
    assert "REFUSED — recovery IP 192.168.0.1 routes via enp2s0.999" in capsys.readouterr().out


def test_direct_mode_refuses_a_shadowed_door_ip(monkeypatch, capsys):
    monkeypatch.setattr(recover_bay, "route_egress", lambda ip: "eth0.1006")
    monkeypatch.setattr(recover_bay, "door_egress", lambda ip, iface: "enp2s0.999")
    rc = recover_bay.main(["--image", "x.bin", "--direct-iface", "eth0.1006"])
    assert rc == 5
    assert "REFUSED — door IP 192.168.1.1 routes via enp2s0.999" in capsys.readouterr().out


@pytest.mark.parametrize(
    "argv",
    [
        ["--image", "x.bin", "--direct-iface", "eth0.1006", "--carrier-port", "lan6"],
        ["--image", "x.bin", "--direct-iface", "eth0.1006", "--carrier-switch", "root@switch"],
        ["--image", "x.bin", "--carrier-switch", "root@switch", "--carrier-port", "lan6"],
        ["--image", "x.bin"],
    ],
)
def test_trunk_flags_go_together_and_switch_mode_needs_its_bay(argv):
    with pytest.raises(SystemExit) as e:
        recover_bay.main(argv)
    assert e.value.code == 2
