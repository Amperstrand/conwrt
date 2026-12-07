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
