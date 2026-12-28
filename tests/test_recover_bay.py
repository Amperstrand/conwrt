"""Tests for recover_bay's watch plumbing: POLL parsing, the trunk-mode
carrier poller and the direct-mode route preflight. No ssh, no Chromium, no
device — the switch stream and the local neighbor lookup are injected.
"""

from __future__ import annotations

import os
import subprocess
import time
import types

import pytest

from flash import recover_bay

# Every test in this file dials nothing: one that lets a dial reach the
# tier's ssh stub fails at teardown (#1394).
pytestmark = pytest.mark.usefixtures("no_dial_leaves")

REACHABLE = "192.168.0.1 dev eth0.1006 lladdr 3e:85:be:87:55:42 REACHABLE"
CLOSED_STREAM = lambda: iter(())  # noqa: E731


def _lines(*lines: str):
    return types.SimpleNamespace(stdout=iter(lines))


def _poller(port: str = "lan6", **kw) -> recover_bay.TrunkCarrierPoller:
    kw.setdefault("carrier_lines", CLOSED_STREAM)
    return recover_bay.TrunkCarrierPoller("eth0.1006", "192.168.0.1", "root@switch", port, **kw)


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


def test_already_answering_server_is_named_and_not_used(capsys):
    """Bench 2026-12-07: a unit armed before the watcher started answered ARP
    for over an hour while two windows expired, each heartbeat reading only
    "waiting for power-cycle". The operator needs to be told that THIS
    arming will never be used."""
    lines = _lines(*([f"POLL C=1 N={REACHABLE}"] * 5))
    assert not recover_bay.wait_fresh_arming(lines, time.monotonic() + 60, SOFT_MAC)
    out = capsys.readouterr().out
    assert "ALREADY answering" in out
    assert "does NOT use it" in out
    assert "window ended with the recovery server answering" in out
    assert "fresh arming detected" not in out


def test_fresh_cycle_after_a_stale_start_still_arms(capsys):
    lines = _lines(
        f"POLL C=1 N={REACHABLE}", f"POLL C=1 N={REACHABLE}", "POLL C=0 N=none", f"POLL C=1 N={REACHABLE}"
    )
    assert recover_bay.wait_fresh_arming(lines, time.monotonic() + 60, SOFT_MAC)
    out = capsys.readouterr().out
    assert "fresh arming detected" in out
    assert "ALREADY answering" in out
    assert "window ended" not in out


def test_no_stale_notice_for_a_booted_os_at_the_recovery_ip(capsys):
    lines = _lines(*([f"POLL C=1 N={STOCK_OS}"] * 3))
    assert not recover_bay.wait_fresh_arming(lines, time.monotonic() + 60, SOFT_MAC)
    out = capsys.readouterr().out
    assert "ALREADY answering" not in out
    assert "window ended with the recovery server answering" not in out


def test_stale_notice_is_printed_once_per_minute(capsys):
    lines = _lines(*([f"POLL C=1 N={REACHABLE}"] * 50))
    assert not recover_bay.wait_fresh_arming(lines, time.monotonic() + 60, SOFT_MAC)
    assert capsys.readouterr().out.count("ALREADY answering") == 1


def test_stale_notice_also_covers_a_cycle_that_answered_too_late(capsys, monkeypatch):
    """A link drop was seen, but the recovery server only answered after the
    240 s dating window: same refusal, same explanation."""
    # one stamp before the loop, then two per line (deadline check, "now")
    stamps = iter([0.0, 1.0, 1.0, 2.0, 3.0, 300.0, 301.0])
    monkeypatch.setattr(recover_bay.time, "monotonic", lambda: next(stamps, 1e9))
    lines = _lines("POLL C=0 N=none", "POLL C=1 N=192.168.0.1 dev eth0.1006 INCOMPLETE", f"POLL C=1 N={REACHABLE}")
    assert not recover_bay.wait_fresh_arming(lines, 1000.0, SOFT_MAC)
    out = capsys.readouterr().out
    assert "ALREADY answering" in out
    assert "fresh arming detected" not in out


def test_accept_armed_uses_the_answering_server_and_says_so(capsys):
    """The operator's override for a unit armed before the watch started:
    the arming that is already answering is used, and the console says who
    decided that."""
    lines = _lines(*([f"POLL C=1 N={REACHABLE}"] * 5))
    assert recover_bay.wait_fresh_arming(lines, time.monotonic() + 60, SOFT_MAC, accept_armed=True)
    out = capsys.readouterr().out
    assert "OPERATOR OVERRIDE (--accept-armed)" in out
    assert "no link drop seen" in out
    assert "fresh arming detected" not in out


def test_accept_armed_needs_the_recovery_servers_own_mac(capsys):
    """Without a link cycle the MAC is the only thing telling the recovery
    server from a booted OS at the same IP: the override never fires on
    another MAC, nor without an expected one."""
    lines = _lines(*([f"POLL C=1 N={STOCK_OS}"] * 3))
    assert not recover_bay.wait_fresh_arming(lines, time.monotonic() + 60, SOFT_MAC, accept_armed=True)
    assert not recover_bay.wait_fresh_arming(_lines(*([f"POLL C=1 N={REACHABLE}"] * 3)),
                                             time.monotonic() + 60, None, accept_armed=True)
    assert "OPERATOR OVERRIDE" not in capsys.readouterr().out


def test_accept_armed_needs_a_readable_link(capsys):
    lines = _lines(f"POLL C=? N={REACHABLE}")
    assert not recover_bay.wait_fresh_arming(lines, time.monotonic() + 60, SOFT_MAC, accept_armed=True)
    assert "OPERATOR OVERRIDE" not in capsys.readouterr().out


def test_accept_armed_leaves_a_dated_cycle_alone(capsys):
    """A cycle the watcher did see is still reported as what it is."""
    lines = _lines("POLL C=0 N=none", f"POLL C=1 N={REACHABLE}")
    assert recover_bay.wait_fresh_arming(lines, time.monotonic() + 60, SOFT_MAC, accept_armed=True)
    out = capsys.readouterr().out
    assert "fresh arming detected" in out
    assert "OPERATOR OVERRIDE" not in out


def test_accept_armed_without_recovery_mac_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as e:
        recover_bay.main(["--image", "x.bin", "--direct-iface", "eth0.1006", "--accept-armed"])
    assert e.value.code == 2
    assert "--accept-armed needs --recovery-mac" in capsys.readouterr().err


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
            "192.0.2.62",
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
        ("192.168.0.1 via 192.0.2.1 dev wlo1 src 192.0.2.208 uid 0\ncache\n", "wlo1"),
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


def _direct_ifaces_answer(monkeypatch, addrs: str = "1") -> None:
    """`main()` counts the direct interface's addresses (`ip -4 addr show dev
    … | grep -c 'inet '`) on the host before it checks the egress of either
    IP: answered here — the host's interfaces are not the test's to read
    (tests/host_guard.py)."""
    run = subprocess.run

    def answering(cmd, **kw):
        if isinstance(cmd, list) and cmd[:2] == ["sh", "-c"] and "addr show dev" in cmd[2]:
            return subprocess.CompletedProcess(cmd, 0, stdout=addrs, stderr="")
        return run(cmd, **kw)

    monkeypatch.setattr(recover_bay.subprocess, "run", answering)


def test_direct_mode_refuses_a_shadowed_recovery_ip(monkeypatch, capsys):
    _direct_ifaces_answer(monkeypatch)
    monkeypatch.setattr(recover_bay, "route_egress", lambda ip: "enp2s0.999")
    # The door is not the one shadowed here: said so, so door_egress does not
    # borrow the door alias on THIS host (`ip addr add … dev eth0.1006`) to
    # find out (tests/host_guard.py).
    monkeypatch.setattr(recover_bay, "door_egress", lambda ip, iface: "eth0.1006")
    rc = recover_bay.main(["--image", "x.bin", "--direct-iface", "eth0.1006"])
    assert rc == 5
    assert "REFUSED — recovery IP 192.168.0.1 routes via enp2s0.999" in capsys.readouterr().out


def test_direct_mode_refuses_a_shadowed_door_ip(monkeypatch, capsys):
    _direct_ifaces_answer(monkeypatch)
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


def _one_line_of(shell_cmd: str, path: str | None = None) -> str:
    env = {**os.environ, "PATH": path} if path else None
    proc = subprocess.Popen(["sh", "-c", shell_cmd], stdout=subprocess.PIPE, text=True, env=env)
    try:
        return proc.stdout.readline().strip()
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_local_poll_loop_reports_a_missing_interface_as_unknown(tmp_path):
    """An interface that cannot be read is not a link drop: only the kernel
    saying 0 may arm a cycle (loopback address, nothing leaves the host).
    The loop's `ip neigh` is a stand-in under tmp_path: the host's own
    neighbour table is not the test's to read (tests/host_guard.py)."""
    (tmp_path / "ip").write_text("#!/bin/sh\nexit 0\n")
    (tmp_path / "ip").chmod(0o755)
    line = _one_line_of(recover_bay.poller_cmd("lo", "doesnotexist0", "127.0.0.1"),
                        path=f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    assert line == "POLL C=? N=none"


def test_switch_port_stream_reports_a_missing_port_as_unknown():
    """The switch-side script, run here. The poller is built only for its
    script: its stream is closed, so no dial is made for a test that reads
    none (#1394)."""
    poller = _poller("doesnotexist0", interval=0.1)
    try:
        assert _one_line_of(poller._remote_cmd()) == "?"
    finally:
        poller.terminate()


def test_trunk_poller_passes_an_unreadable_carrier_through_as_unknown(monkeypatch):
    monkeypatch.setattr(recover_bay, "local_neigh", lambda iface, ip: REACHABLE)
    poller = _poller()
    try:
        poller._values.put("?")
        assert recover_bay.parse_poll(next(poller.stdout)) == (recover_bay.UNKNOWN, REACHABLE)
    finally:
        poller.terminate()


def _door_world(monkeypatch, *, holds_alias: bool):
    """Fake the `ip`/`sh` world of watch_door; returns the alias add/del log."""
    log: list = []
    polls = {"n": 0}

    def run(cmd, **kw):
        text = " ".join(cmd)
        if "addr show" in text:
            out = "    inet 192.168.1.2/24 scope global eth0.1006\n" if holds_alias else ""
        elif "addr add" in text or "addr del" in text:
            log.append(text)
            out = ""
        elif "route get" in text:
            out = f"{cmd[3]} dev eth0.1006 uid 0\n"
        elif "ip neigh show" in text:
            polls["n"] += 1
            door = text.split("ip neigh show ", 1)[1].split()[0]
            up = polls["n"] >= 2
            out = f"{door} dev eth0.1006 lladdr 02:11:22:33:44:55 REACHABLE\n" if up else ""
        else:
            out = ""
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

    monkeypatch.setattr(recover_bay.subprocess, "run", run)
    monkeypatch.setattr(recover_bay.time, "sleep", lambda s: None)
    return log


def test_door_watch_borrows_the_alias_only_for_the_default_door_subnet(monkeypatch):
    log = _door_world(monkeypatch, holds_alias=False)
    mac = recover_bay.watch_door("", "", "", "192.0.2.62", 30, direct_iface="eth0.1006")
    assert mac == "02:11:22:33:44:55"
    assert log == [], "a door on its own subnet needs no 192.168.1.2 alias on the interface"


def test_door_watch_adds_and_removes_the_alias_it_borrows(monkeypatch):
    log = _door_world(monkeypatch, holds_alias=False)
    recover_bay.watch_door("", "", "", "192.168.1.1", 30, direct_iface="eth0.1006")
    assert [text.split()[3:6] for text in log] == [["addr", "add", "192.168.1.2/24"], ["addr", "del", "192.168.1.2/24"]]


def test_door_watch_leaves_an_alias_it_did_not_add(monkeypatch):
    log = _door_world(monkeypatch, holds_alias=True)
    recover_bay.watch_door("", "", "", "192.168.1.1", 30, direct_iface="eth0.1006")
    assert log == []


def test_door_watch_warns_when_the_door_is_on_another_interface(monkeypatch, capsys):
    def run(cmd, **kw):
        text = " ".join(cmd)
        out = "192.0.2.62 dev wlo1 uid 0\n" if "route get" in text else ""
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

    monkeypatch.setattr(recover_bay.subprocess, "run", run)
    monkeypatch.setattr(recover_bay.time, "sleep", lambda s: None)
    ticks = iter(range(0, 10000, 15))  # a clock that outruns the 30 s watch in three calls
    monkeypatch.setattr(recover_bay.time, "monotonic", lambda: float(next(ticks)))
    assert recover_bay.watch_door("", "", "", "192.0.2.62", 30, direct_iface="eth0.1006") is None
    assert "BLIND" in capsys.readouterr().out
