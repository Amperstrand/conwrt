"""Tests for conwrt.device_credentials + the configure-flow blank-password gate."""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from conwrt import device_credentials as dc  # noqa: E402


def test_generate_charset_and_length():
    pw = dc.generate()
    assert len(pw) == 16
    assert pw.isalnum()
    assert dc.generate() != dc.generate()


def test_record_creates_0600_and_appends(tmp_path):
    path = tmp_path / "creds.jsonl"
    p1 = dc.record("pw-one", mac="aa:bb:cc:dd:ee:01", model="m", ip="1.2.3.4",
                   source="t", path=path)
    assert p1 == path
    mode = stat.S_IMODE(path.stat().st_mode)
    assert mode == 0o600
    p2 = dc.record("pw-two", mac="aa:bb:cc:dd:ee:02", source="t", path=path)
    assert p2 == path
    lines = [json.loads(l) for l in path.read_text().splitlines()]
    assert [l["root_password"] for l in lines] == ["pw-one", "pw-two"]
    assert lines[0]["mac"] == "aa:bb:cc:dd:ee:01"


def test_record_tightens_loose_permissions(tmp_path):
    path = tmp_path / "creds.jsonl"
    path.write_text(" {}\n")
    path.chmod(0o644)
    dc.record("x", path=path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_record_env_override(tmp_path, monkeypatch):
    target = tmp_path / "env.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(target))
    assert dc.credentials_path() == target
    dc.record("env-pw", source="t")
    assert "env-pw" in target.read_text()


def test_blank_detection():
    assert dc.is_blank("")
    assert dc.is_blank("\n")
    assert dc.is_blank("   ")
    assert not dc.is_blank("$6$rounds$salt$hash")
    assert not dc.is_blank("!"), "locked accounts are not blank-open"


def test_probe_and_set_commands():
    assert "shadow" in dc.blank_password_probe()
    assert "root" in dc.blank_password_probe()
    cmd = dc.set_password_cmd("abc123XYZ")
    assert cmd == "printf '%s\\n%s\\n' 'abc123XYZ' 'abc123XYZ' | passwd root"
    assert "address" in dc.mac_probe()


# --- #1029: the record key must survive a reboot ---------------------------------
# Invented test addresses. _random() ones are locally administered (U/L bit set:
# second hex digit 2/6/a/e) — what a DSA CPU conduit port (eth0) gets anew on
# every boot.

_LABEL = "c0:ff:ee:00:11:01"         # the label MAC of the invented unit
_LABEL_PLUS_3 = "c0:ff:ee:00:11:04"  # its WAN port (label + 3)
_ZERO = "00:00:00:00:00:00"


def _random(n: int) -> str:
    return f"02:0f:ee:00:00:{n:02x}"


# sh on every host, plus BusyBox ash where it is installed (the unit's own shell)
_SHELLS = [s for s in (["sh"], ["busybox", "sh"]) if shutil.which(s[0])]
_with_shell = pytest.mark.parametrize("sh", _SHELLS, ids=lambda s: " ".join(s))


def _netfs(tmp_path: Path, ports: dict[str, str], *, bridges: tuple[str, ...] = (),
           vlans: tuple[str, ...] = (), down: tuple[str, ...] = ()) -> Path:
    """A fake /sys/class/net: ports = {interface: address}."""
    for name, addr in ports.items():
        dev = tmp_path / "net" / name
        dev.mkdir(parents=True)
        (dev / "address").write_text(addr + "\n")
        (dev / "flags").write_text("0x1002\n" if name in down else "0x1003\n")  # IFF_UP = bit 0
        (dev / "type").write_text("772\n" if name == "lo" else "1\n")  # ARPHRD_LOOPBACK / ETHER
        uevent = f"INTERFACE={name}\nIFINDEX=3\n"
        if name in bridges:
            (dev / "bridge").mkdir()
            uevent += "DEVTYPE=bridge\n"
        if name in vlans:
            uevent += "DEVTYPE=vlan\n"
        (dev / "uevent").write_text(uevent)
    return tmp_path / "net"


def _probe(sh: list[str], net: Path) -> subprocess.CompletedProcess:
    return subprocess.run([*sh, "-c", dc.mac_probe(str(net))],
                          capture_output=True, text=True, timeout=10)


@_with_shell
def test_probe_prefers_labelled_port_over_random_eth0(tmp_path, sh):
    """DSA board: eth0 is the random CPU conduit, lan1 carries the vendor address."""
    out = _probe(sh, _netfs(tmp_path, {"lo": _ZERO, "eth0": _random(1),
                                       "lan1": _LABEL, "wan": _LABEL_PLUS_3}))
    assert out.stdout.split() == [_LABEL]
    assert out.stderr.split() == ["lan1"]
    assert dc.parse_mac_probe(out.stdout) == (_LABEL, "")


# The interface list of #1029 (COVR-X1860 A1, mt7621, OpenWrt 25.12): eth0/eth1
# are the CPU conduits, "ethernet" is the label-MAC user port, "internet" is
# label + 3, br-lan/br-mgmt the bridges on them.
def _x1860_ports(boot: int, br_lan: str = _LABEL) -> dict[str, str]:
    return {"lo": _ZERO, "eth0": _random(boot), "eth1": _random(boot + 10),
            "ethernet": _LABEL, "internet": _LABEL_PLUS_3,
            "br-lan": br_lan, "br-mgmt": _LABEL}


@_with_shell
@pytest.mark.parametrize("br_lan", [_LABEL, _random(30)], ids=["br-lan-vendor", "br-lan-random"])
def test_probe_issue_1029_interface_list_is_stable_across_boots(tmp_path, sh, br_lan):
    """The bug: three boots, three eth0 addresses, three credential records."""
    picks = []
    for boot in (1, 2, 3):
        net = _netfs(tmp_path / f"boot{boot}", _x1860_ports(boot, br_lan),
                     bridges=("br-lan", "br-mgmt"))
        picks.append(dc.parse_mac_probe(_probe(sh, net).stdout))
    assert picks == [(_LABEL, "")] * 3


@_with_shell
def test_probe_only_eth0_random_is_last_resort_and_flagged(tmp_path, sh):
    """Nothing else on the unit: eth0 is still used, and the result says so."""
    out = _probe(sh, _netfs(tmp_path, {"lo": _ZERO, "eth0": _random(7)}))
    assert out.stdout.split() == [_random(7), "random", "eth0"]
    mac, warning = dc.parse_mac_probe(out.stdout)
    assert mac == _random(7)
    assert "random" in warning and "eth0" in warning


@_with_shell
def test_probe_only_eth0_vendor_address_is_used_unflagged(tmp_path, sh):
    """swconfig board: eth0 carries the vendor address — same key as before, no warning."""
    out = _probe(sh, _netfs(tmp_path, {"lo": _ZERO, "eth0": _LABEL}))
    assert out.stdout.split() == [_LABEL]
    assert dc.parse_mac_probe(out.stdout) == (_LABEL, "")


@_with_shell
def test_probe_ignores_loopback_and_prints_nothing_without_addresses(tmp_path, sh):
    out = _probe(sh, _netfs(tmp_path, {"lo": _ZERO}))
    assert out.stdout == ""
    assert out.stderr == ""
    assert dc.parse_mac_probe(out.stdout) == ("", "")


@_with_shell
def test_probe_uses_bridge_address_when_no_labelled_port(tmp_path, sh):
    net = _netfs(tmp_path, {"lo": _ZERO, "eth0": _random(1), "wan": _LABEL_PLUS_3, "br-lan": _LABEL},
                 bridges=("br-lan",))
    out = _probe(sh, net)
    assert out.stdout.split() == [_LABEL]
    assert out.stderr.split() == ["br-lan"]
    assert dc.parse_mac_probe(out.stdout) == (_LABEL, "")


@_with_shell
def test_probe_bridge_or_vlan_must_be_up_to_be_preferred(tmp_path, sh):
    """Up = 'carrying traffic': an up VLAN outranks a down bridge; both up, the
    bridge goes first. A down bridge still outranks a random eth0."""
    ports = {"lo": _ZERO, "eth0": _random(1), "br-lan": _LABEL, "wan.10": _LABEL_PLUS_3}
    kinds = {"bridges": ("br-lan",), "vlans": ("wan.10",)}
    up_vlan = _probe(sh, _netfs(tmp_path / "down-bridge", ports, down=("br-lan",), **kinds))
    assert up_vlan.stdout.split() == [_LABEL_PLUS_3]
    assert up_vlan.stderr.split() == ["wan.10"]
    both_up = _probe(sh, _netfs(tmp_path / "both-up", ports, **kinds))
    assert both_up.stdout.split() == [_LABEL]
    assert both_up.stderr.split() == ["br-lan"]
    down_only = {n: a for n, a in ports.items() if n != "wan.10"}
    down_bridge = _probe(sh, _netfs(tmp_path / "down-only", down_only, down=("br-lan",), **kinds))
    assert down_bridge.stdout.split() == [_LABEL]
    assert down_bridge.stderr.split() == ["br-lan"]


@_with_shell
def test_probe_random_bridge_address_does_not_shadow_a_vendor_one(tmp_path, sh):
    """As measured on the #1029 unit: a bridge takes its lowest member's address
    and that member is an AP with a random one. With no labelled port in the
    list, the bridge that carries a vendor address wins."""
    net = _netfs(tmp_path, {"lo": _ZERO, "eth0": _random(1), "br-lan": _random(2),
                            "br-mgmt": _LABEL, "internet": _LABEL_PLUS_3},
                 bridges=("br-lan", "br-mgmt"))
    out = _probe(sh, net)
    assert out.stdout.split() == [_LABEL]
    assert out.stderr.split() == ["br-mgmt"]
    assert dc.parse_mac_probe(out.stdout) == (_LABEL, "")


@_with_shell
def test_probe_swconfig_unit_keeps_a_vendor_key(tmp_path, sh):
    """swconfig board: eth0 carries the vendor address and LAN is a bridge on a
    VLAN of it — one vendor key, no warning."""
    net = _netfs(tmp_path, {"lo": _ZERO, "eth0": _LABEL, "eth0.1": _LABEL, "eth0.2": _LABEL,
                            "br-lan": _LABEL, "wlan0": _LABEL_PLUS_3, "phy0-ap0": _random(5)},
                 bridges=("br-lan",), vlans=("eth0.1", "eth0.2"))
    out = _probe(sh, net)
    assert out.stdout.split() == [_LABEL]
    assert out.stderr.split() == ["br-lan"]
    assert dc.parse_mac_probe(out.stdout) == (_LABEL, "")


@_with_shell
def test_probe_vendor_address_on_unlabelled_port_beats_random_eth0(tmp_path, sh):
    """No labelled port and no bridge: stability still beats the name order."""
    out = _probe(sh, _netfs(tmp_path, {"lo": _ZERO, "eth0": _random(1), "ens4": _LABEL}))
    assert out.stdout.split() == [_LABEL]


def test_parse_mac_probe_bare_address_is_a_plain_key():
    """Output without the flag — a vendor address, or an older probe — is a plain key."""
    assert dc.parse_mac_probe(f"{_LABEL}\n") == (_LABEL, "")
    assert dc.parse_mac_probe("") == ("", "")


def test_ensure_does_not_key_record_by_random_eth0(monkeypatch, tmp_path):
    """Only a random address on the unit: the warning is logged and the record is
    filed without a MAC key, not under an address that moves on the next boot."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    import conwrt.commands_configure as cc

    replies = [_Resp(""), _Resp("2\n"), _Resp("ok"), _Resp("$6$h"),
               _Resp(f"{_random(7)} random eth0\n")]
    monkeypatch.setattr(cc, "run_ssh", lambda ip, cmd, key=None: replies.pop(0))
    logs = []
    ok = cc._ensure_root_password("192.0.2.10", ssh_key=None, provided=None,
                                  model_id="m", log_fn=logs.append)
    assert ok
    entry = json.loads(credfile.read_text().splitlines()[0])
    assert entry["mac"] == ""
    assert entry["root_password"].isalnum()
    assert any(_random(7) in line and "random" in line for line in logs)


def test_ensure_explicit_password_record_skips_random_key(monkeypatch, tmp_path):
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    import conwrt.commands_configure as cc

    replies = [_Resp("$6$hash"), _Resp(f"{_random(7)} random eth0\n")]
    monkeypatch.setattr(cc, "run_ssh", lambda ip, cmd, key=None: replies.pop(0))
    logs = []
    assert cc._ensure_root_password("192.0.2.10", ssh_key=None, provided="op-chosen-pw",
                                    model_id="m", log_fn=logs.append)
    entry = json.loads(credfile.read_text().splitlines()[0])
    assert entry["root_password"] == "op-chosen-pw"
    assert entry["mac"] == ""
    assert entry["source"] == "configure-explicit"
    assert any("random" in line for line in logs)


class _Resp:
    def __init__(self, out: str):
        self.stdout = out


def test_ensure_sets_records_and_verifies(monkeypatch, tmp_path):
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(tmp_path / "c.jsonl"))
    import conwrt.commands_configure as cc

    calls = []
    replies = [
        _Resp(""),            # initial blank probe
        _Resp("2\n"),        # authorized_keys count (key present -> safe to harden)
        _Resp("password changed"),  # passwd set
        _Resp("$6$hash"),     # post-set verification (non-blank)
        _Resp("aa:bb:cc:00:11:22\n"),  # mac probe
    ]

    def fake_ssh(ip, cmd, key=None):
        calls.append(cmd)
        return replies.pop(0)

    monkeypatch.setattr(cc, "run_ssh", fake_ssh)
    logs = []
    cc._ensure_root_password("1.2.3.4", ssh_key=None, provided=None,
                             model_id="m1", log_fn=logs.append)
    assert any("passwd root" in c for c in calls)
    entry = json.loads((tmp_path / "c.jsonl").read_text().splitlines()[0])
    assert entry["mac"] == "aa:bb:cc:00:11:22"
    assert entry["source"] == "configure"
    assert entry["root_password"].isalnum()
    assert any("BLANK" in l for l in logs)


def test_ensure_skips_when_not_blank(monkeypatch, tmp_path):
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    import conwrt.commands_configure as cc

    monkeypatch.setattr(cc, "run_ssh", lambda ip, cmd, key=None: _Resp("$6$hash"))
    cc._ensure_root_password("1.2.3.4", ssh_key=None, provided=None,
                             model_id="m", log_fn=lambda *_: None)
    assert not credfile.exists()


def test_ensure_records_explicit_password_when_set(monkeypatch, tmp_path):
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    import conwrt.commands_configure as cc

    replies = [_Resp("$6$hash"), _Resp("aa:bb:cc:00:11:99\n")]
    monkeypatch.setattr(cc, "run_ssh",
                        lambda ip, cmd, key=None: replies.pop(0))
    cc._ensure_root_password("1.2.3.4", ssh_key=None, provided="op-chosen-pw",
                             model_id="m", log_fn=lambda *_: None)
    entry = json.loads(credfile.read_text().splitlines()[0])
    assert entry["root_password"] == "op-chosen-pw"
    assert entry["source"] == "configure-explicit"


def test_ensure_warns_when_set_fails(monkeypatch, tmp_path):
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(tmp_path / "c.jsonl"))
    import conwrt.commands_configure as cc

    replies = [_Resp(""), _Resp("2\n"), _Resp(""), _Resp("")]
    monkeypatch.setattr(cc, "run_ssh", lambda ip, cmd, key=None: replies.pop(0))
    logs = []
    ok = cc._ensure_root_password("1.2.3.4", ssh_key=None, provided=None,
                                  model_id="m", log_fn=logs.append)
    assert not ok
    assert any("failed to set" in l for l in logs)
    assert not (tmp_path / "c.jsonl").exists()


def test_ensure_refuses_without_any_key(monkeypatch, tmp_path):
    """Bench pre-adoption state: blank password is the only door -> refuse to harden."""
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(tmp_path / "c.jsonl"))
    import conwrt.commands_configure as cc

    replies = [_Resp(""), _Resp("0\n")]  # blank password, zero keys installed
    monkeypatch.setattr(cc, "run_ssh", lambda ip, cmd, key=None: replies.pop(0))
    logs = []
    ok = cc._ensure_root_password("1.2.3.4", ssh_key=None, provided=None,
                                  model_id="m", log_fn=logs.append)
    assert not ok
    assert any("pre-adoption" in l for l in logs)
    assert not (tmp_path / "c.jsonl").exists()


def test_ensure_proceeds_when_connected_with_key(monkeypatch, tmp_path):
    """Key in use (even with zero keys installed) -> safe to harden."""
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(tmp_path / "c.jsonl"))
    import conwrt.commands_configure as cc

    replies = [_Resp(""), _Resp("0\n"), _Resp("ok"), _Resp("$6$h"), _Resp("aa:bb\n")]
    monkeypatch.setattr(cc, "run_ssh", lambda ip, cmd, key=None: replies.pop(0))
    ok = cc._ensure_root_password("1.2.3.4", ssh_key="/k", provided=None,
                                  model_id="m", log_fn=lambda *_: None)
    assert ok
    assert (tmp_path / "c.jsonl").exists()
