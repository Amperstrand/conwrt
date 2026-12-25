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

# Every test in this file dials nothing: one that lets a dial reach the
# tier's ssh stub fails at teardown (#1394).
pytestmark = pytest.mark.usefixtures("no_dial_leaves")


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
    probe = dc.blank_password_probe()
    assert "shadow" in probe and "root" in probe
    assert dc.set_password_cmd() == "passwd root"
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
    cc = _configure()
    _this_host_offers(monkeypatch, HOST_KEY)
    replies = [_Resp("len=0\n"), UNIT_HAS_HOST_KEY, _Resp(f"{_random(7)} random eth0\n"),
               _Resp("ok"), _Resp("len=63\n")]
    monkeypatch.setattr(cc, "run_ssh", _runner(replies, [], []))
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
    cc = _configure()
    replies = [_Resp("len=63\n"), _Resp(f"{_random(7)} random eth0\n")]
    monkeypatch.setattr(cc, "run_ssh", _runner(replies, [], []))
    logs = []
    assert cc._ensure_root_password("192.0.2.10", ssh_key=None, provided="op-chosen-pw",
                                    model_id="m", log_fn=logs.append)
    entry = json.loads(credfile.read_text().splitlines()[0])
    assert entry["root_password"] == "op-chosen-pw"
    assert entry["mac"] == ""
    assert (entry["source"], entry["evidence"]) == ("configure-explicit", "assumed")
    assert any("random" in line for line in logs)


def test_shadow_len_has_three_states_not_two():
    assert dc.shadow_len("len=0\n") == 0, "answered: blank"
    assert dc.shadow_len("len=63\n") == 63, "answered: set"
    assert dc.shadow_len("") is None, "no answer is NOT blank"
    assert dc.shadow_len("awk: can't open file /etc/shadow") is None


class _Resp:
    def __init__(self, out: str, rc: int = 0):
        self.stdout = out
        self.returncode = rc


def _runner(replies, calls, inputs):
    """A stand-in for ssh: canned replies in order; records commands and stdin."""
    def run(ip, cmd, key=None, **kwargs):
        calls.append(cmd)
        inputs.append(kwargs.get("input"))
        return replies.pop(0)
    return run


def _always(reply, calls):
    """A stand-in for ssh that answers every dial the same way."""
    def run(ip, cmd, key=None, **kwargs):
        calls.append(cmd)
        return reply
    return run


def _configure():
    import conwrt.commands_configure as cc
    return cc


def _recorded(path: Path):
    return json.loads(path.read_text().splitlines()[0])


# What this host can use, and what the unit holds. A blank unit answers every
# dial (dropbear's keyless `none` login), so the audit decides on these two.
# (blobs: ``type base64``, the form both sides are compared in)
HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExBQkhPU1Qta2V5"
OTHER_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEFOT1RIRVIta2V5"
UNIT_HAS_HOST_KEY = _Resp(HOST_KEY + " host@bench\n" + OTHER_KEY + " someone@else\n")


def _this_host_offers(monkeypatch, *keys: str) -> None:
    """This host offers exactly *keys* to the unit — of any type — and nothing
    read from this machine's own ssh configuration. Both names are set: the
    audit asks `offered_public_keys` for a way back in, and `_offered_keys`
    for a key that is merely there (#1394: the second was left real, and its
    `ssh -G` reached the tier's ssh stub in seven tests)."""
    monkeypatch.setattr(dc, "offered_public_keys", lambda ip, key: set(keys))
    monkeypatch.setattr(dc, "_offered_keys", lambda ip, key: set(keys))


MAC = _Resp("aa:bb:cc:00:11:22\n")


def _blank_unit_that_takes_the_password(after: str = "len=106\n") -> list:
    """The dials, in order, for a unit that is blank, holds our key, takes the
    password and answers the readback: probe, keys, MAC, set, verify."""
    return [_Resp("len=0\n"), UNIT_HAS_HOST_KEY, MAC, _Resp("password changed"), _Resp(after)]


def test_ensure_sets_records_and_verifies(monkeypatch, tmp_path):
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    cc = _configure()

    _this_host_offers(monkeypatch, HOST_KEY)
    calls, inputs = [], []
    replies = _blank_unit_that_takes_the_password()
    inner = _runner(replies, calls, inputs)
    seen_at_set: dict[str, bool] = {}

    def runner(ip, cmd, key=None, **kwargs):
        if cmd == "passwd root":
            seen_at_set["recorded"] = (credfile.exists()
                                       and _recorded(credfile)["root_password"]
                                       == kwargs["input"].split()[0])
        return inner(ip, cmd, key=key, **kwargs)

    monkeypatch.setattr(cc, "run_ssh", runner)
    logs = []
    assert cc._ensure_root_password("1.2.3.4", ssh_key=None, provided=None,
                                    model_id="m1", log_fn=logs.append)
    entry = _recorded(credfile)
    assert entry["mac"] == "aa:bb:cc:00:11:22"
    assert entry["source"] == "configure"
    password = entry["root_password"]
    assert password.isalnum()
    assert any("BLANK" in l for l in logs)
    assert seen_at_set["recorded"] is True, "recorded BEFORE it was set"
    # the password rode on stdin, never in a command line
    assert inputs[3] == f"{password}\n{password}\n"
    assert not any(password in c for c in calls)


@pytest.mark.parametrize("failed", [
    _Resp("", 255),                               # ssh could not reach the unit
    _Resp("", 2),                                 # shadow file unreadable
    _Resp("awk: can't open file /etc/shadow", 2),
])
def test_failed_probe_never_reads_as_blank(monkeypatch, tmp_path, failed):
    """The bug this rewrite closes: an empty/erroneous answer is not a blank
    hash. Before, a probe that failed for any reason looked blank, and the
    audit then ran `passwd root` over a password that existed."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    cc = _configure()
    calls, inputs = [], []
    monkeypatch.setattr(cc, "run_ssh", _always(failed, calls))
    logs = []
    assert not cc._ensure_root_password("1.2.3.4", ssh_key=None, provided=None,
                                        model_id="m", log_fn=logs.append)
    assert calls == [dc.blank_password_probe()] * dc._PROBE_ATTEMPTS, \
        "only the probe was retried; nothing else was run on the device"
    assert not any("passwd" in c for c in calls)
    assert not credfile.exists()
    assert any("did not answer" in l for l in logs)


def test_a_restarting_dropbear_is_waited_for(monkeypatch, tmp_path):
    """ssh-hardening ends by restarting dropbear, and the audit runs right
    after it. A refused dial is retried; a probe that then answers blank is
    handled as usual."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    cc = _configure()
    calls, inputs = [], []
    _this_host_offers(monkeypatch, HOST_KEY)
    replies = [_Resp("", 255), _Resp("", 255)] + _blank_unit_that_takes_the_password()
    monkeypatch.setattr(cc, "run_ssh", _runner(replies, calls, inputs))
    assert cc._ensure_root_password("1.2.3.4", ssh_key=None, provided=None, model_id="m",
                                    log_fn=lambda *_: None)
    assert calls[:3] == [dc.blank_password_probe()] * 3
    assert _recorded(credfile)["mac"] == "aa:bb:cc:00:11:22"


def test_a_transport_error_is_retried_then_reported_not_raised(monkeypatch, tmp_path):
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    cc = _configure()
    calls: list[str] = []

    def runner(ip, cmd, key=None, **kwargs):
        calls.append(cmd)
        raise OSError("ssh: Could not resolve hostname")

    monkeypatch.setattr(cc, "run_ssh", runner)
    logs = []
    assert not cc._ensure_root_password("1.2.3.4", ssh_key=None, provided=None,
                                        model_id="m", log_fn=logs.append)
    assert calls == [dc.blank_password_probe()] * dc._PROBE_ATTEMPTS
    assert any("OSError" in l and "did not answer" in l for l in logs)
    assert not credfile.exists()


def test_probe_without_a_root_line_is_not_blank(monkeypatch, tmp_path):
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    cc = _configure()
    calls: list[str] = []
    monkeypatch.setattr(cc, "run_ssh", _always(_Resp(""), calls))
    assert not cc._ensure_root_password("1.2.3.4", ssh_key=None, provided=None,
                                        model_id="m", log_fn=lambda *_: None)
    assert not any("passwd" in c for c in calls)
    assert not credfile.exists()


def test_ensure_skips_when_not_blank(monkeypatch, tmp_path):
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    cc = _configure()
    calls, inputs = [], []
    monkeypatch.setattr(cc, "run_ssh", _runner([_Resp("len=63\n")], calls, inputs))
    assert cc._ensure_root_password("1.2.3.4", ssh_key=None, provided=None,
                                    model_id="m", log_fn=lambda *_: None)
    assert calls == [dc.blank_password_probe()], "an existing password is never replaced"
    assert not credfile.exists()


def test_ensure_records_explicit_password_when_set(monkeypatch, tmp_path):
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    cc = _configure()
    calls, inputs = [], []
    replies = [_Resp("len=63\n"), MAC]
    monkeypatch.setattr(cc, "run_ssh", _runner(replies, calls, inputs))
    logs = []
    cc._ensure_root_password("1.2.3.4", ssh_key=None, provided="op-chosen-pw",
                             model_id="m", log_fn=logs.append)
    entry = _recorded(credfile)
    assert entry["root_password"] == "op-chosen-pw"
    assert entry["source"] == "configure-explicit"
    # it was not (cannot be) verified over ssh: the record and the log say so
    assert entry["evidence"] == "assumed"
    assert any("assumed to be the unit's; not verified" in line for line in logs)


def _unit_with_a_password_that_takes_the_new_one() -> list:
    """The dials, in order, for a unit that has a password, holds our key,
    takes the replacement and answers the readback: probe, keys, MAC, set, verify."""
    return [_Resp("len=63\n"), UNIT_HAS_HOST_KEY, MAC,
            _Resp("password changed"), _Resp("len=71\n")]


def test_an_explicit_password_replaces_one_that_exists_only_through_the_audit(
        monkeypatch, tmp_path):
    """`configure --password X` is an operator's choice: with our key proven,
    the record is written first, then the password is set."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    cc = _configure()
    _this_host_offers(monkeypatch, HOST_KEY)
    calls, inputs = [], []
    inner = _runner(_unit_with_a_password_that_takes_the_new_one(), calls, inputs)
    seen_at_set: dict[str, bool] = {}

    def runner(ip, cmd, key=None, **kwargs):
        if cmd == "passwd root":
            seen_at_set["recorded"] = (_recorded(credfile)["root_password"]
                                        == kwargs["input"].split()[0] == "op-chosen-pw")
        return inner(ip, cmd, key=key, **kwargs)

    monkeypatch.setattr(cc, "run_ssh", runner)
    logs = []
    assert cc._ensure_root_password("1.2.3.4", ssh_key=None, provided="op-chosen-pw",
                                    model_id="m", log_fn=logs.append, replace=True)
    assert seen_at_set["recorded"] is True, "recorded BEFORE it was set"
    assert _recorded(credfile)["source"] == "configure-explicit"
    assert inputs[3] == "op-chosen-pw\nop-chosen-pw\n"
    assert not any("op-chosen-pw" in c for c in calls), "stdin, never a command line"
    assert not any("op-chosen-pw" in line for line in logs), "never logged"
    assert any("replaced" in line and "Not verified" in line for line in logs)


def test_an_explicit_password_replaces_nothing_without_a_usable_key(monkeypatch, tmp_path):
    """The password on the unit may be the only way in: it is left alone."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    cc = _configure()
    _this_host_offers(monkeypatch, HOST_KEY)  # this host holds a key the unit does not
    calls, inputs = [], []
    replies = [_Resp("len=63\n"), _Resp(OTHER_KEY + " someone@else\n")]
    monkeypatch.setattr(cc, "run_ssh", _runner(replies, calls, inputs))
    logs = []
    assert not cc._ensure_root_password("1.2.3.4", ssh_key=None, provided="op-chosen-pw",
                                        model_id="m", log_fn=logs.append, replace=True)
    assert not any("passwd" in c for c in calls), "nothing was set"
    assert not credfile.exists(), "nothing was recorded"
    assert any("left as it is" in line and "no SSH key this host can use" in line
               for line in logs)


def test_a_failed_replacement_says_the_old_one_still_works(monkeypatch, tmp_path):
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    cc = _configure()
    _this_host_offers(monkeypatch, HOST_KEY)
    calls, inputs = [], []
    replies = [_Resp("len=63\n"), UNIT_HAS_HOST_KEY, MAC,
               _Resp("passwd: bad password", 1), _Resp("len=63\n")]
    monkeypatch.setattr(cc, "run_ssh", _runner(replies, calls, inputs))
    logs = []
    assert not cc._ensure_root_password("1.2.3.4", ssh_key=None, provided="op-chosen-pw",
                                        model_id="m", log_fn=logs.append, replace=True)
    assert any("the old one is still the unit's" in line for line in logs)
    assert _recorded(credfile)["root_password"] == "op-chosen-pw"


def test_an_explicit_password_is_not_set_on_a_unit_that_is_not_the_specimen(
        monkeypatch, tmp_path):
    """The operator's --password is a password like any other: never on a unit
    that is not the one named, whatever key would let it in."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    _this_host_offers(monkeypatch, HOST_KEY)
    calls, inputs = [], []
    replies = [_Resp("len=63\n"), _Resp(f"eth0\n{STRANGER}\n"),
               *_unit_with_a_password_that_takes_the_new_one()[1:]]
    logs = []
    result = dc.ensure_root_password("1.2.3.4", ssh_key="/k", provided="op-chosen-pw",
                                     replace=True, runner=_runner(replies, calls, inputs),
                                     expect_mac=SPECIMEN, log_fn=logs.append)
    assert not result.ok and result.not_the_specimen and not result.changed
    assert "specimen mismatch" in result.reason
    assert not any("passwd" in c for c in calls) and not credfile.exists()


def test_an_explicit_password_replaces_nothing_on_the_word_of_a_restricted_key(
        monkeypatch, tmp_path):
    """The key is on the unit, but only behind an option: after a replacement
    it would be no way back in, so there is no replacement."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    monkeypatch.delenv("CONWRT_EXPECT_MAC", raising=False)
    _this_host_offers(monkeypatch, HOST_KEY)
    calls, inputs = [], []
    replies = [_Resp("len=63\n"), _Resp(f'command="uptime" {HOST_KEY}\n')]
    logs = []
    result = dc.ensure_root_password("1.2.3.4", None, provided="op-chosen-pw", replace=True,
                                     runner=_runner(replies, calls, inputs), log_fn=logs.append)
    assert not result.ok and not result.changed and not result.left_blank
    assert "root password left as it is" in result.reason
    assert "not as a way back in" in result.reason and "plain line" in result.reason
    assert not any("passwd" in c for c in calls) and not credfile.exists()


def test_ensure_warns_when_set_fails(monkeypatch, tmp_path):
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    cc = _configure()
    calls, inputs = [], []
    _this_host_offers(monkeypatch, HOST_KEY)
    replies = [_Resp("len=0\n"), UNIT_HAS_HOST_KEY, MAC, _Resp("", 1), _Resp("len=0\n")]
    monkeypatch.setattr(cc, "run_ssh", _runner(replies, calls, inputs))
    logs = []
    ok = cc._ensure_root_password("1.2.3.4", ssh_key=None, provided=None,
                                  model_id="m", log_fn=logs.append)
    assert not ok
    assert any("failed to set" in l for l in logs)
    # recorded first, so that password is never lost — the log says where
    assert _recorded(credfile)["root_password"]
    assert any("it is recorded to" in l for l in logs)


def test_ensure_warns_when_the_recheck_itself_fails(monkeypatch, tmp_path):
    """Set ran, but the re-probe did not answer: unverifiable is not success."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    cc = _configure()
    calls, inputs = [], []
    _this_host_offers(monkeypatch, HOST_KEY)
    replies = [_Resp("len=0\n"), UNIT_HAS_HOST_KEY, MAC, _Resp("password changed"),
               _Resp("", 255)]
    monkeypatch.setattr(cc, "run_ssh", _runner(replies, calls, inputs))
    logs = []
    assert not cc._ensure_root_password("1.2.3.4", ssh_key=None, provided=None,
                                        model_id="m", log_fn=logs.append)
    assert any("failed to set" in l and "recorded to" in l for l in logs)


def test_nothing_is_set_when_the_record_cannot_be_written(monkeypatch, tmp_path):
    """A password that would exist nowhere but on the unit is a lockout: when
    the recovery record cannot be written, nothing is set — and it is said
    plainly, not as 'device unreachable'."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    cc = _configure()
    _this_host_offers(monkeypatch, HOST_KEY)
    calls: list[str] = []
    replies = _blank_unit_that_takes_the_password()

    def unwritable(*args, **kwargs):
        raise OSError(13, "Permission denied", str(credfile))

    monkeypatch.setattr(dc, "record", unwritable)
    monkeypatch.setattr(cc, "run_ssh", _runner(replies, calls, []))
    logs = []
    result = dc.ensure_root_password("1.2.3.4", None, provided=None, model_id="m",
                                     log_fn=logs.append, runner=cc.run_ssh)
    assert not result.ok and not result.left_blank and result.reached
    assert any("NOT set" in l and "Permission denied" in l for l in logs)
    assert not any("passwd" in c for c in calls)
    assert not credfile.exists()


def test_a_dial_that_dies_after_the_password_was_sent_says_so(monkeypatch, tmp_path):
    """The password went over stdin; the readback never happened. The unit may
    now refuse the blank login — the refusal says which password that is."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    _this_host_offers(monkeypatch, HOST_KEY)
    calls: list[str] = []
    replies = _blank_unit_that_takes_the_password()[:-1]

    def runner(ip, cmd, key=None, **kwargs):
        calls.append(cmd)
        if not replies:
            raise OSError("ssh: connect to host 1.2.3.4 port 22: Connection reset")
        return replies.pop(0)

    logs = []
    result = dc.ensure_root_password("1.2.3.4", ssh_key=None, provided=None, model_id="m",
                                     log_fn=logs.append, runner=runner)
    assert not result.ok and not result.left_blank and result.reached
    assert any("was SENT" in l and "recorded to" in l and "Connection reset" in l
               for l in logs)
    assert _recorded(credfile)["root_password"], "what was sent is on record"


def test_ensure_refuses_without_any_key(monkeypatch, tmp_path):
    """Bench pre-adoption state: blank password is the only door -> refuse to harden."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    cc = _configure()
    _this_host_offers(monkeypatch, HOST_KEY)
    calls, inputs = [], []
    replies = [_Resp("len=0\n"), _Resp("", 1)]  # blank password, no authorized_keys at all
    run = _runner(replies, calls, inputs)
    logs = []
    result = dc.ensure_root_password("1.2.3.4", ssh_key=None, provided=None,
                                     model_id="m", log_fn=logs.append, runner=run)
    assert not result.ok and result.left_blank and result.reached
    assert any("blank root password left in place" in l and "Install a key first" in l
               for l in logs)
    assert not any("passwd" in c for c in calls)
    assert not credfile.exists()


def test_a_refusal_can_carry_the_callers_own_advice(monkeypatch, tmp_path):
    logs = []
    replies = [_Resp("len=0\n"), _Resp("", 1)]
    result = dc.ensure_root_password("1.2.3.4", None, runner=_runner(replies, [], []),
                                     log_fn=logs.append, hint="load it in the ssh-agent.")
    assert result.left_blank
    assert "ssh-agent" in " ".join(logs) and "Install a key first" not in " ".join(logs)


def test_ensure_proceeds_when_our_key_is_on_the_unit(monkeypatch, tmp_path):
    """A key this host can use is on the unit -> setting a password cannot
    lock us out, even if it is the only key there."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    cc = _configure()
    _this_host_offers(monkeypatch, HOST_KEY)
    calls, inputs = [], []
    replies = [_Resp("len=0\n"), _Resp(HOST_KEY + "\n"), MAC, _Resp("ok"), _Resp("len=106\n")]
    monkeypatch.setattr(cc, "run_ssh", _runner(replies, calls, inputs))
    ok = cc._ensure_root_password("1.2.3.4", ssh_key="/k", provided=None,
                                  model_id="m", log_fn=lambda *_: None)
    assert ok
    assert credfile.exists()


def test_a_blank_unit_answers_every_dial_so_the_key_is_proven_from_authorized_keys(
        monkeypatch, tmp_path):
    """The trap (2026-12-11, on the test VM): a blank unit lets EVERY dial in
    — dropbear accepts a keyless `none` login, wrong key or none. So "we got
    in" says nothing about the key. Before this guard the audit proceeded
    whenever a key path was given, or ANY key was installed, and closed the
    only door on a unit this host could not get back into."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    _this_host_offers(monkeypatch, HOST_KEY)
    calls: list[str] = []

    def every_dial_succeeds(ip, cmd, key=None, **kwargs):
        calls.append(cmd)
        if "shadow" in cmd:
            return _Resp("len=0\n")
        if "authorized_keys" in cmd:
            return _Resp(OTHER_KEY + "\n")       # somebody else's key, not ours
        return _Resp("", 0)

    logs = []
    result = dc.ensure_root_password("1.2.3.4", ssh_key="/wrong-key", provided=None,
                                     model_id="m", log_fn=logs.append, runner=every_dial_succeeds)
    assert not result.ok and result.left_blank, "refused although every dial answered"
    assert any("no SSH key this host can use" in l for l in logs)
    assert not any("passwd" in c for c in calls), "the only door was not closed"
    assert not credfile.exists()


def test_the_key_is_read_from_the_unit_not_from_the_path_given(monkeypatch, tmp_path):
    """`ssh_key` names what to dial with; what counts is whether a key this
    host can actually use sits in the unit's authorized_keys."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))

    def unit(blank_after_set: bool = False):
        """A blank unit holding our key; its shadow answers 0 until passwd ran."""
        calls: list[str] = []

        def runner(ip, cmd, key=None, **kwargs):
            calls.append(cmd)
            if "shadow" in cmd:
                return _Resp("len=0\n" if not any(c == "passwd root" for c in calls[:-1])
                             else "len=63\n")
            if "authorized_keys" in cmd:
                return _Resp(HOST_KEY + "\n")
            return _Resp("ok" if cmd == "passwd root" else "aa:bb\n")

        return runner

    _this_host_offers(monkeypatch)                  # nothing of this host's is a way back in
    result = dc.ensure_root_password("1.2.3.4", ssh_key="/k", runner=unit(),
                                     log_fn=lambda *_: None)
    assert not result.ok and result.left_blank and not credfile.exists()

    _this_host_offers(monkeypatch, HOST_KEY)
    result = dc.ensure_root_password("1.2.3.4", ssh_key="/k", runner=unit(),
                                     log_fn=lambda *_: None)
    assert result.ok and result.changed


def _new_key(tmp_path, name: str, passphrase: str) -> Path:
    import subprocess
    path = tmp_path / name
    argv = ["ssh-keygen", "-q", "-t", "ed25519", "-N", passphrase, "-C", name, "-f", str(path)]
    done = subprocess.run(argv, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    return path


def test_offered_public_keys_are_proven_not_assumed(tmp_path, monkeypatch):
    """A key counts only when this host can use it without a prompt: an
    encrypted key that is not in the agent is no way back in."""
    plain = _new_key(tmp_path, "plain", "")
    locked = _new_key(tmp_path, "locked", "a-passphrase")
    plain_blob = plain.with_suffix(".pub").read_text().split()[1]
    assert dc._usable_public_keys(str(plain)) == {f"ssh-ed25519 {plain_blob}"}
    assert dc._usable_public_keys(str(locked)) == set()
    assert dc._usable_public_keys(str(tmp_path / "missing")) == set()

    no_config = ""                      # `ssh -G`: no identity files, no agent lines
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    monkeypatch.setattr(dc, "_shown", lambda *argv: no_config)
    assert dc.offered_public_keys("1.2.3.4", str(plain)) == {f"ssh-ed25519 {plain_blob}"}
    assert dc.offered_public_keys("1.2.3.4", str(locked)) == set()
    # a .pub path is how a key gets named from the command line: same key
    assert dc.offered_public_keys("1.2.3.4", str(plain) + ".pub") == {f"ssh-ed25519 {plain_blob}"}

    # no key named: what a plain `ssh root@ip` would offer, per `ssh -G`
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".ssh").mkdir()
    for suffix in ("", ".pub"):
        copy = tmp_path / ".ssh" / f"id_ed25519{suffix}"
        copy.write_text(Path(f"{plain}{suffix}").read_text())
        copy.chmod(0o600)                     # ssh-keygen, like ssh, refuses an open one
    shown = (f"identityfile {locked}\n"
             "identityfile ~/.ssh/id_ed25519\n"
             "identityagent /run/user/1000/keyring/ssh\n")
    monkeypatch.setattr(dc, "_shown", lambda *argv: shown if argv[0] == "ssh" else "")
    assert dc.offered_public_keys("1.2.3.4", None) == {f"ssh-ed25519 {plain_blob}"}

    # an agent key counts — unless the client is told not to use the agent
    monkeypatch.setenv("SSH_AUTH_SOCK", "/run/user/1000/keyring/ssh")
    agent_out = f"notice\n{HOST_KEY}\n"
    no_agent = shown.replace("identityagent /run/user/1000/keyring/ssh", "identityagent none")
    monkeypatch.setattr(dc, "_shown", lambda *argv: agent_out if argv[0] == "ssh-add" else no_agent)
    assert dc.offered_public_keys("1.2.3.4", None) == {f"ssh-ed25519 {plain_blob}"}
    monkeypatch.setattr(dc, "_shown", lambda *argv: agent_out if argv[0] == "ssh-add" else shown)
    assert dc.offered_public_keys("1.2.3.4", None) == {f"ssh-ed25519 {plain_blob}", HOST_KEY}


def test_under_identities_only_only_configured_agent_keys_count(tmp_path, monkeypatch):
    """`IdentitiesOnly yes`: ssh offers the configured identity files and the
    agent's key for those — not any other key the agent happens to hold."""
    plain = _new_key(tmp_path, "plain", "")
    plain_blob = f"ssh-ed25519 {plain.with_suffix('.pub').read_text().split()[1]}"
    configured = "identityfile ~/.ssh/nowhere/id_ed25519\nidentitiesonly yes\n"
    monkeypatch.setenv("SSH_AUTH_SOCK", "/run/user/1000/keyring/ssh")

    def shown(sources: dict, *argv: str) -> str:
        return sources.get(argv[0], "")

    agent_holds_other = {"ssh": configured, "ssh-add": f"{HOST_KEY}\n"}
    monkeypatch.setattr(dc, "_shown", lambda *argv: shown(agent_holds_other, *argv))
    assert dc.offered_public_keys("1.2.3.4", None) == set()

    # the configured identity's public half, loaded in the agent (it is encrypted)
    locked = _new_key(tmp_path, "id_ed25519", "secret")
    locked_blob = f"ssh-ed25519 {locked.with_suffix('.pub').read_text().split()[1]}"
    monkeypatch.setenv("HOME", str(tmp_path))
    agent_holds_configured = {
        "ssh": f"identityfile {locked}\nidentitiesonly yes\nidentityagent /run/user/1000/keyring/ssh\n",
        "ssh-add": f"{locked_blob}\n{HOST_KEY}\n",
    }
    monkeypatch.setattr(dc, "_shown", lambda *argv: shown(agent_holds_configured, *argv))
    assert dc.offered_public_keys("1.2.3.4", None) == {locked_blob}


def test_an_agent_with_no_identities_is_no_key(monkeypatch):
    """`ssh-add -L` on an empty agent prints a sentence and exits 1. It names
    no key — on the Python side, where a blob needs a key type."""
    monkeypatch.setenv("SSH_AUTH_SOCK", "/run/user/1000/keyring/ssh")
    monkeypatch.setattr(dc, "_shown", lambda *argv: "")   # non-zero exit: nothing shown
    assert dc.offered_public_keys("1.2.3.4", None) == set()


def test_public_key_blobs_reads_options_and_ignores_junk():
    text = ("# a comment\n"
            'from="192.168.1.0/24",no-pty ssh-ed25519 AAAAOPTIONS opts@lab\n'
            f"{HOST_KEY} with a trailing comment\n"
            "ssh-rsa\n"                             # type without a blob
            "ecdsa-sha2-nistp256 AAAAECC e@lab sk-ssh-ed25519@openssh.com AAAASK f@k\n")
    assert dc._public_key_blobs(text) == {
        "ssh-ed25519 AAAAOPTIONS", HOST_KEY, "ecdsa-sha2-nistp256 AAAAECC",
    }
    assert dc._public_key_blobs("the agent has no identities") == set()


def test_one_key_per_line_the_way_the_daemon_reads_it():
    """A second key line in a comment is no second key; neither is a key that
    is commented out, nor one quoted inside another key's options."""
    assert dc._public_key_blobs(f"# {HOST_KEY}\n") == set()
    assert dc._public_key_blobs(f"   # {HOST_KEY} backup\n") == set()
    quoted = f'command="echo {HOST_KEY}" ssh-rsa AAAAREAL x\n'
    assert dc._public_key_blobs(quoted) == {"ssh-rsa AAAAREAL"}
    # a bare key line needs no options
    assert dc._public_key_blobs(f"  {HOST_KEY}  user@host\n") == {HOST_KEY}


def test_a_commented_out_key_is_no_key(monkeypatch, tmp_path):
    """`# ssh-ed25519 …` in authorized_keys is how a key is switched off.
    Reading it as a key would close the only working door."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    _this_host_offers(monkeypatch, HOST_KEY)
    calls: list[str] = []
    replies = [_Resp("len=0\n"), _Resp(f"# {HOST_KEY} disabled 2026-10\n")]
    logs: list[str] = []
    result = dc.ensure_root_password("1.2.3.4", None, runner=_runner(replies, calls, []),
                                     log_fn=logs.append)
    assert not result.ok and result.left_blank
    assert not any("passwd" in c for c in calls) and not credfile.exists()


def test_a_dial_that_dies_while_the_keys_are_read_sets_nothing(monkeypatch, tmp_path):
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    calls: list[str] = []

    def runner(ip, cmd, key=None, **kwargs):
        calls.append(cmd)
        if "shadow" not in cmd:
            raise subprocess.TimeoutExpired("ssh", 30)
        return _Resp("len=0\n")

    logs: list[str] = []
    result = dc.ensure_root_password("1.2.3.4", None, runner=runner, log_fn=logs.append)
    assert not result.ok and not result.changed and result.reached
    assert "stopped answering while its keys were read" in result.reason
    assert not any("passwd" in c for c in calls) and not credfile.exists()


def test_a_mac_probe_that_dies_does_not_lose_the_password(monkeypatch, tmp_path):
    """The record key is a convenience; the record itself is the safety."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    _this_host_offers(monkeypatch, HOST_KEY)
    calls: list[str] = []
    canned = _blank_unit_that_takes_the_password()

    def runner(ip, cmd, key=None, **kwargs):
        calls.append(cmd)
        reply = canned.pop(0)
        if reply is MAC:
            raise OSError("ssh: connect to host 1.2.3.4 port 22: Connection reset")
        return reply

    logs: list[str] = []
    result = dc.ensure_root_password("1.2.3.4", None, runner=runner, log_fn=logs.append)
    assert result.ok and result.changed
    assert any("no stable MAC read" in line for line in logs)
    assert _recorded(credfile)["mac"] == ""


def test_audit_distinguishes_reached_changed_ok(monkeypatch, tmp_path):
    """Callers act on the shape: adopt tries another address when reached is False."""
    _this_host_offers(monkeypatch, HOST_KEY)
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(tmp_path / "c.jsonl"))
    calls: list[str] = []
    result = dc.ensure_root_password("1.2.3.4", ssh_key=None, runner=_always(_Resp("", 255), calls))
    assert (result.ok, result.reached, result.changed, result.left_blank) == (False, False, False, False)

    calls, inputs = [], []
    run = _runner([_Resp("len=0\n"), UNIT_HAS_HOST_KEY, _Resp("aa:bb\n"), _Resp("ok"),
                   _Resp("len=63\n")], calls, inputs)
    result = dc.ensure_root_password("1.2.3.4", ssh_key="/k", source="adopt", runner=run)
    assert (result.ok, result.reached, result.changed, result.left_blank) == (True, True, True, False)
    assert result.mac == "aa:bb" and result.record_path is not None
    assert _recorded(result.record_path)["source"] == "adopt"


# --- the specimen gate (#1148 P2): a password only ever on THE unit ---------

SPECIMEN = "aa:bb:cc:00:11:22"
STRANGER = "00:11:22:33:44:55"


def test_an_expected_address_is_read_over_the_key_path_before_anything_is_set(
        monkeypatch, tmp_path):
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    _this_host_offers(monkeypatch, HOST_KEY)
    calls, inputs = [], []
    replies = [_Resp("len=0\n"), _Resp(f"00:00:00:00:00:00\neth0\n{SPECIMEN}\n"),
               UNIT_HAS_HOST_KEY, MAC, _Resp("ok"), _Resp("len=63\n")]
    keys_seen: list[str | None] = []

    def runner(ip, cmd, key=None, **kwargs):
        keys_seen.append(key)
        return _runner(replies, calls, inputs)(ip, cmd, key=key, **kwargs)

    logs = []
    result = dc.ensure_root_password("1.2.3.4", ssh_key="/k", runner=runner, expect_mac=SPECIMEN,
                                     log_fn=logs.append)
    assert result.ok and result.changed and not result.not_the_specimen
    assert calls[0] == dc.blank_password_probe(), "a probe that does not answer names no unit"
    assert calls[1] == dc.hardware_addresses_cmd()
    assert calls[2] == dc._AUTHORIZED_KEYS_CMD, "the identity is read before the key proof"
    assert keys_seen[1] == "/k", "over the key-authenticated path, like every other dial"
    assert _recorded(credfile)["mac"] == "aa:bb:cc:00:11:22"


def test_the_unit_may_carry_the_expected_address_on_any_of_its_ports(monkeypatch, tmp_path):
    """The dossier names one port's address (often the label's); a unit has
    several. The specimen is whichever unit CARRIES it, on any interface."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    _this_host_offers(monkeypatch, HOST_KEY)
    calls, inputs = [], []
    replies = [_Resp("len=0\n"), _Resp(f"lo\n{STRANGER}\nbr-lan\n{SPECIMEN.upper()}\nwlan0\n"),
               UNIT_HAS_HOST_KEY, MAC, _Resp("ok"), _Resp("len=63\n")]
    result = dc.ensure_root_password("1.2.3.4", ssh_key=None, runner=_runner(replies, calls, inputs),
                                     expect_mac="AA-BB-CC-00-11-22")
    assert result.ok and result.changed


def test_a_unit_that_does_not_carry_the_expected_address_gets_nothing(monkeypatch, tmp_path):
    """Another unit holds the management address (a shared bench): it is left
    exactly as it is — no password, no record under ITS address, no key proof."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    calls, inputs = [], []
    replies = [_Resp("len=0\n"), _Resp(f"{STRANGER}\n00:11:22:33:44:56\n")]
    logs = []
    result = dc.ensure_root_password("1.2.3.4", ssh_key=None, runner=_runner(replies, calls, inputs),
                                     expect_mac=SPECIMEN, log_fn=logs.append)
    assert not result.ok and not result.changed and result.reached
    assert result.not_the_specimen and not result.left_blank
    assert "specimen mismatch at 1.2.3.4" in result.reason
    assert SPECIMEN in result.reason and STRANGER in result.reason
    assert "wrong unit" in result.reason
    assert [c for c in calls if "passwd" in c] == []
    assert not any("authorized_keys" in c for c in calls)
    assert not credfile.exists()
    assert any("specimen mismatch" in line for line in logs)


def test_an_existing_password_on_a_stranger_is_not_recorded_as_the_given_one(monkeypatch, tmp_path):
    """The record is keyed by the unit that answered: for a stranger that is
    the wrong unit's address with our password against its name."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    calls, inputs = [], []
    replies = [_Resp("len=63\n"), _Resp(f"{STRANGER}\n")]
    result = dc.ensure_root_password("1.2.3.4", None, "op-chosen-pw", runner=_runner(replies, calls, inputs),
                                     expect_mac=SPECIMEN)
    assert not result.ok and result.not_the_specimen
    assert not credfile.exists()


@pytest.mark.parametrize("answer", [
    _Resp("", 255),            # the dial itself failed
    _Resp("", 1),              # nothing to read
    _Resp("\n"),               # no address on any interface
    _Resp("not:an:address\n"), # text that is not an address
])
def test_an_expected_address_that_cannot_be_read_refuses(monkeypatch, tmp_path, answer):
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    _this_host_offers(monkeypatch, HOST_KEY)
    calls, inputs = [], []
    replies = [_Resp("len=0\n"), answer]
    result = dc.ensure_root_password("1.2.3.4", None, runner=_runner(replies, calls, inputs),
                                     expect_mac=SPECIMEN)
    assert not result.ok and not result.changed and result.not_the_specimen
    assert "no hardware address readable" in result.reason
    assert [c for c in calls if "passwd" in c] == []
    assert not credfile.exists()


def test_an_expected_address_that_is_not_a_mac_refuses(monkeypatch, tmp_path):
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    calls: list[str] = []
    result = dc.ensure_root_password("1.2.3.4", None, runner=_always(_Resp("len=0\n"), calls),
                                     expect_mac="ap-lan4")
    assert not result.ok and result.not_the_specimen
    assert "'ap-lan4' is not a MAC address" in result.reason
    assert calls == [dc.blank_password_probe()], "nothing else is dialled on an unnameable specimen"


def test_a_dial_that_dies_while_the_addresses_are_read_sets_nothing(monkeypatch, tmp_path):
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    calls: list[str] = []

    def runner(ip, cmd, key=None, **kwargs):
        calls.append(cmd)
        if "/sys/class/net/*" in cmd:
            raise subprocess.TimeoutExpired("ssh", 30)
        return _Resp("len=0\n")

    result = dc.ensure_root_password("1.2.3.4", None, runner=runner, expect_mac=SPECIMEN)
    assert not result.ok and result.not_the_specimen
    assert "stopped answering while its hardware addresses were read" in result.reason
    assert [c for c in calls if "passwd" in c] == []
    assert not credfile.exists()


def test_the_expected_address_can_come_from_the_environment(monkeypatch, tmp_path):
    """`configure` has no flag for it and adopt/flash pass what they know; any
    rung honours CONWRT_EXPECT_MAC — the name the flow step reads too. A
    specimen named by the caller wins over the environment."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    monkeypatch.setenv("CONWRT_EXPECT_MAC", SPECIMEN)
    calls, inputs = [], []
    replies = [_Resp("len=0\n"), _Resp(f"{STRANGER}\n")]
    result = dc.ensure_root_password("1.2.3.4", None, runner=_runner(replies, calls, inputs))
    assert result.not_the_specimen, "the environment names a unit this one is not"

    calls, inputs = [], []
    replies = [_Resp("len=0\n"), _Resp(f"{STRANGER}\n"), UNIT_HAS_HOST_KEY, MAC,
               _Resp("ok"), _Resp("len=63\n")]
    _this_host_offers(monkeypatch, HOST_KEY)
    result = dc.ensure_root_password("1.2.3.4", None, runner=_runner(replies, calls, inputs),
                                     expect_mac=STRANGER)
    assert result.ok and result.changed, "the caller's specimen outranks the environment's"


def test_without_an_expected_address_nothing_is_read(monkeypatch, tmp_path):
    monkeypatch.delenv("CONWRT_EXPECT_MAC", raising=False)
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(tmp_path / "c.jsonl"))
    calls: list[str] = []
    dc.ensure_root_password("1.2.3.4", None, runner=_always(_Resp("", 255), calls))
    dc.ensure_root_password("1.2.3.4", None, runner=_always(_Resp("len=63\n"), calls))
    assert not any("/sys/class/net/*" in c for c in calls)


def test_mac_digits_accepts_the_dossier_notations_and_refuses_the_rest():
    assert dc.mac_digits("aa:bb:cc:00:11:22") == "aabbcc001122"
    assert dc.mac_digits("AA-BB-CC-00-11-22") == "aabbcc001122"
    assert dc.mac_digits("aabb.cc00.1122") == "aabbcc001122"
    assert dc.mac_digits("AABBCC001122") == "aabbcc001122"
    assert dc.mac_digits("") == "" and dc.mac_digits("ap-lan4") == ""
    assert dc.mac_digits("aa:bb:cc:00:11:22:33") == "" and dc.mac_digits(" aa:bb:cc:00:11:22 ") == ""


# --- one proof, the daemons' grammar (#1148 P2): a key behind options, or of a
# type the client will not offer, is no way back in ---------------------------

DSA = "ssh-dss " + HOST_KEY.split()[1]
SK = "sk-ssh-ed25519@openssh.com " + HOST_KEY.split()[1]


def test_a_key_behind_options_is_no_way_back_in():
    """command= runs one forced command instead of the shell; from= and an
    expiry refuse the login; restrict and no-pty cut the pty — and dropbear
    refuses the whole line for an option it does not know. So no line that
    starts with an option is a proof, whichever option it is."""
    for line in (
        f'command="uptime" {HOST_KEY}',
        f'from="192.168.1.0/24" {HOST_KEY}',
        f'restrict {HOST_KEY}',
        f'no-pty {HOST_KEY}',
        f'expiry-time="20991231235959" {HOST_KEY}',      # still valid for 73 years
        f'expiry-time="20200101000000" {HOST_KEY}',
        f'no-agent-forwarding,permitopen="host:22" {HOST_KEY}',
        f'cert-authority {HOST_KEY}',
        f'restrict,{HOST_KEY}',                           # no space before the type: no daemon reads a key there
    ):
        assert dc._way_back_in(line + "\n") == set(), line
    assert dc._way_back_in(HOST_KEY + "\n") == {HOST_KEY}, "the same key, bare, is"


def test_the_old_reader_still_sees_the_key_behind_the_options():
    """The generic reader is what names the problem in the refusal ('a key of
    this host is on it, but not as a way back in'); it was wrong only as the
    proof."""
    assert dc._public_key_blobs(f'command="uptime" {HOST_KEY}\n') == {HOST_KEY}


def test_a_bare_key_line_is_read_the_way_both_daemons_read_it():
    """The grammar OpenSSH's sshkey_read and dropbear's checkpubkey_line agree
    on: optional blanks, the key type, ONE space, the base64 blob, then a
    space or the end of the line."""
    blob = HOST_KEY.split()[1]
    for text, want in (
        (HOST_KEY, {HOST_KEY}),                                    # no trailing newline
        (f"  {HOST_KEY} host@bench\n", {HOST_KEY}),
        (f"\t{HOST_KEY}\n", {HOST_KEY}),
        (f"{OTHER_KEY} x\n{HOST_KEY}\n", {OTHER_KEY, HOST_KEY}),   # one key per line
        (f"# off\n\n{HOST_KEY}\r\n", {HOST_KEY}),                  # CRLF: dropbear ends the line at the CR
    ):                                                             # and OpenSSH's decoder skips it
        assert dc._way_back_in(text) == want, text


def test_nothing_else_is_a_key_line_for_both_daemons():
    """A line that one daemon would not read as a bare key is no proof —
    whoever runs on the unit. A commented-out key, one quoted in an option or
    a comment, the type and the blob not separated by exactly one space, a
    blob that does not end at a space, a bare CR inside the line."""
    blob = HOST_KEY.split()[1]
    for text in (f"ssh-ed25519\t{blob}\n",                 # a tab: dropbear wants a space
                 f"ssh-ed25519  {blob}\n",                 # two spaces
                 f"{HOST_KEY}\tcomment\n",                 # the blob runs to the next space on dropbear
                 f"{HOST_KEY},restrict\n",
                 f"SSH-ED25519 {blob}\n",
                 "#" + HOST_KEY + "\n", f"   # {HOST_KEY} off\n",
                 f'command="echo {HOST_KEY}" ssh-rsa AAAAREAL x\n',
                 f"ssh-ed25519 {blob[:20]}\r{blob[20:]}\n",
                 "The agent has no identities.\n", ""):
        assert dc._way_back_in(text) == set(), text
    # another key, with ours quoted in its comment: that key, not ours
    assert dc._way_back_in(f"{OTHER_KEY} # {HOST_KEY}\n") == {OTHER_KEY}


def test_only_the_types_a_stock_client_offers_are_a_way_back_in():
    blob = HOST_KEY.split()[1]
    types = ("ssh-rsa", "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521")
    assert dc._WAY_IN_KEY_TYPES == types
    for way_in in types:
        assert dc._way_back_in(f"{way_in} {blob}\n") == {f"{way_in} {blob}"}
    for other in ("ssh-dss", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
                  "ssh-xmss@openssh.com"):
        assert dc._way_back_in(f"{other} {blob}\n") == set(), other


def test_this_host_offers_no_key_of_a_type_the_client_will_not_offer(monkeypatch):
    """`ssh -G` lists ssh-dss and the sk-* types among the algorithms a build
    was compiled with; whether the client OFFERS them is another matter: no
    OpenSSH offers DSA by default since 7.0 (9.8 dropped it), and an sk-* key
    needs a token and a touch. Such a key on the unit is no way back in."""
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    monkeypatch.setattr(dc, "_shown", lambda *argv: "")
    monkeypatch.setattr(dc, "_usable_public_keys", lambda path: {HOST_KEY, DSA, SK, "ssh-xmss@openssh.com X"})
    assert dc.offered_public_keys("1.2.3.4", "/k") == {HOST_KEY}
    monkeypatch.setenv("SSH_AUTH_SOCK", "/run/user/1000/agent")
    monkeypatch.setattr(dc, "_shown", lambda *argv: f"{DSA}\n{SK}\n" if argv[0] == "ssh-add" else "")
    assert dc.offered_public_keys("1.2.3.4", None) == set()


def test_a_unit_whose_only_copy_of_our_key_is_restricted_is_left_blank(monkeypatch, tmp_path):
    """#1148 P2: the key IS on the unit, so the old audit counted it proven,
    closed the blank door — and every login afterwards ran the forced command
    instead of a shell. Left blank now, and the refusal names the key."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    monkeypatch.delenv("CONWRT_EXPECT_MAC", raising=False)
    _this_host_offers(monkeypatch, HOST_KEY)
    calls, inputs = [], []
    replies = [_Resp("len=0\n"), _Resp(f'command="uptime" {HOST_KEY}\n')]
    logs = []
    result = dc.ensure_root_password("1.2.3.4", None, runner=_runner(replies, calls, inputs),
                                     log_fn=logs.append)
    assert not result.ok and result.left_blank and not result.changed
    assert "a key of this host is on 1.2.3.4, but not as a way back in" in result.reason
    assert "options" in result.reason and "plain line" in result.reason
    assert not any("passwd" in c for c in calls) and not credfile.exists()
    assert any("not as a way back in" in line for line in logs)


def test_a_unit_holding_only_our_dsa_key_is_left_blank_and_told_the_type(monkeypatch, tmp_path):
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    _this_host_offers(monkeypatch)                       # nothing offered the client will use
    monkeypatch.setattr(dc, "_offered_keys", lambda ip, key: {DSA})
    calls, inputs = [], []
    replies = [_Resp("len=0\n"), _Resp(DSA + "\n")]
    result = dc.ensure_root_password("1.2.3.4", None, runner=_runner(replies, calls, inputs))
    assert not result.ok and result.left_blank
    assert "a key of this host is on 1.2.3.4" in result.reason and "ssh-dss" in result.reason
    assert not any("passwd" in c for c in calls) and not credfile.exists()


def test_a_unit_with_none_of_our_keys_is_refused_as_before(monkeypatch, tmp_path):
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    _this_host_offers(monkeypatch, HOST_KEY)
    calls, inputs = [], []
    replies = [_Resp("len=0\n"), _Resp(f'command="uptime" {OTHER_KEY}\n')]
    result = dc.ensure_root_password("1.2.3.4", None, runner=_runner(replies, calls, inputs))
    assert not result.ok and result.left_blank
    assert "no SSH key this host can use is on 1.2.3.4" in result.reason



# --- the recovery record says what the unit actually received (#1148 P2) -------

def test_a_password_this_run_did_not_deliver_is_never_recorded_as_the_units(
        monkeypatch, tmp_path):
    """A prebuilt image plus `--password X`: nothing carried X to the unit. If
    it came up with a password, that is the image's — recording X for it
    put the wrong password in the recovery record (#1148)."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    monkeypatch.delenv("CONWRT_EXPECT_MAC", raising=False)
    calls, inputs = [], []
    logs = []
    result = dc.ensure_root_password("1.2.3.4", None, "chosen", delivered=False,
                                     runner=_runner([_Resp("len=63\n")], calls, inputs),
                                     log_fn=logs.append)
    assert result.ok and not result.changed, "the unit has a password: the policy holds"
    assert calls == [dc.blank_password_probe()], "nothing else is dialled, nothing read"
    assert not credfile.exists()
    said = "\n".join(logs)
    assert "this run did not give it" in said and "not recorded" in said
    assert "chosen" not in said, "the password itself never enters a log line"


def test_a_password_this_run_delivered_is_recorded_as_assumed(monkeypatch, tmp_path):
    """Baked into the image, or set by the run itself: a password the unit
    already has is probably that one — and the record says it is an
    assumption, not a verification."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    replies = [_Resp("len=63\n"), _Resp(f"{_random(7)} random eth0\n")]
    result = dc.ensure_root_password("1.2.3.4", None, "baked-pw", source="flash",
                                     runner=_runner(replies, [], []))
    assert result.ok
    entry = _recorded(credfile)
    assert (entry["root_password"], entry["source"], entry["evidence"]) == (
        "baked-pw", "flash-explicit", "assumed")


def test_an_issued_password_is_recorded_as_issued(monkeypatch, tmp_path):
    """One conwrt set itself, over the key path, right after writing the line."""
    credfile = tmp_path / "c.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
    _this_host_offers(monkeypatch, HOST_KEY)
    calls, inputs = [], []
    result = dc.ensure_root_password("1.2.3.4", None, "op-chosen-pw",
                                     runner=_runner(_blank_unit_that_takes_the_password(),
                                                    calls, inputs))
    assert result.changed and result.record_path == credfile
    assert (_recorded(credfile)["root_password"], _recorded(credfile)["evidence"]) == (
        "op-chosen-pw", "issued")


def test_the_record_says_on_what_basis_it_claims_the_password(tmp_path):
    path = tmp_path / "c.jsonl"
    dc.record("pw", path=path)
    dc.record("pw", path=path, evidence="assumed")
    assert [json.loads(line)["evidence"] for line in path.read_text().splitlines()] == [
        "issued", "assumed"]


def test_the_dial_key_is_among_the_configured_identities(tmp_path, monkeypatch):
    """`ssh -G` is asked with -i. So under IdentitiesOnly yes, a dial key
    that is encrypted on disk but decrypted in the agent still counts — ssh
    itself would offer it."""
    locked = _new_key(tmp_path, "id_ed25519", "secret")
    locked_blob = f"ssh-ed25519 {locked.with_suffix('.pub').read_text().split()[1]}"
    monkeypatch.setenv("SSH_AUTH_SOCK", "/run/user/1000/keyring/ssh")

    def shown(*argv: str) -> str:
        if argv[0] == "ssh-add":
            return f"{locked_blob}\n{HOST_KEY}\n"
        assert argv[1:4] == ("-G", "-i", str(locked)), argv
        return f"identityfile {locked}\nidentitiesonly yes\n"

    monkeypatch.setattr(dc, "_shown", shown)
    assert dc.offered_public_keys("1.2.3.4", str(locked)) == {locked_blob}

