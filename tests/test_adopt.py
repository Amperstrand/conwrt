"""Offline tests for `conwrt adopt` + `conwrt v6door` (#689) — a fake door
drives the gate ladder; nothing here dials a network."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from conwrt import adopt as A  # noqa: E402
from conwrt import v6door as V  # noqa: E402

PLAN = A.AdoptPlan(
    mac="b4:2d:56:00:00:03",
    mgmt_ip="192.168.104.51/24",
    hostname="ap-lan4",
    ssh_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIConwrtKEY root@switch",
)


class FakeDoor(V.Door):
    """Canned per-command replies; records every command it was asked."""

    def __init__(self, replies: dict | None = None, defaults: bool = True):
        self.calls: list[str] = []
        self.replies = replies or {}
        self.defaults = defaults

    def run(self, cmd: str, timeout: int = 30) -> V.DoorResult:
        self.calls.append(cmd)
        for needle, reply in self.replies.items():
            if needle in cmd:
                return V.DoorResult(0, reply)
        if not self.defaults:
            return V.DoorResult(1, "connection refused")
        # sensible per-gate defaults
        if "uname -a" in cmd:
            return V.DoorResult(0, "Linux OpenWrt 6.6.74 #0 SMP")
        if "uci commit dhcp" in cmd:
            return V.DoorResult(0, "COMMITTED\n---READBACK---\n0\n1\ndisabled\ndisabled")
        if "dhcp.lan.ignore" in cmd and "---READBACK---" in cmd:
            return V.DoorResult(0, "---READBACK---\n1\ndisabled\ndisabled")
        if "network.lan.ipaddr" in cmd and "---READBACK---" in cmd:
            return V.DoorResult(0, f"---READBACK---\nstatic\n{PLAN.mgmt_ip}")
        if "COMMITTED" in cmd:
            return V.DoorResult(0, "COMMITTED")
        if "authorized_keys" in cmd:
            return V.DoorResult(0, "---READBACK---\n1\n" + PLAN.hostname)
        return V.DoorResult(0, "")


class _Resp:
    """What the key-authenticated runner returns: stdout + a return code."""

    def __init__(self, out: str, rc: int = 0):
        self.stdout = out
        self.returncode = rc


def UNREACHABLE(ip, cmd, key=None, **kwargs):
    """No key path answers — what ssh gives back for a unit that is not there."""
    return _Resp("", 255)


OUR_KEY = "ssh-ed25519 " + PLAN.ssh_key.split()[1]


class FakeKeyRunner:
    """Stands in for key-authenticated ssh in the password rung; never dials.

    Every dial succeeds — exactly as it would against a BLANK unit, where
    dropbear lets a keyless `none` login in. Whether the rung may proceed is
    decided by what authorized_keys holds (``authorized``), not by that.
    """

    def __init__(self, shadow: str = "len=0\n", mac: str | None = None,
                 authorized: str | None = None, addresses: str | None = None):
        self.shadow = shadow
        self.mac = mac if mac is not None else PLAN.mac + "\n"
        # what the hardware-address read answers (`/sys/class/net/*/address`):
        # every address the unit carries — the specimen's by default
        self.addresses = self.mac if addresses is None else addresses
        self.authorized = authorized if authorized is not None else PLAN.ssh_key + "\n"
        self.calls: list[tuple[str, str]] = []
        self.inputs: list[str | None] = []
        self.keys: list[str | None] = []

    def __call__(self, ip: str, cmd: str, key=None, **kwargs):
        self.calls.append((ip, cmd))
        self.inputs.append(kwargs.get("input"))
        self.keys.append(key)
        if "shadow" in cmd:
            return _Resp(self.shadow)
        if "/sys/class/net/*" in cmd:
            return _Resp(self.addresses)
        if "authorized_keys" in cmd:
            return _Resp(self.authorized)
        if cmd == "passwd root":
            self.shadow = "len=63\n"  # the hash changes once passwd has run
            return _Resp("password for root changed")
        if "/sys/class/net" in cmd:
            return _Resp(self.mac)
        return _Resp("")


class TestEui64:
    def test_known_vectors(self) -> None:
        assert V.derive_linklocal("00:11:22:33:44:55") == "fe80::211:22ff:fe33:4455"
        assert V.derive_linklocal("B4:2D:56:00:00:03") == "fe80::b62d:56ff:fe00:3"

    def test_rejects_garbage(self) -> None:
        with pytest.raises(ValueError):
            V.derive_linklocal("not-a-mac")


@pytest.fixture(autouse=True)
def _this_host_holds_the_adopted_key(monkeypatch) -> None:
    """This host can use the key adopt installs (every fake unit holds it) —
    and nothing read from this machine's own ssh configuration. Both names
    the audit asks: a way back in, and a key that is merely there (#1394)."""
    monkeypatch.setattr(A.dc, "offered_public_keys", lambda ip, key: {OUR_KEY})
    monkeypatch.setattr(A.dc, "_offered_keys", lambda ip, key: {OUR_KEY})



# Every test in this file dials nothing: one that lets a dial reach the
# tier's ssh stub fails at teardown (#1394).
pytestmark = pytest.mark.usefixtures("no_dial_leaves")


class TestAdoptLadder:
    def test_happy_path_passes_all_seven_gates(self, monkeypatch, tmp_path) -> None:
        """Adopted, keyed, and no longer blank: 7 of 7, with the password last.
        (The v4 ping is best-effort and fails here — nothing answers the test
        address — without failing the adoption.)"""
        monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(tmp_path / "c.jsonl"))
        door = FakeDoor()
        report = A.run_adoption(PLAN, door, v4_timeout=0, password_runner=FakeKeyRunner())
        assert [g.name for g in report.gates] == [
            "alive", "shell", "rogue", "mgmt-ip", "key", "v4", "password"]
        assert all(g.ok for g in report.gates if g.name != "v4")
        assert report.gates[-1].ok and "random root password set" in report.gates[-1].detail

    def test_a_password_rung_that_cannot_reach_the_unit_fails_the_adoption(self) -> None:
        """Every earlier rung went through the door; the last one needs a key
        path from THIS host. Without one the unit is left keyed and blank —
        and the report says so instead of calling the adoption complete."""
        report = A.run_adoption(PLAN, FakeDoor(), v4_timeout=0, password_runner=UNREACHABLE)
        last = report.gates[-1]
        assert last.name == "password" and not last.ok
        assert "did not answer" in last.detail

    def test_lying_rogue_readback_stops_the_ladder(self) -> None:
        door = FakeDoor(replies={
            "dhcp.lan.dhcpv6='disabled'": "---READBACK---\n1\ndisabled\nserver",
        })
        report = A.run_adoption(PLAN, door)
        names = [g.name for g in report.gates]
        assert "rogue" in names[-1] and not report.gates[-1].ok
        # the mgmt-ip and key gates never ran
        assert not any("uci commit network" in c for c in door.calls)
        # and nothing was committed on a lying readback
        assert not any("uci commit dhcp" in c for c in door.calls)

    def test_rogue_quiet_is_committed_and_restarts_the_servers(self) -> None:
        # a staged value reaches neither dnsmasq nor odhcpd, and an
        # uncommitted one is re-armed by the next reboot (2026-12-05: adopt
        # left a flash-fresh unit with DHCP/RA only staged)
        door = FakeDoor()
        A.run_adoption(PLAN, door, v4_timeout=0, password_runner=UNREACHABLE)
        rogue_calls = [c for c in door.calls if "dhcp.lan" in c]
        assert len(rogue_calls) == 2
        staging, commit = rogue_calls
        assert "---READBACK---" in staging and "uci commit" not in staging
        assert "uci revert dhcp" in staging
        assert "uci commit dhcp" in commit and "---READBACK---" in commit
        assert "/etc/init.d/dnsmasq restart" in commit
        assert "/etc/init.d/odhcpd restart" in commit

    def test_lying_readback_after_commit_stops_the_ladder(self) -> None:
        # one of the three keys still staged after the commit: not quiet
        door = FakeDoor(replies={
            "uci commit dhcp": "COMMITTED\n---READBACK---\n1\n1\ndisabled\ndisabled",
        })
        report = A.run_adoption(PLAN, door)
        assert "rogue" in report.gates[-1].name and not report.gates[-1].ok
        assert "after commit" in report.gates[-1].detail
        assert not any("uci commit network" in c for c in door.calls)

    def test_dry_run_ladder_prints_the_rogue_gate_verbatim(self) -> None:
        ladder = A._dry_run_ladder(PLAN)
        assert A._ROGUE_STAGE in ladder and A._ROGUE_COMMIT in ladder

    def test_lying_ip_readback_never_commits(self) -> None:
        door = FakeDoor(replies={
            "uci add_list network.lan.ipaddr": "---READBACK---\nstatic\n",
        })
        report = A.run_adoption(PLAN, door)
        assert any(not g.ok for g in report.gates)
        assert not any("uci commit network" in c for c in door.calls)

    def test_cidr_form_is_staged_never_bare_netmask(self) -> None:
        door = FakeDoor()
        A.run_adoption(PLAN, door, v4_timeout=0, password_runner=UNREACHABLE)
        staging = next(c for c in door.calls if "add_list network.lan.ipaddr" in c)
        assert f"'{PLAN.mgmt_ip}'" in staging
        assert "netmask" not in staging
        # clean baseline precedes staging (aborted-run /tmp/.uci discipline)
        assert "uci revert network" in staging

    def test_key_install_is_idempotent_and_readback(self) -> None:
        door = FakeDoor()
        A.run_adoption(PLAN, door, v4_timeout=0, password_runner=UNREACHABLE)
        keycmd = next(c for c in door.calls if "authorized_keys" in c)
        assert "grep -qF" in keycmd and "||" in keycmd
        assert "chmod 600" in keycmd

    def test_json_report_shape(self) -> None:
        door = FakeDoor()
        report = A.run_adoption(PLAN, door, v4_timeout=0, password_runner=UNREACHABLE)
        doc = json.loads(report.to_json())
        assert doc["mac"] == PLAN.mac
        assert isinstance(doc["adopted"], bool)
        assert {g["gate"] for g in doc["gates"]} >= {"alive", "shell", "rogue", "mgmt-ip", "key"}

    def test_door_failure_names_the_gate(self) -> None:
        report = A.run_adoption(PLAN, FakeDoor(defaults=False))
        assert not all(g.ok for g in report.gates)
        # the failing rung is named as a gate, not as transport boilerplate
        assert report.gates[-1].name == "shell"
        assert "uname -a" in report.gates[-1].detail


class TestDoorsDialQuietly:
    """The bench opts send ssh's "Permanently added ... known hosts" line to
    stderr on EVERY dial (UserKnownHostsFile=/dev/null); both real doors fold
    stderr into the reply, and the gates parse readbacks out of that reply
    (the rogue gate failed on a correct readback, 2026-12-05). So the doors
    ask ssh for errors only — and still return the unit's own stderr."""

    @pytest.mark.parametrize("door", [
        V.LocalDoor("enp2s0.1006", "02:00:00:00:10:06"),
        V.SwitchDoor("root@10.12.0.2", 1006, "02:00:00:00:10:06"),
    ], ids=["local", "switch"])
    def test_ssh_is_asked_for_errors_only(self, door, monkeypatch) -> None:
        argv_seen: list[str] = []

        def fake_run(argv, **kwargs):
            argv_seen.extend(argv)
            return subprocess.CompletedProcess(argv, 255, "1\ndisabled", "uci: not found")

        monkeypatch.setattr(V.subprocess, "run", fake_run)
        result = door.run("uci get dhcp.lan.ra")
        assert "LogLevel=ERROR" in argv_seen
        assert argv_seen[:2] == ["ssh", "-o"] and argv_seen[2] == "StrictHostKeyChecking=no"
        # a failed dial still carries the unit's own error text into the gate
        assert result.rc == 255
        assert "uci: not found" in result.out and "disabled" in result.out


class TestPasswordRung:
    """Rung 7 — the one `adopt` used to be missing (two bench units were left
    adopted, keyed, and with a blank root hash)."""

    def test_sets_a_random_password_and_records_it(self, monkeypatch, tmp_path) -> None:
        credfile = tmp_path / "c.jsonl"
        monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
        runner = FakeKeyRunner()
        report = A.run_adoption(PLAN, FakeDoor(), v4_timeout=0, password_runner=runner)
        last = report.gates[-1]
        assert last.name == "password" and last.ok
        assert "random root password set" in last.detail
        assert [g.name for g in report.gates][-2:] == ["v4", "password"], "it is the LAST rung"
        # The v4 ping is best-effort and fails here (nothing answers the test
        # address). The rung passes anyway: it rides on the key path, not on v4.
        assert not report.gates[-2].ok and report.gates[-1].ok
        entry = json.loads(credfile.read_text().splitlines()[0])
        assert entry["mac"] == PLAN.mac and entry["source"] == "adopt"
        password = entry["root_password"]
        # over the management IP, on stdin — never in a command line
        assert runner.calls[0][0] == PLAN.mgmt_ip.split("/")[0]
        on_stdin = [stdin for (_, cmd), stdin in zip(runner.calls, runner.inputs, strict=True)
                    if cmd == "passwd root"]
        assert on_stdin == [f"{password}\n{password}\n"]
        assert not any(password in cmd for _, cmd in runner.calls)

    def test_never_runs_through_the_door(self, monkeypatch, tmp_path) -> None:
        """The blank-password door is what the rung closes; it cannot be its own transport."""
        # a record goes to a scratch file, never to this checkout's real one
        monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(tmp_path / "c.jsonl"))
        door = FakeDoor()
        A.run_adoption(PLAN, door, v4_timeout=0, password_runner=FakeKeyRunner())
        assert not any("passwd" in c or "shadow" in c for c in door.calls)

    def test_leaves_an_existing_password_alone(self, monkeypatch, tmp_path) -> None:
        credfile = tmp_path / "c.jsonl"
        monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
        runner = FakeKeyRunner(shadow="len=63\n")
        report = A.run_adoption(PLAN, FakeDoor(), v4_timeout=0, password_runner=runner)
        last = report.gates[-1]
        assert last.name == "password" and last.ok and "already set" in last.detail
        assert not any(cmd == "passwd root" for _, cmd in runner.calls)
        assert not credfile.exists()

    def test_fails_closed_when_no_key_path_answers(self, monkeypatch, tmp_path) -> None:
        """Key login must work before the rung touches anything. Here it does not:
        nothing changes, the rung fails, and the door was still never used."""
        credfile = tmp_path / "c.jsonl"
        monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
        door = FakeDoor()
        report = A.run_adoption(PLAN, door, v4_timeout=0, password_runner=UNREACHABLE)
        last = report.gates[-1]
        assert last.name == "password" and not last.ok
        assert "did not answer" in last.detail
        assert not any("passwd" in c for c in door.calls)
        assert not credfile.exists()

    def test_a_dial_that_got_in_proves_nothing_about_the_key(self, monkeypatch, tmp_path) -> None:
        """The trap (2026-12-11, on the test VM): a blank unit answers EVERY
        dial — dropbear accepts a keyless login there, wrong key or none. So
        "the probe reached the unit" must never be read as "our key works".
        Here every dial succeeds but the unit holds another key: nothing is
        set, and the rung fails."""
        credfile = tmp_path / "c.jsonl"
        monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
        runner = FakeKeyRunner(authorized="ssh-ed25519 AAAASOMEONEELSESEY board@lab\n")
        report = A.run_adoption(PLAN, FakeDoor(), v4_timeout=0, password_runner=runner)
        last = report.gates[-1]
        assert last.name == "password" and not last.ok
        assert "no SSH key this host can use" in last.detail
        assert any("shadow" in cmd for _, cmd in runner.calls), "the probe got in anyway"
        assert not any(cmd == "passwd root" for _, cmd in runner.calls)
        assert not credfile.exists()

    # --- the specimen gate (#1148 P2): the rung must be talking to THE unit ---

    def test_the_specimen_is_verified_over_the_key_path_before_anything_is_set(
            self, monkeypatch, tmp_path) -> None:
        credfile = tmp_path / "c.jsonl"
        monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
        plan = A.AdoptPlan(**{**vars(PLAN), "key_path": "/the/key"})
        runner = FakeKeyRunner()
        assert A.gate_password(plan, runner).ok
        commands = [cmd for _, cmd in runner.calls]
        read = next(i for i, c in enumerate(commands) if "/sys/class/net/*" in c)
        keys = next(i for i, c in enumerate(commands) if "authorized_keys" in c)
        passwd = commands.index("passwd root")
        assert read < keys < passwd, "identity first, then the key proof, then the password"
        assert runner.keys[read] == "/the/key", "read over the key-authenticated path"
        assert json.loads(credfile.read_text().splitlines()[0])["mac"] == PLAN.mac

    def test_refuses_to_set_a_password_on_a_unit_that_is_not_the_specimen(
            self, monkeypatch, tmp_path) -> None:
        """AGENTS.md's specimen rule, applied one rung earlier than the flash.
        The management address is dialled and whatever answers is compared — by
        hardware address, read over the key path — with the dossier's MAC
        BEFORE anything is set. Another blank unit that happens to carry our
        key used to get the password, and the recovery record was filed under
        ITS address while the report said `adopted=true`."""
        credfile = tmp_path / "c.jsonl"
        monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
        runner = FakeKeyRunner(addresses="00:11:22:33:44:55\n00:11:22:33:44:56\n")
        report = A.run_adoption(PLAN, FakeDoor(), v4_timeout=0, password_runner=runner)
        last = report.gates[-1]
        assert last.name == "password" and not last.ok
        assert "specimen mismatch" in last.detail
        assert PLAN.mac in last.detail and "00:11:22:33:44:55" in last.detail
        assert not any(cmd == "passwd root" for _, cmd in runner.calls)
        assert not any("authorized_keys" in cmd for _, cmd in runner.calls), "no key proof on a stranger"
        assert not credfile.exists()
        assert json.loads(report.to_json())["adopted"] is False

    def test_the_specimen_may_be_named_in_any_mac_notation(self, monkeypatch, tmp_path) -> None:
        credfile = tmp_path / "c.jsonl"
        monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
        dashed = PLAN.mac.upper().replace(":", "-")
        plan = A.AdoptPlan(**{**vars(PLAN), "mac": dashed})
        runner = FakeKeyRunner(addresses="00:11:22:33:44:55\n" + PLAN.mac + "\n")
        assert A.gate_password(plan, runner).ok
        assert any(cmd == "passwd root" for _, cmd in runner.calls)

    def test_a_specimen_that_is_not_a_mac_refuses(self, monkeypatch, tmp_path) -> None:
        credfile = tmp_path / "c.jsonl"
        monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
        plan = A.AdoptPlan(**{**vars(PLAN), "mac": "the-ap-on-the-shelf"})
        runner = FakeKeyRunner()
        with pytest.raises(A.AdoptError, match="not a MAC address"):
            A.gate_password(plan, runner)
        assert not any(cmd == "passwd root" for _, cmd in runner.calls)
        assert not credfile.exists()

    def test_a_specimen_that_cannot_be_read_refuses(self, monkeypatch, tmp_path) -> None:
        """No hardware address, no password: an unverifiable unit is not the
        specimen as far as this rung is concerned."""
        credfile = tmp_path / "c.jsonl"
        monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
        inner = FakeKeyRunner()

        def runner(ip, cmd, key=None, **kwargs):
            if "/sys/class/net/*" in cmd:
                inner.calls.append((ip, cmd))
                return _Resp("", 255)
            return inner(ip, cmd, key=key, **kwargs)

        with pytest.raises(A.AdoptError, match="no hardware address readable"):
            A.gate_password(PLAN, runner)
        assert not any(cmd == "passwd root" for _, cmd in inner.calls)
        assert not credfile.exists()

    def test_another_unit_at_the_management_address_the_specimen_is_finished_over_link_local(
            self, monkeypatch, tmp_path) -> None:
        """A shared bench: something else holds the management IP. The rung
        does not set a password there — it goes on to the specimen's own
        link-local address (derived from the dossier MAC, so it names one unit)
        and finishes THERE, and the report says what sits at the other address."""
        credfile = tmp_path / "c.jsonl"
        monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
        plan = A.AdoptPlan(**{**vars(PLAN), "iface": "enp2s0.1006", "key_path": "/k"})
        link_local = V.derive_linklocal(PLAN.mac) + "%enp2s0.1006"
        stranger = FakeKeyRunner(addresses="00:11:22:33:44:55\n")
        specimen = FakeKeyRunner()

        def runner(ip, cmd, key=None, **kwargs):
            unit = stranger if ip == PLAN.mgmt_ip.split("/")[0] else specimen
            return unit(ip, cmd, key=key, **kwargs)

        gate = A.gate_password(plan, runner)
        assert gate.ok and "random root password set" in gate.detail
        assert PLAN.mgmt_ip.split("/")[0] in gate.detail and "another unit" in gate.detail
        assert not any(cmd == "passwd root" for _, cmd in stranger.calls)
        assert specimen.calls[0][0] == link_local
        entry = json.loads(credfile.read_text().splitlines()[0])
        assert entry["mac"] == PLAN.mac, "recorded under the specimen's address"

    def test_tries_the_link_local_address_second_with_the_key(self) -> None:
        plan = A.AdoptPlan(**{**vars(PLAN), "iface": "enp2s0.1006", "key_path": "/k"})
        seen: list[tuple[str, str | None]] = []

        def runner(ip, cmd, key=None, **kwargs):
            seen.append((ip, key))
            return _Resp("", 255)

        with pytest.raises(A.AdoptError):
            A.gate_password(plan, runner)
        # each path gets the probe's full set of tries, management IP first
        assert list(dict.fromkeys(ip for ip, _ in seen)) == [
            PLAN.mgmt_ip.split("/")[0],
            V.derive_linklocal(PLAN.mac) + "%enp2s0.1006",
        ]
        assert len(seen) == 2 * A.dc._PROBE_ATTEMPTS
        assert {key for _, key in seen} == {"/k"}

    def test_can_be_skipped_explicitly(self, monkeypatch, tmp_path) -> None:
        credfile = tmp_path / "c.jsonl"
        monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(credfile))
        plan = A.AdoptPlan(**{**vars(PLAN), "set_password": False})
        runner = FakeKeyRunner()
        report = A.run_adoption(plan, FakeDoor(), v4_timeout=0, password_runner=runner)
        last = report.gates[-1]
        assert last.name == "password" and last.ok and "skipped" in last.detail
        assert runner.calls == [] and not credfile.exists()

    def test_transport_error_names_the_gate(self) -> None:
        def runner(ip, cmd, key=None, **kwargs):
            raise OSError("ssh: Could not resolve hostname")

        with pytest.raises(A.AdoptError, match="password:"):
            A.gate_password(PLAN, runner)

    def test_dry_run_shows_the_rung(self) -> None:
        ladder = "\n".join(A._dry_run_ladder(PLAN))
        assert "gate password" in ladder and "len=" in ladder
        off_plan = A.AdoptPlan(**{**vars(PLAN), "set_password": False})
        assert "SKIPPED" in "\n".join(A._dry_run_ladder(off_plan))


class TestDryRun:
    def test_prints_ladder_without_any_door(self, capsys) -> None:
        for line in A._dry_run_ladder(PLAN):
            assert isinstance(line, str)
        ladder = A._dry_run_ladder(PLAN)
        assert any("ping fe80::" in l for l in ladder)
        assert any(PLAN.mgmt_ip in l for l in ladder)
