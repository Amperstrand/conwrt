#!/usr/bin/env python3
"""Qualify the route-owner planner's uci edits against the shipped uci(1).

Runs the REAL tools/nadanada/plan-nr7101-route-owner.py output inside a
disposable extracted OpenWrt rootfs (sudo -n chroot), against synthetic
network/firewall configs held in an isolated directory. No mounts, no
daemons, no network, no router access, no flash.

Skipped unless CONWRT_UCI_ROOTFS names an extracted rootfs with shipped uci.

Proves PLANNER EDITS ONLY: legacy removal, canonical default route, zone list
edit through a dynamically named zone, unrelated-section preservation, commit
semantics, no-op replanning, byte-equal backup restore. NOT transaction
lifetime, NOT daemon reload, NOT netifd runtime convergence, NOT reboot
persistence, NOT deployment.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PLANNER = ROOT / "tools" / "nadanada" / "plan-nr7101-route-owner.py"
ROOTFS = os.environ.get("CONWRT_UCI_ROOTFS") or ""
BASE = "/tmp/ro1093"
SANDBOX = f"{BASE}/sandbox"


def _chroot(*argv: str, stdin: str | None = None,
            check: bool = True) -> subprocess.CompletedProcess:
    """Run argv inside the disposable rootfs. No shell, no host paths."""
    proc = subprocess.run(["sudo", "-n", "chroot", ROOTFS, *argv],
                          input=stdin, text=True, capture_output=True)
    if check and proc.returncode != 0:
        raise AssertionError(f"chroot {argv} rc={proc.returncode}: {proc.stderr}")
    return proc


class Sandbox:
    """Synthetic config dir inside the rootfs; never the shipped /etc/config."""

    def __init__(self, base: str) -> None:
        self.base = base
        self.config = f"{base}/config"
        self.delta = f"{base}/delta"
        self.backup = f"{base}/backup"
        self.trace: list[dict] = []
        _chroot("/bin/rm", "-rf", base)
        _chroot("/bin/mkdir", "-p", self.config, self.delta, self.backup)
        # Uncommitted uci changes normally live in a GLOBAL /tmp/.uci delta that
        # `-t` still READS. Clear only the two packages this suite owns so a
        # previous aborted run cannot merge debris into this run's view.
        for package in ("network", "firewall"):
            _chroot("/bin/rm", "-f", f"/tmp/.uci/{package}", check=False)

    def write(self, path: str, text: str) -> None:
        _chroot("/bin/ash", "-c", 'cat > "$1"', "ash", path, stdin=text)

    def read(self, path: str) -> str:
        return _chroot("/bin/cat", path).stdout

    def sha(self, path: str) -> str:
        return hashlib.sha256(self.read(path).encode()).hexdigest()

    def state(self, package: str) -> dict:
        """Parsed config as the REAL uci sees it, including uncommitted edits.

        The cursor takes the sandbox delta as its save path, mirroring the
        `uci -t` invocations under test.
        """
        script = ('import * as uci from "uci"; '
                  f'printf("%J\\n", uci.cursor("{self.config}", "{self.delta}")'
                  f'.get_all("{package}"));')
        return json.loads(_chroot("/usr/bin/ucode", "-e", script).stdout)

    def uci(self, *argv: str, config: str | None = None) -> subprocess.CompletedProcess:
        """uci confined to the sandbox config + its own delta dir.

        `-t` is the save path; `-P` is NOT usable here (it makes `commit` write
        the delta into the -P tree instead of the config file). `-t` alone
        still READS the global /tmp/.uci delta, so __init__ clears the
        packages this suite owns — the documented staging-debris class.
        """
        root = config or self.config
        proc = _chroot("/sbin/uci", "-c", root, "-t", self.delta, *argv, check=False)
        self.trace.append({"argv": list(argv), "rc": proc.returncode,
                           "out": proc.stdout.strip(), "err": proc.stderr.strip()})
        return proc

    def changes(self, package: str) -> str:
        return self.uci("changes", package).stdout.strip()

    def run_plan(self, commands: list[str]) -> list[int]:
        """Execute the planner's rendered lines verbatim; quotes the shell strips."""
        script = ["set -u", f'D="{self.config}"', f'T="{self.delta}"',
                  'uci() { /sbin/uci -c "$D" -t "$T" "$@"; }']
        for index, command in enumerate(commands):
            script.append(f'echo "@@ {index}"')
            script.append(command)
            script.append('echo "rc=$?"')
        proc = _chroot("/bin/ash", "-c", "\n".join(script) + "\n", check=False)
        codes = [int(line[3:]) for line in proc.stdout.splitlines()
                 if line.startswith("rc=")]
        self.trace.append({"commands": commands, "rc": codes, "out": proc.stdout})
        return codes


# Synthetic drift, shaped like the bench read-off. The WAN zone is an
# ANONYMOUS section on purpose: its uci name is cfgXXXXXX, so resolving it by
# position would be a different (unproven) claim.
NETWORK = """config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.13.1'
\toption netmask '255.255.255.0'

config interface 'wwan'
\toption device 'phy0-sta0'
\toption proto 'dhcp'
\toption metric '20'

config interface 'cellgw'
\toption proto 'dhcp'
\toption device 'wwand0'
\toption defaultroute '1'

config interface 'cellular'
\toption proto 'dhcp'
\toption device 'usb0'
\toption defaultroute '1'

config interface 'wwan0'
\toption proto 'wwand'
\toption device 'wwand0'
\toption defaultroute '0'
\toption modem 'wwmodem_auto'
"""

FIREWALL = """config zone
\toption name 'lan'
\tlist network 'lan'

config zone
\toption name 'guest'
\tlist network 'guest'

config zone
\toption name 'wan'
\tlist network 'wan'
\tlist network 'wan6'
\tlist network 'cellular'
\tlist network 'wwan'
\tlist network 'wwan0'

config forwarding
\toption src 'lan'
\toption dest 'wan'

config rule
\toption name 'allow-dhcp'
\toption src 'wan'
\toption proto 'udp'
\toption dest_port '68'
\toption target 'ACCEPT'
"""


def _rootfs_usable() -> bool:
    """The extracted rootfs is root-only (0700), so os.access lies — ask sudo."""
    if not ROOTFS:
        return False
    probe = subprocess.run(["sudo", "-n", "test", "-x", f"{ROOTFS}/sbin/uci"],
                           capture_output=True)
    return probe.returncode == 0


@pytest.fixture(scope="module")
def rootfs_usable() -> str:
    """Asked when a test of this module is about to run — never at import, which
    happens for every run, `--collect-only` included (tests/host_guard.py: the
    probe is `sudo -n`, and the unit tier's host guard refuses it at collection)."""
    if not _rootfs_usable():
        pytest.skip("CONWRT_UCI_ROOTFS must name a rootfs with shipped uci reachable via sudo -n")
    return ROOTFS


pytestmark = [
    pytest.mark.usefixtures("rootfs_usable"),
    # These tests' purpose IS a host command: the shipped uci(1) runs through
    # `sudo -n chroot` into an extracted, root-only rootfs on this host
    # (CONWRT_UCI_ROOTFS) — the one thing the module qualifies.
    pytest.mark.host_command(
        reason="a qualification against an extracted OpenWrt rootfs on this host: its uci runs "
               "through sudo -n chroot, which needs the host's sudo and a root-owned tree"),
]

EXPECTED_RC_CHANGES = 1


def planner(*argv: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(PLANNER), *argv],
                          text=True, capture_output=True, cwd=str(ROOT))


def wan_key(sandbox: Sandbox) -> str:
    """The WAN zone's REAL uci section name (anonymous => cfgXXXXXX)."""
    return next(key for key, value in sandbox.state("firewall").items()
                if value.get(".type") == "zone" and value.get("name") == "wan")


def seeded(name: str) -> Sandbox:
    sandbox = Sandbox(f"{BASE}/{name}")
    sandbox.write(f"{sandbox.config}/network", NETWORK)
    sandbox.write(f"{sandbox.config}/firewall", FIREWALL)
    return sandbox


def render(sandbox: Sandbox, tmp_path: pathlib.Path,
           json_out: bool = False) -> subprocess.CompletedProcess:
    """Run the real planner over this sandbox's uci-parsed state."""
    network = tmp_path / "network.json"
    firewall = tmp_path / "firewall.json"
    network.write_text(json.dumps(sandbox.state("network")))
    firewall.write_text(json.dumps(sandbox.state("firewall")))
    extra = ["--json"] if json_out else []
    return planner("--network-json", str(network), "--firewall-json", str(firewall), *extra)


def commands_of(proc: subprocess.CompletedProcess) -> list[str]:
    return [line.strip() for line in proc.stdout.splitlines()
            if line.strip().startswith("uci ")]


@pytest.fixture(scope="module")
def live() -> Sandbox:
    return seeded("live")


def test_planner_exits_one_when_changes_are_needed(live: Sandbox, tmp_path: pathlib.Path) -> None:
    assert render(live, tmp_path).returncode == EXPECTED_RC_CHANGES


def test_plan_removes_both_legacy_sections(live: Sandbox, tmp_path: pathlib.Path) -> None:
    result = json.loads(render(live, tmp_path, json_out=True).stdout)
    assert result["delete"] == ["cellgw", "cellular"]


def test_plan_sets_canonical_default_route(live: Sandbox, tmp_path: pathlib.Path) -> None:
    result = json.loads(render(live, tmp_path, json_out=True).stdout)
    assert result["set"] == [["wwan0", "defaultroute", "1"]]


def test_plan_removes_only_the_deleted_zone_name(live: Sandbox, tmp_path: pathlib.Path) -> None:
    """The zone lists wan, wan6, cellular, wwan, wwan0. cellgw is NOT in it."""
    result = json.loads(render(live, tmp_path, json_out=True).stdout)
    assert result["zone_remove"] == ["cellular"]


def test_zone_is_resolved_by_name_not_position(live: Sandbox, tmp_path: pathlib.Path) -> None:
    commands = commands_of(render(live, tmp_path))
    key = wan_key(live)
    assert key.startswith("cfg"), key
    assert f"uci del_list firewall.{key}.network='cellular'" in commands
    assert not any("@zone[" in command for command in commands)


def test_every_rendered_command_exits_zero(tmp_path: pathlib.Path) -> None:
    """Run the planner's exact shell lines on shipped uci, staging only."""
    sandbox = seeded("apply")
    commands = commands_of(render(sandbox, tmp_path))
    assert len(commands) == 6, commands
    codes = sandbox.run_plan(commands)
    assert codes == [0] * 6, f"codes={codes}\n{sandbox.trace[-1]['out']}"


def test_staged_edits_match_intent_before_commit(tmp_path: pathlib.Path) -> None:
    """Proof the edits take effect while still uncommitted (delta dir only)."""
    sandbox = seeded("staged")
    commands = commands_of(render(sandbox, tmp_path))
    sandbox.run_plan(commands[:-2])
    network = sandbox.state("network")
    assert "cellgw" not in network and "cellular" not in network
    assert network["wwan0"]["defaultroute"] == "1"
    zone = next(v for v in sandbox.state("firewall").values()
                if v.get(".type") == "zone" and v.get("name") == "wan")
    assert "cellular" not in zone["network"]
    assert sandbox.changes("network"), "network edit must still be staged"


def test_unrelated_sections_survive_unchanged(tmp_path: pathlib.Path) -> None:
    """LAN, the STA uplink, the guest zone and the rules are not collateral."""
    sandbox = seeded("preserve")
    before = sandbox.state("network"), sandbox.state("firewall")
    sandbox.run_plan(commands_of(render(sandbox, tmp_path)))
    after_net, after_fw = sandbox.state("network"), sandbox.state("firewall")
    for name in ("lan", "wwan", "wwan0"):
        for key, value in before[0][name].items():
            if key.startswith("."):
                continue  # .index/.anonymous are position metadata, not config
            if name == "wwan0" and key == "defaultroute":
                continue
            assert after_net[name][key] == value, f"{name}.{key} changed"
    assert after_net["lan"]["ipaddr"] == "192.168.13.1"
    assert after_net["wwan"]["metric"] == "20"
    assert after_net["wwan0"]["modem"] == "wwmodem_auto"
    guest = next(v for v in after_fw.values()
                 if v.get(".type") == "zone" and v.get("name") == "guest")
    lan_zone = next(v for v in after_fw.values()
                    if v.get(".type") == "zone" and v.get("name") == "lan")
    assert guest["network"] == ["guest"]
    assert lan_zone["network"] == ["lan"]
    assert sum(1 for v in after_fw.values() if v.get(".type") == "forwarding") == 1
    assert sum(1 for v in after_fw.values() if v.get(".type") == "rule") == 1


def test_commit_persists_and_clears_staged_changes(tmp_path: pathlib.Path) -> None:
    """After the planner's commits, a fresh process sees the edited config."""
    sandbox = seeded("commit")
    commands = commands_of(render(sandbox, tmp_path))
    assert sandbox.run_plan(commands) == [0] * 6
    assert sandbox.changes("network") == "" and sandbox.changes("firewall") == ""
    # Fresh uci invocation, no delta dir: the config files on disk are the truth.
    fresh = Sandbox(f"{BASE}/commit-read")
    fresh.write(f"{fresh.config}/network", sandbox.read(f"{sandbox.config}/network"))
    fresh.write(f"{fresh.config}/firewall", sandbox.read(f"{sandbox.config}/firewall"))
    network = fresh.state("network")
    assert "cellgw" not in network and "cellular" not in network
    assert network["wwan0"]["defaultroute"] == "1"
    zone = next(v for v in fresh.state("firewall").values()
                if v.get(".type") == "zone" and v.get("name") == "wan")
    assert zone["network"] == ["wan", "wan6", "wwan", "wwan0"], zone["network"]


def test_replanning_the_committed_state_is_a_noop(tmp_path: pathlib.Path) -> None:
    """Re-run the planner on the result: zero edits, exit 0, no commands."""
    sandbox = seeded("noop")
    sandbox.run_plan(commands_of(render(sandbox, tmp_path)))
    second = render(sandbox, tmp_path)
    assert second.returncode == 0, second.stderr
    assert commands_of(second) == []
    assert "CLEAN" in second.stdout


def test_backup_restore_is_byte_identical(tmp_path: pathlib.Path) -> None:
    """Snapshot before, apply, restore, compare bytes: exact rollback."""
    sandbox = seeded("restore")
    network_path = f"{sandbox.config}/network"
    firewall_path = f"{sandbox.config}/firewall"
    digests = {name: sandbox.sha(path) for name, path in
               (("network", network_path), ("firewall", firewall_path))}
    copies = {}
    for name, path in (("network", network_path), ("firewall", firewall_path)):
        copies[name] = sandbox.read(path)
        sandbox.write(f"{sandbox.backup}/{name}", copies[name])
    assert sandbox.run_plan(commands_of(render(sandbox, tmp_path))) == [0] * 6
    assert sandbox.sha(network_path) != digests["network"], "apply changed nothing"
    for name, path in (("network", network_path), ("firewall", firewall_path)):
        sandbox.write(path, sandbox.read(f"{sandbox.backup}/{name}"))
    for name, path in (("network", network_path), ("firewall", firewall_path)):
        assert sandbox.sha(path) == digests[name], f"{name} not byte-identical"
    restored = sandbox.state("network")
    assert restored["cellgw"]["device"] == "wwand0"
    assert restored["cellular"]["device"] == "usb0"
