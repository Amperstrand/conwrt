"""The root-password policy against a real dropbear (session VM).

What only a real unit can show (learned 2026-12-11, on this VM):

- a BLANK unit lets every login in. Dropbear accepts a keyless `none`
  login for a blank account, so a dial succeeds with the right key, with a
  key the unit has never seen, and with none at all. "We got in" is
  therefore no proof of key access — the Python audit and the flow's
  default step both prove it from authorized_keys instead, and leave the
  only door open when they cannot.
- BusyBox `passwd root` over stdin and the shadow readback, as rendered.
- dropbear honours authorized_keys whatever its permissions (a world-writable
  file still logs the key in) — so file modes are no part of the key proof;
- a commented-out key (`# ssh-ed25519 ...`) is no key to dropbear — and so
  neither to the audit or the flow step.
- with password login turned off, the blank-password `none` login is refused
  as well: a unit that holds no SSH key is then beyond SSH reach. That is why
  `ssh-hardening` only turns password login off when the plan carries a key.
- after the audit hardened a unit, nothing keyless reaches it any more — the
  inventory dial therefore goes through the key.
"""
from __future__ import annotations

import importlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from config import ConwrtConfig, UseCaseConfig  # noqa: E402
from conwrt import device_credentials as dc  # noqa: E402
from flows import Flow, Step  # noqa: E402
from flows.render import render_flow_shell  # noqa: E402
from model_loader import load_model  # noqa: E402
from profile import build_plan  # noqa: E402
from profile.ops import render_shell  # noqa: E402
from profile.plan import StepKind  # noqa: E402
from profile.target import MIN_SUPPORTED_RELEASE  # noqa: E402
from ssh_utils import run_ssh  # noqa: E402

rf = importlib.import_module("router_fingerprint")

SHADOW_LEN = "awk -F: '$1==\"root\" {print length($2)}' /etc/shadow"
AUTHORIZED_KEYS = "/etc/dropbear/authorized_keys"


@pytest.fixture
def vm_port(openwrt_vm, monkeypatch):
    """`run_ssh` reaches the session VM the way `configure --port` makes it."""
    monkeypatch.setenv("CONWRT_SSH_PORT", str(openwrt_vm["port"]))
    return openwrt_vm


@pytest.fixture
def creds_file(tmp_path, monkeypatch) -> Path:
    path = tmp_path / "creds" / "device-credentials.jsonl"
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(path))
    return path


def _len(vm) -> int:
    """Length of root's shadow hash — retried while dropbear comes back up
    (the hardening script ends by restarting it)."""
    last = None
    for _ in range(10):
        last = run_ssh(vm["host"], SHADOW_LEN, key=vm["key"])
        if last.returncode == 0:
            return int(last.stdout.strip())
        time.sleep(1)
    raise AssertionError(last.stderr)


def _write_keys(vm, text: str) -> None:
    r = run_ssh(vm["host"], f"printf '%s\\n' {shlex.quote(text)} > {AUTHORIZED_KEYS}", key=vm["key"])
    assert r.returncode == 0, r.stderr


def _blank_the_password(vm) -> None:
    """Back to the state a stock image comes up in (the key still works)."""
    r = run_ssh(vm["host"], "sed -i 's/^root:[^:]*:/root::/' /etc/shadow", key=vm["key"])
    assert r.returncode == 0, r.stderr
    assert _len(vm) == 0


def _records(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()]


def _runner(vm):
    return lambda ip, cmd, key=None, **kw: run_ssh(ip, cmd, key=key, **kw)


def _perms(vm, mode: str) -> None:
    r = run_ssh(vm["host"], f"chmod {mode} {AUTHORIZED_KEYS}", key=vm["key"])
    assert r.returncode == 0, r.stderr


def _with_password(vm, tmp_path: Path, password: str, cmd: str):
    """`cmd` over the password door — the way back in when the key is refused."""
    askpass = tmp_path / "askpass.sh"
    askpass.write_text(f"#!/bin/sh\nprintf '%s\\n' '{password}'\n")
    askpass.chmod(0o700)
    env = {**os.environ, "SSH_ASKPASS": str(askpass), "SSH_ASKPASS_REQUIRE": "force",
           "DISPLAY": ":0"}
    argv = ["setsid", "ssh", "-F", "/dev/null", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
            "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password",
            "-o", "ConnectTimeout=5", "-p", str(vm["port"]), f"root@{vm['host']}", cmd]
    return subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, check=False,
                          capture_output=True, text=True, timeout=40)


def _throwaway_key(tmp_path) -> Path:
    path = tmp_path / "never-on-the-unit"
    done = subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path)],
                          capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    return path


class TestAuditOnVm:
    def test_a_blank_unit_lets_every_login_in_so_the_key_is_proven_from_authorized_keys(
            self, vm_port, creds_file, tmp_path):
        vm = vm_port
        wrong = _throwaway_key(tmp_path)
        _write_keys(vm, "")
        _blank_the_password(vm)

        # the trap, on a real unit: a key the unit has never seen gets in
        assert run_ssh(vm["host"], "true", key=str(wrong)).returncode == 0
        assert run_ssh(vm["host"], "true", key=None).returncode == 0

        logs: list[str] = []
        result = dc.ensure_root_password(vm["host"], ssh_key=str(wrong), source="test",
                                         log_fn=logs.append, runner=_runner(vm))
        assert not result.ok and result.left_blank and not result.changed
        assert "no SSH key this host can use" in " ".join(logs)
        assert _len(vm) == 0, "the only door is still open"
        assert not creds_file.exists()

    def test_a_key_this_host_can_use_on_the_unit_lets_the_audit_set_the_password(
            self, vm_port, creds_file):
        vm = vm_port
        _write_keys(vm, Path(vm["key"] + ".pub").read_text())
        _blank_the_password(vm)

        logs: list[str] = []
        result = dc.ensure_root_password(vm["host"], ssh_key=vm["key"], source="test",
                                         log_fn=logs.append, runner=_runner(vm))
        assert result.ok and result.changed, logs
        assert _len(vm) > 0
        (entry,) = _records(creds_file)
        assert entry["root_password"]
        # keyed by the unit's most stable address — or by none when the only
        # address is locally administered (a QEMU NIC is; so is a DSA CPU port)
        mac, warning = dc.parse_mac_probe(run_ssh(vm["host"], dc.mac_probe(), key=vm["key"]).stdout)
        assert mac and entry["mac"] == ("" if warning else mac)
        # the key still gets in — that was the point
        assert run_ssh(vm["host"], "true", key=vm["key"]).returncode == 0
        assert run_ssh(vm["host"], "true", key=None).returncode != 0, "the blank door is closed"

        again = dc.ensure_root_password(vm["host"], ssh_key=vm["key"], source="test",
                                        runner=_runner(vm))
        assert again.ok and not again.changed
        assert len(_records(creds_file)) == 1, "an existing password is never replaced"

    def test_dropbear_honours_a_world_writable_key_file_so_permissions_are_no_part_of_the_proof(
            self, vm_port, creds_file, tmp_path):
        """OpenSSH's sshd refuses an authorized_keys that others can write.
        This daemon does not: with the password set and the file 666, the key
        still logs in. Reading file modes into the proof would only refuse
        units that are perfectly reachable."""
        vm = vm_port
        _write_keys(vm, Path(vm["key"] + ".pub").read_text())
        _blank_the_password(vm)
        _perms(vm, "600")
        issued = dc.ensure_root_password(vm["host"], ssh_key=vm["key"], source="test",
                                         runner=_runner(vm))
        assert issued.ok and issued.changed, issued.reason
        password = _records(creds_file)[-1]["root_password"]
        _perms(vm, "666")
        try:
            assert run_ssh(vm["host"], "true", key=vm["key"]).returncode == 0, \
                "dropbear refused a world-writable authorized_keys"
        finally:
            # never leave a password set behind a key that might not work
            _with_password(vm, tmp_path, password, f"chmod 600 {AUTHORIZED_KEYS}")
        assert run_ssh(vm["host"], "true", key=vm["key"]).returncode == 0
        _blank_the_password(vm)

    def test_a_commented_out_key_is_no_key(self, vm_port, creds_file, tmp_path):
        """`# ssh-ed25519 ...` is how a key is switched off. Dropbear does not
        read it — checked on the daemon both ways round."""
        vm = vm_port
        pub = Path(vm["key"] + ".pub").read_text().strip()
        _write_keys(vm, f"# {pub}\n")
        _blank_the_password(vm)
        logs: list[str] = []
        refused = dc.ensure_root_password(vm["host"], ssh_key=vm["key"], source="test",
                                          log_fn=logs.append, runner=_runner(vm))
        assert not refused.ok and refused.left_blank, logs
        assert "no SSH key this host can use" in " ".join(logs)
        assert _len(vm) == 0 and not creds_file.exists()

        # why that is right: a password set while the key is active is honoured,
        _write_keys(vm, pub + "\n")
        issued = dc.ensure_root_password(vm["host"], ssh_key=vm["key"], source="test",
                                          runner=_runner(vm))
        assert issued.ok and issued.changed, issued.reason
        password = _records(creds_file)[-1]["root_password"]
        # ... and the moment the key is commented out the key is refused
        run_ssh(vm["host"], f"sed -i 's|^|# |' {AUTHORIZED_KEYS}", key=vm["key"])
        try:
            assert run_ssh(vm["host"], "true", key=vm["key"]).returncode != 0, \
                "dropbear read a commented-out key"
        finally:
            # never leave a password set behind a key that might not work
            _with_password(vm, tmp_path, password, f"sed -i 's|^# ||' {AUTHORIZED_KEYS}")
        assert run_ssh(vm["host"], "true", key=vm["key"]).returncode == 0
        _blank_the_password(vm)

    def test_an_agent_key_counts_when_no_key_path_is_given(self, vm_port, creds_file, monkeypatch):
        vm = vm_port
        agent = subprocess.run(["ssh-agent", "-s"], capture_output=True, text=True, check=True)
        sock = re.search(r"SSH_AUTH_SOCK=([^;]+);", agent.stdout).group(1)
        pid = re.search(r"Agent pid (\d+)", agent.stdout).group(1)
        try:
            subprocess.run(["ssh-add", vm["key"]], env={**os.environ, "SSH_AUTH_SOCK": sock},
                           capture_output=True, text=True, check=True)
            monkeypatch.setenv("SSH_AUTH_SOCK", sock)
            _write_keys(vm, Path(vm["key"] + ".pub").read_text())
            _blank_the_password(vm)
            result = dc.ensure_root_password(vm["host"], ssh_key=None, source="test",
                                             runner=_runner(vm))
            assert result.ok and result.changed, result.reason
            assert _len(vm) > 0
        finally:
            subprocess.run(["kill", pid], capture_output=True)


class TestFlowDefaultStepOnVm:
    """The flow's default password step, as rendered, run on the host."""

    @staticmethod
    def _script() -> str:
        flow = Flow(name="pw", description="", steps=[
            Step(kind="ensure_password", title="Set a root password if the unit has none")])
        return render_flow_shell(flow, load_model("dlink-covr-x1860-a1"), {}, version=MIN_SUPPORTED_RELEASE)

    def _run(self, vm, tmp_path: Path, *, host_has_key: bool, tag: str):
        """Run the step with its `ssh` pointed at the VM.

        The wrapper always offers the VM key — authorized or not. On a blank
        unit that makes no difference to the login (see the module docstring),
        which is exactly what the step has to see through.
        """
        home = tmp_path / tag / "home"
        (home / ".ssh").mkdir(parents=True)
        if host_has_key:
            shutil.copy(vm["key"], home / ".ssh" / "id_ed25519")
            (home / ".ssh" / "id_ed25519").chmod(0o600)
            shutil.copy(vm["key"] + ".pub", home / ".ssh" / "id_ed25519.pub")
        prelude = (
            "ssh() {\n"
            '  if [ "$1" = -G ]; then command ssh -F /dev/null "$@"; return; fi\n'
            "  shift\n"
            "  command ssh -F /dev/null -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
            f"-o LogLevel=ERROR -o ConnectTimeout=5 -i {shlex.quote(vm['key'])} "
            f"-p {vm['port']} root@{vm['host']} \"$@\"\n"
            "}\n"
        )
        creds = tmp_path / tag / "creds.jsonl"
        env = {"PATH": os.environ["PATH"], "HOME": str(home), "IP": vm["host"],
               "CONWRT_CREDENTIALS_FILE": str(creds)}
        proc = subprocess.run(["sh", "-c", prelude + self._script()], env=env,
                              capture_output=True, text=True, timeout=90)
        return proc, creds

    def test_default_step_on_a_real_unit(self, vm_port, tmp_path):
        vm = vm_port

        # 1. a stock unit: blank, and no key on it. The dials all get in —
        #    and the step still leaves the only door open. (Blank the password
        #    while the key still works: a password plus no key is no way back.)
        _blank_the_password(vm)
        _write_keys(vm, "")
        assert _len(vm) == 0
        proc, creds = self._run(vm, tmp_path, host_has_key=True, tag="stock")
        assert proc.returncode == 0, proc.stderr
        assert "is BLANK, and no key this host can use is on it" in proc.stderr
        assert "left as it is" in proc.stderr
        assert _len(vm) == 0
        assert not creds.exists()

        # 2. the key is on the unit now: the password is set, recorded first,
        #    and read back
        _write_keys(vm, Path(vm["key"] + ".pub").read_text())
        proc, creds = self._run(vm, tmp_path, host_has_key=True, tag="keyed")
        assert proc.returncode == 0, proc.stderr
        printed = re.search(r"^root password: (\S+) \(was BLANK", proc.stdout, re.MULTILINE)
        assert printed, proc.stdout
        (entry,) = _records(creds)
        assert entry["root_password"] == printed.group(1)
        assert entry["source"] == "flow" and entry["model"] == "dlink-covr-x1860-a1"
        assert _len(vm) > 0
        assert run_ssh(vm["host"], "true", key=vm["key"]).returncode == 0, "the key still gets in"

        # 3. a password that exists is never replaced
        before = _len(vm)
        proc, _ = self._run(vm, tmp_path, host_has_key=True, tag="again")
        assert proc.returncode == 0, proc.stderr
        assert "root password already set" in proc.stdout and "left as it is" in proc.stdout
        assert _len(vm) == before
        assert len(_records(creds)) == 1

        # 4. blank again, key on the unit, but this host has no usable key
        #    for it: still nothing set
        _blank_the_password(vm)
        proc, creds = self._run(vm, tmp_path, host_has_key=False, tag="nokey")
        assert proc.returncode == 0, proc.stderr
        assert "no key this host can use is on it" in proc.stderr
        assert _len(vm) == 0
        assert not creds.exists()

    def test_the_step_does_not_count_a_commented_out_key(self, vm_port, tmp_path):
        vm = vm_port
        _write_keys(vm, "# " + Path(vm["key"] + ".pub").read_text().strip() + "\n")
        _blank_the_password(vm)
        proc, creds = self._run(vm, tmp_path, host_has_key=True, tag="commented")
        assert proc.returncode == 0, proc.stderr
        assert "no key this host can use is on it" in proc.stderr
        assert _len(vm) == 0
        assert not creds.exists()


def _dial(vm, key=None) -> int:
    """Return code of a dial that must get in — retried while dropbear comes back."""
    last = 255
    for _ in range(10):
        last = run_ssh(vm["host"], "true", key=key, connect_timeout=3).returncode
        if last == 0:
            return 0
        time.sleep(1)
    return last


def _refused(vm, key=None) -> bool:
    """A dial that must NOT get in. Read once the unit is known to be up."""
    return run_ssh(vm["host"], "true", key=key, connect_timeout=3).returncode != 0


def _hardening_script(*, key_in_plan: bool, disable: bool = True) -> str:
    """The `ssh-hardening` script exactly as the plan carries it."""
    cfg = ConwrtConfig(
        ssh_public_key_text="ssh-ed25519 KEYBODY user@host" if key_in_plan else "",
        use_cases=[UseCaseConfig(name="ssh-hardening",
                                 params={"disable_password_auth": disable})])
    (step,) = [s for s in build_plan(cfg, mode="post_install").steps
               if s.kind == StepKind.USE_CASE and s.use_case_name == "ssh-hardening"]
    return render_shell(step.ops)


@pytest.fixture
def vm_key_back(vm_port):
    """Leave the session VM holding its key again, whatever a test did to it."""
    yield vm_port
    _write_keys(vm_port, Path(vm_port["key"] + ".pub").read_text())


class TestSshHardeningOnVm:
    """What `ssh-hardening` does to a real dropbear, and why the plan only
    lets it turn password login off when it carries an SSH key."""

    def test_password_login_off_closes_the_blank_door_as_well(self, vm_key_back):
        vm = vm_key_back
        _write_keys(vm, Path(vm["key"] + ".pub").read_text())
        _blank_the_password(vm)
        assert _dial(vm) == 0, "a blank unit lets every dial in"

        run = run_ssh(vm["host"], _hardening_script(key_in_plan=True), key=vm["key"])
        assert run.returncode == 0, run.stderr
        assert "password_auth=off" in run.stdout

        try:
            assert _dial(vm, key=vm["key"]) == 0, "the unit is up and the key gets in"
            # so a unit that holds no key at all is beyond SSH reach from here on
            assert _refused(vm), "a blank unit still answered with password login off"
        finally:
            back = run_ssh(vm["host"], _hardening_script(key_in_plan=True, disable=False),
                           key=vm["key"])
            assert back.returncode == 0, back.stderr
        assert _dial(vm) == 0, "password login back on: the blank unit answers again"

    def test_with_no_key_in_the_plan_the_unit_stays_reachable(self, vm_key_back, creds_file):
        """The plan holds no key, so the script leaves password login alone:
        the unit is still blank, still reachable, and the audit says both."""
        vm = vm_key_back
        _write_keys(vm, "")
        _blank_the_password(vm)

        run = run_ssh(vm["host"], _hardening_script(key_in_plan=False), key=vm["key"])
        assert run.returncode == 0, run.stderr
        assert "password_auth=as it is" in run.stdout

        assert _len(vm) == 0
        assert _dial(vm) == 0, "the only door is still open"
        logs: list[str] = []
        result = dc.ensure_root_password(vm["host"], ssh_key=vm["key"], source="test",
                                          log_fn=logs.append, runner=_runner(vm))
        assert not result.ok and result.left_blank
        assert "no SSH key this host can use" in " ".join(logs)


class TestInventoryDialOnVm:
    def test_a_hardened_unit_is_fingerprinted_through_the_key_and_no_other_way(self, vm_key_back):
        vm = vm_key_back
        _write_keys(vm, Path(vm["key"] + ".pub").read_text())
        _blank_the_password(vm)
        # a stock unit: blank, so the keyless dial gets in — as it always did
        assert rf.fingerprint_router(vm["host"]) is not None

        issued = dc.ensure_root_password(vm["host"], ssh_key=vm["key"], source="test",
                                          runner=_runner(vm))
        assert issued.ok and issued.changed, issued.reason

        assert _dial(vm, key=vm["key"]) == 0, "the unit is up and the key gets in"
        assert rf.fingerprint_router(vm["host"]) is None, \
            "a hardened unit answered a keyless dial"
        fp = rf.fingerprint_router(vm["host"], key=vm["key"])
        assert fp["ip"] == vm["host"] and fp["identity"]["hostname"]
        # a `.pub` path dials with the private half next to it
        again = rf.fingerprint_router(vm["host"], key=vm["key"] + ".pub")
        assert again["identity"] == fp["identity"]

