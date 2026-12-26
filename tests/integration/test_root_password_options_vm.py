"""A key behind options, and one of a type the client will not offer, on a real dropbear (session VM).

The key proof of the root-password audit is one rule for a line of
authorized_keys (#1148): optional blanks, a key type the client offers, ONE
space, the blob, then a space or the end of the line — and NOTHING in front
of the type. The Python audit and the flow step share it (a parity test holds
them together); what only a real daemon can show is what the options DO, and
so how hard the lockout was that the old audit — which skipped a line's
options to find the blob — walked into:

- `command="…"`: dropbear honours it. The key still authenticates, and every
  requested command — the audit's own shadow probe and `passwd root`
  included — runs the forced command instead. Close the blank door behind
  that key and no shell is left.
- an option dropbear does not know (`from=`, `expiry-time=`): the whole line
  is refused. The key does not authenticate at all.
- `restrict`: the key authenticates, non-interactive commands still run; only
  a pty and forwarding are refused.
- a tab where dropbear wants a space: no key. A CRLF file: honoured — the
  line ends at the CR.
- an `ssh-dss` key on the unit: this client (OpenSSH 9.6) will not offer it.

Against all of that the audit and the flow step leave a blank unit blank, and
name the key the operator can see on it.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from conwrt import device_credentials as dc  # noqa: E402
from flows import Flow, Step  # noqa: E402
from flows.render import render_flow_shell  # noqa: E402
from model_loader import load_model  # noqa: E402
from profile.target import MIN_SUPPORTED_RELEASE  # noqa: E402
from ssh_utils import run_ssh  # noqa: E402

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
    monkeypatch.delenv("CONWRT_EXPECT_MAC", raising=False)
    return path


def _len(vm) -> int:
    r = run_ssh(vm["host"], SHADOW_LEN, key=vm["key"])
    assert r.returncode == 0, r.stderr
    return int(r.stdout.strip())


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


def _issue_a_password(vm, creds_file: Path) -> str:
    """The audit, behind the VM's own plain key: a password on the unit, on record."""
    _write_keys(vm, Path(vm["key"] + ".pub").read_text())
    _blank_the_password(vm)
    issued = dc.ensure_root_password(vm["host"], ssh_key=vm["key"], source="test",
                                      runner=_runner(vm))
    assert issued.ok and issued.changed, issued.reason
    return _records(creds_file)[-1]["root_password"]


def _restore_key_over_the_password_door(vm, tmp_path: Path, password: str) -> None:
    """Put the plain key back while the key may be refused: never leave a
    password set behind a key that might not work."""
    plain = Path(vm["key"] + ".pub").read_text().strip()
    done = _with_password(vm, tmp_path, password, f"printf '%s\\n' '{plain}' > {AUTHORIZED_KEYS}")
    assert run_ssh(vm["host"], "true", key=vm["key"]).returncode == 0, (
        f"the plain key does not get in after the restore (password door rc={done.returncode})")


OPTIONED = {
    "command": 'command="echo FORCED" {pub}',
    "from": 'from="192.0.2.0/24" {pub}',
    "restrict": "restrict {pub}",
    "expiry": 'expiry-time="20991231235959" {pub}',
    "no-pty": "no-pty {pub}",
    # not an option — a line dropbear does not read as a bare key either
    "tab-for-space": "{type}\t{blob} bench",
    "comma-glued": "{type} {blob},restrict",
}


def _optioned(kind: str, pub: str) -> str:
    """The unit's whole authorized_keys: our key, `kind` way of being no way back in."""
    key_type, blob = pub.split()[:2]
    return OPTIONED[kind].format(pub=pub, type=key_type, blob=blob) + "\n"


class TestWhatTheOptionsDoOnDropbear:
    """The daemon's own rules, with the password SET (so a login is a key
    login, not the keyless one a blank account accepts)."""

    def test_command_is_a_forced_command_so_that_key_is_no_way_back_in(self, vm_port, creds_file, tmp_path):
        vm = vm_port
        password = _issue_a_password(vm, creds_file)
        _write_keys(vm, _optioned("command", Path(vm["key"] + ".pub").read_text().strip()))
        try:
            r = run_ssh(vm["host"], "echo wanted", key=vm["key"])
            assert r.returncode == 0, (r.stderr, "the key still authenticates")
            assert r.stdout.strip() == "FORCED" and "wanted" not in r.stdout, (
                f"dropbear ran the requested command, not the forced one: {r.stdout!r}")
            # the audit's own probe and `passwd root` would meet the same forced command
            r = run_ssh(vm["host"], SHADOW_LEN, key=vm["key"])
            assert r.stdout.strip() == "FORCED", "no shadow answer behind a forced command"
        finally:
            _restore_key_over_the_password_door(vm, tmp_path, password)
        _blank_the_password(vm)

    @pytest.mark.parametrize("kind", ["from", "expiry", "tab-for-space", "comma-glued"])
    def test_a_line_dropbear_does_not_read_as_a_bare_key_refuses_the_key(
            self, vm_port, creds_file, tmp_path, kind):
        vm = vm_port
        password = _issue_a_password(vm, creds_file)
        _write_keys(vm, _optioned(kind, Path(vm["key"] + ".pub").read_text().strip()))
        try:
            r = run_ssh(vm["host"], "true", key=vm["key"])
            assert r.returncode != 0, f"dropbear let key login in through {kind!r}"
        finally:
            _restore_key_over_the_password_door(vm, tmp_path, password)
        _blank_the_password(vm)

    def test_restrict_keeps_the_key_for_commands_and_refuses_a_pty(self, vm_port, creds_file, tmp_path):
        """`restrict` is the one option that would have left conwrt its
        non-interactive commands; an interactive shell is still gone."""
        vm = vm_port
        password = _issue_a_password(vm, creds_file)
        _write_keys(vm, _optioned("restrict", Path(vm["key"] + ".pub").read_text().strip()))
        try:
            assert run_ssh(vm["host"], "true", key=vm["key"]).returncode == 0
            r = subprocess.run(
                ["ssh", "-F", "/dev/null", "-tt", "-o", "StrictHostKeyChecking=no",
                 "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                 "-o", "ConnectTimeout=5", "-i", vm["key"], "-p", str(vm["port"]),
                 f"root@{vm['host']}", "true"],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=40, check=False)
            assert "PTY allocation request failed" in r.stderr or "pty" in r.stderr.lower(), r.stderr
        finally:
            _restore_key_over_the_password_door(vm, tmp_path, password)
        _blank_the_password(vm)

    def test_a_crlf_file_is_honoured_because_the_line_ends_at_the_cr(self, vm_port, creds_file, tmp_path):
        vm = vm_port
        password = _issue_a_password(vm, creds_file)
        pub = Path(vm["key"] + ".pub").read_text().strip()
        r = run_ssh(vm["host"], f"printf '%s\\r\\n' {shlex.quote(pub)} > {AUTHORIZED_KEYS}",
                    key=vm["key"])
        assert r.returncode == 0, r.stderr
        try:
            assert run_ssh(vm["host"], "true", key=vm["key"]).returncode == 0, \
                "dropbear did not read a CRLF-terminated key line"
        finally:
            _restore_key_over_the_password_door(vm, tmp_path, password)
        _blank_the_password(vm)

    def test_an_ssh_dss_key_is_not_offered_by_this_client(self, vm_port, creds_file, tmp_path):
        vm = vm_port
        dsa = tmp_path / "id_dsa"
        done = subprocess.run(["ssh-keygen", "-q", "-t", "dsa", "-N", "", "-f", str(dsa)],
                              capture_output=True, text=True, check=False)
        if done.returncode != 0:
            pytest.skip(f"this ssh-keygen cannot make a DSA key: {done.stderr.strip()}")
        dsa_pub = dsa.with_suffix(".pub").read_text().strip()
        _write_keys(vm, Path(vm["key"] + ".pub").read_text() + dsa_pub + "\n")
        password = _issue_a_password(vm, creds_file)
        _write_keys(vm, dsa_pub + "\n")            # only the DSA key is left
        try:
            r = run_ssh(vm["host"], "true", key=str(dsa))
            assert r.returncode != 0, "the client offered ssh-dss after all"
        finally:
            _restore_key_over_the_password_door(vm, tmp_path, password)
        _blank_the_password(vm)


class TestTheAuditOnSuchAUnit:
    """A blank unit whose only copy of this host's key is no way back in:
    nothing is set, and the refusal names the key."""

    @pytest.mark.parametrize("kind", list(OPTIONED))
    def test_leaves_it_blank_and_names_the_key(self, vm_port, creds_file, kind):
        vm = vm_port
        pub = Path(vm["key"] + ".pub").read_text().strip()
        _write_keys(vm, _optioned(kind, pub))
        _blank_the_password(vm)
        logs: list[str] = []
        refused = dc.ensure_root_password(vm["host"], ssh_key=vm["key"], source="test",
                                          log_fn=logs.append, runner=_runner(vm))
        assert not refused.ok and refused.left_blank and not refused.changed, logs
        assert "a key of this host is on" in " ".join(logs), logs
        assert "no SSH key this host can use is on" not in " ".join(logs)
        assert _len(vm) == 0, "the blank door is still open"
        assert not creds_file.exists()

    def test_the_same_key_bare_still_proves_it(self, vm_port, creds_file):
        """The control: nothing else about the unit changed."""
        vm = vm_port
        _write_keys(vm, Path(vm["key"] + ".pub").read_text())
        _blank_the_password(vm)
        issued = dc.ensure_root_password(vm["host"], ssh_key=vm["key"], source="test",
                                          runner=_runner(vm))
        assert issued.ok and issued.changed, issued.reason
        assert _records(creds_file)[-1]["evidence"] == "issued"
        _blank_the_password(vm)


class TestTheFlowStepOnSuchAUnit:
    """The rendered default step, run on the host against the VM."""

    @staticmethod
    def _script() -> str:
        flow = Flow(name="pw", description="", steps=[
            Step(kind="ensure_password", title="Set a root password if the unit has none")])
        return render_flow_shell(flow, load_model("dlink-covr-x1860-a1"), {}, version=MIN_SUPPORTED_RELEASE)

    def _run(self, vm, tmp_path: Path, *, tag: str):
        home = tmp_path / tag / "home"
        (home / ".ssh").mkdir(parents=True)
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

    @pytest.mark.parametrize("kind", ["command", "from", "restrict"])
    def test_leaves_it_blank_and_names_the_key(self, vm_port, tmp_path, kind):
        vm = vm_port
        _write_keys(vm, _optioned(kind, Path(vm["key"] + ".pub").read_text().strip()))
        _blank_the_password(vm)
        proc, creds = self._run(vm, tmp_path, tag=kind)
        assert proc.returncode == 0, proc.stderr
        assert "A key of this host is on it, but not as a way back in" in proc.stderr, proc.stderr
        assert "no key this host can use is on it" not in proc.stderr
        assert _len(vm) == 0, "the blank door is still open"
        assert not creds.exists()
