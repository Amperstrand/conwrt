"""VM-level idempotency: running `conwrt configure` twice with the same
config must converge to identical UCI state.

Non-idempotent ops (uci add_list duplicates, append-style scripts, counters)
are invisible to unit tests with mocked SSH — they only surface on a real
UCI implementation, i.e. on the VM.
"""
from __future__ import annotations

import subprocess
import os
import tempfile
import json
import time
import textwrap
from pathlib import Path

import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
from vm_port import port_from_env  # noqa: E402
import conftest  # noqa: E402  (SSH_KEY)
pytestmark = [pytest.mark.hardware]

VM_SSH = [
    "ssh", "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "ConnectTimeout=5",
    "-i", str(REPO_ROOT / "tests" / "integration" / ".vm_ssh_key"),
    "-p", str(port_from_env("CONWRT_VM_SESSION_PORT", 2222)), "root@127.0.0.1",
]

CONFIG = """\
    [password]
    mode = "key-only"
    [network]
    lan_ip_mode = "keep"
    [use_cases]
    enabled = ["sqm", "doh", "ssh-hardening"]
    [use_cases.sqm]
    download_kbps = 10000
    upload_kbps = 5000
    [use_cases.doh]
    provider = "cloudflare"
"""

SNAPSHOT_SECTIONS = "sqm https-dns-proxy dropbear firewall dhcp"


def _vm(cmd: str, timeout: int = 30) -> str:
    r = subprocess.run(VM_SSH + [cmd], capture_output=True, text=True, timeout=timeout)
    return r.stdout


def _snapshot() -> str:
    return _vm(f"uci show {SNAPSHOT_SECTIONS} 2>/dev/null | sort")


INVENTORY = REPO_ROOT / "scripts" / "data" / "inventory.jsonl"


def _inventory_entries() -> int:
    return len(INVENTORY.read_text().splitlines()) if INVENTORY.exists() else 0


RANDOM_CONFIG = CONFIG.replace('mode = "key-only"', 'mode = "random"')


def _run_configure(ssh_key=conftest.SSH_KEY, config: str = CONFIG,
                   extra: tuple = ()) -> subprocess.CompletedProcess:
    tmpdir = Path(tempfile.mkdtemp())
    (tmpdir / "config.toml").write_text(textwrap.dedent(config))
    env = {**os.environ, "CONWRT_CONFIG": str(tmpdir / "config.toml")}
    return subprocess.run(
        ["python3", str(REPO_ROOT / "scripts" / "conwrt.py"), "configure",
         "--model-id", "virtual-x86-64", "--ip", "127.0.0.1",
         "--port", str(port_from_env("CONWRT_VM_SESSION_PORT", 2222)),
         "--ssh-key", str(ssh_key), *extra],
        capture_output=True, text=True, timeout=600, cwd=str(REPO_ROOT), env=env,
    )


def _shadow() -> str:
    """root's shadow line: whether the unit's password changed is read here."""
    return _vm("grep '^root:' /etc/shadow").strip()


def test_configure_twice_converges_identical_uci(openwrt_vm):
    entries_before = _inventory_entries()
    r1 = _run_configure()
    assert r1.returncode == 0, f"first configure failed: {r1.stderr[-500:]}"
    snap1 = _snapshot()
    # the root-password audit hardened the unit before the inventory was
    # taken: an entry at all proves the dial went through the key, not the
    # blank-password login (which is closed by then)
    assert _inventory_entries() == entries_before + 1, \
        "configure wrote no inventory entry for the hardened unit"

    r2 = _run_configure()
    assert r2.returncode == 0, f"second configure failed: {r2.stderr[-500:]}"
    snap2 = _snapshot()

    if snap1 != snap2:
        lines1 = snap1.splitlines()
        lines2 = snap2.splitlines()
        added = [ln for ln in lines2 if ln not in lines1]
        removed = [ln for ln in lines1 if ln not in lines2]
        detail = f"\n+added on re-run: {added}\n-removed on re-run: {removed}"
    else:
        detail = ""
    assert snap1 == snap2, f"configure is not idempotent — UCI drifted on re-run:{detail}"


def _blank_then_record_a_password(vm, tmp_path, monkeypatch) -> str:
    """A unit in the state a flash leaves behind: its key on it, and a root
    password that is on record. Returns that password."""
    monkeypatch.setenv("CONWRT_SSH_PORT", str(vm["port"]))
    monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(tmp_path / "creds.jsonl"))
    from conwrt import device_credentials as dc
    from ssh_utils import run_ssh
    assert _vm("sed -i 's/^root:[^:]*:/root::/' /etc/shadow") == ""
    issued = dc.ensure_root_password(
        vm["host"], ssh_key=str(vm["key"]), source="test",
        runner=lambda ip, cmd, key=None, **kw: run_ssh(ip, cmd, key=key, **kw))
    assert issued.ok and issued.changed, issued.reason
    return json.loads((tmp_path / "creds.jsonl").read_text().splitlines()[-1])["root_password"]


def test_configure_does_not_rotate_a_password_that_exists(openwrt_vm, tmp_path, monkeypatch):
    """`[password] mode = "random"` is the default and draws a fresh password
    on every run. The plan's password step set it on the unit each time, so a
    routine `configure` silently replaced the root password — the one from
    flash, or from the bench's secret store — with one more rotation."""
    from test_root_password_vm import _with_password
    recorded = _blank_then_record_a_password(openwrt_vm, tmp_path, monkeypatch)
    before = _shadow()

    r = _run_configure(config=RANDOM_CONFIG)

    assert r.returncode == 0, r.stderr[-500:]
    assert _shadow() == before, "configure replaced a root password it was not asked to"
    assert len((tmp_path / "creds.jsonl").read_text().splitlines()) == 1, \
        "a record was written for a password that was not set"
    assert _with_password(openwrt_vm, tmp_path, recorded, "true").returncode == 0, \
        "the recorded password no longer lets you in"


def test_configure_password_replaces_it_and_records_it_first(openwrt_vm, tmp_path, monkeypatch):
    """`--password X` is the operator's choice: X becomes the unit's password."""
    from test_root_password_vm import _with_password
    _blank_then_record_a_password(openwrt_vm, tmp_path, monkeypatch)
    before = _shadow()

    r = _run_configure(config=RANDOM_CONFIG, extra=("--password", "Chosen-Passw0rd-7"))

    assert r.returncode == 0, r.stderr[-500:]
    assert _shadow() != before
    assert _with_password(openwrt_vm, tmp_path, "Chosen-Passw0rd-7", "true").returncode == 0, \
        "the given password does not let you in"
    records = [json.loads(line) for line in
               (tmp_path / "creds.jsonl").read_text().splitlines()]
    assert [(x["root_password"], x["source"]) for x in records][-1] == \
        ("Chosen-Passw0rd-7", "configure-explicit")


def test_configure_with_a_pub_key_option_dials_with_its_private_half(
        openwrt_vm, tmp_path, monkeypatch):
    """`--ssh-key` takes the public key: that is what gets installed. Until
    2026-12-11 the .pub was also the transport identity, which can open
    nothing — on a unit that needs its key, `configure` could not get in."""
    key = str(conftest.SSH_KEY)
    # a unit that needs its key: the VM holds it, and its password is set
    _blank_then_record_a_password(openwrt_vm, tmp_path, monkeypatch)

    r = _run_configure(ssh_key=key + ".pub")

    assert r.returncode == 0, f"configure with a .pub option failed: {r.stderr[-500:]}"
    assert "Permission denied" not in r.stderr and "invalid format" not in r.stderr
    # the plan carried the key, so hardening turned password login off; back on
    # for whoever runs next in this VM
    from test_root_password_vm import _hardening_script
    from ssh_utils import run_ssh
    for _ in range(10):
        if run_ssh(openwrt_vm["host"], "true", key=key, connect_timeout=3).returncode == 0:
            break
        time.sleep(1)
    back = run_ssh(openwrt_vm["host"], _hardening_script(key_in_plan=True, disable=False),
                   key=key)
    assert back.returncode == 0, back.stderr
