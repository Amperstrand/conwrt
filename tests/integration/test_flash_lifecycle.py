"""Flash-lifecycle test: sysupgrade a QEMU OpenWrt VM through the real
conwrt flash path and verify the full cycle.

Boots a DEDICATED VM (own overlay, a loopback port taken from
CONWRT_VM_FLASH_PORT) so the session VM used by other tests is never
touched, then:
  1. flashes it with `conwrt flash --keep-config` (sysupgrade keeping settings)
  2. verifies conwrt's own post-flash SSH check brought the device back
  3. asserts firmware identity, fresh uptime, and surviving SSH access
  4. asserts that "keep" kept: the unit's own configuration is unchanged
     (#1132, #1421)

The flash itself is the coverage of conwrt's core promise: the flash state
machine (detect → upload → sysupgrade → reboot-wait → verify → inventory),
previously only exercised by hand on hardware.

There is no sibling test for the same flash WITHOUT --keep-config, and on
this bed there cannot be one: the profile then rewrites the unit's LAN
address, which moves it off the only address QEMU's user-mode network
forwards to, and the tool cannot finish (observed 2026-12-24: no completion
in 900 s). What step 4's comparison detects is on record in #1421 instead —
with #1132's fix removed it fails on the changed lines: DHCP suppressed on
lan, and the LAN address rewritten.
"""
from __future__ import annotations

import difflib
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
pytestmark = [pytest.mark.hardware]

VM_BASE = REPO_ROOT / "tests" / "integration" / ".openwrt-base.qcow2"
VM_IMAGE = REPO_ROOT / "tests" / "integration" / ".openwrt.img"
VM_KEY = REPO_ROOT / "tests" / "integration" / ".vm_ssh_key"
FLASH_HOME = REPO_ROOT / "tests" / "integration" / ".flash-home"
FLASH_OVERLAY = REPO_ROOT / "tests" / "integration" / ".openwrt-flash-session.qcow2"
FLASH_PIDFILE = REPO_ROOT / "tests" / "integration" / ".openwrt-flash-vm.pid"
FLASH_SERIAL = REPO_ROOT / "tests" / "integration" / ".openwrt-flash-serial.log"

FLASH_HOST = "127.0.0.2"   # distinct loopback address — cannot hijack a real device IP
sys.path.insert(0, str(REPO_ROOT / "scripts"))
from vm_port import port_from_env, require_free  # noqa: E402

FLASH_PORT = port_from_env("CONWRT_VM_FLASH_PORT", 2223)
from _pins import OPENWRT_VERSION  # noqa: E402  (single source: _pins.py)

SSH_BASE = [
    "ssh", "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "BatchMode=yes",
    "-o", "ConnectTimeout=5",
    "-o", "LogLevel=ERROR",
    "-i", str(VM_KEY), "-p", str(FLASH_PORT), f"root@{FLASH_HOST}",
]


def _vm_ssh(cmd: str, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(SSH_BASE + [cmd], capture_output=True, text=True, timeout=timeout)


def _lo_ipv4() -> set[str]:
    out = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", "lo"],
                         capture_output=True, text=True, timeout=10)
    return {line.split()[3] for line in out.stdout.splitlines()}


def _put_lo_back(as_found: set[str]) -> None:
    """Remove what appeared on the host's `lo` since `as_found` was taken.

    The tool places its client aliases on the interface it is given — here
    `lo`, because the unit is on loopback — and a run killed mid-flight
    leaves them there. Each one is a whole /24 routed into the host's
    loopback (2026-12-24: `10.102.89.254/24`, left by a run the test's own
    timeout killed). Loopback addresses are never touched: the VM fixtures
    add their own."""
    for addr in _lo_ipv4() - as_found:
        if addr.startswith("127."):
            continue
        subprocess.run(["sudo", "-n", "ip", "addr", "del", addr, "dev", "lo"],
                       capture_output=True, timeout=10)


def _prepare_scratch_home() -> None:
    """A HOME for the conwrt run: the VM's key, and nothing of the operator's.

    conwrt reaches the unit as root@<ip> with no port flag and picks no
    identity of its own, so both have to come from somewhere. They used to
    come from a `Host 127.0.0.2` block written into the operator's REAL
    ~/.ssh/config — rewritten by every run, never restored, and shared by
    every lane on the host: the port was made env-overridable so that lanes
    could shift, and the file that carried it could not. A retired lane left
    its own port and a dangling key path behind (#1421).

    The sibling VM tests keep SSH state in a scratch HOME; the port goes in
    the environment (`CONWRT_SSH_PORT`, read by `ssh_utils.ssh_cmd`)."""
    ssh_dir = FLASH_HOME / ".ssh"
    ssh_dir.mkdir(parents=True, exist_ok=True)
    identity = ssh_dir / "id_ed25519"
    shutil.copy(VM_KEY, identity)
    identity.chmod(0o600)
    shutil.copy(VM_KEY.with_suffix(".pub"), identity.with_suffix(".pub"))


def _qemu_available() -> bool:
    for tool in ("qemu-system-x86_64", "qemu-img"):
        if subprocess.run(["which", tool], capture_output=True).returncode != 0:
            return False
    return True


@pytest.fixture(scope="module")
def flash_vm():
    if not (sys.platform.startswith("linux") and os.path.exists("/dev/kvm")):
        pytest.skip("VM integration layer needs Linux with KVM (/dev/kvm) — run via `make integration`")
    if not VM_BASE.exists() or not _qemu_available():
        pytest.skip("pristine VM base not prepared or QEMU missing — run the integration suite once first")
    _prepare_scratch_home()

    # 127.0.0.2 must be explicitly assigned on lo before bind(2) works on this
    # host (idempotent: "file exists" is fine). Loopback alias only — no
    # external effect.
    subprocess.run(["sudo", "-n", "ip", "addr", "add", "127.0.0.2/8", "dev", "lo"],
                   capture_output=True)
    lo_as_found = _lo_ipv4()

    if FLASH_OVERLAY.exists():
        FLASH_OVERLAY.unlink()
    subprocess.run(
        ["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", str(VM_BASE), str(FLASH_OVERLAY)],
        capture_output=True, text=True, timeout=30, check=True,
    )

    kvm_args = ["-enable-kvm", "-cpu", "host"] if os.path.exists("/dev/kvm") else []
    # OpenWrt >= 24.10 x86_64 derives board_name from SMBIOS '<manufacturer>-<product>';
    # without this pin it varies with the host's QEMU build. Must stay in sync with
    # models/virtual-x86-64.json openwrt.board_names.
    smbios_args = ["-smbios", "type=1,manufacturer=conwrt,product=conwrt-test-vm"]
    require_free(FLASH_PORT, FLASH_HOST, "CONWRT_VM_FLASH_PORT",
                 "flash-lifecycle VM (dedicated QEMU fixture)")
    qemu_cmd = [
        "qemu-system-x86_64",
        "-drive", f"file={FLASH_OVERLAY},format=qcow2,if=virtio",
        "-m", "512M",
        "-netdev", f"user,id=net0,hostfwd=tcp:{FLASH_HOST}:{FLASH_PORT}-:22",
        "-device", "virtio-net-pci,netdev=net0",
        "-display", "none",
        "-serial", f"file:{FLASH_SERIAL}",
        "-pidfile", str(FLASH_PIDFILE),
        "-daemonize",
        *smbios_args,
        *kvm_args,
    ]
    r = subprocess.run(qemu_cmd, capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        pytest.fail(f"flash VM failed to start: {r.stderr}")

    try:
        for _ in range(60):
            if _vm_ssh("true", timeout=10).returncode == 0:
                break
            time.sleep(5)
        else:
            pytest.fail(f"flash VM never became SSH-reachable; serial: {FLASH_SERIAL}")
        yield {"host": FLASH_HOST, "port": FLASH_PORT, "key": str(VM_KEY)}
    finally:
        if FLASH_PIDFILE.exists():
            try:
                pid = int(FLASH_PIDFILE.read_text().strip())
                subprocess.run(["kill", str(pid)], capture_output=True)
            except (ValueError, OSError):
                pass
            FLASH_PIDFILE.unlink(missing_ok=True)
        if FLASH_OVERLAY.exists():
            FLASH_OVERLAY.unlink()
        shutil.rmtree(FLASH_HOME, ignore_errors=True)
        _put_lo_back(lo_as_found)


def _run_conwrt(*args: str, timeout: int = 900) -> subprocess.CompletedProcess:
    cfg = REPO_ROOT / "tests" / "integration" / ".flash-test-config.toml"
    cfg.write_text(f'[password]\nmode = "key-only"\n\n[ssh]\nkey = "{VM_KEY.with_suffix(".pub")}"\n')
    env = {
        **os.environ,
        "CONWRT_CONFIG": str(cfg),
        "HOME": str(FLASH_HOME),
        "CONWRT_SSH_PORT": str(FLASH_PORT),
    }
    try:
        return subprocess.run(
            ["python3", str(REPO_ROOT / "scripts" / "conwrt.py"), "flash", *args],
            capture_output=True, text=True, timeout=timeout,
            cwd=str(REPO_ROOT), env=env,
        )
    except subprocess.TimeoutExpired as expired:
        # The tool keeps no log file: this partial output is the only record
        # of where it was when the limit was reached. (On POSIX it arrives
        # as bytes even under text=True: only the success path decodes.)
        def tail(part: str | bytes | None) -> str:
            if isinstance(part, bytes):
                part = part.decode(errors="replace")
            return (part or "")[-2000:]

        pytest.fail(
            f"conwrt flash did not finish in {timeout} s.\n"
            f"stdout tail:\n{tail(expired.stdout)}\nstderr tail:\n{tail(expired.stderr)}"
        )
    finally:
        cfg.unlink(missing_ok=True)


def _flash(*flags: str) -> subprocess.CompletedProcess:
    """`conwrt flash` against the flash VM; `flags` say what is under test."""
    return _run_conwrt(
        "--model-id", "virtual-x86-64",
        "--image", str(VM_IMAGE),
        "--ip", FLASH_HOST,
        # The unit is on loopback, so the interface the tool is given is too.
        # Without it the tool auto-detects the HOST's ethernet, and the test
        # then depends on the bench cable: with the link out it stops before
        # flashing ("no active ethernet interface found. Use --interface."),
        # and with the link in the boot-state probe puts its temporary
        # 192.168.1.254/24 on the bench NIC. Neither is this test's to use.
        "--interface", "lo",
        "--no-pcap", "--no-voice", "--yes",
        *flags,
    )


def _give_the_unit_a_configuration_of_its_own() -> None:
    """Three values an operator could have set — one in each config #1132 names."""
    r = _vm_ssh(
        "uci set system.@system[0].hostname='kept-vm'"
        " && uci set dhcp.@dnsmasq[0].domain='kept.example'"
        " && uci set network.lan.hostname='kept-vm'"
        " && uci commit system && uci commit dhcp && uci commit network"
    )
    assert r.returncode == 0, r.stderr


def _uci_state() -> list[str]:
    """The unit's whole configuration, line by line: what `keep` has to keep."""
    r = _vm_ssh("uci show", timeout=30)
    assert r.returncode == 0, r.stderr
    return sorted(r.stdout.splitlines())


def test_sysupgrade_keep_config_lifecycle(flash_vm):
    _give_the_unit_a_configuration_of_its_own()
    before = _uci_state()

    r = _flash("--keep-config")
    assert r.returncode == 0, (
        f"conwrt flash failed (exit {r.returncode}):\n"
        f"stdout tail: {r.stdout[-2000:]}\nstderr tail: {r.stderr[-500:]}"
    )

    release = _vm_ssh("cat /etc/openwrt_release", timeout=30).stdout
    assert f"DISTRIB_RELEASE='{OPENWRT_VERSION}'" in release, release

    uptime_out = _vm_ssh("cat /proc/uptime", timeout=30).stdout
    uptime_s = float(uptime_out.split()[0])
    assert uptime_s < 600, f"device did not reboot during flash (uptime {uptime_s:.0f}s)"

    authorized = _vm_ssh("wc -l /etc/dropbear/authorized_keys", timeout=30).stdout
    assert "0" not in authorized.split()[0], f"authorized_keys lost: {authorized!r}"

    # "keep means keep" (#1132): nothing in the unit's configuration may
    # differ after the flash. This comparison is what makes the test about
    # keeping: with the fix removed it passes every assertion above and
    # fails only here — on a unit with DHCP suppressed on lan and its LAN
    # address rewritten (read on a VM, 2026-12-24).
    after = _uci_state()
    assert after == before, (
        "--keep-config changed the unit's own configuration "
        "(- before the flash, + after it):\n"
        + "\n".join(difflib.unified_diff(before, after, lineterm="", n=0))
    )
