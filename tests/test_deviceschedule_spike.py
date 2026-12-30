"""The device-schedule spike's ubus backend, run for real on the ucode interpreter.

``spikes/deviceschedule/root/usr/share/rpcd/ucode/deviceschedule.uc`` is the
rpcd backend of the remote-control spike (docs/design/device-schedule-remote-control.md).
rpcd loads it as a plugin and gets ``{ 'device-schedule': methods }`` from its
top-level return; the plain interpreter refuses that return in module mode,
so these tests strip exactly that final line and drive ``methods`` the way
rpcd does, with the ``DS_*`` env seams pointing at a scratch tree.

What is exercised with no router at all: the status parser (schedule
present/absent, the paused overlay), device->MAC resolution through the
schedule spec and a uci static lease, and — the property that matters most —
that ``pause`` **fails closed** on a host without nft/fw4: an error is
returned, and no override file is ever written. ('use strict' as the first
statement of every tracked .uc, this one included, is enforced by
tests/test_ucode_spike.py's own convention test.)
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from ucode_interpreter import Interpreter

REPO = Path(__file__).resolve().parents[1]
SPIKE = REPO / "spikes" / "deviceschedule"
UC_FILE = SPIKE / "root" / "usr" / "share" / "rpcd" / "ucode" / "deviceschedule.uc"
RETURN_LINE = "return { 'device-schedule': methods };\n"

# The include the Python tool renders, in the shape it writes it (a spec-v1
# JSON line the backend parses for display). Species-level example data.
SCHEDULE_INCLUDE = """\
# device-schedule: managed by conwrt scripts/erx_device_schedule.py - DO NOT EDIT BY HAND.
# spec-v1: {"tz":"Europe/Oslo","devices":[{"name":"kid-pc","mac":"aa:bb:cc:dd:ee:ff","start":"21:00","stop":"00:00","days":["mon","tue","wed","thu","fri"]}],"wan":"eth0"}
# rendered-for-offset: +0000  (the clock nftables parses `meta hour` in)
chain device_schedule_pre_forward {
	type filter hook forward priority -1; policy accept;

	oifname "eth0" ether saddr aa:bb:cc:dd:ee:ff meta day { Monday, Tuesday, Wednesday, Thursday, Friday } meta hour "20:00:00"-"22:59:59" counter reject comment "!sched: kid-pc to-wan"
}
"""

UCI_NETWORK = "config interface 'wan'\n\toption device 'eth0'\n"
# uci section identifiers cannot carry dashes (libuci drops them silently),
# so the static-lease rung is exercised with a dash-free hostname.
UCI_DHCP = "config host 'kidpc'\n\toption name 'kidpc'\n\toption mac 'aa:bb:cc:dd:ee:ff'\n"


def drive(
    ucode_env: Interpreter,
    tmp_path: Path,
    driver: str,
    *,
    schedule: str | None = None,
    override: str | None = None,
    uci: bool = False,
) -> tuple[subprocess.CompletedProcess[str], Path]:
    """Run the backend (rpcd return stripped) + `driver` on the scratch tree.

    PATH is emptied on purpose: this host has no nft/fw4, which is exactly
    what the fail-closed tests need. The override file's path is returned so
    tests can assert it was never created.
    """
    source = UC_FILE.read_text()
    assert source.endswith(RETURN_LINE), "the backend must end with its rpcd return line"
    program = tmp_path / "driver.uc"
    program.write_text(source[: -len(RETURN_LINE)] + "\n" + driver)

    schedule_path = tmp_path / "90-device-schedule.nft"
    override_path = tmp_path / "91-device-schedule-override.nft"
    if schedule is not None:
        schedule_path.write_text(schedule)
    if override is not None:
        override_path.write_text(override)

    uci_dir = tmp_path / "uci"
    if uci:
        uci_dir.mkdir(exist_ok=True)
        (uci_dir / "network").write_text(UCI_NETWORK)
        (uci_dir / "dhcp").write_text(UCI_DHCP)

    env = {
        **os.environ,
        "PATH": "",
        "DS_SCHEDULE_FILE": str(schedule_path),
        "DS_OVERRIDE_FILE": str(override_path),
        "DS_CHECK_FILE": str(tmp_path / "check.nft"),
    }
    if uci:
        env["DS_UCI_DIR"] = str(uci_dir)

    result = subprocess.run(
        [str(ucode_env[0]), str(program)], capture_output=True, text=True, env=env, timeout=30, check=False
    )
    return result, override_path


STATUS_DRIVER = """
let s = methods.status.call({ args: {} });
printf("devices=%d\\n", length(s.devices));
for (let d in s.devices)
	printf("%s %s %d %s-%s %s %s\\n", d.name, d.mac, length(d.windows),
		d.windows[0]?.start ?? "-", d.windows[0]?.stop ?? "-",
		join(",", d.windows[0]?.days ?? []), d.paused);
printf("override_installed=%s\\n", s.override_installed);
"""


def test_status_parses_the_schedule_spec(ucode_env: Interpreter, tmp_path: Path) -> None:
    result, _ = drive(ucode_env, tmp_path, STATUS_DRIVER, schedule=SCHEDULE_INCLUDE)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "devices=1" in result.stdout
    assert "kid-pc aa:bb:cc:dd:ee:ff 1 21:00-00:00 mon,tue,wed,thu,fri false" in result.stdout
    assert "override_installed=false" in result.stdout


def test_status_reports_an_absent_schedule(ucode_env: Interpreter, tmp_path: Path) -> None:
    result, _ = drive(ucode_env, tmp_path, STATUS_DRIVER)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "devices=0" in result.stdout
    assert "override_installed=false" in result.stdout


def test_status_marks_paused_devices_from_the_override_file(ucode_env: Interpreter, tmp_path: Path) -> None:
    override = """\
# device-schedule override: managed by the device-schedule ubus object - DO NOT EDIT BY HAND.
# paused: kid-pc=aa:bb:cc:dd:ee:ff
#
chain device_schedule_override {
	type filter hook forward priority -2; policy accept;

	oifname "eth0" ether saddr aa:bb:cc:dd:ee:ff counter reject comment "!sched-override: kid-pc to-wan"
}
"""
    result, _ = drive(ucode_env, tmp_path, STATUS_DRIVER, schedule=SCHEDULE_INCLUDE, override=override)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "kid-pc aa:bb:cc:dd:ee:ff 1 21:00-00:00 mon,tue,wed,thu,fri true" in result.stdout
    assert "override_installed=true" in result.stdout


def test_pause_unknown_device_has_no_mac(ucode_env: Interpreter, tmp_path: Path) -> None:
    driver = """
let r = methods.pause.call({ args: { device: "nope" } });
printf("pause-error=%s\\n", r.error ?? r.ok);
"""
    result, _ = drive(ucode_env, tmp_path, driver, schedule=SCHEDULE_INCLUDE)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "no MAC for device 'nope'" in result.stdout


def test_resume_of_an_unpaused_device_is_a_noop(ucode_env: Interpreter, tmp_path: Path) -> None:
    driver = """
let r = methods.resume.call({ args: { device: "kid-pc" } });
printf("resume-ok=%s %s\\n", r.ok, r.message);
"""
    result, _ = drive(ucode_env, tmp_path, driver, schedule=SCHEDULE_INCLUDE)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "resume-ok=true kid-pc was not paused" in result.stdout


def test_pause_fails_closed_without_router_tooling(ucode_env: Interpreter, tmp_path: Path) -> None:
    """No nft/fw4 on this host: pause must return an error and write NOTHING.

    The device resolves (through the schedule spec), the WAN resolves (uci
    scratch tree), so the run reaches the nft -c gate — and stops there.
    """
    driver = """
let r = methods.pause.call({ args: { device: "kid-pc" } });
printf("pause-error=%s\\n", r.error ?? r.ok);
printf("pause-rc=%d\\n", r.rc ?? -1);
"""
    result, override_path = drive(ucode_env, tmp_path, driver, schedule=SCHEDULE_INCLUDE, uci=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "nft -c rejected the override ruleset" in result.stdout
    assert "pause-rc=2" in result.stdout
    assert not override_path.exists(), "pause wrote the override file despite the failed check"


def test_pause_resolves_a_device_with_no_schedule_through_a_static_lease(
    ucode_env: Interpreter, tmp_path: Path
) -> None:
    """Resolution order: no schedule file at all, so the uci static lease answers."""
    driver = """
let r = methods.pause.call({ args: { device: "kidpc" } });
printf("pause-error=%s\\n", r.error ?? r.ok);
printf("pause-rc=%d\\n", r.rc ?? -1);
"""
    result, override_path = drive(ucode_env, tmp_path, driver, uci=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "nft -c rejected" in result.stdout, "the MAC resolved (else the error would be 'no MAC')"
    assert not override_path.exists()
