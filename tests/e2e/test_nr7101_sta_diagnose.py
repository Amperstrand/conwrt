"""Physical-router test: the STA diagnosis matches what the unit actually says.

The classifier and its role were merged in #1153 with 34 hardware-free unit
tests. Those prove the *logic*; they cannot prove the classifier agrees with the
real radio. This test closes that gap — it runs the same classification against a
live unit and asserts the verdict is consistent with independently observed
state, so a drift between the tool and the hardware fails here rather than in
the field.

Design notes, each earned by a false green on this bench unit:

* **The unit's own state is read separately.** The verdict is not compared
  against itself; the association is proved by `iwinfo <if> link` and the
  addressing by `ip -4 addr`. A tool that says "associated" while the interface
  has no address is a real failure mode, not a semantic quibble.

* **`iw scan` is not used.** It returns `Resource busy (-16)` on an interface
  that is already a station, so requiring it would make this test fail on a
  perfectly healthy unit. `iwinfo` goes through netifd and works.

* **A missing scan entry is not a failure for an associated link.** Measured
  2026-12-11: the phone hotspot was associated and passing traffic while absent
  from `iwinfo scan`. Android stops advertising once a client attaches on some
  builds.

* **Read-only.** Nothing here writes to the unit. A test that mutates the device
  it is testing cannot be run repeatedly on a bench unit.

Requires hardware:
  CONWRT_DEVICE_IP        router IP
  CONWRT_STA_IFACE        Wi-Fi client interface (default phy0-sta0)
  CONWRT_STA_SSID         expected uplink SSID; unset skips the classification
  CONWRT_SSH_KEY          optional private key

Markers: @pytest.mark.hardware
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import re
import subprocess

import pytest

pytestmark = pytest.mark.hardware

ROOT = pathlib.Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools" / "nadanada" / "plan-nr7101-sta.py"


def _load_tool():
    """Import the classifier by path.

    It lives in `tools/`, which is not on `pythonpath` (that is `scripts`), so a
    plain import would fail. Importing by path also keeps the test honest: it
    exercises the same file the playbook runs, not a copy.
    """
    spec = importlib.util.spec_from_file_location("plan_nr7101_sta", TOOL)
    if spec is None or spec.loader is None:
        pytest.fail(f"cannot load classifier from {TOOL}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _ssh(ip: str, command: str, timeout: int = 20) -> str:
    """Run one read-only command on the unit and return stdout."""
    key = os.environ.get("CONWRT_SSH_KEY")
    argv = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=8",
        "-o", "StrictHostKeyChecking=accept-new",
    ]
    if key:
        argv += ["-o", f"IdentityFile={key}"]
    argv += [f"root@{ip}", command]
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        pytest.fail(
            f"ssh command failed on {ip} (rc {proc.returncode}): {command}\n"
            f"{proc.stderr.strip()[:400]}"
        )
    return proc.stdout


@pytest.fixture(scope="session")
def iface() -> str:
    return os.environ.get("CONWRT_STA_IFACE", "phy0-sta0")


@pytest.fixture(scope="session")
def sta_ssid() -> str:
    ssid = os.environ.get("CONWRT_STA_SSID")
    if not ssid:
        pytest.skip("CONWRT_STA_SSID not set — cannot classify without the expected uplink name")
    return ssid


def test_tool_exists():
    """The artifact the playbook runs must be in the tree."""
    assert TOOL.is_file(), f"classifier missing at {TOOL}"


def test_classifier_importable():
    module = _load_tool()
    assert hasattr(module, "analyse")
    assert hasattr(module, "parse_scan")


def test_classification_agrees_with_unit_state(device, iface, sta_ssid):
    """The verdict must match what the unit independently reports.

    Two directions, because each has its own false green:

    * the tool claims ASSOCIATED — the unit must actually have a carrier and an
      address. A tool that reads a stale log line and calls it associated would
      otherwise pass.
    * the tool claims a failure class — the unit must NOT have an address on
      that interface, otherwise the tool is reporting a broken link that is
      demonstrably working.
    """
    ip = device["ip"]
    module = _load_tool()

    scan = _ssh(ip, f"iwinfo {iface} scan 2>/dev/null || true")
    log = _ssh(ip, "logread 2>/dev/null || true")
    link = _ssh(ip, f"iw dev {iface} link 2>/dev/null || true")
    addr = _ssh(ip, f"ip -4 addr show dev {iface} 2>/dev/null || true")
    # The kernel ring buffer: the only place the association/4-way-handshake
    # state machine speaks on this image. Without it the classifier cannot see a
    # HANDSHAKE_TIMEOUT, so a physical run that omitted it would under-report.
    dmesg = _ssh(ip, "dmesg 2>/dev/null | grep -E 'phy[0-9]+-sta[0-9]+' | tail -40 || true")

    result = module.analyse(scan, log, sta_ssid, link_text=link, dmesg_text=dmesg)
    cls = result["class"]

    unit_associated = "Not connected" not in link and "SSID:" in link
    unit_addressed = "inet " in addr

    # The verdict must be one of the documented classes. A new class appearing
    # without this test being updated is a silent contract change.
    assert cls in {"ASSOCIATED", "ASSOC_TIMEOUT", "HANDSHAKE_TIMEOUT", "AUTH_FAIL",
                   "NO_ATTEMPT"}, cls

    if cls == "ASSOCIATED":
        assert unit_associated, (
            f"tool says ASSOCIATED for {sta_ssid!r} but the unit reports no link:\n"
            f"iw link: {link.strip()[:300]}"
        )
        assert unit_addressed, (
            f"tool says ASSOCIATED but {iface} has no IPv4 address:\n{addr.strip()[:300]}"
        )
    else:
        assert not unit_addressed, (
            f"tool reports {cls} but {iface} has a live address — the verdict is "
            f"contradicted by the unit:\n{addr.strip()[:300]}"
        )


def test_scan_shape_is_declared(device, iface):
    """The scan shape must be labelled, because the two shapes differ in meaning.

    `iw` reports channel utilisation and `iwinfo` does not, so a verdict from an
    `iwinfo` scan cannot have ruled out a saturated AP. Reporting the shape is
    how that stays visible instead of implied.
    """
    module = _load_tool()
    scan = _ssh(device["ip"], f"iwinfo {iface} scan 2>/dev/null || true")
    _bsss, shape = module.parse_scan(scan)
    assert shape in {"iw", "iwinfo", "none"}
    if scan.strip():
        assert shape == "iwinfo", f"unexpected shape {shape!r} for iwinfo output"


def test_iw_scan_is_not_used_anywhere():
    """Guard the reason this suite avoids `iw scan`.

    `iw dev <if> scan` fails on an interface that is already a station
    (`Resource busy -16`). If someone later "simplifies" the role back to `iw`,
    this fails and points at the measured reason.
    """
    gather = ROOT / "ansible" / "roles" / "nr7101_sta_diagnose" / "tasks" / "gather.yml"
    assert gather.is_file(), f"role gather task missing at {gather}"
    text = gather.read_text()
    assert "iwinfo" in text, "gather no longer uses iwinfo"
    # Only COMMAND positions count: the role's comments explain the `iw dev`
    # failure by name, and that prose is the point of the comment. Strip comment
    # lines and blank lines, then look for a real `iw` invocation.
    code_lines = [
        line for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    code = "\n".join(code_lines)
    # `iw ... link` is FINE — it reads state without claiming the radio. Only
    # `iw ... scan` is forbidden, because scanning needs the interface and
    # returns Resource busy (-16) on an associated STA vif.
    assert not re.search(r"\biw\b[^\n]*\bscan\b", code), (
        "gather invokes `iw ... scan`, which returns Resource busy (-16) on an "
        "associated STA interface — see docs/nr7101/STA-DIAGNOSIS.md"
    )
    assert "iwinfo" in code, "gather no longer runs iwinfo"
