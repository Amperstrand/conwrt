"""The cold-reset collector: attempt-scoped evidence, holder-checked uqmi.

Pins the two disciplines the fold requires (conwrt#1355 prescription 4):

1. THE ONE-READER LAW (conwrt#970): every uqmi call is preceded by the kept
   gates' holder scan and refused unless it answers ``free`` — NO override.
   A refused collection writes no record and runs no uqmi.
2. FAILURE PATHS DO NOT LEAVE THE CARD OFF: a collection that dies between
   power-off and power-on re-issues the power-on and says so; the message
   names the manual command.

Host-side stubs only: ssh and the holder scan are monkeypatched; nothing
reaches a router, a card, or an SM-DP+.
"""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]

SPEC = importlib.util.spec_from_file_location(
    "esim_collect_reset", REPO / "scripts" / "esim" / "collect_reset.py"
)
collect_reset = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(collect_reset)

sys.path.insert(0, str(REPO / "scripts"))
from esim.reset_evidence import Unit, verify_record  # noqa: E402

BOOT_ID = "6f1c9a2e-1111-2222-3333-444455556666"
IDENTITY = "zyxel,nr7101\nd4:1a:d1:d2:1a:78"
READY = '{"card_application_state":"ready"}'
GONE = "{}"


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("time.sleep", lambda _s: None)


class UnitStub:
    """Records every ssh command and the holder scans; answers per command."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, owners: str = "free\n") -> None:
        self.commands: list[str] = []
        self.owner_scans = 0
        self.replies: dict[str, list[tuple[int, str]]] = {
            "board_name": [(0, IDENTITY)],
            "boot_id": [(0, BOOT_ID)],
            "--uim-get-sim-state": [(0, READY), (0, GONE), (0, READY)],
            "--uim-power-off": [(0, "")],
            "--uim-power-on": [(0, "")],
        }
        self.owners = owners
        monkeypatch.setattr(collect_reset, "ssh", self._ssh)
        monkeypatch.setattr(collect_reset, "qmi_owners", self._qmi_owners)

    def _ssh(self, host: str, command: str, timeout: int = 40) -> tuple[int, str]:
        self.commands.append(command)
        for marker, replies in self.replies.items():
            if marker in command:
                if not replies:
                    return 255, "stub: no scripted reply left"
                return replies.pop(0)
        return 0, ""

    def _qmi_owners(self, host: str, gates: str, timeout: int = 60) -> str:
        self.owner_scans += 1
        return self.owners

    def uqmi_commands(self) -> list[str]:
        return [c for c in self.commands if "uqmi " in c]


def test_happy_path_writes_a_bound_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unit = UnitStub(monkeypatch)
    record_path = tmp_path / "g3-evidence.json"

    record = collect_reset.collect("unit.invalid", 1, 0, str(record_path), "gates.sh")

    assert verify_record(record, Unit("zyxel,nr7101", "d4:1a:d1:d2:1a:78"), BOOT_ID).ok
    assert verify_record(
        json.loads(record_path.read_text()),
        Unit("zyxel,nr7101", "d4:1a:d1:d2:1a:78"),
        BOOT_ID,
    ).ok
    # the sequence: baseline ready -> power off -> PROVEN gone -> power on -> ready
    assert any("--uim-power-off" in c for c in unit.uqmi_commands())
    assert any("--uim-power-on" in c for c in unit.uqmi_commands())
    assert record_path.stat().st_mode & 0o777 == 0o600


def test_every_uqmi_call_is_preceded_by_a_holder_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The #970 discipline: no uqmi without the gates' holder scan in front."""
    unit = UnitStub(monkeypatch)

    collect_reset.collect("unit.invalid", 1, 0, str(tmp_path / "g3.json"), "gates.sh")

    uqmi_calls = unit.uqmi_commands()
    assert uqmi_calls, "the happy path must have run uqmi"
    # every uqmi had a scan in front of it: scans >= uqmi calls
    assert unit.owner_scans >= len(uqmi_calls)


def test_a_held_device_stops_the_collection_before_any_uqmi(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unit = UnitStub(monkeypatch, owners="held\n4242 wwand (ucode wwand)\n")

    with pytest.raises(SystemExit) as exc:
        collect_reset.collect("unit.invalid", 1, 0, str(tmp_path / "g3.json"), "gates.sh")

    assert "conwrt#970" in str(exc.value)
    assert "No override" in str(exc.value)
    assert unit.uqmi_commands() == [], "uqmi ran while the device was held"
    assert not (tmp_path / "g3.json").exists(), "a refused collection wrote a record"


def test_an_unknown_holder_scan_stops_the_collection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unknown is never free (the gates' own rule); no uqmi may run."""
    unit = UnitStub(monkeypatch, owners="unknown\nthe holder scan saw no file descriptors\n")

    with pytest.raises(SystemExit):
        collect_reset.collect("unit.invalid", 1, 0, str(tmp_path / "g3.json"), "gates.sh")

    assert unit.uqmi_commands() == []


def test_power_on_refusal_leaves_no_silent_dead_card(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The card is POWERED OFF at that point: re-issue power-on, then say so."""
    unit = UnitStub(monkeypatch)
    unit.replies["--uim-power-on"] = [(1, '{"error":"refused"}')]

    with pytest.raises(SystemExit) as exc:
        collect_reset.collect("unit.invalid", 1, 0, str(tmp_path / "g3.json"), "gates.sh")

    assert "POWERED OFF" in str(exc.value)
    assert "run by hand" in str(exc.value)
    power_ons = [c for c in unit.uqmi_commands() if "--uim-power-on" in c]
    assert len(power_ons) == 2, "the refused power-on must be followed by one re-issue"


def test_a_card_not_observed_gone_is_not_a_reset_and_re_powers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unit = UnitStub(monkeypatch)
    # during_off still answers ready: wrong slot or a no-op
    unit.replies["--uim-get-sim-state"] = [(0, READY), (0, READY), (0, READY)]

    with pytest.raises(SystemExit) as exc:
        collect_reset.collect("unit.invalid", 1, 0, str(tmp_path / "g3.json"), "gates.sh")

    assert "not observed GONE" in str(exc.value)
    # the slot was re-powered before dying
    assert any("--uim-power-on" in c for c in unit.uqmi_commands())
    assert not (tmp_path / "g3.json").exists()


def test_a_failed_off_query_still_re_powers_the_slot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unit = UnitStub(monkeypatch)
    unit.replies["--uim-get-sim-state"] = [(0, READY), (255, ""), (0, READY)]

    with pytest.raises(SystemExit) as exc:
        collect_reset.collect("unit.invalid", 1, 0, str(tmp_path / "g3.json"), "gates.sh")

    assert "POWERED OFF" in str(exc.value)
    assert any("--uim-power-on" in c for c in unit.uqmi_commands())


def test_a_not_ready_baseline_stops_before_any_power_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unit = UnitStub(monkeypatch)
    unit.replies["--uim-get-sim-state"] = [(0, '{"card_application_state":"absent"}')]

    with pytest.raises(SystemExit) as exc:
        collect_reset.collect("unit.invalid", 1, 0, str(tmp_path / "g3.json"), "gates.sh")

    assert "not ready at baseline" in str(exc.value)
    assert not any("--uim-power" in c for c in unit.uqmi_commands())


def test_a_card_that_never_returns_ready_records_the_failure_and_dies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unit = UnitStub(monkeypatch)
    unit.replies["--uim-get-sim-state"] = [
        (0, READY), (0, GONE)] + [(0, '{"card_application_state":"absent"}')] * 12

    record_path = tmp_path / "g3.json"
    with pytest.raises(SystemExit) as exc:
        collect_reset.collect("unit.invalid", 1, 0, str(record_path), "gates.sh")

    assert "did not return to ready" in str(exc.value)
    # the record exists and documents the failure — the verdict refuses it
    record = json.loads(record_path.read_text())
    v = verify_record(record, Unit("zyxel,nr7101", "d4:1a:d1:d2:1a:78"), BOOT_ID)
    assert not v.ok
    assert any("ready" in r for r in v.reasons)
