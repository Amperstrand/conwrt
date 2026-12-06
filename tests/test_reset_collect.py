"""Tests for attempt-scoped cold-reset collection.

Every assertion here corresponds to a way this collector could manufacture
false evidence of a reset. None of them require hardware: `collect_cold_reset`
takes a `runner` callable, which is the only thing that talks to a unit.

The distinction that matters throughout: **unknown is not absence**. A query
that errors, fails to parse, or times out proves nothing, and treating it as
"card gone" is how a pre-flight reports a reset that never happened.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from esim.download_gate import check_cold_reset, evaluate_download_gate  # noqa: E402
from esim import reset_collect  # noqa: E402
from esim.reset_collect import (  # noqa: E402
    ColdResetEvidence,
    _is_gone,
    _is_ready,
    collect_cold_reset,
)

READY = json.dumps(
    {"card_application_state": "ready", "upin_retries": 3, "pin1_retries": 3}
)
GONE = "{}"
ERROR = json.dumps({"error": "Invalid argument"})
BOOT = "d2c4a1f0-0000-4000-8000-000000000000"


class FakeUnit:
    """Scripted unit. Maps a command substring to a queue of (rc, out)."""

    def __init__(self, script: dict[str, list[tuple[int, str]]]):
        self.script = {k: list(v) for k, v in script.items()}
        self.calls: list[str] = []

    def __call__(self, command: str) -> tuple[int, str]:
        self.calls.append(command)
        for key, queue in self.script.items():
            if key in command:
                if not queue:
                    return (0, "")
                return queue.pop(0)
        raise AssertionError(f"unscripted command: {command}")


def _happy() -> FakeUnit:
    return FakeUnit(
        {
            "boot_id": [(0, BOOT)],
            "uim-get-sim-state": [(0, READY), (0, GONE), (0, READY)],
            "--uim-power-off": [(0, "{}")],
            "--uim-power-on": [(0, "{}")],
        }
    )


def _run(unit: FakeUnit, owners: reset_collect.OwnersCheck | None = None) -> ColdResetEvidence:
    return collect_cold_reset(
        unit,
        settle_s=0,
        return_timeout_s=10,
        poll_s=0,
        now=lambda: 0.0,
        sleep=lambda _s: None,
        owners=owners,
    )


@pytest.fixture(autouse=True)
def _free_qmi_device(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests script the card itself; the holder scan has its own tests."""
    monkeypatch.setattr(reset_collect, "_DEFAULT_OWNERS", lambda: "free\n")


# ------------------------------------------------------------------ happy path
def test_successful_reset_yields_gate_ready_evidence() -> None:
    ev = _run(_happy())
    assert ev.error is None
    assert ev.ok
    assert ev.boot_id == BOOT
    inputs = ev.as_gate_inputs()
    assert inputs["sim_state_before"] is not None
    assert inputs["sim_state_powered_off"] is not None
    assert inputs["sim_state_after"] is not None


def test_collected_evidence_satisfies_the_pure_gate() -> None:
    """The whole point: the gate's cold_reset predicate must PASS on it."""
    ev = _run(_happy())
    assert ev.before and ev.during_off is not None and ev.after
    result = check_cold_reset(ev.before, ev.during_off, ev.after)
    assert result.ok, result.detail


def test_end_to_end_gate_accepts_a_clean_unit() -> None:
    ev = _run(_happy())
    report = evaluate_download_gate(
        env={"LPAC_APDU": "at_csim", "LPAC_APDU_AT_HEX": "UPPER", "LPAC_APDU_DEBUG": "1", "LPAC_DEBUG_ES10B": "1"},
        driver_preload_rc=0,
        missing_sonames=[],
        preload_is_discriminating=True,
        binary_runs=True,
        uqmi_help="--uim-power-off --uim-power-on",
        relay_present=True,
        relay_protocol_ok=True,
        dp_probe_rc=0,
        dp_probe_detail="HTTP 403",
        **ev.as_gate_inputs(),
    )
    cold = [r for r in report.results if r.name == "cold_reset"][0]
    assert cold.ok, cold.detail


# ------------------------------------------------------- the failure classes
def test_card_still_ready_while_off_is_not_a_reset() -> None:
    """The signature of a wrong slot or a no-op. Must not pass."""
    unit = FakeUnit(
        {
            "boot_id": [(0, BOOT)],
            "uim-get-sim-state": [(0, READY), (0, READY)],
            "--uim-power-off": [(0, "{}")],
            "--uim-power-on": [(0, "{}")],
        }
    )
    ev = _run(unit)
    assert ev.error is not None
    assert "still present" in ev.error
    assert not ev.ok


def test_error_while_off_is_unknown_not_gone() -> None:
    """An erroring query must not be read as evidence the card went away."""
    unit = FakeUnit(
        {
            "boot_id": [(0, BOOT)],
            "uim-get-sim-state": [(0, READY), (1, ERROR)],
            "--uim-power-off": [(0, "{}")],
        }
    )
    ev = _run(unit)
    assert ev.error is not None
    assert "could not sample while powered off" in ev.error


def test_rejected_power_off_stops_immediately() -> None:
    unit = FakeUnit(
        {
            "boot_id": [(0, BOOT)],
            "uim-get-sim-state": [(0, READY)],
            "--uim-power-off": [(1, "Invalid argument")],
        }
    )
    ev = _run(unit)
    assert ev.error is not None
    assert "power-off rejected" in ev.error
    assert not any("--uim-power-on" in c for c in unit.calls)


def test_missing_boot_id_refuses_to_produce_evidence() -> None:
    """Without a boot binding the evidence could be replayed on another unit."""
    unit = FakeUnit({"boot_id": [(1, "")]})
    ev = _run(unit)
    assert ev.error is not None
    assert ev.boot_id is None
    assert not ev.ok


def test_card_never_returns_times_out() -> None:
    unit = FakeUnit(
        {
            "boot_id": [(0, BOOT)],
            "uim-get-sim-state": [(0, READY), (0, GONE)] + [(0, GONE)] * 50,
            "--uim-power-off": [(0, "{}")],
            "--uim-power-on": [(0, "{}")],
        }
    )
    ticks = iter(range(0, 10_000, 3))
    ev = collect_cold_reset(
        unit,
        settle_s=0,
        return_timeout_s=9,
        poll_s=0,
        now=lambda: next(ticks),
        sleep=lambda _s: None,
    )
    assert ev.error is not None
    assert "did not return to ready" in ev.error


def test_baseline_not_ready_aborts_before_touching_power() -> None:
    unit = FakeUnit({"boot_id": [(0, BOOT)], "uim-get-sim-state": [(0, GONE)]})
    ev = _run(unit)
    assert ev.error is not None
    assert "not ready at baseline" in ev.error
    assert not any("--uim-power-off" in c for c in unit.calls)


# ----------------------------------------------------------- sample parsing
@pytest.mark.parametrize(
    "sample,ready,gone",
    [
        (READY, True, False),
        (GONE, False, True),
        (ERROR, False, False),
        ("", False, False),
        ("not json", False, False),
        ('{"card_application_state": "absent"}', False, False),
    ],
)
def test_sample_classification(sample: str, ready: bool, gone: bool) -> None:
    assert _is_ready(sample) is ready
    assert _is_gone(sample) is gone


def test_slot_is_passed_in_qmi_namespace() -> None:
    """AT and QMI number slots differently; powering the wrong one toggles the
    other card. The collector must use the QMI/logical number."""
    unit = _happy()
    _run(unit)
    power_calls = [c for c in unit.calls if "power-off" in c or "power-on" in c]
    assert power_calls
    assert all("--uim-slot=1" in c for c in power_calls)


# ------------------------------------------------------ one reader per device
def test_held_qmi_device_is_refused_before_anything_is_sent() -> None:
    unit = _happy()
    ev = _run(unit, owners=lambda: "held\nucode (pid 11715)\n")
    assert ev.error is not None
    assert "not known to be free" in ev.error
    assert "ucode (pid 11715)" in ev.steps[0]["value"]
    assert unit.calls == []


def test_unknown_holder_scan_is_not_free() -> None:
    unit = _happy()
    ev = _run(unit, owners=lambda: "unknown\ndevice node unreadable\n")
    assert ev.error is not None
    assert unit.calls == []


def test_without_a_holder_scan_nothing_touches_the_device(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(reset_collect, "_DEFAULT_OWNERS", None)
    unit = _happy()
    ev = _run(unit)
    assert ev.error is not None
    assert "no holder scan" in ev.error
    assert unit.calls == []
