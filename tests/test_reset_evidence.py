"""Regressions for attempt-scoped cold-reset evidence.

Each test is a mistake the independent review reproduced against the previous
design, or a defect found while writing this one. They are behavioural: the
module is pure, so none of these touch a modem.
"""
import json
import time

import pytest

from esim.reset_evidence import (
    DEFAULT_MAX_AGE_S,
    EvidenceError,
    Step,
    Unit,
    build_record,
    digest,
    verify_record,
)

UNIT = Unit(board="zyxel,nr7101", mac="d4:1a:d1:d2:1a:78")
BOOT = "6f1c9a2e-1111-2222-3333-444455556666"
READY = '{"card_application_state":"ready"}'
GONE = "{}"


def steps(**over):
    base = {
        "baseline": Step("baseline", 0, READY),
        "power_off": Step("power_off", 0, ""),
        "during_off": Step("during_off", 0, GONE),
        "power_on": Step("power_on", 0, ""),
        "after": Step("after", 0, READY),
    }
    base.update(over)
    return list(base.values())


def record(**kw):
    return build_record(
        kw.pop("unit", UNIT),
        kw.pop("boot_id", BOOT),
        kw.pop("steps", steps()),
        kw.pop("attempt_id", "attempt-1"),
        **kw,
    )


def check(rec, **kw):
    return verify_record(
        rec,
        kw.pop("unit", UNIT),
        kw.pop("boot_id", BOOT),
        **kw,
    )


# --- the happy path must stay possible ------------------------------------


def test_valid_evidence_passes():
    v = check(record())
    assert v.ok, v.reasons


# --- the review's reproducers --------------------------------------------


def test_stale_record_from_another_boot_is_rejected():
    """A record survives on disk across a reboot; the card's session does not."""
    v = check(record(boot_id="other-boot"))
    assert not v.ok
    assert any("boot" in r for r in v.reasons)


def test_record_from_another_unit_is_rejected():
    """The exact replay the review demonstrated: same shape, wrong box."""
    other = Unit(board="zyxel,nr7101", mac="aa:bb:cc:dd:ee:ff")
    v = check(record(unit=other))
    assert not v.ok
    assert any("different unit" in r for r in v.reasons)


def test_record_from_another_board_is_rejected():
    other = Unit(board="glinet,gl-e750", mac=UNIT.mac)
    v = check(record(unit=other))
    assert not v.ok
    assert any("different board" in r for r in v.reasons)


def test_failed_query_is_never_an_observation():
    """The old bug: a failed ssh made 'empty' look like 'measured'."""
    v = check(record(steps=steps(during_off=Step("during_off", 255, ""))))
    assert not v.ok
    assert any("during_off" in r and "failed" in r for r in v.reasons)


def test_a_boolean_status_is_not_a_success():
    """`False == 0` in Python: a crafted `"rc": false` read as a succeeded step.

    The record is only as trustworthy as its parser is strict about types; a
    status that is not a real integer is malformed, never a pass.
    """
    rec = record()
    for step in rec["steps"]:
        if step["name"] == "during_off":
            step["rc"] = False
    rec["digest"] = digest(rec)
    v = check(rec)
    assert not v.ok
    assert any("malformed status" in r for r in v.reasons)


def test_a_string_status_is_not_a_success():
    rec = record()
    for step in rec["steps"]:
        if step["name"] == "power_on":
            step["rc"] = "0"
    rec["digest"] = digest(rec)
    v = check(rec)
    assert not v.ok
    assert any("malformed status" in r for r in v.reasons)


def test_failed_baseline_blocks_even_with_perfect_payload():
    """rc is authoritative; a plausible payload from a failed command proves nothing."""
    v = check(record(steps=steps(baseline=Step("baseline", 1, READY))))
    assert not v.ok
    assert any("baseline" in r for r in v.reasons)


def test_expired_evidence_is_rejected():
    old = record(collected_at=time.time() - DEFAULT_MAX_AGE_S - 60)
    v = check(old)
    assert not v.ok
    assert any("old" in r for r in v.reasons)


def test_future_timestamp_is_rejected():
    fut = record(collected_at=time.time() + 3600)
    v = check(fut)
    assert not v.ok
    assert any("future" in r for r in v.reasons)


def test_nan_timestamp_does_not_skip_the_age_checks():
    """json.loads accepts NaN, and NaN compares False against BOTH age bounds.

    The first version of this check let a NaN `collected_at` through as fresh
    forever. A stamp that is not a finite number is not a stamp.
    """
    rec = record()
    rec["collected_at"] = float("nan")
    rec["digest"] = digest(rec)
    v = check(rec)
    assert not v.ok
    assert any("timestamp" in r for r in v.reasons)


def test_infinite_timestamp_is_rejected():
    rec = record()
    rec["collected_at"] = float("-inf")
    rec["digest"] = digest(rec)
    assert not check(rec).ok


def test_a_timestamp_too_large_for_float_is_rejected():
    """float(10**400) raises OverflowError — a crafted stamp must block, not crash."""
    rec = record()
    rec["collected_at"] = 10**400
    rec["digest"] = digest(rec)
    v = check(rec)
    assert not v.ok
    assert any("timestamp" in r for r in v.reasons)


# --- integrity ------------------------------------------------------------


def test_editing_any_field_invalidates_the_record():
    """The casual fabrication path: write 'ready' into a saved file."""
    rec = record()
    rec["steps"][0]["out"] = '{"card_application_state":"not_ready"}'
    v = check(rec)
    assert not v.ok
    assert any("digest" in r for r in v.reasons)


def test_swapping_unit_without_recomputing_digest_is_rejected():
    rec = record()
    rec["unit"] = Unit("zyxel,nr7101", "aa:bb:cc:dd:ee:ff").as_dict()
    assert not check(rec).ok


def test_digest_ignores_only_its_own_field():
    rec = record()
    assert rec["digest"] == digest(rec)
    assert digest({**rec, "digest": "junk"}) == rec["digest"]


# --- the reset itself ----------------------------------------------------


def test_card_present_while_powered_off_is_not_a_reset():
    """The false cold-reset acceptance the review reproduced."""
    rec = build_record(UNIT, BOOT, steps(during_off=Step("during_off", 0, READY)), "a1")
    v = check(rec)
    assert not v.ok
    assert any("no reset occurred" in r for r in v.reasons)


def test_non_dict_powered_off_payload_is_not_an_observation():
    rec = build_record(UNIT, BOOT, steps(during_off=Step("during_off", 0, "[]")), "a1")
    assert not check(rec).ok


def test_error_payload_at_baseline_blocks():
    rec = build_record(
        UNIT, BOOT, steps(baseline=Step("baseline", 0, '{"error":"timeout"}')), "a1"
    )
    assert not check(rec).ok


def test_missing_step_blocks():
    partial = [s for s in steps() if s.name != "power_on"]
    rec = build_record(UNIT, BOOT, partial, "a1")
    v = check(rec)
    assert not v.ok
    assert any("power_on" in r for r in v.reasons)


# --- degenerate inputs ---------------------------------------------------


@pytest.mark.parametrize("bad", [None, "", "not json", [], 42])
def test_no_record_blocks(bad):
    assert not check(bad).ok


def test_unknown_schema_blocks():
    rec = record()
    rec["schema"] = 99
    assert not check(rec).ok


def test_unknown_current_boot_blocks():
    """If we cannot read our own boot id we cannot bind evidence to this boot."""
    v = verify_record(record(), UNIT, "")
    assert not v.ok
    assert any("boot id unknown" in r for r in v.reasons)


def test_missing_attempt_id_blocks():
    rec = record()
    rec["attempt_id"] = ""
    rec["digest"] = digest(rec)
    v = check(rec)
    assert not v.ok
    assert any("attempt" in r for r in v.reasons)


def test_require_raises_with_reasons():
    with pytest.raises(EvidenceError) as exc:
        check(record(boot_id="stale")).require()
    assert "boot" in str(exc.value)
