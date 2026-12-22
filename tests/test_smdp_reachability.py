"""Tests for the SM-DP+ reachability gate.

This gate exists because a live attempt died at `es9p_initiate_authentication:
HTTP transport failed` — which reads like a server fault and was actually two
skipped prerequisites:

  1. the unit had no installed profile, so it had no WAN, so on-router HTTPS to
     a production DP could not work;
  2. the relay spoke base64 with different field names instead of lpac's stdio
     protocol, so it parsed and then never replied.

Both produce the same error, and both are checkable for free before a code is
touched. That is the whole point: this is a HARD RULE, not a postmortem note.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from esim.download_gate import check_smdp_reachable, evaluate_download_gate  # noqa: E402

GOOD_ENV = {
    "LPAC_APDU": "at_csim",
    "LPAC_APDU_AT_HEX": "UPPER",
    "LPAC_APDU_DEBUG": "1",
    "LPAC_DEBUG_ES10B": "1",
}
UQMI_HELP = "--uim-power-off --uim-power-on"
READY = '{"card_application_state": "ready"}'
GONE = "{}"


# ---------------------------------------------------------------- unit gate
def test_reachable_path_passes() -> None:
    r = check_smdp_reachable(True, True, 0, "HTTP 403")
    assert r.ok, r.detail


def test_no_relay_blocks() -> None:
    """A unit with no installed profile has no WAN — it cannot do HTTPS alone."""
    r = check_smdp_reachable(False, False, None)
    assert not r.ok
    assert "no WAN" in r.detail or "relay" in r.detail


def test_wrong_relay_protocol_blocks() -> None:
    """A base64 relay parses fine and never replies; lpac reports the same
    'HTTP transport failed'. Catch it here, not at the DP."""
    r = check_smdp_reachable(True, False, 0)
    assert not r.ok
    assert "protocol" in r.detail


def test_unprobed_dp_blocks() -> None:
    """Reachability must never be assumed. None means nobody looked."""
    r = check_smdp_reachable(True, True, None)
    assert not r.ok
    assert "not probed" in r.detail


def test_tls_error_blocks() -> None:
    """A CA/TLS/timeout failure is NOT reachability."""
    r = check_smdp_reachable(True, True, 60, "SSL certificate problem")
    assert not r.ok
    assert "not reachability" in r.detail


def test_any_http_status_proves_the_path() -> None:
    """403 from a production DP is the normal answer to a bare GET. The probe
    must treat 'an HTTP status came back' as reachable, or it blocks forever."""
    for code in ("403", "404", "200", "401"):
        r = check_smdp_reachable(True, True, 0, f"HTTP {code}")
        assert r.ok, f"HTTP {code} should prove reachability"


# ------------------------------------------------------------- end-to-end
def _full(**over) -> object:
    base = dict(
        env=GOOD_ENV,
        driver_preload_rc=0,
        missing_sonames=[],
        binary_runs=True,
        sim_state_before=READY,
        sim_state_powered_off=GONE,
        sim_state_after=READY,
        uqmi_help=UQMI_HELP,
        relay_present=True,
        relay_protocol_ok=True,
        dp_probe_rc=0,
        dp_probe_detail="HTTP 403",
    )
    base.update(over)
    return evaluate_download_gate(**base)


def test_full_gate_passes_when_everything_is_proven() -> None:
    report = _full()
    assert report.ok is True, [b.detail for b in report.blockers]


def test_full_gate_blocks_with_no_wan_and_no_relay() -> None:
    """The exact live failure: everything about the card was fine, the path to
    the DP was not. It must block before a code is touched."""
    report = _full(relay_present=False, relay_protocol_ok=False, dp_probe_rc=None)
    assert report.ok is False
    names = {b.name for b in report.blockers}
    assert "smdp" in names


def test_smdp_blocks_even_when_the_card_is_perfect() -> None:
    """The card gates passing must not paper over an unreachable DP."""
    report = _full(dp_probe_rc=28, dp_probe_detail="timeout")
    assert report.ok is False
    smdp = [r for r in report.results if r.name == "smdp"][0]
    assert not smdp.ok
    # and everything else was fine, which is precisely why the gate matters
    others = [r for r in report.results if r.name != "smdp"]
    assert all(r.ok for r in others), [r.detail for r in others if not r.ok]
