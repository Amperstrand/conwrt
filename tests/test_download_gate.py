"""Tests for the eSIM download pre-flight gate.

Each test pins one mistake that was actually made on hardware. The gate is
pure, so these run with no modem, no router and no network — which is the
point: the guard must be provable before it is trusted with a paid code.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from esim.download_gate import (
    check_http_path,  # noqa: E402
    DownloadNotReady,
    GateReport,
    check_backend,
    check_bundle_loaded,
    check_cold_reset,
    check_diagnostics,
    check_gate_verb_exists,
    evaluate_download_gate,
)

GOOD_ENV = {
    "LPAC_APDU": "at_csim",
    "LPAC_APDU_AT_HEX": "UPPER",
    "LPAC_APDU_DEBUG": "1",
    "LPAC_DEBUG_ES10B": "1",
}

UQMI_HELP = (
    "--uim-get-sim-state:              Get current SIM state\n"
    "--uim-power-off:                  Power off SIM card\n"
    "  --uim-slot:                     SIM slot [1-2]\n"
    "--uim-power-on:                   Power on SIM card\n"
)


# --- mistake 1: AT+CGLA backend ---------------------------------------------


def test_at_backend_is_blocked_even_though_reads_work() -> None:
    """`at` is AT+CGLA: reads succeed, the 255-byte STORE DATA load does not."""
    result = check_backend({"LPAC_APDU": "at", "LPAC_APDU_AT_HEX": "UPPER"})
    assert result.ok is False
    assert "at_csim" in result.detail


def test_lowercase_hex_is_blocked() -> None:
    result = check_backend({"LPAC_APDU": "at_csim", "LPAC_APDU_AT_HEX": "lower"})
    assert result.ok is False


def test_unset_backend_is_blocked() -> None:
    assert check_backend({}).ok is False


def test_proven_backend_passes() -> None:
    assert check_backend(GOOD_ENV).ok is True


# --- mistake 2: no diagnostics ----------------------------------------------


def test_missing_both_debug_switches_is_blocked() -> None:
    """Without them a failed load reports only unknown,unknown."""
    result = check_diagnostics({})
    assert result.ok is False
    assert "LPAC_APDU_DEBUG" in result.detail
    assert "LPAC_DEBUG_ES10B" in result.detail


def test_one_missing_debug_switch_is_blocked() -> None:
    env = dict(GOOD_ENV)
    del env["LPAC_DEBUG_ES10B"]
    result = check_diagnostics(env)
    assert result.ok is False
    assert "LPAC_DEBUG_ES10B" in result.detail


def test_both_debug_switches_pass() -> None:
    assert check_diagnostics(GOOD_ENV).ok is True


# --- mistake 3: believing a bundle is complete ------------------------------


def test_unmeasured_driver_load_is_blocked() -> None:
    """`lpac version` answering is not evidence the HTTP driver loads."""
    assert check_bundle_loaded(None, None).ok is False


def test_failed_driver_preload_is_blocked() -> None:
    result = check_bundle_loaded(127, ["libcurl.so.4"], binary_runs=True)
    assert result.ok is False


def test_missing_soname_is_blocked_even_when_preload_succeeds() -> None:
    """The libatomic.so.1 case: sonames unresolved, driver still 'loads'."""
    result = check_bundle_loaded(0, ["libatomic.so.1"], binary_runs=True)
    assert result.ok is False
    assert "libatomic.so.1" in result.detail


def test_clean_bundle_passes() -> None:
    assert check_bundle_loaded(0, [], binary_runs=True).ok is True


def test_non_discriminating_preload_is_not_used_as_evidence() -> None:
    """The bug this encodes: LD_PRELOAD of a MISSING file returns 0 on musl.

    Originally this returned a hard block: rc=0 from a mechanism that cannot
    report failure is not a pass. That was safe but left the gate unable to say
    yes on a unit whose bundle is provably healthy — the check short-circuited
    before `binary_runs` and `missing_sonames` were ever consulted, so READY was
    unreachable and the gate could never authorize anything.

    The rule is unchanged in substance — the preload is NEVER evidence — but the
    verdict now rests on the two measurements that survive without it. A pass
    must say so explicitly, and the tests below prove the substitute still
    catches each real breakage class.
    """
    result = check_bundle_loaded(
        0, [], preload_is_discriminating=False, binary_runs=True
    )
    assert result.ok is True
    assert "not discriminating" in result.detail
    assert "not used as evidence" in result.detail


def test_binary_not_exercised_is_blocked() -> None:
    """A driver can load while the main binary is unloadable (FHS layout bug)."""
    result = check_bundle_loaded(0, [], binary_runs=None)
    assert result.ok is False
    assert "not exercised" in result.detail


def test_binary_failing_to_run_is_blocked() -> None:
    result = check_bundle_loaded(0, [], binary_runs=False)
    assert result.ok is False
    assert "fails to run" in result.detail


# --- mistake 4: reads do not prove a clean load session ---------------------


def test_ready_before_ready_after_without_off_observation_is_blocked() -> None:
    """The core error: never having watched the card disappear."""
    result = check_cold_reset('{"card_application_state": "ready"}', None,
                              '{"card_application_state": "ready"}')
    assert result.ok is False
    assert "power-off is" in result.detail or "unproven" in result.detail


def test_card_still_ready_while_powered_off_is_blocked() -> None:
    """A still-ready card means wrong slot or no-op, not a reset."""
    result = check_cold_reset(
        '{"card_application_state": "ready"}',
        '{"card_application_state": "ready"}',
        '{"card_application_state": "ready"}',
    )
    assert result.ok is False
    assert "no-op" in result.detail


def test_card_not_returning_to_ready_is_blocked() -> None:
    result = check_cold_reset(
        '{"card_application_state": "ready"}', "{}", "{}"
    )
    assert result.ok is False


def test_card_not_ready_at_baseline_is_blocked() -> None:
    result = check_cold_reset("{}", "{}", '{"card_application_state": "ready"}')
    assert result.ok is False


def test_observed_gone_then_ready_passes() -> None:
    """The measured hardware sequence: ready -> {} -> ready."""
    result = check_cold_reset(
        '{"card_application_state": "ready"}',
        "{\n\t\n}",
        '{"card_application_state": "ready"}',
    )
    assert result.ok is True


# --- mistake 5: a documented verb that does not exist ----------------------


def test_absent_verb_is_blocked() -> None:
    """--uim-switch-slot was never a uqmi verb."""
    result = check_gate_verb_exists(UQMI_HELP, "--uim-switch-slot")
    assert result.ok is False


def test_present_verb_passes() -> None:
    assert check_gate_verb_exists(UQMI_HELP, "--uim-power-off").ok is True


# --- aggregate --------------------------------------------------------------


def test_full_gate_passes_on_the_verified_configuration() -> None:
    report = evaluate_download_gate(
        env=GOOD_ENV,
        driver_preload_rc=0,
        missing_sonames=[],
        binary_runs=True,
        sim_state_before='{"card_application_state": "ready"}',
        sim_state_powered_off="{}",
        sim_state_after='{"card_application_state": "ready"}',
        uqmi_help=UQMI_HELP,
        # A download cannot happen without an HTTP path. This test used to omit
        # it and still assert success — which is exactly the blind spot that let
        # two live attempts die at es9p_initiate_authentication. Declaring the
        # path here is now part of "the verified configuration".
        relay_declared=True,
        dp_reachable=True,
        router_has_wan=False,
    )
    assert report.ok is True
    assert report.blockers == []
    report.require()  # must not raise


def test_full_gate_blocks_on_the_historic_failure_shape() -> None:
    """The exact configuration of the run that failed: `at`, no debug, no reset."""
    report = evaluate_download_gate(
        env={"LPAC_APDU": "at"},
        driver_preload_rc=None,
        missing_sonames=None,
        sim_state_before='{"card_application_state": "ready"}',
        sim_state_powered_off=None,
        sim_state_after='{"card_application_state": "ready"}',
        uqmi_help=UQMI_HELP,
    )
    assert report.ok is False
    names = {b.name for b in report.blockers}
    assert "backend" in names
    assert "diagnostics" in names
    assert "bundle" in names
    assert "cold_reset" in names


def test_require_raises_with_named_blockers() -> None:
    report = GateReport()
    report.results.append(check_backend({"LPAC_APDU": "at"}))
    with pytest.raises(DownloadNotReady) as exc:
        report.require()
    assert "backend" in str(exc.value)


def test_non_blocking_result_does_not_fail_the_gate() -> None:
    report = GateReport()
    report.results.append(
        type(check_backend(GOOD_ENV))(
            name="advisory", ok=False, detail="x", blocking=False
        )
    )
    assert report.ok is True

# --- bundle gate: the non-discriminating preload path --------------------
# LD_PRELOAD cannot report a failed load on musl (a missing .so also returns 0),
# so a pass can never rest on it. The gate must fall through to the substitute
# check instead of failing forever — but the substitute must still CATCH a real
# breakage, or the change is fail-open.


def test_preload_indiscriminate_but_healthy_bundle_passes():
    """The live unit: binary runs, closure resolves. Must not block forever."""
    result = check_bundle_loaded(
        driver_preload_rc=0,
        missing_sonames=[],
        preload_is_discriminating=False,
        binary_runs=True,
    )
    assert result.ok, result.detail
    # The detail must not imply the preload was evidence.
    assert "not discriminating" in result.detail


def test_preload_indiscriminate_still_blocks_unresolved_sonames():
    """The class that actually shipped broken: dangling libcurl/nghttp2."""
    result = check_bundle_loaded(
        driver_preload_rc=0,
        missing_sonames=["libcurl.so.4", "libnghttp2.so.14"],
        preload_is_discriminating=False,
        binary_runs=True,
    )
    assert not result.ok
    assert "libcurl.so.4" in result.detail


def test_preload_indiscriminate_still_blocks_a_binary_that_cannot_run():
    """Missing libatomic.so.1 makes lpac die even when version "worked" before."""
    result = check_bundle_loaded(
        driver_preload_rc=0,
        missing_sonames=[],
        preload_is_discriminating=False,
        binary_runs=False,
    )
    assert not result.ok
    assert "fails to run" in result.detail


def test_preload_indiscriminate_still_blocks_unmeasured_closure():
    """Not measured is not the same as measured-clean."""
    result = check_bundle_loaded(
        driver_preload_rc=0,
        missing_sonames=None,
        preload_is_discriminating=False,
        binary_runs=True,
    )
    assert not result.ok
    assert "not measured" in result.detail


def test_discriminating_preload_still_blocks_a_failed_load():
    """When the mechanism DOES work, a non-zero preload must still fail."""
    result = check_bundle_loaded(
        driver_preload_rc=1,
        missing_sonames=[],
        preload_is_discriminating=True,
        binary_runs=True,
    )
    assert not result.ok
    assert "failed to preload" in result.detail


# --- http path gate -------------------------------------------------------
# Two live attempts failed at es9p_initiate_authentication with "HTTP transport
# failed". That read like a network fault and was actually an architecture
# mistake: no relay existed, and the router has no WAN until a profile is
# installed. The gate below is the one that would have caught it.


def test_no_wan_and_no_relay_blocks_with_the_real_cause():
    result = check_http_path(relay_declared=False, dp_reachable=None,
                             router_has_wan=False)
    assert not result.ok
    assert "es9p_initiate_authentication" in result.detail


def test_relay_declared_but_dp_unreachable_blocks():
    """Proves transport, not credentials — the distinction that matters."""
    result = check_http_path(relay_declared=True, dp_reachable=False,
                             router_has_wan=False)
    assert not result.ok
    assert "not a card or credential problem" in result.detail


def test_relay_declared_but_never_probed_blocks():
    result = check_http_path(relay_declared=True, dp_reachable=None,
                             router_has_wan=False)
    assert not result.ok
    assert "never probed" in result.detail


def test_relay_and_reachable_dp_passes():
    result = check_http_path(relay_declared=True, dp_reachable=True,
                             router_has_wan=False)
    assert result.ok, result.detail


def test_router_with_own_wan_passes_without_relay():
    """A unit that already has data does not need a relay."""
    result = check_http_path(relay_declared=False, dp_reachable=None,
                             router_has_wan=True)
    assert result.ok, result.detail


def test_unmeasured_wan_and_no_relay_blocks():
    """Unknown is not a pass — the gate must not assume a WAN exists."""
    result = check_http_path(relay_declared=False, dp_reachable=None,
                             router_has_wan=None)
    assert not result.ok


def test_http_failure_is_named_in_the_full_report():
    """The historical failure shape must surface as http_path, not as mystery."""
    report = evaluate_download_gate(
        env=GOOD_ENV,
        driver_preload_rc=0,
        missing_sonames=[],
        binary_runs=True,
        sim_state_before='{"card_application_state": "ready"}',
        sim_state_powered_off="{}",
        sim_state_after='{"card_application_state": "ready"}',
        uqmi_help=UQMI_HELP,
        relay_declared=False,
        dp_reachable=None,
        router_has_wan=False,
    )
    assert "http_path" in {b.name for b in report.blockers}
