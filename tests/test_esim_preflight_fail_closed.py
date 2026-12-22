"""Offline regressions: unknown measurements must never authorize a download."""
import importlib.util
import json
from pathlib import Path

import pytest

from esim.download_gate import check_bundle_loaded, check_cold_reset, evaluate_download_gate

SPEC = importlib.util.spec_from_file_location(
    "esim_preflight_cli", Path(__file__).parents[1] / "scripts/esim-preflight.py"
)
preflight = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(preflight)
READY = '{"card_application_state":"ready"}'
HELP = "--uim-power-off --uim-power-on"
PROBE = "control_rc=1\n---\npreload_rc=0\n---\n1\nbinary_rc=0\n---\nldd_rc=0\n"


@pytest.mark.parametrize("bad", ["", "ERROR: timeout", "transport disconnected",
                                     "not_ready", "not ready", "[]", "null", '{"error":"timeout"}'])
def test_unknown_off_state_blocks(bad):
    assert not check_cold_reset(READY, bad, READY).ok


@pytest.mark.parametrize("bad", ['{"card_application_state":"not_ready"}',
                                     '{"card_application_state":"not ready"}', "ready garbage"])
@pytest.mark.parametrize("position", [0, 2])
def test_ready_substrings_block(bad, position):
    states = [READY, "{}", READY]
    states[position] = bad
    assert not check_cold_reset(*states).ok


def test_absent_dependency_measurement_blocks():
    assert not check_bundle_loaded(0, None, binary_runs=True).ok


@pytest.fixture
def collect(monkeypatch, tmp_path):
    for key, value in {"LPAC_APDU": "at_csim", "LPAC_APDU_AT_HEX": "UPPER",
                       "LPAC_APDU_DEBUG": "1", "LPAC_DEBUG_ES10B": "1"}.items():
        monkeypatch.setenv(key, value)
    # A host-side relay (protocol-valid) keeps gather deterministic: it
    # takes the host branch of the relay check and makes exactly the two
    # ssh calls the stub replies to (probe, help). The last #957 commit
    # ("the SM-DP+ gate modelled the relay on the wrong side") added the
    # router-side fallback call; without a local relay the stub queue ran
    # dry and every fixture test died of StopIteration instead of testing
    # fail-closed behaviour.
    relay = tmp_path / "esim-relay.py"
    relay.write_text('{"type": "http", "rx": "", "rcode": 0}')
    state = tmp_path / "g3.json"
    state.write_text(json.dumps({"before": READY, "powered_off": "{}", "after": READY,
                                 "timestamp": 0, "host": "other-host"}))

    def run(probe=(0, PROBE), help_result=(0, HELP)):
        replies = iter([probe, help_result])
        monkeypatch.setattr(preflight, "ssh", lambda *a, **kw: next(replies))
        return preflight.gather("target.invalid", "/opt/lpac", str(state),
                                relay_path=str(relay))
    return run


@pytest.mark.parametrize("which", ["probe", "help_result"])
def test_failed_ssh_cannot_supply_facts(collect, which):
    facts = collect(**{which: (255, PROBE if which == "probe" else HELP)})
    if which == "probe":
        assert facts["driver_preload_rc"] is None
    else:
        assert not facts["uqmi_help"]


@pytest.mark.parametrize("probe", ["", PROBE.replace("binary_rc=0", "binary_rc=73"),
                                    PROBE.replace("ldd_rc=0", "ldd_rc=127"),
                                    PROBE.replace("binary_rc=0", ""),
                                    PROBE.replace("ldd_rc=0", "")])
def test_missing_or_failed_probe_status_blocks_bundle(collect, probe):
    facts = collect(probe=(0, probe))
    report = evaluate_download_gate(**facts)
    assert "bundle" in {r.name for r in report.blockers}


def test_external_g3_json_never_authorizes_readiness(collect):
    facts = collect()
    assert facts["sim_state_before"] is None
    assert not evaluate_download_gate(**facts).ok
