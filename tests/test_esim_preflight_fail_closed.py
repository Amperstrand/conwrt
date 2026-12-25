"""Offline regressions: unknown measurements must never authorize a download.

Ported from the felixfelix pre-flight CLI (tests/test_esim_preflight_fail_closed.py
on #1349/#1350) to the folded module scripts/esim/preflight.py — the
implementation behind the gates script's ``preflight`` subcommand. The
module-path change is the fold: the stand-alone CLI surface does not exist.
"""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from esim.download_gate import check_bundle_loaded, check_cold_reset, evaluate_download_gate

SPEC = importlib.util.spec_from_file_location(
    "esim_preflight_module", REPO / "scripts" / "esim" / "preflight.py"
)
preflight = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(preflight)

# Every test in this file dials nothing: one that lets a dial reach the
# tier's ssh stub fails at teardown (#1394).
pytestmark = pytest.mark.usefixtures("no_dial_leaves")

READY = '{"card_application_state":"ready"}'
HELP = "--uim-power-off --uim-power-on"
BOOT_ID = "6f1c9a2e-1111-2222-3333-444455556666"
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
    state = tmp_path / "g3.json"
    state.write_text(json.dumps({"before": READY, "powered_off": "{}", "after": READY,
                                 "timestamp": 0, "host": "other-host"}))

    # Identity and boot id are read AFTER the probe/help/wan calls, so they are
    # part of the same scripted sequence. A failed identity read must block, which
    # is why it is a reply and not a fixture constant.
    ident = (0, "zyxel,nr7101\nd4:1a:d1:d2:1a:78")
    boot = (0, BOOT_ID)

    # The binary is resolved on the device before the probe; a fixed reply keeps
    # the ordering explicit.
    # Resolution order: driver path (2 tries), binary path (1 try), probe,
    # uqmi help, wan, unit identity, boot id.
    resolve = [(0, ""), (1, ""), (0, "/usr/bin/esim-lpac")]

    def run(probe=(0, PROBE), help_result=(0, HELP), identity=ident, boot_id=boot,
            wan=(1, "")):
        # wan defaults to "no default route": the router has no WAN until a
        # profile is installed, so that is the honest default for this fixture.
        replies = iter(resolve + [probe, help_result, wan, identity, boot_id])
        monkeypatch.setattr(preflight, "ssh", lambda *a, **kw: next(replies))
        monkeypatch.setattr(preflight, "probe_dp", lambda host: True)
        return preflight.gather("target.invalid", "/opt/lpac", str(state))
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


def test_shape_only_g3_json_never_authorizes_readiness(collect):
    """The review's replay: a file full of correct-looking payloads.

    It has no digest, no unit binding, no boot binding and no per-step status,
    so it cannot authorize anything — the payloads are discarded and the
    reasons surface as a blocker.
    """
    facts = collect()
    assert facts["sim_state_before"] is None
    assert facts["evidence_blockers"], "rejection must say why"
    report = evaluate_download_gate(**facts)
    assert not report.ok
    assert "cold_reset_evidence" in {r.name for r in report.blockers}


def test_evidence_from_another_unit_blocks(collect, tmp_path, monkeypatch):
    """Even a well-formed record from a different box must not authorize."""
    from esim.reset_evidence import Step, Unit, build_record

    other = build_record(
        Unit("zyxel,nr7101", "aa:bb:cc:dd:ee:ff"),
        BOOT_ID,
        [Step("baseline", 0, READY), Step("power_off", 0, ""),
         Step("during_off", 0, "{}"), Step("power_on", 0, ""),
         Step("after", 0, READY)],
        "attempt-x",
    )
    path = tmp_path / "other.json"
    path.write_text(json.dumps(other))
    # Dispatch on the command rather than on call order: the number of path
    # probes depends on which layout exists, so an ordered stub silently
    # desynchronises and the test then fails for the wrong reason.
    def fake_ssh(_host, cmd, *a, **kw):
        cmd = str(cmd)
        if "board_name" in cmd:
            return 0, "zyxel,nr7101\nd4:1a:d1:d2:1a:78"
        if "boot_id" in cmd:
            return 0, BOOT_ID
        if "^default" in cmd or "default" in cmd:
            return 1, "0"
        if "driver_http_curl" in cmd and "-e " in cmd:
            return 1, ""
        if "lpac version" in cmd:
            return 0, PROBE.split("binary_rc=")[0] + "binary_rc=0"
        if "ldd" in cmd:
            return 0, "ldd_rc=0"
        if "uqmi --help" in cmd:
            return 0, HELP
        if "control.so" in cmd:
            return 0, PROBE
        if "for f in" in cmd:
            return 0, "/usr/bin/esim-lpac"
        return 0, ""

    monkeypatch.setattr(preflight, "ssh", fake_ssh)
    monkeypatch.setattr(preflight, "probe_dp", lambda h: True)
    facts = preflight.gather("target.invalid", "/opt/lpac", str(path))
    assert facts["sim_state_before"] is None
    assert any("different unit" in b for b in facts["evidence_blockers"]), facts["evidence_blockers"]


def test_failed_identity_read_blocks_evidence(collect, monkeypatch):
    """If identity cannot be read, evidence cannot be bound — so it blocks."""
    facts = collect(identity=(255, ""))
    assert facts["sim_state_before"] is None
    assert any("identity" in b for b in facts["evidence_blockers"])


# --- uqmi usage detection ------------------------------------------------
# `uqmi --help` prints its synopsis and exits 1. A blanket "rc != 0 means no
# output" rule produced three false blockers on a healthy unit; a blanket
# "accept any text" rule would let a transport error satisfy a verb check.

USAGE = """Usage: uqmi [OPTIONS] COMMAND
  --uim-get-sim-state:              Get current SIM state
  --uim-power-off:                  Power off SIM card
  --uim-power-on:                   Power on SIM card
"""


def test_usage_text_recognised_despite_nonzero_rc():
    assert preflight.looks_like_usage(USAGE)


@pytest.mark.parametrize("bad", [
    "",
    "ssh: connect to host 192.0.2.1 port 22: Connection timed out",
    "ash: uqmi: not found",
    "--uim-power-off: Power off SIM card",              # a fragment, no synopsis
    "Usage: uqmi [OPTIONS] COMMAND\n--uim-power-off",    # missing the state verb
])
def test_non_usage_text_is_rejected(bad):
    assert not preflight.looks_like_usage(bad)


def test_transport_error_cannot_satisfy_a_verb_check(collect):
    """The fail-open direction: an error mentioning a verb must not pass."""
    facts = collect(help_result=(255, "ssh: connect to host x port 22: timed out"))
    assert facts["uqmi_help"] == ""
    report = evaluate_download_gate(**facts)
    assert "verb:--uim-power-off" in {r.name for r in report.blockers}


def test_missing_evidence_cannot_pass_while_reporting_it_missing(tmp_path, monkeypatch):
    """A fail-open introduced by the reporting path itself.

    The CLI printed the evidence blockers by POPPING them off the facts dict, so
    the gate then received an empty list and PASSED — while the same run printed
    "no cold-reset evidence". Reporting must never consume the verdict.
    """
    for key, value in {"LPAC_APDU": "at_csim", "LPAC_APDU_AT_HEX": "UPPER",
                       "LPAC_APDU_DEBUG": "1", "LPAC_DEBUG_ES10B": "1"}.items():
        monkeypatch.setenv(key, value)

    replies = iter([(0, ""), (1, ""), (0, "/usr/bin/esim-lpac"), (0, PROBE), (0, HELP),
                    (1, ""), (0, "zyxel,nr7101\nd4:1a:d1:d2:1a:78"), (0, BOOT_ID)])
    monkeypatch.setattr(preflight, "ssh", lambda *a, **kw: next(replies))
    monkeypatch.setattr(preflight, "probe_dp", lambda h: True)

    facts = preflight.gather("target.invalid", "/opt/lpac",
                             str(tmp_path / "absent.json"))
    # The blockers must survive being reported.
    assert facts["evidence_blockers"], "blockers were consumed by reporting"
    report = evaluate_download_gate(**facts)
    assert not report.ok
    assert "cold_reset_evidence" in {r.name for r in report.blockers}


# --- the relay declaration (the http-path fact) ---------------------------
# The http_path gate exists because two live attempts died at
# es9p_initiate_authentication with "HTTP transport failed" that was actually
# "no relay existed at all". A relay is declared by --relay-path (a file that
# exists) or by the environment the download will run in.


def test_a_relay_path_that_exists_declares_the_relay(tmp_path):
    relay = tmp_path / "relay.py"
    relay.write_text("#!/usr/bin/env python3\n")
    assert preflight.relay_is_declared(str(relay)) is True


def test_a_relay_path_that_does_not_exist_is_not_a_declaration(tmp_path):
    assert preflight.relay_is_declared(str(tmp_path / "absent.py")) is False


def test_a_declared_relay_makes_the_dp_probe_run(tmp_path, monkeypatch):
    relay = tmp_path / "relay.py"
    relay.write_text("#!/usr/bin/env python3\n")
    probed = []
    monkeypatch.setattr(preflight, "probe_dp", lambda host: probed.append(host) or True)
    # The unit answers none of the gather's probes (it is stated here, not
    # left to the tier's ssh stub, #1394): the relay facts do not depend on them.
    monkeypatch.setattr(preflight, "ssh", lambda host, script: (255, ""))

    facts = preflight.gather(
        "target.invalid", "/opt/lpac", str(tmp_path / "absent.json"),
        relay_path=str(relay),
    )

    assert facts["relay_declared"] is True
    assert facts["dp_reachable"] is True
    assert probed, "a declared relay must actually probe the DP"
    assert (facts["driver_preload_rc"], facts["binary_runs"], facts["missing_sonames"]) == (None, None, None), \
        "no probe answered, so nothing is known of the bundle"


def test_collect_cold_reset_runs_the_collector_first(monkeypatch, tmp_path):
    """--collect-cold-reset delegates to the collector BEFORE the verdict."""
    from esim import collect_reset

    recorded = {}
    monkeypatch.setattr(
        collect_reset, "collect",
        lambda host, slot, settle, record, gates: recorded.update(
            host=host, slot=slot, record=record
        ) or {},
    )
    replies = iter([(0, ""), (1, ""), (0, "/usr/bin/esim-lpac"), (0, PROBE), (0, HELP),
                    (1, ""), (0, "zyxel,nr7101\nd4:1a:d1:d2:1a:78"), (0, BOOT_ID)])
    monkeypatch.setattr(preflight, "ssh", lambda *a, **kw: next(replies))
    monkeypatch.setattr(preflight, "probe_dp", lambda h: True)

    rc = preflight.main([
        "--host", "unit.invalid",
        "--evidence", str(tmp_path / "g3.json"),
        "--collect-cold-reset",
        "--slot", "2",
    ])

    assert recorded["host"] == "unit.invalid"
    assert recorded["slot"] == 2
    assert recorded["record"] == str(tmp_path / "g3.json")
    # the mocked collector wrote no record, so the verdict must be BLOCKED
    assert rc == 1
