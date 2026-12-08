"""Characterization tests for usteer.py ops pipeline (802.11k/v steering preset).

render_shell(_build_usteer_ops(...)) is the authoritative output. If ops
change, these tests must be updated to match. The option names are pinned to
the 25.12 package's init script, which forwards exactly these uci names.
"""
import pytest

from profile.ops import render_shell
from shell_safe import ValidationError
from use_cases import get as get_use_case
from use_cases.usteer import _INT_OPTIONS, _SNR_OPTIONS, _build_usteer_ops


class TestUsteerOps:
    def test_default_shape(self):
        r = render_shell(_build_usteer_ops({}))
        assert "uci set usteer.main.network='lan'" in r
        assert "uci set usteer.main.syslog='1'" in r
        assert "uci set usteer.main.ipv6='0'" in r
        assert "uci set usteer.main.local_mode='0'" in r
        assert "uci set usteer.main.debug_level='2'" in r
        assert "uci set usteer.main.load_kick_enabled='0'" in r
        assert "uci commit usteer" in r
        assert "/etc/init.d/usteer enable" in r and "/etc/init.d/usteer restart" in r
        # unset tuning options are not written: the daemon's own defaults apply
        assert "ssid_list" not in r
        assert "min_snr" not in r

    def test_hard_gates_lead_every_write(self):
        r = render_shell(_build_usteer_ops({}))
        lines = r.splitlines()
        first_write = next(i for i, l in enumerate(lines) if l.startswith("uci set usteer.main=usteer"))
        gates = [next(i for i, l in enumerate(lines) if l.startswith(start)) for start in
                 ("command -v usteerd", "_ok=0; for _o in $(ubus list 'hostapd.*'", "_bad=")]
        assert gates == sorted(gates) and max(gates) < first_write
        assert "rrm_nr_get_own" in r and "bss_transition_request" in r
        assert "aborting before any config changes" in r
        # the ubus CLI takes -v BEFORE the command: `ubus list -v X` treats -v as the pattern and prints nothing
        assert "ubus -v list" in r and "ubus list -v" not in r

    def test_single_section_replaces_existing_ones(self):
        r = render_shell(_build_usteer_ops({}))
        assert "grep '=usteer'" in r and 'uci -q delete "usteer.$_s"' in r
        # the init script reads @usteer[-1] and merges every section: exactly one may remain
        assert r.count("=usteer\n") == 1

    def test_readback_gates_the_running_config(self):
        r = render_shell(_build_usteer_ops({}))
        assert r.index("/etc/init.d/usteer restart") < r.index("ubus call usteer local_info")
        assert "ubus call usteer get_config" in r
        assert 'ifstatus lan' in r

    def test_tuning_options_are_written_by_init_script_names(self):
        special = {"load_kick_threshold": 80, "load_kick_reason_code": 5, "band_steering_threshold": 6,
                   "signal_diff_threshold": 8, "roam_scan_tries": 6, "remote_node_timeout": 20}
        p = {opt: special.get(opt, -70 if opt in _SNR_OPTIONS else 1000) for opt in _INT_OPTIONS}
        r = render_shell(_build_usteer_ops(p))
        for opt in _INT_OPTIONS:
            assert f"uci set usteer.main.{opt}='{p[opt]}'" in r, opt
        assert _SNR_OPTIONS <= set(_INT_OPTIONS)
        # a delay is not an SNR even though its name contains "snr": it must not inherit the dBm range
        assert "min_snr_kick_delay" not in _SNR_OPTIONS and "min_snr_kick_delay" in _INT_OPTIONS

    def test_ssid_list_and_bools(self):
        r = render_shell(_build_usteer_ops({"ssids": "Bench-Net, Guest Net", "ipv6": True, "local_mode": True,
                                            "load_kick_enabled": True, "assoc_steering": True, "syslog": False}))
        assert "uci add_list usteer.main.ssid_list='Bench-Net'" in r
        assert "uci add_list usteer.main.ssid_list='Guest Net'" in r
        assert "uci set usteer.main.ipv6='1'" in r
        assert "uci set usteer.main.local_mode='1'" in r
        assert "uci set usteer.main.load_kick_enabled='1'" in r
        assert "uci set usteer.main.assoc_steering='1'" in r
        assert "uci set usteer.main.syslog='0'" in r
        assert "ssids=2" in r

    def test_multiple_networks(self):
        r = render_shell(_build_usteer_ops({"network": "lan guest"}))
        assert "uci set usteer.main.network='lan guest'" in r
        assert 'for _n in lan guest; do' in r
        assert "networks='lan guest'" in r

    @pytest.mark.parametrize("params", [
        {"network": ""},
        {"network": "lan;reboot"},
        {"ssids": "x" * 33},
        {"debug_level": 99},
        {"min_snr": 5},          # SNR thresholds are dBm: must be <= 0
        {"load_kick_threshold": 101},
        {"remote_update_interval": 10},
        {"min_snr": "loud"},
    ])
    def test_rejects_bad_params(self, params):
        with pytest.raises((ValueError, ValidationError)):
            _build_usteer_ops(params)

    def test_registry_shape(self):
        uc = get_use_case("usteer")
        assert uc is not None
        assert uc.packages == ["usteer"]
        assert uc.configure_via == "ssh"
        assert uc.requires_capabilities == ["wifi"]
        assert not any(p.required for p in uc.params.values())
        assert "802.11k/v" in uc.description


STUB_UBUS = """#!/bin/sh
# the ubus CLI as the nodes have it (bench, OpenWrt 25.12.6): -v is a GLOBAL option; `ubus list -v` looks for an
# object literally named "-v", prints nothing and exits 254 (UBUS_STATUS_NOT_FOUND).
verbose=0
[ "$1" = "-v" ] && { verbose=1; shift; }
[ "$1" = "list" ] || exit 2
[ "${2:-}" = "hostapd.*" ] && { ls "$STUB_UBUS_DIR"; exit 0; }
case "${2:-}" in
  hostapd.*) [ $verbose = 1 ] && cat "$STUB_UBUS_DIR/$2" ;;
  *) exit 254 ;;
esac
"""


def _gate_with_stub_ubus(tmp_path, bss_methods):
    """Run only the rendered 802.11k/v gate against a stub ubus whose BSS objects expose `bss_methods`."""
    import os
    import subprocess

    for name, methods in bss_methods.items():
        (tmp_path / name).write_text("".join(f'\t"{m}":{{}}\n' for m in methods))
    (tmp_path / "ubus").write_text(STUB_UBUS)
    (tmp_path / "ubus").chmod(0o755)
    gate = next(l for l in render_shell(_build_usteer_ops({})).splitlines() if l.startswith("_ok=0; for _o in"))
    env = dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}", STUB_UBUS_DIR=str(tmp_path))
    return subprocess.run(["sh", "-c", gate], env=env, capture_output=True, text=True)


class TestUsteerWpadGateAgainstStubUbus:
    """The first hardware run failed the gate on an AP that does have 802.11k/v: the gate was written as
    `ubus list -v`, which the CLI reads as a pattern. The stub reproduces that CLI, so a revert cannot pass."""

    def test_passes_when_one_bss_lists_both_methods(self, tmp_path):
        r = _gate_with_stub_ubus(tmp_path, {"hostapd.phy0-ap0": ["get_status", "reload"],
                                            "hostapd.phy1-ap1": ["get_status", "rrm_nr_get_own", "rrm_nr_list",
                                                                 "bss_transition_request", "del_client"]})
        assert r.returncode == 0 and r.stdout == "" and r.stderr == "", (r.returncode, r.stderr)

    def test_fails_when_no_bss_lists_both(self, tmp_path):
        # one BSS has 802.11k only, the other 802.11v only: a count of 2 across all objects would pass, the AP cannot steer
        r = _gate_with_stub_ubus(tmp_path, {"hostapd.phy0-ap0": ["rrm_nr_get_own"],
                                            "hostapd.phy1-ap1": ["bss_transition_request"]})
        assert r.returncode == 1
        assert "no AP with 802.11k/v support found" in r.stderr and "aborting before any config changes" in r.stderr

    def test_fails_without_any_hostapd_object(self, tmp_path):
        r = _gate_with_stub_ubus(tmp_path, {})
        assert r.returncode == 1 and "no AP with 802.11k/v support found" in r.stderr
