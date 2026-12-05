"""mesh11sd use-case tests.

Pins the option set and order the WS-AP3915i runs were verified with
(commit BEFORE the daemon restart), the one-line 802.11k/v/r staging loop
and its transport behaviour, the cross-field param gates, and the wiring
between the op builder and the registry entry.
"""
from __future__ import annotations

import importlib
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

use_cases = importlib.import_module("use_cases")
mesh11sd = importlib.import_module("use_cases.mesh11sd")
profile = importlib.import_module("profile")
render = importlib.import_module("profile.render")
config = importlib.import_module("config")
test_vpn_provider_transport = importlib.import_module("test_vpn_provider_transport")

from profile.ops import render_shell  # noqa: E402

UC = use_cases.registry()["mesh11sd"]

BASE = {"mesh_id": "testmesh", "key": "meshpass123"}
# The configuration the bench runs on the WS-AP3915i used (2026-12-05).
HW = {
    "mesh_id": "benchmesh-t1",
    "mesh_key": "benchmeshkey",
    "ssid": "nw-bench-test",
    "encryption": "3",
    "key": "benchpass123",
    "mesh_band": "2g",
    "portal_channel": "11",
    "portal_detect": "0",
    "country": "NO",
    "fast_roaming": "1",
}
DEFAULT_LINES = [
    "# --- Mesh11sd 802.11s mesh ---",
    "uci set mesh11sd.setup.auto_mesh_id='testmesh'",
    "uci set mesh11sd.setup.auto_mesh_band='2g'",
    "uci set mesh11sd.setup.mesh_gate_base_ssid='MeshNet'",
    "uci set mesh11sd.setup.mesh_gate_encryption='1'",
    "uci set mesh11sd.setup.mesh_gate_key='meshpass123'",
    "uci set mesh11sd.setup.auto_config='1'",
    "uci set mesh11sd.setup.ssid_suffix_enable='0'",
    "uci set mesh11sd.setup.vtun_enable='0'",
    "uci set mesh11sd.setup.portal_detect='1'",
    "uci set mesh11sd.setup.portal_use_default_ipv4='1'",
    "uci commit mesh11sd",
    "/etc/init.d/mesh11sd enable",
    "/etc/init.d/mesh11sd restart",
    "echo 'Mesh11sd configured: mesh_id=testmesh ssid=MeshNet'",
]
KEEP_FLAG_LINE = DEFAULT_LINES.index("uci set mesh11sd.setup.portal_use_default_ipv4='1'")
HW_ORDER = [
    "auto_mesh_id",
    "auto_mesh_key",
    "auto_mesh_band",
    "portal_channel",
    "mesh_gate_base_ssid",
    "mesh_gate_encryption",
    "mesh_gate_key",
    "auto_config",
    "ssid_suffix_enable",
    "vtun_enable",
    "portal_detect",
    "country",
    "portal_use_default_ipv4",
]
KV_OPTIONS = (
    "ieee80211k",
    "rrm_neighbor_report",
    "rrm_beacon_report",
    "ieee80211v",
    "bss_transition",
)
# What the stub-uci test sees staged on one PSK gate (ssid MeshNet -> 71e4).
STAGED_PER_GATE = {
    **dict.fromkeys(KV_OPTIONS, "1"),
    "ieee80211r": "1",
    "mobility_domain": "71e4",
    "ft_over_ds": "1",
    "ft_psk_generate_local": "1",
}
SHELLS = [("/bin/sh", "-n"), ("busybox", "sh", "-n")]


def _lines(params: dict[str, Any]) -> list[str]:
    return render_shell(mesh11sd._build_mesh11sd_ops({**BASE, **params})).splitlines()


def _script(params: dict[str, Any]) -> str:
    return "\n".join(_lines(params)) + "\n"


def _roaming_line(params: dict[str, Any]) -> str:
    return _lines({"fast_roaming": "1", **params})[1]


def _syntax_ok(shell: tuple[str, ...], script: str) -> bool:
    return subprocess.run(shell, input=script, capture_output=True, text=True).returncode == 0


# -- option set and order ------------------------------------------------------


def test_defaults_render_exactly():
    assert _lines({}) == DEFAULT_LINES


def test_optional_options_stay_absent_unless_set():
    lines = _lines({"encryption": "4", "key": ""})
    for option in ("mesh_gate_key", "auto_mesh_key", "portal_channel", "country"):
        assert not any(option in line for line in lines)
    assert "uci commit wireless" not in lines
    assert not any(line.startswith("for s in") for line in lines)


def test_option_order_is_commit_then_restart():
    lines = _lines(HW)
    staged = [line.split(".", 2)[2].split("=")[0]
              for line in lines if line.startswith("uci set mesh11sd.setup.")]
    assert staged == HW_ORDER
    commit = lines.index("uci commit mesh11sd")
    assert all(line in lines[:commit] for line in lines if line.startswith("uci set mesh11sd."))
    assert lines[commit + 1:] == [
        "/etc/init.d/mesh11sd enable",
        "/etc/init.d/mesh11sd restart",
        "echo 'Mesh11sd configured: mesh_id=benchmesh-t1 ssid=nw-bench-test'",
    ]


def test_roaming_is_staged_and_committed_before_the_daemon_options():
    lines = _lines(HW)
    assert lines[1].startswith("for s in $(")
    assert lines[2] == "uci commit wireless"
    assert lines[3] == "uci set mesh11sd.setup.auto_mesh_id='benchmesh-t1'"


@pytest.mark.parametrize("flag", ["0", "1"])
def test_keep_lan_ipv4_is_always_explicit(flag: str):
    # A re-apply must be able to turn the flag back off: the option is
    # emitted in place instead of being omitted at its default.
    lines = _lines({"keep_lan_ipv4": flag})
    assert lines[KEEP_FLAG_LINE] == f"uci set mesh11sd.setup.portal_use_default_ipv4='{flag}'"
    assert lines[:KEEP_FLAG_LINE] == DEFAULT_LINES[:KEEP_FLAG_LINE]
    assert lines[KEEP_FLAG_LINE + 1:] == DEFAULT_LINES[KEEP_FLAG_LINE + 1:]


def test_use_case_never_touches_network_config():
    # The node address is conwrt's lan_ip. Setting it here would move the
    # management address under the SSH session running this script.
    for line in _lines(HW) + _lines({}):
        assert not line.startswith("uci set network.")
        assert line != "uci commit network"


# -- 802.11k/v/r staging loop --------------------------------------------------


@pytest.mark.parametrize("encryption", ["1", "2"])
def test_ft_for_sae_gates_leaves_key_holder_keys_to_netifd(encryption: str):
    line = _roaming_line({"encryption": encryption})
    for opt in (*KV_OPTIONS, "ieee80211r", "ft_over_ds"):
        assert f"uci set wireless.$s.{opt}='1'; " in line
    assert "uci set wireless.$s.mobility_domain='71e4'; " in line
    assert "ft_psk_generate_local" not in line


def test_ft_for_psk2_gate_generates_keys_locally():
    line = _roaming_line({"encryption": "3", "ssid": "nw-bench-test"})
    for opt in KV_OPTIONS:
        assert f"uci set wireless.$s.{opt}='1'; " in line
    assert "uci set wireless.$s.ieee80211r='1'; " in line
    assert "uci set wireless.$s.mobility_domain='2401'; " in line
    assert "uci set wireless.$s.ft_over_ds='1'; " in line
    assert "uci set wireless.$s.ft_psk_generate_local='1'; " in line


@pytest.mark.parametrize("encryption", ["0", "4"])
def test_open_and_owe_gates_get_kv_only(encryption: str):
    line = _roaming_line({"encryption": encryption})
    for opt in KV_OPTIONS:
        assert f"uci set wireless.$s.{opt}='1'; " in line
    assert "ieee80211r" not in line
    assert "mobility_domain" not in line
    assert "ft_" not in line


@pytest.mark.parametrize(
    "ssid, expected",
    [("a", "cd20"), ("b", "cae9"), ("MeshNet", "71e4"), ("BenchMesh", "8fb2"), ("", "1cd9")],
)
def test_mobility_domain_is_a_stable_16_bit_fold(ssid: str, expected: str):
    assert mesh11sd._mobility_domain(ssid) == expected


@pytest.mark.parametrize("encryption", ["0", "1", "2", "3", "4"])
@pytest.mark.parametrize("shell", SHELLS)
def test_roaming_script_is_one_line_and_valid_shell(encryption: str, shell: tuple[str, ...]):
    script = _script({"fast_roaming": "1", "encryption": encryption})
    roaming = [line for line in script.splitlines() if line.startswith("for s in ")]
    assert len(roaming) == 1
    assert roaming[0].rstrip().endswith("done")
    assert _syntax_ok(shell, script)


def test_roaming_script_stays_joined_through_the_real_transport():
    cmd, payload = test_vpn_provider_transport._captured_payload(_script(HW))
    assert "sh -s" in cmd
    # line-contained control flow keeps the && join, and the loop must
    # arrive intact inside it (a split loop is an ash syntax error)
    assert payload.count("\n") == 1
    assert "do &&" not in payload and "then &&" not in payload
    assert payload.startswith("for s in $(uci -q show wireless 2>/dev/null ")
    assert " done && uci commit wireless && uci set mesh11sd.setup.auto_mesh_id=" in payload
    assert payload.rstrip().endswith(
        "&& /etc/init.d/mesh11sd enable && /etc/init.d/mesh11sd restart "
        "&& echo 'Mesh11sd configured: mesh_id=benchmesh-t1 ssid=nw-bench-test'")
    for shell in SHELLS:
        assert _syntax_ok(shell, payload)


def test_roaming_loop_stages_ap_sections_only(tmp_path: Path):
    # Runs the real loop line under sh with a stub uci: it must touch the
    # AP sections the daemon turns into gates, skip mesh/STA sections, and
    # commit right after.
    log = tmp_path / "uci.log"
    stub = tmp_path / "uci"
    stub.write_text(
        "#!/bin/sh\n"
        '[ "$1" = "-q" ] && shift\n'
        'case "$1" in\n'
        "  show) printf '%s\\n' wireless.radio0=wifi-device wireless.default_radio0=wifi-iface "
        "wireless.m11s0=wifi-iface wireless.default_radio1=wifi-iface wireless.sta0=wifi-iface ;;\n"
        '  get) case "$2" in\n'
        "         wireless.m11s0.mode) echo mesh ;;\n"
        "         wireless.sta0.mode) echo sta ;;\n"
        "         *) echo ap ;;\n"
        "       esac ;;\n"
        '  *) printf \'%s\\n\' "$*" >> "$UCI_LOG" ;;\n'
        "esac\n"
    )
    stub.chmod(0o755)
    sed = subprocess.run(
        ["/bin/sh", "-c", "command -v sed"], capture_output=True, text=True, check=True
    ).stdout.strip()
    (tmp_path / "sed").symlink_to(sed)
    r = subprocess.run(
        ["/bin/sh", "-c", _roaming_line({"encryption": "3"}) + "; uci commit wireless"],
        env={"PATH": str(tmp_path), "UCI_LOG": str(log)},
        capture_output=True, text=True, check=True,
    )
    assert r.stdout == ""
    assert log.read_text().splitlines() == [
        f"set wireless.{section}.{opt}={value}"
        for section in ("default_radio0", "default_radio1")
        for opt, value in STAGED_PER_GATE.items()
    ] + ["commit wireless"]


def test_first_boot_defaults_block_parses_with_the_roaming_loop():
    plan = profile.build_plan(
        config.ConwrtConfig(use_cases=[config.UseCaseConfig(name="mesh11sd", params=dict(HW))]),
        mode="asu_build",
    )
    script = plan.asu_defaults_script()
    assert "(\n# --- Mesh11sd 802.11s mesh ---\nfor s in $(" in script
    assert "done\nuci commit wireless\n" in script
    for shell in SHELLS:
        assert _syntax_ok(shell, script)


# -- param gates ---------------------------------------------------------------


@pytest.mark.parametrize("encryption", ["1", "2", "3"])
def test_key_gates_for_encrypted_gates(encryption: str):
    for key in ("", "short", "x" * 64):
        with pytest.raises(ValueError, match="key must be 8-63 characters"):
            _lines({"encryption": encryption, "key": key})
    assert "mesh_gate_key='abcdefgh'" in _script({"encryption": encryption, "key": "abcdefgh"})
    assert "mesh_gate_key='" + "x" * 63 + "'" in _script({"encryption": encryption, "key": "x" * 63})


@pytest.mark.parametrize("encryption", ["0", "4"])
def test_open_and_owe_gates_need_no_key(encryption: str):
    assert "uci commit mesh11sd" in _lines({"encryption": encryption, "key": ""})


@pytest.mark.parametrize("suffix, too_long", [("0", "A" * 31), ("1", "A" * 23)])
def test_ssid_length_gate(suffix: str, too_long: str):
    for ssid in (too_long, ""):
        with pytest.raises(ValueError, match="ssid must be"):
            _lines({"encryption": "4", "ssid_suffix": suffix, "ssid": ssid})


@pytest.mark.parametrize("suffix, longest", [("0", "A" * 30), ("1", "A" * 22)])
def test_ssid_length_is_counted_in_bytes(suffix: str, longest: str):
    assert f"mesh_gate_base_ssid='{longest}'" in _script(
        {"encryption": "4", "ssid_suffix": suffix, "ssid": longest})
    with pytest.raises(ValueError, match="ssid must be"):
        # 16 two-byte characters = 32 bytes
        _lines({"encryption": "4", "ssid": "é" * 16})


@pytest.mark.parametrize("country", ["no", "NOR", "N1", "DE'"])
def test_country_gate(country: str):
    with pytest.raises(ValueError, match="country must be two capital letters"):
        _lines({"encryption": "4", "country": country})
    assert "mesh11sd.setup.country='NO'" in _script({"encryption": "4", "country": "NO"})


@pytest.mark.parametrize("channel", ["0", "14", "abc", "1; reboot"])
def test_portal_channel_gate(channel: str):
    with pytest.raises(ValueError, match="portal_channel must be auto, default or 1-13"):
        _lines({"encryption": "4", "portal_channel": channel})


@pytest.mark.parametrize("channel", ["1", "11", "13", "auto", "default"])
def test_portal_channel_values(channel: str):
    assert f"mesh11sd.setup.portal_channel='{channel}'" in _script(
        {"encryption": "4", "portal_channel": channel})


def test_mesh_id_is_required():
    with pytest.raises(ValueError, match="mesh_id is required"):
        UC.build_configure({"key": "meshpass123"})
    with pytest.raises(ValueError, match="requires param 'mesh_id'"):
        use_cases.apply_defaults("mesh11sd", {})


@pytest.mark.parametrize(
    "param, value",
    [
        ("encryption", "5"), ("mesh_band", "5ghz"), ("auto_config", "3"),
        ("ssid_suffix", "yes"), ("vtun_enable", "2"), ("portal_detect", "2"),
        ("keep_lan_ipv4", "true"), ("fast_roaming", "on"),
    ],
)
def test_choices_are_enforced_by_the_builder_and_the_registry(param: str, value: str):
    # build_configure() bypasses apply_defaults(), so both gates must hold
    with pytest.raises(ValueError, match="encryption must be one of" if param == "encryption"
                       else f"mesh11sd: {param} must be one of"):
        UC.build_configure({**BASE, param: value})
    with pytest.raises(ValueError, match="must be one of"):
        use_cases.apply_defaults("mesh11sd", {**BASE, param: value})


# -- shell safety --------------------------------------------------------------


def test_quoted_values_reach_the_device_verbatim():
    ssid = "John's \"Mesh\" $HOME"
    script = _script({"encryption": "3", "ssid": ssid, "fast_roaming": "1"})
    lines = script.splitlines()
    set_line = next(line for line in lines if "mesh_gate_base_ssid" in line)
    assert shlex.split(set_line) == ["uci", "set", f"mesh11sd.setup.mesh_gate_base_ssid={ssid}"]
    assert shlex.split(lines[-1]) == ["echo", f"Mesh11sd configured: mesh_id=testmesh ssid={ssid}"]
    # the roaming line carries the SSID only as a hash, never as text
    assert "John" not in lines[1] and "mobility_domain=" in lines[1]
    for shell in SHELLS:
        assert _syntax_ok(shell, script)


# -- wiring and registry metadata ----------------------------------------------


def test_ops_render_matches_the_registry_entry():
    resolved = use_cases.apply_defaults("mesh11sd", dict(HW))
    assert render_shell(mesh11sd._build_mesh11sd_ops(resolved)) == UC.build_configure(resolved)


def test_builder_tables_match_the_param_defs():
    # build_configure_ops can be called without apply_defaults; the default
    # and choice tables must not drift from the registry entry.
    assert set(UC.params) == {"mesh_id", *mesh11sd._DEFAULTS}
    assert UC.params["mesh_id"].required and UC.params["mesh_id"].default is None
    for name, default in mesh11sd._DEFAULTS.items():
        assert UC.params[name].default == default, name
    for name, choices in mesh11sd._CHOICES.items():
        assert UC.params[name].choices == choices, name


def test_wpad_swap_rides_the_install_step_not_the_script():
    assert "mesh11sd" in UC.packages and "wpad-mbedtls" in UC.packages
    assert UC.packages_remove == ["wpad-basic-mbedtls"]
    script = _script({})
    assert "opkg" not in script and "apk" not in script
    install = render.opkg_install_script(UC.packages, UC.packages_remove)
    assert "apk add mesh11sd wpad-mbedtls" in install
    assert "wpad-basic-mbedtls" in install


def test_registry_metadata():
    assert UC.test_status == "tested"
    assert UC.requires_capabilities == ["wifi"]
    assert "DHCP" in UC.post_install_notes
