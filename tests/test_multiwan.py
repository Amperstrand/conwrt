"""Unit tests for the backend-neutral multi-WAN model, renderers and CLI."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from multiwan import (
    BACKENDS,
    MultiWANConfig,
    Policy,
    Member,
    Uplink,
    Rule,
    load_config,
    parse_config,
    preset_dual_uplink,
    render_apply_script,
    render_config_json,
    render_policy_script,
    render_rollback_script,
    with_active_policy,
)
from multiwan.status import diagnose, parse_backend_status, remote_status_script
from shell_safe import ValidationError

REPO = Path(__file__).resolve().parents[1]
EXAMPLES = REPO / "docs" / "multiwan" / "examples"


def test_examples_load_and_render():
    for path in sorted(EXAMPLES.glob("*.toml")):
        cfg = load_config(path)
        assert cfg.uplinks
        script = render_apply_script(cfg)
        assert "set -e" in script
        assert "uci commit" in script


def test_preset_roundtrip_and_validation():
    cfg = preset_dual_uplink(backend="mwan4", secondary_metered=True)
    assert cfg.uplinks[1].metered is True
    assert parse_config(json.loads(render_config_json(cfg))) == cfg
    assert [r.name for r in cfg.effective_rules()] == ["cw_default_v4", "cw_https"]
    switched = with_active_policy(cfg, "balanced")
    assert switched.active_policy == "balanced"
    assert switched.uplinks == cfg.uplinks


@pytest.mark.parametrize(
    "mutate,needle",
    [
        (lambda d: d.update(backend="nope"), "backend must be one of"),
        (lambda d: d["uplinks"][0].update(track_ips=["::1"]), "does not match family"),
        (lambda d: d["uplinks"][0].update(reliability=9), "reliability must be between"),
        (lambda d: d["uplinks"][0].update(interval=0), "interval must be an integer"),
        (lambda d: d["uplinks"][0].update(track_method="bogus"), "track_method must be one of"),
        (lambda d: d["policies"][0]["members"].append({"uplink": "wan"}), "duplicate member"),
        (lambda d: d["policies"][0]["members"][0].update(uplink="ghost"), "unknown uplink"),
        (lambda d: d["policies"].append({"name": "x" * 16, "members": [{"uplink": "wan"}]}), "at most 15"),
        (lambda d: d.update(active_policy="ghost"), "active_policy"),
        (lambda d: d.update(mmx_mask="not-hex"), "hexadecimal"),
        (lambda d: d["uplinks"][0].update(unknown=1), "unknown field"),
    ],
)
def test_invalid_configs_rejected(mutate, needle):
    data = json.loads(render_config_json(preset_dual_uplink()))
    mutate(data)
    with pytest.raises(ValidationError, match=needle):
        parse_config(data)


def test_flush_conntrack_is_backend_specific():
    data = json.loads(render_config_json(preset_dual_uplink(backend="mwan4")))
    data["uplinks"][0]["flush_conntrack"] = ["connected"]
    with pytest.raises(ValidationError, match="flush_conntrack"):
        parse_config(data)
    data["uplinks"][0]["flush_conntrack"] = ["ifdown"]
    cfg = parse_config(data)
    assert cfg.uplinks[0].flush_conntrack == ("ifdown",)
    m3 = json.loads(render_config_json(preset_dual_uplink(backend="mwan3")))
    m3["uplinks"][0]["flush_conntrack"] = ["connected"]
    with pytest.raises(ValidationError, match="flush_conntrack"):
        parse_config(m3)
    nft = json.loads(render_config_json(preset_dual_uplink(backend="mwan3-nft")))
    nft["uplinks"][0]["flush_conntrack"] = ["connected", "disconnected"]
    assert parse_config(nft).uplinks[0].flush_conntrack == ("connected", "disconnected")


@pytest.mark.parametrize("backend", BACKENDS)
def test_render_is_deterministic_and_shell_valid(backend):
    cfg = preset_dual_uplink(backend=backend)
    first = render_apply_script(cfg)
    second = render_apply_script(cfg)
    assert first == second
    r = subprocess.run(["sh", "-n"], input=first, text=True, capture_output=True)
    assert r.returncode == 0, r.stderr
    for marker in ("CONWRT_MW_MANAGED", "CONWRT_MW_CONFIG", 'BACKUP_DIR="$STATE_DIR/backup"',
                   ".orig", ".last", "uci revert", "command -v"):
        assert marker in first


def test_mwan3_render_schema():
    cfg = preset_dual_uplink(backend="mwan3")
    script = render_apply_script(cfg)
    assert "uci set mwan3.wan=interface" in script
    assert "uci set mwan3.wan.family='ipv4'" in script
    assert "uci add_list mwan3.wan.track_ip='1.0.0.1'" in script
    assert "uci set mwan3.cw_failover_1=member" in script
    assert "uci add_list mwan3.failover.use_member='cw_failover_1'" in script
    assert "uci set mwan3.cw_default_v4=rule" in script
    assert "uci set mwan3.cw_default_v4.use_policy='failover'" in script
    assert "use_strategy" not in script
    assert "route" not in script


def test_mwan4_render_schema():
    cfg = preset_dual_uplink(backend="mwan4")
    script = render_apply_script(cfg)
    assert "uci set mwan4.wan=interface" in script
    assert "uci add_list mwan4.wan.family='ipv4'" in script
    assert "uci set mwan4.cw_failover_1=route" in script
    assert "uci add_list mwan4.failover.use_route='cw_failover_1'" in script
    assert "uci set mwan4.cw_default_v4=rule" in script
    assert "uci set mwan4.cw_default_v4.use_strategy='failover'" in script
    assert "uci add_list mwan4.cw_default_v4.family='ipv4'" in script
    assert "use_member" not in script


def test_policy_script_changes_only_rules():
    cfg = preset_dual_uplink(backend="mwan3")
    script = render_policy_script(cfg, "balanced")
    assert "uci set mwan3.cw_default_v4.use_policy='balanced'" in script
    assert "uci set mwan3.cw_https.use_policy='balanced'" in script
    assert "uci delete" not in script
    assert "uci revert" in script
    assert "active_policy\": \"balanced\"" in script
    with pytest.raises(ValidationError, match="unknown policy"):
        render_policy_script(cfg, "nope")
    m4 = render_policy_script(preset_dual_uplink(backend="mwan4"), "balanced")
    assert "use_strategy='balanced'" in m4


def test_rollback_script_restores_backup():
    for backend in BACKENDS:
        script = render_rollback_script(backend)
        assert "set -e" in script
        assert "backup" in script
        assert "rolled back" in script
        r = subprocess.run(["sh", "-n"], input=script, text=True, capture_output=True)
        assert r.returncode == 0, r.stderr
    with pytest.raises(ValueError):
        render_rollback_script("unknown")


def test_section_name_collisions_rejected():
    cfg = preset_dual_uplink(backend="mwan3")
    with pytest.raises(ValidationError, match="section name collision"):
        MultiWANConfig(
            backend="mwan3",
            uplinks=cfg.uplinks,
            policies=(Policy(name="wan", members=(Member("wan"),)),),
            active_policy="wan",
        ).validate()
    with pytest.raises(ValidationError, match="section name collision"):
        MultiWANConfig(
            backend="mwan3",
            uplinks=cfg.uplinks,
            policies=cfg.policies,
            rules=(Rule(name="failover", policy="failover"),),
            active_policy="failover",
        ).validate()


def test_mwan3_policy_name_length_limit():
    cfg = preset_dual_uplink(backend="mwan3")
    with pytest.raises(ValidationError, match="at most 15"):
        MultiWANConfig(
            backend="mwan3",
            uplinks=cfg.uplinks,
            policies=(Policy(name="a_very_long_policy_name", members=(Member("wan"),)),),
            active_policy="a_very_long_policy_name",
        ).validate()


def test_status_parse_official_and_mwan4():
    official = """Interface status:
 interface wan is online and tracking is active (online 00h:12m:34s, uptime 00h:12m:41s)
 interface usbwan is offline and tracking is active (0)

Current ipv4 policies:
balanced:
 usbwan (50%)
 wan (50%)

Current ipv6 policies:
balanced:
 unreachable

Active ipv4 user rules:
  678 84859 - hot_standby  0 -- * * 0.0.0.0/0 0.0.0.0/0
"""
    parsed = parse_backend_status(official)
    assert parsed["interfaces"]["wan"]["status"] == "online"
    assert parsed["interfaces"]["wan"]["online"] == "00h:12m:34s"
    assert parsed["interfaces"]["usbwan"]["status"] == "offline"
    assert parsed["policies"]["ipv4"]["balanced"]["members"] == [
        {"uplink": "usbwan", "weight_percent": 50},
        {"uplink": "wan", "weight_percent": 50},
    ]
    assert len(parsed["rules"]["ipv4"]) == 1

    mwan4 = """Interface status:
 interface wan (ipv4) is online and tracking is active (online 00h:01m:02s, uptime 00h:02m:03s)
 interface wanb (ipv4) is offline and tracking is active (3)

Current ipv4 strategies:
failover:
 wan (100%)
balanced:
 wan (75%)
 wanb (25%)
"""
    parsed4 = parse_backend_status(mwan4)
    assert parsed4["interfaces"]["wan:ipv4"]["family"] == "ipv4"
    assert parsed4["policies"]["ipv4"]["balanced"]["members"][0]["weight_percent"] == 75


def test_status_parse_dl12345_headings():
    """dl12345/mwan3 prints family-less headings and the same interface lines."""
    dl = """Interface status:
 interface wan is online and tracking is active (online 00h:01m:02s, uptime 00h:01m:10s)
 interface wanb is offline and tracking is active (3)

Current policies:
failover:
 wan (100%)

Active user rules:
 678 1234 - failover  0 -- * * 0.0.0.0/0 0.0.0.0/0
"""
    parsed = parse_backend_status(dl)
    assert parsed["interfaces"]["wan"]["status"] == "online"
    assert parsed["policies"]["ipv4"]["failover"]["members"] == [
        {"uplink": "wan", "weight_percent": 100}
    ]
    assert len(parsed["rules"]["ipv4"]) == 1


def test_failback_hold_raises_up_threshold():
    """failback_hold_seconds raises the tracker `up` count (hold/interval)."""
    cfg = preset_dual_uplink()
    data = json.loads(render_config_json(cfg))
    data["uplinks"][1]["failback_hold_seconds"] = 60
    held = parse_config(data)
    assert held.uplinks[1].up == 8
    assert held.uplinks[1].effective_up() == 12  # ceil(60/5), preset interval=5
    script = render_apply_script(held)
    assert "uci set mwan3.wanb.up='12'" in script
    assert "uci set mwan3.wan.up='8'" in script
    # hold below the user `up` is a no-op
    data["uplinks"][1]["failback_hold_seconds"] = 10
    small = parse_config(data)
    assert small.uplinks[1].effective_up() == 8
    # validation
    data["uplinks"][1]["failback_hold_seconds"] = 0
    with pytest.raises(ValidationError, match="failback_hold_seconds"):
        parse_config(data)


def test_ipv6_only_config_renders_v6_rules():
    """IPv6-only uplink + enable_ipv6 must render a v6 default rule (v4 none).

    The QEMU fixture has no IPv6 uplink, so the IPv6-only failure path is
    covered at the model/render level; the runtime scenario list records the
    fixture limitation in BENCHMARKS.md.
    """
    from multiwan.model import Member, MultiWANConfig, Policy

    cfg = MultiWANConfig(
        backend="mwan3",
        uplinks=(Uplink(name="wan6", family="ipv6", track_ips=("2001:4860:4860::8888", "2606:4700:4700::1111")),),
        policies=(Policy(name="failover", members=(Member(uplink="wan6", metric=1, weight=1),)),),
        active_policy="failover",
        enable_ipv6=True,
    )
    cfg.validate()
    script = render_apply_script(cfg)
    assert "uci set mwan3.cw_default_v6=rule" in script
    assert "uci set mwan3.cw_default_v6.dest_ip='::/0'" in script
    assert "uci set mwan3.cw_default_v4=rule" not in script


def test_bench_bytes_spec_and_stats():
    from multiwan.bench import _pct, _parse_curl_lines, _stats, parse_bytes_spec

    caps = parse_bytes_spec("wan=up:100M+down:100M,wanb=up:8M+down:8M")
    assert caps == {
        "wan": {"up": "100M", "down": "100M"},
        "wanb": {"up": "8M", "down": "8M"},
    }
    assert parse_bytes_spec(None) == {}
    assert parse_bytes_spec("junk") == {}
    assert _pct([1, 2, 3, 4], 0.5) == 2.5
    stats = _stats([0.001, 0.002, 0.003])
    assert stats["count"] == 3 and stats["p50"] == 0.002
    lines = _parse_curl_lines("200 0.012\nWALL 1.500\n500 0.100\n")
    assert [code for _l, code, _t in lines] == ["200", "500"]
    assert [t for _l, _c, t in lines] == [0.012, 0.1]



def test_diagnose_healthy_and_warnings():
    raw = """###SERVICE###
rc=0
###STATUS###
Interface status:
 interface wan is online and tracking is active (online 00h:12m:34s, uptime 00h:12m:41s)
###TABLES###
table ip mangle
###IPTABLES###
-P PREROUTING ACCEPT
###IPRULES###
1001: from all iif wan lookup 1
###PROCS###
 1234 /usr/sbin/mwan3track wan
###CONFIG###
mwan3.globals=globals
###STATE###
--backend--
mwan3
--config--
{"uplinks":[{"name":"wan"}]}
###RELEASE###
DISTRIB_ID='OpenWrt'
"""
    report = diagnose("mwan3", raw)
    assert report["healthy"] is True
    assert report["warnings"] == []
    assert report["interfaces"]["wan"]["status"] == "online"

    bad = raw.replace("rc=0", "rc=1").replace("interface wan is online", "interface wan is offline")
    bad = bad.replace("table ip mangle", "table inet something_else").replace("mwan3", "mwan4")
    report_bad = diagnose("mwan3", bad)
    assert report_bad["healthy"] is False
    assert any("not running" in w for w in report_bad["warnings"])
    assert any("no uplink is online" in w for w in report_bad["warnings"])
    assert any("mangle" in w for w in report_bad["warnings"])
    assert any("state records backend" in w for w in report_bad["warnings"])


def test_cli_validate_render_dry_run(tmp_path):
    cfg_path = tmp_path / "cfg.toml"
    cfg_path.write_text((EXAMPLES / "dual-uplink.toml").read_text())
    r = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "conwrt.py"), "multiwan", "validate",
         "--config", str(cfg_path), "--json"],
        capture_output=True, text=True, cwd=REPO,
    )
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["backend"] == "mwan3"
    r = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "conwrt.py"), "multiwan", "apply",
         "--config", str(cfg_path), "--ip", "192.0.2.1", "--dry-run"],
        capture_output=True, text=True, cwd=REPO,
    )
    assert r.returncode == 0, r.stderr
    assert 'uci commit "$CONFIG"' in r.stdout
    assert "CONFIG=mwan3" in r.stdout
    r = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "conwrt.py"), "multiwan", "package-info",
         "--backend", "mwan4", "--json"],
        capture_output=True, text=True, cwd=REPO,
    )
    assert r.returncode == 0, r.stderr
    assert "AGPL-3.0-or-later" in r.stdout


def test_sqm_rates_and_parsing():
    """sqm-autotune math + ping parsing (no hardware needed)."""
    from multiwan.sqm import _parse_ping_values, _stats, sqm_rates

    rates = sqm_rates(80.0, 27.5, fraction=0.8)
    assert rates == {"download": 64000, "upload": 22000}
    floors = sqm_rates(None, None, fraction=0.8, min_down_kbit=20000, min_up_kbit=2000)
    assert floors == {"download": 20000, "upload": 2000}
    low = sqm_rates(5.0, 1.0, fraction=0.8, min_down_kbit=20000, min_up_kbit=2000)
    assert low == {"download": 20000, "upload": 2000}
    assert _parse_ping_values("45.671\ntimeout\n136.465\n") == [45.671, 136.465]
    st = _stats([45.6, 136.5, 64.5], timeouts=1)
    assert st["samples"] == 3 and st["timeouts"] == 1 and st["max_ms"] == 136.5
    assert _stats([]) == {"samples": 0, "timeouts": 0}


def test_bond_subcommand_registered():
    """bond setup/teardown/status/measure parse correctly."""
    from multiwan.bond import add_parser
    import argparse
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    add_parser(sub)
    args = parser.parse_args(
        ["bond", "setup", "--ip", "r", "--srv-ip", "1.2.3.4",
         "--srv-pub", "k", "--inner0", "10.99.100.2/30"])
    assert args.bond_command == "setup"
    assert args.srv_ip == "1.2.3.4"
    assert args.inner0 == "10.99.100.2/30"
    args2 = parser.parse_args(
        ["bond", "measure", "--ip", "r", "--seconds", "10", "--port-a", "5301"])
    assert args2.seconds == 10 and args2.port_a == 5301


def test_policy_auto_selection():
    """policy-auto: quota exhaustion excludes cellular, failover still works."""
    from multiwan.policy_auto import load_uplink_state, pick_policy
    import tempfile, json as _json

    cfg = preset_dual_uplink()  # wan (unmetered), wanb (default not metered in preset)
    cfg_data = _json.loads(render_config_json(cfg))
    cfg_data["uplinks"][1]["metered"] = True
    cfg = parse_config(cfg_data)

    # both eligible → active policy (failover) still valid
    state_data = {"ranked": [
        {"id": "wan", "eligibility": "eligible"},
        {"id": "wanb", "eligibility": "eligible"},
    ]}
    tf = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False)
    _json.dump(state_data, tf); tf.close()
    state = load_uplink_state(tf.name)
    name, reason = pick_policy(cfg, state["eligible"])
    assert name == "failover" and "still valid" in reason

    # wanb ineligible (quota exhausted) → wan_only
    state_data["ranked"][1]["eligibility"] = "held"
    _json.dump(state_data, open(tf.name, "w"))
    state = load_uplink_state(tf.name)
    name, reason = pick_policy(cfg, state["eligible"])
    assert name == "wan_only"

    # wan ineligible (fiber down) → wanb_only
    state_data["ranked"][0]["eligibility"] = "ineligible"
    state_data["ranked"][1]["eligibility"] = "eligible"
    _json.dump(state_data, open(tf.name, "w"))
    state = load_uplink_state(tf.name)
    name, reason = pick_policy(cfg, state["eligible"])
    assert name == "wanb_only"

    # both ineligible → graceful degradation (not a crash)
    state_data["ranked"] = [
        {"id": "wan", "eligibility": "ineligible"},
        {"id": "wanb", "eligibility": "held"},
    ]
    _json.dump(state_data, open(tf.name, "w"))
    state = load_uplink_state(tf.name)
    name, reason = pick_policy(cfg, state["eligible"])
    assert name == "failover"  # safe default when everything is ineligible
    import os; os.unlink(tf.name)
