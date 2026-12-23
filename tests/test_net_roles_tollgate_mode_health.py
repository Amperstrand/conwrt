"""`tollgate-mode` (net-roles) follows uplink HEALTH when a gate publishes it.

The daemon picks the active (lowest-metric live) uplink and rewrites TollGate
pricing for it. Historically "live" meant netifd link state only, so an
admin-up link that carried nothing kept the price of a working uplink. When an
`mt3000-ssid-gate` daemon publishes `/var/run/mt3000-ssid-gate/state`
(`healthy_uplinks=` line, refreshed every poll), eligibility now follows probe
health while that file is fresh — and falls back to link state when it is
absent or stale, so standalone net-roles behaviour is unchanged.

The daemon is run exactly as shipped (its default `evaluate` action) against
stub `ubus`/logger and env-overridden paths.
"""
from __future__ import annotations

import os
import stat
import subprocess
import time
from pathlib import Path

from use_cases.net_roles import _MODE_DAEMON

CONF = "wan 5 -\nwaneth 100 -\n"   # wan: preferred by metric, both free


def _run(tmp_path: Path, *, link_up=("wan", "waneth"), health: str | None = None,
         health_age: int = 0, override: str | None = None) -> dict:
    fake = tmp_path / "fake"
    fake.mkdir()
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    (stubs / "ubus").write_text(
        "#!/bin/sh\n"
        'name=${2#network.interface.}\n'
        '[ "$(cat "$FAKE/up-$name" 2>/dev/null)" = "yes" ] && { echo \'{"up": true}\'; exit 0; }\n'
        "exit 1\n"
    )
    (stubs / "logger").write_text('#!/bin/sh\necho "$*" >> "$FAKE/log"\nexit 0\n')
    for p in stubs.iterdir():
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
    for name in link_up:
        (fake / f"up-{name}").write_text("yes\n")
    conf = tmp_path / "mode.conf"
    conf.write_text(CONF)
    state = tmp_path / "mode.state"
    override_file = tmp_path / "mode.override"
    if override is not None:
        override_file.write_text(override)
    health_file = tmp_path / "gate-state"
    if health is not None:
        health_file.write_text(f"checked_at=x\nhealthy_uplinks={health}\n")
        if health_age:
            old = time.time() - health_age
            os.utime(health_file, (old, old))
    env = dict(os.environ)
    env["PATH"] = f"{stubs}:{env['PATH']}"
    env["FAKE"] = str(fake)
    env["TOLLGATE_MODE_CONF"] = str(conf)
    env["TOLLGATE_MODE_OVERRIDE"] = str(override_file)
    env["TOLLGATE_MODE_STATE"] = str(state)
    env["TOLLGATE_MODE_JSON"] = str(tmp_path / "no-tollgate-config.json")
    env["TOLLGATE_MODE_LOGGER"] = str(stubs / "logger")
    env["TOLLGATE_MODE_HEALTH_STATE"] = str(health_file)
    env["TOLLGATE_MODE_HEALTH_MAX_AGE"] = "60"
    # no argument -> the daemon's default action is one `evaluate` pass
    proc = subprocess.run(["/bin/sh", "-c", _MODE_DAEMON], env=env,
                          capture_output=True, text=True, timeout=10)
    assert proc.returncode == 0, proc.stderr
    log = (fake / "log").read_text() if (fake / "log").exists() else ""
    return {
        "active": state.read_text().strip() if state.exists() else "",
        "log": log,
    }


class TestTollgateModeHealth:
    def test_without_a_health_file_link_state_decides_as_before(self, tmp_path):
        r = _run(tmp_path)
        assert r["active"] == "wan"
        assert "active uplink: wan (price -, link-state)" in r["log"]

    def test_fresh_health_state_skips_the_link_up_but_unhealthy_uplink(self, tmp_path):
        r = _run(tmp_path, health="waneth")
        assert r["active"] == "waneth"
        assert "active uplink: waneth (price -, probe-health)" in r["log"]

    def test_fresh_health_state_lists_several_uplinks(self, tmp_path):
        # both healthy -> metric order wins again
        r = _run(tmp_path, health="waneth,wan")
        assert r["active"] == "wan"
        assert "probe-health" in r["log"]

    def test_stale_health_state_falls_back_to_link_state(self, tmp_path):
        # a dead gate daemon must not freeze pricing on an old verdict
        r = _run(tmp_path, health="waneth", health_age=3600)
        assert r["active"] == "wan"
        assert "active uplink: wan (price -, link-state)" in r["log"]

    def test_no_healthy_uplink_holds_the_last_state(self, tmp_path):
        r = _run(tmp_path, health="none")
        assert r["active"] == ""
        assert "no live uplink" in r["log"]

    def test_override_to_an_unhealthy_uplink_falls_back_to_auto(self, tmp_path):
        r = _run(tmp_path, health="waneth", override="wan")
        assert "override wan is down" in r["log"]
        assert r["active"] == "waneth"

    def test_the_default_path_is_the_mt3000_gate_state_file(self):
        # the two presets are tied together by this path; change both or neither
        assert "TOLLGATE_MODE_HEALTH_STATE:-/var/run/mt3000-ssid-gate/state" in _MODE_DAEMON
        # longer than one default gate poll cycle (5 s interval + probes)
        assert "TOLLGATE_MODE_HEALTH_MAX_AGE:-120" in _MODE_DAEMON
