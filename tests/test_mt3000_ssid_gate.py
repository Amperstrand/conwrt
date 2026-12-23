"""mt3000-ssid-gate preset: parameter rendering, secret handling, and the
status command.

The preset installs one shell payload (daemon + procd init + status
wrapper). These tests render the exact payload, syntax-check the extracted
heredocs, and execute the status command against stubs so the operator-facing
status surface is proven without hardware.
"""
from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

from profile.ops import render_shell
from profile.render import names_a_secret, without_secrets
from use_cases import apply_defaults, registry
from use_cases.mt3000_ssid_gate import _build_ops


def _script(params: dict | None = None) -> str:
    return registry()["mt3000-ssid-gate"].build_configure(params or {})


def _heredoc(script: str, opener: str, marker: str) -> str:
    start = script.index(opener) + len(opener)
    end = script.index(f"\n{marker}", start)
    return script[start:end] + "\n"


def _key_block(script: str) -> str:
    """The installer's key-file block, exactly as shipped."""
    start = script.index("MGMT_KEY='")
    end = script.index("unset MGMT_KEY\n", start) + len("unset MGMT_KEY\n")
    return script[start:end]


def _daemon(script: str) -> str:
    return _heredoc(script, "<< 'GATE_EOF'\n", "GATE_EOF")


def _init(script: str) -> str:
    return _heredoc(script, "<< 'INIT_EOF'\n", "INIT_EOF")


def _status_wrapper(script: str) -> str:
    return _heredoc(script, "<< 'STATUS_EOF'\n", "STATUS_EOF")


class TestRendering:
    def test_default_payload_carries_settings_sections_and_status(self):
        s = _script()
        for marker in (
            'INTERVAL="${GATE_INTERVAL:-5}"',
            'OK_NEED="${GATE_OK_NEED:-2}"',
            'FAIL_NEED="${GATE_FAIL_NEED:-2}"',
            'DOWN_METRIC_OFFSET="${GATE_DOWN_METRIC_OFFSET:-1000}"',
            'HEARTBEAT_CYCLES="${GATE_HEARTBEAT_CYCLES:-12}"',
            'PROBE_HOSTS="${GATE_PROBE_HOSTS:-1.1.1.1 8.8.8.8}"',
            'PROBE_URL="${GATE_PROBE_URL:-http://connectivitycheck.gstatic.com/generate_204}"',
            'PROBE_TIMEOUT="${GATE_PROBE_TIMEOUT:-4}"',
            'UPLINKS="${GATE_UPLINKS:-wan:10 usbwan:20 wwan:30}"',
            'GATED_SECTION="${GATE_GATED_SECTION:-ssid5}"',
            'GATED_RADIO="${GATE_GATED_RADIO:-radio1}"',
            'CONDITIONAL_SSID="${GATE_CONDITIONAL_SSID:-5}"',
            'MGMT_SECTION="${GATE_MGMT_SECTION:-mgmt}"',
            'MGMT_SSID="${GATE_MGMT_SSID:-mt3000-mgmt}"',
            'MGMT_RADIO="${GATE_MGMT_RADIO:-radio1}"',
            'MGMT_NETWORK="${GATE_MGMT_NETWORK:-lan}"',
            'MGMT_ENCRYPTION="${GATE_MGMT_ENCRYPTION:-psk2}"',
            'MGMT_KEY_SOURCE="${GATE_MGMT_KEY_SOURCE:-default_radio1 ssid5}"',
            'MGMT_KEY_FILE="${GATE_MGMT_KEY_FILE:-}"',
            "chmod 755 /usr/bin/mt3000-ssid-gate",
            'UPLINK_SSID="${GATE_UPLINK_SSID:-2.4}"',
            'LOG_TAG="${GATE_LOG_TAG:-mt3000-ssid-gate}"',
            'STATE_DIR="${GATE_STATE_DIR:-/var/run/mt3000-ssid-gate}"',
            "START=18",
            "chmod 755 /usr/bin/mt3000-ssid-gate",
            "flock -n 9",
            "curl -4 --interface",
            'wifi reconf "$GATED_RADIO"',
            "exec /usr/bin/mt3000-ssid-gate status",
            "/usr/bin/mt3000-ssid-gate-status",
        ):
            assert marker in s, f"missing {marker!r}"

    def test_default_never_embeds_a_management_key(self):
        s = _script()
        assert "MGMT_KEY='" not in s
        assert "umask 077" not in s
        assert 'MGMT_KEY_FILE="${GATE_MGMT_KEY_FILE:-}"' in s
        assert not names_a_secret(s)

    def test_custom_params_reach_the_payload(self):
        params = {
            "interval": 7,
            "ok_need": 3,
            "fail_need": 4,
            "down_metric_offset": 500,
            "heartbeat_cycles": 0,
            "probe_hosts": "1.0.0.1",
            "probe_url": "http://example.com/204",
            "probe_timeout": 2,
            "uplinks": "wan:10 usbwan:20",
            "conditional_ssid": "five",
            "gated_section": "ssid5",
            "gated_radio": "radio1",
            "mgmt_ssid": "mgmt-five",
            "mgmt_section": "mgmt",
            "mgmt_radio": "radio1",
            "mgmt_network": "lan",
            "mgmt_encryption": "sae",
            "mgmt_key_source": "default_radio1",
            "uplink_ssid": "upstream",
            "uplink_section": "wwan_sta",
            "boot_safe": False,
            "log_tag": "gate-test",
            "state_dir": "/tmp/gate",
        }
        s = _script(params)
        for marker in (
            'INTERVAL="${GATE_INTERVAL:-7}"',
            'OK_NEED="${GATE_OK_NEED:-3}"',
            'FAIL_NEED="${GATE_FAIL_NEED:-4}"',
            'DOWN_METRIC_OFFSET="${GATE_DOWN_METRIC_OFFSET:-500}"',
            'HEARTBEAT_CYCLES="${GATE_HEARTBEAT_CYCLES:-0}"',
            'PROBE_HOSTS="${GATE_PROBE_HOSTS:-1.0.0.1}"',
            'PROBE_URL="${GATE_PROBE_URL:-http://example.com/204}"',
            'PROBE_TIMEOUT="${GATE_PROBE_TIMEOUT:-2}"',
            'UPLINKS="${GATE_UPLINKS:-wan:10 usbwan:20}"',
            'CONDITIONAL_SSID="${GATE_CONDITIONAL_SSID:-five}"',
            'MGMT_SSID="${GATE_MGMT_SSID:-mgmt-five}"',
            'MGMT_ENCRYPTION="${GATE_MGMT_ENCRYPTION:-sae}"',
            'MGMT_KEY_SOURCE="${GATE_MGMT_KEY_SOURCE:-default_radio1}"',
            'UPLINK_SSID="${GATE_UPLINK_SSID:-upstream}"',
            'LOG_TAG="${GATE_LOG_TAG:-gate-test}"',
            'STATE_DIR="${GATE_STATE_DIR:-/tmp/gate}"',
        ):
            assert marker in s, f"missing {marker!r}"
        # boot_safe=false removes the init boot-safe call, not the daemon's
        # boot-safe entry point.
        init = _init(s)
        assert "/usr/bin/mt3000-ssid-gate boot-safe" not in init
        assert "boot_safe()" in _daemon(s)

    def test_boot_safe_default_is_in_the_init_script(self):
        init = _init(_script())
        assert "/usr/bin/mt3000-ssid-gate boot-safe" in init

    def test_ops_render_matches_build_configure(self):
        params = {"interval": 9, "conditional_ssid": "five", "boot_safe": True}
        rendered = render_shell(_build_ops(params))
        assert rendered == _script(params)

    def test_explicit_key_goes_to_a_0600_file_not_the_daemon(self):
        secret = "correct-horse-battery"
        s = _script({"mgmt_key": secret})
        assert f"MGMT_KEY='{secret}'" in s
        assert "mkdir -p '/etc/conwrt/ssid-gate'\n(umask 077; printf" in s
        assert "> '/etc/conwrt/ssid-gate/mgmt.key') \\\n    && chmod 600 '/etc/conwrt/ssid-gate/mgmt.key'" in s
        assert '>&2; exit 1; }' in s
        assert secret not in _daemon(s), "the daemon script must not carry the key"
        assert 'MGMT_KEY_FILE="${GATE_MGMT_KEY_FILE:-/etc/conwrt/ssid-gate/mgmt.key}"' in _daemon(s)
        # Display: the named assignment is what the preview redactor hides.
        assert names_a_secret(s)
        shown = without_secrets(s)
        assert secret not in shown
        assert "<redacted>" in shown

    def test_explicit_key_honours_a_custom_key_file(self):
        secret = "correct-horse-battery"
        s = _script({"mgmt_key": secret, "mgmt_key_file": "/etc/keys/mg.key"})
        assert "mkdir -p '/etc/keys'\n(umask 077; printf" in s
        assert "> '/etc/keys/mg.key')" in s
        assert secret not in _daemon(s)
        assert 'MGMT_KEY_FILE="${GATE_MGMT_KEY_FILE:-/etc/keys/mg.key}"' in _daemon(s)


class TestInstallerKeyBlock:
    """The block that writes an explicit key: executed, not just inspected."""

    def test_writes_a_0600_file_under_a_normal_umask_directory(self, tmp_path):
        key_file = tmp_path / "keys" / "mg.key"
        block = _key_block(_script({"mgmt_key": "correct-horse-battery",
                                    "mgmt_key_file": str(key_file)}))
        proc = subprocess.run(["/bin/sh", "-c", block], capture_output=True, text=True, timeout=10)
        assert proc.returncode == 0, proc.stderr
        assert key_file.read_text() == "correct-horse-battery\n"
        assert (key_file.stat().st_mode & 0o777) == 0o600
        # the parent directory is created under the caller's umask, not 0700
        mask = os.umask(0)
        os.umask(mask)
        assert (key_file.parent.stat().st_mode & 0o777) == (0o777 & ~mask)

    def test_a_pre_existing_world_readable_file_is_tightened(self, tmp_path):
        key_file = tmp_path / "mg.key"
        key_file.write_text("old\n")
        key_file.chmod(0o644)
        block = _key_block(_script({"mgmt_key": "correct-horse-battery",
                                    "mgmt_key_file": str(key_file)}))
        subprocess.run(["/bin/sh", "-c", block], check=True, timeout=10)
        assert key_file.read_text() == "correct-horse-battery\n"
        assert (key_file.stat().st_mode & 0o777) == 0o600

    @pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
    def test_a_failed_write_stops_the_script_instead_of_installing_a_keyless_daemon(self, tmp_path):
        locked = tmp_path / "locked"
        locked.mkdir()
        locked.chmod(0o500)
        try:
            block = _key_block(_script({"mgmt_key": "correct-horse-battery",
                                        "mgmt_key_file": str(locked / "mg.key")}))
            proc = subprocess.run(["/bin/sh", "-c", block + "echo continued\n"],
                                  capture_output=True, text=True, timeout=10)
            assert proc.returncode == 1, proc.stderr
            assert "could not write the management key file" in proc.stderr
            assert "continued" not in proc.stdout
        finally:
            locked.chmod(0o700)


class TestValidation:
    @pytest.mark.parametrize(
        "params",
        [
            {"uplinks": "wan:10 wan:20"},
            {"uplinks": "wan:0"},
            {"uplinks": "wan"},
            {"uplinks": "wan:10 bad:name"},
            {"uplinks": "my-wan:10"},
            {"mgmt_section": "ssid5"},
            {"conditional_ssid": "5\n"},
            {"mgmt_key": "abc@@defgh"},
            {"probe_hosts": "1.1.1.1 not-an-ip"},
            {"probe_url": "http://exa mple/204"},
            {"probe_url": "ftp://example.com/204"},
            {"conditional_ssid": '5"; rm -rf /'},
            {"mgmt_ssid": ""},
            {"gated_section": "bad section"},
            {"mgmt_encryption": "none"},
            {"mgmt_key": "short"},
            {"mgmt_key": "has'quote"},
            {"mgmt_key_file": "relative/key"},
            {"state_dir": "relative/state"},
            {"log_tag": "bad tag!"},
            {"interval": 1},
            {"probe_timeout": 0},
        ],
    )
    def test_invalid_params_are_refused(self, params):
        with pytest.raises((ValueError, TypeError)):
            _script(params)

    def test_unknown_param_is_refused(self):
        with pytest.raises(ValueError, match="unknown param"):
            _script({"nope": 1})

    def test_defaults_are_complete(self):
        r = apply_defaults("mt3000-ssid-gate", {})
        assert r["uplinks"] == "wan:10 usbwan:20 wwan:30"
        assert r["boot_safe"] is True
        assert r["mgmt_encryption"] == "psk2"


class TestStatusCommand:
    @staticmethod
    def _stubs(tmp_path: Path) -> Path:
        stubs = tmp_path / "stubs"
        stubs.mkdir()
        uci = stubs / "uci"
        uci.write_text(
            "#!/bin/sh\n"
            'case "$*" in\n'
            "  *wireless.ssid5.disabled*) echo 0 ;;\n"
            "  *wireless.mgmt.disabled*) echo 0 ;;\n"
            "  *wireless.wwan_sta.ssid*) echo 2.4 ;;\n"
            '  *) echo "" ;;\n'
            "esac\n"
        )
        ip = stubs / "ip"
        ip.write_text("#!/bin/sh\necho 'default via 192.168.1.1 dev eth0 metric 10'\n")
        for p in (uci, ip):
            p.chmod(p.stat().st_mode | stat.S_IEXEC)
        return stubs

    def test_status_prints_state_routes_flags_and_no_secret(self, tmp_path):
        daemon = tmp_path / "gate-daemon.sh"
        daemon.write_text(_daemon(_script()))
        stubs = self._stubs(tmp_path)
        state = tmp_path / "state"
        state.mkdir()
        (state / "state").write_text(
            "checked_at=2026-12-23T00:00:00Z\n"
            "cycle=42\n"
            "conditional_visible=1\n"
        )
        env = dict(os.environ)
        env["PATH"] = f"{stubs}:{env['PATH']}"
        env["GATE_STATE_DIR"] = str(state)
        key_file = tmp_path / "mgmt.key"
        key_file.write_text("supersecret-do-not-print\n")
        env["GATE_MGMT_KEY_FILE"] = str(key_file)
        proc = subprocess.run(
            ["/bin/sh", str(daemon), "status"],
            env=env, capture_output=True, text=True, timeout=10,
        )
        assert proc.returncode == 0, proc.stderr
        out = proc.stdout
        assert "mt3000-ssid-gate status" in out
        assert "cycle=42" in out
        assert "service_enabled=0" in out
        assert "default via 192.168.1.1 dev eth0 metric 10" in out
        assert "conditional_ssid=5 section=ssid5 disabled=0" in out
        assert "mgmt_ssid=mt3000-mgmt section=mgmt disabled=0 encryption=psk2" in out
        assert "uplink_ssid_configured=2.4 actual=2.4" in out
        assert "supersecret-do-not-print" not in out
        assert "supersecret-do-not-print" not in proc.stderr

    def test_status_without_state_file_still_reports_flags(self, tmp_path):
        daemon = tmp_path / "gate-daemon.sh"
        daemon.write_text(_daemon(_script()))
        stubs = self._stubs(tmp_path)
        env = dict(os.environ)
        env["PATH"] = f"{stubs}:{env['PATH']}"
        env["GATE_STATE_DIR"] = str(tmp_path / "missing")
        proc = subprocess.run(
            ["/bin/sh", str(daemon), "status"],
            env=env, capture_output=True, text=True, timeout=10,
        )
        assert proc.returncode == 0, proc.stderr
        assert "state=none yet" in proc.stdout
        assert "conditional_ssid=5" in proc.stdout


def test_extracted_payloads_are_shell_syntax_clean(tmp_path):
    s = _script()
    for name, text in (
        ("daemon", _daemon(s)),
        ("init", _init(s)),
        ("status", _status_wrapper(s)),
    ):
        p = tmp_path / f"{name}.sh"
        p.write_text(text)
        proc = subprocess.run(["sh", "-n", str(p)], capture_output=True, text=True)
        assert proc.returncode == 0, f"{name}: {proc.stderr}"
    outer = tmp_path / "outer.sh"
    outer.write_text(s)
    proc = subprocess.run(["sh", "-n", str(outer)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


class TestEnsureMgmtIdempotence:
    @staticmethod
    def _stubs(tmp_path: Path, mgmt_ssid: str) -> tuple[Path, Path]:
        stubs = tmp_path / "stubs"
        stubs.mkdir()
        log = tmp_path / "calls.log"
        uci = stubs / "uci"
        uci.write_text(
            "#!/bin/sh\n"
            f'echo "uci $*" >> "{log}"\n'
            'case "$*" in\n'
            '  *"wireless.mgmt.key"*) echo testkey ;;\n'
            '  *"wireless.mgmt.ssid"*) echo "$MGMT_SSID_STUB" ;;\n'
            '  *"wireless.mgmt.device"*) echo radio1 ;;\n'
            '  *"wireless.mgmt.network"*) echo lan ;;\n'
            '  *"wireless.mgmt.mode"*) echo ap ;;\n'
            '  *"wireless.mgmt.encryption"*) echo psk2 ;;\n'
            '  *"wireless.mgmt.disabled"*) echo 0 ;;\n'
            '  *"wireless.mgmt"*) exit 0 ;;\n'
            '  *"wireless.ssid5.disabled"*) echo 1 ;;\n'
            '  *"wireless.ssid5.ssid"*) echo 5 ;;\n'
            '  *"wireless.ssid5"*) exit 0 ;;\n'
            '  *) exit 0 ;;\n'
            "esac\n"
        )
        wifi = stubs / "wifi"
        wifi.write_text(f'#!/bin/sh\necho "wifi $*" >> "{log}"\nexit 0\n')
        ubus = stubs / "ubus"
        ubus.write_text("#!/bin/sh\nexit 0\n")
        logger = stubs / "logger"
        logger.write_text("#!/bin/sh\nexit 0\n")
        for p in (uci, wifi, ubus, logger):
            p.chmod(p.stat().st_mode | stat.S_IEXEC)
        return stubs, log

    def test_matching_section_does_not_commit_or_reconf(self, tmp_path):
        daemon = tmp_path / "gate-daemon.sh"
        daemon.write_text(_daemon(_script()))
        stubs, log = self._stubs(tmp_path, "mt3000-mgmt")
        env = dict(os.environ)
        env["PATH"] = f"{stubs}:{env['PATH']}"
        env["GATE_STATE_DIR"] = str(tmp_path / "state")
        env["MGMT_SSID_STUB"] = "mt3000-mgmt"
        proc = subprocess.run(
            ["/bin/sh", str(daemon), "boot-safe"],
            env=env, capture_output=True, text=True, timeout=10,
        )
        assert proc.returncode == 0, proc.stderr
        calls = log.read_text() if log.exists() else ""
        assert "uci commit" not in calls, calls
        assert "wifi reconf" not in calls, calls

    def test_changed_section_commits_and_reconfs_once(self, tmp_path):
        daemon = tmp_path / "gate-daemon.sh"
        daemon.write_text(_daemon(_script()))
        stubs, log = self._stubs(tmp_path, "wrong-ssid")
        env = dict(os.environ)
        env["PATH"] = f"{stubs}:{env['PATH']}"
        env["GATE_STATE_DIR"] = str(tmp_path / "state")
        env["MGMT_SSID_STUB"] = "wrong-ssid"
        proc = subprocess.run(
            ["/bin/sh", str(daemon), "boot-safe"],
            env=env, capture_output=True, text=True, timeout=10,
        )
        assert proc.returncode == 0, proc.stderr
        calls = log.read_text()
        assert calls.count("uci commit") == 1, calls
        assert calls.count("wifi reconf radio1") == 1, calls
