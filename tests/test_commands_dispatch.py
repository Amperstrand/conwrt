"""Tests for conwrt.commands_configure, commands_wifi, commands_profile.

These are thin command-dispatch wrappers; tests verify:
- Argument flow into underlying helpers
- Dry-run vs real-run branching
- Edge cases (missing SSH key, missing interface, verify flag)
- Correct return codes
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest


# Ensure scripts/ on path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from config import ConwrtConfig  # noqa: E402
from conwrt import commands_configure  # noqa: E402

# Every test in this file dials nothing: one that lets a dial reach the
# tier's ssh stub fails at teardown (#1394).
pytestmark = pytest.mark.usefixtures("no_dial_leaves")

# The root-password audit itself, read before any test's fixture stands in
# for it: the one test that is about its probe takes it back.
_REAL_AUDIT = commands_configure._ensure_root_password


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _mock_result(returncode: int = 0, stdout: str = "", stderr: str = "") -> MagicMock:
    m = MagicMock()
    m.returncode = returncode
    m.stdout = stdout
    m.stderr = stderr
    return m


def _make_configure_args(**overrides):
    """argparse.Namespace shaped like `conwrt configure`."""
    defaults = dict(
        ip="192.168.1.1",
        model_id=None,
        interface=None,
        ssh_key=None,
        password=None,
        no_password=False,
        wan_ssh=False,
        hostname=None,
        wifi_disable=False,
        verify=False,
        lan_ip_mode=None,
        hostname_pattern=None,
        serial=None,
        dry_run=False,
        transport="ssh",
        ubus_user="root",
        ubus_password="",
        sta_ssid=None,
        sta_key=None,
        sta_band=None,
        sta_encryption=None,
    )
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


def _make_wifi_args(ip: str = "192.168.1.1"):
    """argparse.Namespace shaped like `conwrt setup-mgmt-wifi`."""
    return SimpleNamespace(ip=ip, model_id=None)


def _make_profile_args(model_id=None):
    """argparse.Namespace shaped like `conwrt profile plan`."""
    return SimpleNamespace(model_id=model_id)


def _make_cfg(**overrides):
    cfg = ConwrtConfig()
    for k, v in overrides.items():
        setattr(cfg, k, v)
    return cfg


@pytest.fixture(autouse=True)
def _root_password_audit_passed(monkeypatch):
    """Every `conwrt configure` test gets past the root-password audit.

    The audit dials the unit. Unmocked, the dial reached the tier's ssh stub
    and failed five times over — and `cmd_configure` answers 1 ("password
    hardening incomplete") right after the step sixteen of these tests were
    looking at (#1394): green, on the path where configure reports failure.
    It passes here unless a test patches it to say otherwise.
    """
    monkeypatch.setattr(commands_configure, "_ensure_root_password", lambda *args, **kwargs: True)


# ---------------------------------------------------------------------------
# commands_configure.cmd_configure
# ---------------------------------------------------------------------------


class TestCmdConfigureDryRun:
    """Dry-run path: no SSH key install, no inventory record, no verify."""

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._verify_persistence")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_dry_run_returns_0(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_verify, mock_record,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        result = cmd_configure(_make_configure_args(dry_run=True))

        assert result == 0
        mock_apply.assert_called_once()
        assert mock_apply.call_args.kwargs["dry_run"] is True
        mock_install.assert_not_called()
        mock_record.assert_not_called()
        mock_verify.assert_not_called()

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_dry_run_skips_lan_ip_lookup(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        """Dry run must NOT call run_ssh for current LAN IP lookup."""
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        with patch("conwrt.commands_configure.run_ssh") as mock_ssh:
            cmd_configure(_make_configure_args(dry_run=True))
            mock_ssh.assert_not_called()

    @patch("pathlib.Path.exists", return_value=True)
    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._verify_persistence")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._client_ip_for_subnet", return_value="192.168.1.2")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_real_run_looks_up_current_lan_ip(
        self, _log, mock_iface, mock_load, mock_resolve, mock_client_ip,
        mock_apply, mock_install, mock_verify, mock_record, _path_exists,
    ):
        """Non-dry-run with a local interface queries the router's LAN IP to
        derive old_client_ip for the profile apply."""
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        # One ssh mock serves both the LAN-IP lookup and the password audit,
        # so it has to answer each question properly. (It used to return the
        # LAN IP for every command, which passed only because any non-empty
        # answer counted as "password set".)
        def answer(ip, cmd, key=None, **kwargs):
            return _mock_result(0, stdout="len=63\n" if "shadow" in cmd else "192.168.5.1/24\n")

        with patch("conwrt.commands_configure.run_ssh", side_effect=answer) as mock_ssh, \
                patch("conwrt.commands_configure._ensure_root_password", _REAL_AUDIT):
            result = cmd_configure(_make_configure_args())

        assert result == 0
        assert mock_ssh.call_count == 2, "LAN-IP lookup, then the audit's one probe (already set)"
        mock_client_ip.assert_called_once_with("192.168.5.1")
        assert mock_apply.call_args.kwargs["old_client_ip"] == "192.168.1.2"

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_dry_run_with_ssh_key_prints_install_note(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "/k.pub", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        with patch("builtins.print") as mock_print:
            result = cmd_configure(_make_configure_args(dry_run=True))

        assert result == 0
        printed = " ".join(str(c.args[0]) for c in mock_print.call_args_list if c.args)
        assert "SSH key" in printed


class TestCmdConfigureRealRun:
    """Real-run path: install SSH key, apply profile, record inventory."""

    @patch("conwrt.commands_configure._ensure_root_password", return_value=True)
    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._verify_persistence")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_full_real_run(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_verify, mock_record,
        _mock_ensure,
    
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("pass", "/k", "/k.pub", "ssh-ed25519 AAA", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        result = cmd_configure(_make_configure_args())

        assert result == 0
        mock_install.assert_called_once()
        # Real run: dry_run=False in apply call
        assert mock_apply.call_args.kwargs["dry_run"] is False
        mock_record.assert_called_once()

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_install_skipped_without_ssh_key(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        """If no pub key path and no key text, _cfg_install_ssh_key must not be called."""
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("pass", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        assert cmd_configure(_make_configure_args()) == 0

        mock_install.assert_not_called()

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_install_called_with_pub_key_only(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("pass", "/k", "/k.pub", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        assert cmd_configure(_make_configure_args()) == 0

        mock_install.assert_called_once()

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_install_called_with_key_text_only(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("pass", "/k", "", "ssh-ed25519 AAA", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        assert cmd_configure(_make_configure_args()) == 0

        mock_install.assert_called_once()


class TestCmdConfigureVerify:
    @patch("conwrt.commands_configure._ensure_root_password", return_value=True)
    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._verify_persistence")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_verify_flag_triggers_persistence_check(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_verify, mock_record,
        _mock_ensure,
    
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        cmd_configure(_make_configure_args(verify=True))

        mock_verify.assert_called_once()

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._verify_persistence")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_verify_skipped_when_dry_run(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_verify, mock_record,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        cmd_configure(_make_configure_args(verify=True, dry_run=True))

        mock_verify.assert_not_called()

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._verify_persistence")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_verify_default_false_skips(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_verify, mock_record,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        assert cmd_configure(_make_configure_args()) == 0  # verify=False default

        mock_verify.assert_not_called()


class TestCmdConfigureFailure:
    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_empty_ip_after_apply_returns_1(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        """When _apply_profile_post_flash returns empty string, return 1."""
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = ""  # signals failure

        result = cmd_configure(_make_configure_args())

        assert result == 1
        mock_record.assert_not_called()

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_empty_ip_in_dry_run_does_not_fail(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        """In dry-run, empty IP is OK (no real apply happened)."""
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = ""

        result = cmd_configure(_make_configure_args(dry_run=True))

        assert result == 0


class TestCmdConfigureEffectiveOptions:
    """Verify CLI overrides flow through to _apply_profile_post_flash."""

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_cli_hostname_overrides_config(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg(hostname="cfg-host")
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        assert cmd_configure(_make_configure_args(hostname="cli-host")) == 0

        assert mock_apply.call_args.kwargs["hostname"] == "cli-host"

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_config_hostname_used_when_cli_absent(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg(hostname="cfg-host")
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        assert cmd_configure(_make_configure_args()) == 0

        assert mock_apply.call_args.kwargs["hostname"] == "cfg-host"

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_cli_wifi_disable_or_with_config(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        """CLI --wifi-disable OR'd with cfg.wifi_disable (either enables)."""
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg(wifi_disable=False)
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        assert cmd_configure(_make_configure_args(wifi_disable=True)) == 0

        assert mock_apply.call_args.kwargs["wifi_disable"] is True

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_cli_lan_ip_mode_overrides_config(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg(lan_ip_mode="mac-hash")
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        assert cmd_configure(_make_configure_args(lan_ip_mode="static")) == 0

        assert mock_apply.call_args.kwargs["lan_ip_mode"] == "static"

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_cli_hostname_pattern_overrides_config(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg(hostname_pattern="static")
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        assert cmd_configure(_make_configure_args(hostname_pattern="model_mac")) == 0

        assert mock_apply.call_args.kwargs["hostname_pattern"] == "model_mac"

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_transport_ubus_passes_credentials(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        assert cmd_configure(_make_configure_args(
            transport="ubus", ubus_user="admin", ubus_password="secret",
        )) == 0

        kw = mock_apply.call_args.kwargs
        assert kw["transport"] == "ubus"
        assert kw["ubus_user"] == "admin"
        assert kw["ubus_password"] == "secret"

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_default_transport_is_ssh(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        assert cmd_configure(_make_configure_args()) == 0  # default transport="ssh"

        assert mock_apply.call_args.kwargs["transport"] == "ssh"


class TestCmdConfigureInterfaceDetect:
    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_cli_interface_used_when_provided(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "auto-en1"
        mock_apply.return_value = "192.168.1.1"

        assert cmd_configure(_make_configure_args(interface="my-eth0")) == 0

        # auto_detect_interface should not affect; args.interface wins
        assert mock_apply.call_args.kwargs["interface"] == "my-eth0"

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_auto_detected_interface_used(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "auto-en1"
        mock_apply.return_value = "192.168.1.1"

        assert cmd_configure(_make_configure_args()) == 0

        assert mock_apply.call_args.kwargs["interface"] == "auto-en1"

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_empty_string_when_no_interface_found(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = None
        mock_apply.return_value = "192.168.1.1"

        assert cmd_configure(_make_configure_args()) == 0

        assert mock_apply.call_args.kwargs["interface"] == ""


class TestCmdConfigureModelId:
    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_model_id_passed_to_apply(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        assert cmd_configure(_make_configure_args(model_id="my-model")) == 0

        assert mock_apply.call_args.kwargs["model_id"] == "my-model"

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_empty_model_id_passes_empty_string(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        assert cmd_configure(_make_configure_args(model_id=None)) == 0

        assert mock_apply.call_args.kwargs["model_id"] == ""


class TestCmdConfigureInventory:
    @patch("conwrt.commands_configure._ensure_root_password", return_value=True)
    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_inventory_recorded_with_serial(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
        _mock_ensure,
    
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("pw", "/k", "/k.pub", "", True)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        cmd_configure(_make_configure_args(serial="SN12345"))

        kw = mock_record.call_args.kwargs
        assert kw["serial"] == "SN12345"
        assert kw["password"] == "pw"
        assert kw["wan_ssh"] is True

    @pytest.mark.parametrize("dry_run", [False, True])
    @patch("conwrt.commands_configure._ensure_root_password")
    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_wan_ssh_without_a_key_is_refused_before_the_unit_is_touched(
        self, mock_log, mock_iface, mock_load, mock_resolve, mock_apply,
            mock_install, mock_record, mock_ensure, dry_run,
    ):
        """`--wan-ssh` turns password login off. With no key in the plan
        nobody could log in afterwards — the rule `flash --wan-ssh` has."""
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "", "", "", True)

        rc = cmd_configure(_make_configure_args(wan_ssh=True, dry_run=dry_run))

        assert rc == 2
        mock_apply.assert_not_called()
        mock_install.assert_not_called()
        mock_ensure.assert_not_called()
        mock_record.assert_not_called()
        assert "--wan-ssh requires an SSH key" in " ".join(
            str(c.args[0]) for c in mock_log.call_args_list)

    @patch("conwrt.commands_configure._ensure_root_password", return_value=True)
    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash", return_value="192.168.1.1")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface", return_value="")
    @patch("conwrt.commands_configure.log")
    def test_wan_ssh_with_a_key_goes_ahead(
        self, mock_log, mock_iface, mock_load, mock_resolve, mock_apply,
            mock_install, mock_record, mock_ensure,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "", "/k.pub", "", True)

        assert cmd_configure(_make_configure_args(wan_ssh=True)) == 0
        mock_apply.assert_called_once()

    @patch("conwrt.commands_configure._ensure_root_password", return_value=True)
    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_inventory_serial_defaults_empty(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
        _mock_ensure,
    
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("pw", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        cmd_configure(_make_configure_args())  # serial=None default

        assert mock_record.call_args.kwargs["serial"] == ""


class TestCmdConfigureLanIpLookup:
    """run_ssh is called once for current LAN IP only when iface exists."""

    @patch("conwrt.commands_configure._ensure_root_password", return_value=True)
    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_no_run_ssh_when_no_interface(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
        _mock_ensure,
    
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = ""  # no interface
        mock_apply.return_value = "192.168.1.1"

        with patch("conwrt.commands_configure.run_ssh") as mock_ssh:
            cmd_configure(_make_configure_args(interface=""))
            mock_ssh.assert_not_called()

    @patch("conwrt.commands_configure._ensure_root_password", return_value=True)
    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_run_ssh_skipped_when_interface_path_missing(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
        _mock_ensure,
    
    ):
        """When /sys/class/net/<iface> doesn't exist, skip the SSH lookup."""
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "totally-fake-iface-xyz"
        mock_apply.return_value = "192.168.1.1"

        with patch("conwrt.commands_configure.run_ssh") as mock_ssh:
            cmd_configure(_make_configure_args())
            mock_ssh.assert_not_called()


# ---------------------------------------------------------------------------
# commands_wifi.cmd_setup_mgmt_wifi
# ---------------------------------------------------------------------------


class TestCmdSetupMgmtWifi:
    @patch("conwrt.commands_wifi._detect_ssh_key_path")
    def test_no_ssh_key_returns_1(self, mock_key, capsys):
        from conwrt.commands_wifi import cmd_setup_mgmt_wifi
        mock_key.return_value = None

        result = cmd_setup_mgmt_wifi(_make_wifi_args())

        assert result == 1
        captured = capsys.readouterr()
        assert "No SSH private key found" in captured.err

    @patch("conwrt.commands_wifi.subprocess.run")
    @patch("conwrt.commands_wifi._detect_ssh_key_path")
    def test_already_configured_returns_0(
        self, mock_key, mock_run, capsys,
    ):
        """If verify_cmd returns 0, mgmt WiFi is already configured -> early return 0."""
        from conwrt.commands_wifi import cmd_setup_mgmt_wifi
        mock_key.return_value = "/k"
        mock_run.return_value = _mock_result(returncode=0)

        result = cmd_setup_mgmt_wifi(_make_wifi_args())

        assert result == 0
        captured = capsys.readouterr()
        assert "already configured" in captured.out
        # Only the verify call ran (no setup)
        assert mock_run.call_count == 1

    @patch("conwrt.commands_wifi.build_mgmt_wifi_script")
    @patch("conwrt.commands_wifi._load_config")
    @patch("conwrt.commands_wifi.subprocess.run")
    @patch("conwrt.commands_wifi._detect_ssh_key_path")
    def test_full_setup_path_returns_0(
        self, mock_key, mock_run, mock_load, mock_build, capsys,
    ):
        from conwrt.commands_wifi import cmd_setup_mgmt_wifi
        mock_key.return_value = "/k"
        mock_load.return_value = _make_cfg(mgmt_wifi_txpower=20)
        mock_build.return_value = "uci commands here"
        # 1: verify fails (not configured), 2: setup ok, 3: re-verify ok
        mock_run.side_effect = [
            _mock_result(returncode=1),  # verify before
            _mock_result(returncode=0, stdout="ok"),  # setup
            _mock_result(returncode=0),  # verify after
        ]

        result = cmd_setup_mgmt_wifi(_make_wifi_args())

        assert result == 0
        captured = capsys.readouterr()
        assert "Management WiFi configured" in captured.out
        # build_mgmt_wifi_script called with cfg txpower
        mock_build.assert_called_once_with(txpower=20)
        # Three subprocess.run calls total
        assert mock_run.call_count == 3

    @patch("conwrt.commands_wifi.build_mgmt_wifi_script")
    @patch("conwrt.commands_wifi._load_config")
    @patch("conwrt.commands_wifi.subprocess.run")
    @patch("conwrt.commands_wifi._detect_ssh_key_path")
    def test_setup_timeout_returns_1(
        self, mock_key, mock_run, mock_load, mock_build, capsys,
    ):
        from conwrt.commands_wifi import cmd_setup_mgmt_wifi
        mock_key.return_value = "/k"
        mock_load.return_value = _make_cfg()
        mock_build.return_value = "script"
        mock_run.side_effect = [
            _mock_result(returncode=1),  # verify before fails
            subprocess.TimeoutExpired(cmd="ssh", timeout=60),
        ]

        result = cmd_setup_mgmt_wifi(_make_wifi_args())

        assert result == 1
        captured = capsys.readouterr()
        assert "Timed out" in captured.err

    @patch("conwrt.commands_wifi.build_mgmt_wifi_script")
    @patch("conwrt.commands_wifi._load_config")
    @patch("conwrt.commands_wifi.subprocess.run")
    @patch("conwrt.commands_wifi._detect_ssh_key_path")
    def test_setup_subprocess_error_returns_1(
        self, mock_key, mock_run, mock_load, mock_build, capsys,
    ):
        from conwrt.commands_wifi import cmd_setup_mgmt_wifi
        mock_key.return_value = "/k"
        mock_load.return_value = _make_cfg()
        mock_build.return_value = "script"
        mock_run.side_effect = [
            _mock_result(returncode=1),
            OSError("ssh broken"),
        ]

        result = cmd_setup_mgmt_wifi(_make_wifi_args())

        assert result == 1
        captured = capsys.readouterr()
        assert "Failed to run setup script" in captured.err

    @patch("conwrt.commands_wifi.build_mgmt_wifi_script")
    @patch("conwrt.commands_wifi._load_config")
    @patch("conwrt.commands_wifi.subprocess.run")
    @patch("conwrt.commands_wifi._detect_ssh_key_path")
    def test_setup_nonzero_returncode_propagates(
        self, mock_key, mock_run, mock_load, mock_build, capsys,
    ):
        from conwrt.commands_wifi import cmd_setup_mgmt_wifi
        mock_key.return_value = "/k"
        mock_load.return_value = _make_cfg()
        mock_build.return_value = "script"
        mock_run.side_effect = [
            _mock_result(returncode=1),  # verify before fails
            _mock_result(returncode=42, stderr="uci failed"),  # setup fails
        ]

        result = cmd_setup_mgmt_wifi(_make_wifi_args())

        assert result == 42
        captured = capsys.readouterr()
        assert "uci failed" in captured.err

    @patch("conwrt.commands_wifi.build_mgmt_wifi_script")
    @patch("conwrt.commands_wifi._load_config")
    @patch("conwrt.commands_wifi.subprocess.run")
    @patch("conwrt.commands_wifi._detect_ssh_key_path")
    def test_setup_zero_returncode_with_empty_stderr_returns_1(
        self, mock_key, mock_run, mock_load, mock_build,
    ):
        """If returncode is 0 from `or 1` fallback for empty err, still return 1."""
        from conwrt.commands_wifi import cmd_setup_mgmt_wifi
        mock_key.return_value = "/k"
        mock_load.return_value = _make_cfg()
        mock_build.return_value = "script"
        # setup returns nonzero with no stderr to test the `or 1` fallback
        mock_run.side_effect = [
            _mock_result(returncode=1),
            _mock_result(returncode=0, stdout="ok"),  # setup ok
            _mock_result(returncode=1, stderr="not configured"),  # re-verify fails
        ]

        result = cmd_setup_mgmt_wifi(_make_wifi_args())

        assert result == 1

    @patch("conwrt.commands_wifi.build_mgmt_wifi_script")
    @patch("conwrt.commands_wifi._load_config")
    @patch("conwrt.commands_wifi.subprocess.run")
    @patch("conwrt.commands_wifi._detect_ssh_key_path")
    def test_reverify_fails_returns_1(
        self, mock_key, mock_run, mock_load, mock_build, capsys,
    ):
        """Setup succeeds but re-verify fails -> error."""
        from conwrt.commands_wifi import cmd_setup_mgmt_wifi
        mock_key.return_value = "/k"
        mock_load.return_value = _make_cfg()
        mock_build.return_value = "script"
        mock_run.side_effect = [
            _mock_result(returncode=1),  # before
            _mock_result(returncode=0, stdout="ok"),  # setup
            _mock_result(returncode=1, stderr="not configured"),  # re-verify fails
        ]

        result = cmd_setup_mgmt_wifi(_make_wifi_args())

        assert result == 1
        captured = capsys.readouterr()
        assert "verification failed" in captured.err

    @patch("conwrt.commands_wifi.build_mgmt_wifi_script")
    @patch("conwrt.commands_wifi._load_config")
    @patch("conwrt.commands_wifi.subprocess.run")
    @patch("conwrt.commands_wifi._detect_ssh_key_path")
    def test_passes_correct_ip_to_setup(
        self, mock_key, mock_run, mock_load, mock_build,
    ):
        """The IP in args.ip must flow to ssh_cmd calls."""
        from conwrt.commands_wifi import cmd_setup_mgmt_wifi
        mock_key.return_value = "/k"
        mock_load.return_value = _make_cfg()
        mock_build.return_value = "script"
        mock_run.side_effect = [
            _mock_result(returncode=1),
            _mock_result(returncode=0, stdout="ok"),
            _mock_result(returncode=0),
        ]

        with patch("conwrt.commands_wifi.ssh_cmd") as mock_ssh_cmd:
            mock_ssh_cmd.return_value = ["ssh", "x"]
            cmd_setup_mgmt_wifi(_make_wifi_args(ip="10.20.30.40"))
            # All ssh_cmd calls used the same IP
            for call in mock_ssh_cmd.call_args_list:
                assert call.args[0] == "10.20.30.40"


# ---------------------------------------------------------------------------
# commands_profile.cmd_profile_plan
# ---------------------------------------------------------------------------


class TestCmdProfilePlan:
    @patch("conwrt.commands_profile.print_plan")
    @patch("conwrt.commands_profile.build_plan")
    @patch("conwrt.commands_profile.load_model")
    @patch("conwrt.commands_profile._load_config")
    def test_no_model_id_uses_empty_capabilities(
        self, mock_load, mock_load_model, mock_build, mock_print,
    ):
        from conwrt.commands_profile import cmd_profile_plan
        mock_load.return_value = _make_cfg()
        mock_build.return_value = "PLAN"

        result = cmd_profile_plan(_make_profile_args(model_id=None))

        assert result == 0
        mock_load_model.assert_not_called()
        kw = mock_build.call_args.kwargs
        assert kw["mode"] == "preview"
        assert kw["model_capabilities"] == []
        mock_print.assert_called_once_with("PLAN")

    @patch("conwrt.commands_profile.print_plan")
    @patch("conwrt.commands_profile.build_plan")
    @patch("conwrt.commands_profile.load_model")
    @patch("conwrt.commands_profile._load_config")
    def test_with_model_id_loads_capabilities(
        self, mock_load, mock_load_model, mock_build, mock_print,
    ):
        from conwrt.commands_profile import cmd_profile_plan
        mock_load.return_value = _make_cfg()
        mock_load_model.return_value = {
            "id": "my-model",
            "capabilities": ["usb_storage", "wifi6"],
        }
        mock_build.return_value = "PLAN"

        result = cmd_profile_plan(_make_profile_args(model_id="my-model"))

        assert result == 0
        mock_load_model.assert_called_once_with("my-model")
        assert mock_build.call_args.kwargs["model_capabilities"] == [
            "usb_storage", "wifi6",
        ]

    @patch("conwrt.commands_profile.print_plan")
    @patch("conwrt.commands_profile.build_plan")
    @patch("conwrt.commands_profile.load_model")
    @patch("conwrt.commands_profile._load_config")
    def test_missing_model_warns_and_continues(
        self, mock_load, mock_load_model, mock_build, mock_print, capsys,
    ):
        from conwrt.commands_profile import cmd_profile_plan
        mock_load.return_value = _make_cfg()
        mock_load_model.side_effect = FileNotFoundError("model missing")
        mock_build.return_value = "PLAN"

        result = cmd_profile_plan(_make_profile_args(model_id="missing-model"))

        assert result == 0
        captured = capsys.readouterr()
        assert "Warning" in captured.err
        assert "model missing" in captured.err
        # Falls through with empty capabilities
        assert mock_build.call_args.kwargs["model_capabilities"] == []

    @patch("conwrt.commands_profile.build_plan")
    @patch("conwrt.commands_profile._load_config")
    def test_a_malformed_key_service_reference_is_one_line(
        self, mock_load, mock_build, capsys,
    ):
        """A `secret://kms/` value that is not a reference is refused where
        the plan is built: the preview says it in one line and exits 2."""
        from conwrt.commands_profile import cmd_profile_plan
        from profile.plan import KmsReferenceError

        mock_load.return_value = _make_cfg()
        mock_build.side_effect = KmsReferenceError("[network.ap] key: a value that contains a reference")

        result = cmd_profile_plan(_make_profile_args(model_id=None))

        assert result == 2
        captured = capsys.readouterr()
        assert "✗ [network.ap] key: a value that contains a reference" in captured.err
        assert "Traceback" not in captured.err

    @patch("conwrt.commands_profile.build_plan")
    @patch("conwrt.commands_profile._load_config")
    def test_a_reference_for_the_root_password_is_one_line(
        self, mock_load, mock_build, capsys,
    ):
        from conwrt.commands_profile import cmd_profile_plan
        from profile.plan import KmsReferenceError

        mock_load.side_effect = KmsReferenceError("[password] mode: the root password cannot be a key service reference yet")

        result = cmd_profile_plan(_make_profile_args(model_id=None))

        assert result == 2
        assert "root password cannot be a key service reference" in capsys.readouterr().err
        mock_build.assert_not_called()

    @patch("conwrt.commands_profile.print_plan")
    @patch("conwrt.commands_profile.build_plan")
    @patch("conwrt.commands_profile.load_model")
    @patch("conwrt.commands_profile._load_config")
    def test_model_without_capabilities_uses_empty(
        self, mock_load, mock_load_model, mock_build, mock_print,
    ):
        from conwrt.commands_profile import cmd_profile_plan
        mock_load.return_value = _make_cfg()
        mock_load_model.return_value = {"id": "m"}  # no capabilities key
        mock_build.return_value = "PLAN"

        result = cmd_profile_plan(_make_profile_args(model_id="m"))

        assert result == 0
        assert mock_build.call_args.kwargs["model_capabilities"] == []

    @patch("conwrt.commands_profile.print_plan")
    @patch("conwrt.commands_profile.build_plan")
    @patch("conwrt.commands_profile.load_model")
    @patch("conwrt.commands_profile._load_config")
    def test_always_uses_preview_mode(
        self, mock_load, mock_load_model, mock_build, mock_print,
    ):
        """cmd_profile_plan is the dry-run preview command — always 'preview' mode."""
        from conwrt.commands_profile import cmd_profile_plan
        mock_load.return_value = _make_cfg()
        mock_build.return_value = "P"

        cmd_profile_plan(_make_profile_args())

        assert mock_build.call_args.kwargs["mode"] == "preview"

    @patch("conwrt.commands_profile.print_plan")
    @patch("conwrt.commands_profile.build_plan")
    @patch("conwrt.commands_profile.load_model")
    @patch("conwrt.commands_profile._load_config")
    def test_print_plan_receives_build_result(
        self, mock_load, mock_load_model, mock_build, mock_print,
    ):
        from conwrt.commands_profile import cmd_profile_plan
        mock_load.return_value = _make_cfg()
        mock_build.return_value = {"some": "plan"}

        cmd_profile_plan(_make_profile_args())

        mock_print.assert_called_once_with({"some": "plan"})

    @patch("conwrt.commands_profile.print_plan")
    @patch("conwrt.commands_profile.build_plan")
    @patch("conwrt.commands_profile.load_model")
    @patch("conwrt.commands_profile._load_config")
    def test_passes_cfg_as_first_arg(
        self, mock_load, mock_load_model, mock_build, mock_print,
    ):
        from conwrt.commands_profile import cmd_profile_plan
        cfg = _make_cfg(hostname="x")
        mock_load.return_value = cfg
        mock_build.return_value = "P"

        cmd_profile_plan(_make_profile_args())

        # build_plan(cfg, mode=..., model_capabilities=...)
        assert mock_build.call_args.args[0] is cfg


# ---------------------------------------------------------------------------
# commands_configure._sta_config_from_args / --sta-* wiring
# ---------------------------------------------------------------------------


class TestStaConfigFromArgs:
    def test_none_without_sta_ssid(self):
        from conwrt.commands_configure import _sta_config_from_args
        assert _sta_config_from_args(_make_configure_args(), _make_cfg()) is None

    def test_builds_from_flags(self):
        from conwrt.commands_configure import _sta_config_from_args
        sta = _sta_config_from_args(
            _make_configure_args(sta_ssid="Up", sta_key="pw",
                                 sta_band="5ghz", sta_encryption="sae"),
            _make_cfg(),
        )
        assert (sta.ssid, sta.key, sta.band, sta.encryption) == ("Up", "pw", "5ghz", "sae")

    def test_defaults_band_encryption(self):
        from conwrt.commands_configure import _sta_config_from_args
        sta = _sta_config_from_args(_make_configure_args(sta_ssid="Up"), _make_cfg())
        assert sta.band == "2.4ghz"
        assert sta.encryption == "psk2"
        assert sta.key == ""

    def test_falls_back_to_existing_config_values(self):
        from config import WifiSTAConfig
        from conwrt.commands_configure import _sta_config_from_args
        cfg = _make_cfg(wifi_sta=WifiSTAConfig(band="5ghz", ssid="old",
                                               encryption="sae", key="oldpw"))
        sta = _sta_config_from_args(_make_configure_args(sta_ssid="new"), cfg)
        assert (sta.ssid, sta.band, sta.encryption, sta.key) == ("new", "5ghz", "sae", "oldpw")


class TestCmdConfigureStaOverride:
    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_sta_flags_override_cfg_passed_to_apply(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        cmd_configure(_make_configure_args(
            dry_run=True, sta_ssid="StarGate", sta_key="secret", sta_band="5ghz"))

        cfg_arg = mock_apply.call_args.kwargs["cfg"]
        assert cfg_arg.wifi_sta is not None
        assert cfg_arg.wifi_sta.ssid == "StarGate"
        assert cfg_arg.wifi_sta.key == "secret"
        assert cfg_arg.wifi_sta.band == "5ghz"

    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface")
    @patch("conwrt.commands_configure.log")
    def test_no_sta_flags_leaves_cfg_untouched(
        self, _log, mock_iface, mock_load, mock_resolve, mock_apply,
        mock_install, mock_record,
    ):
        from conwrt.commands_configure import cmd_configure
        cfg = _make_cfg()
        mock_load.return_value = cfg
        mock_resolve.return_value = ("", "/k", "", "", False)
        mock_iface.return_value = "en0"
        mock_apply.return_value = "192.168.1.1"

        cmd_configure(_make_configure_args(dry_run=True))
        assert mock_apply.call_args.kwargs["cfg"] is cfg


# ---------------------------------------------------------------------------
# the root password on the configure path
# ---------------------------------------------------------------------------


class TestTheRootPasswordOnTheConfigurePath:
    """The plan's password step used to set a fresh random password on every
    `configure` (`mode = "random"` draws one each time), replacing whatever
    the unit had. The audit is the only setter on this path now."""

    @patch("conwrt.commands_configure._ensure_root_password", return_value=True)
    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash", return_value="192.168.1.1")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface", return_value="")
    @patch("conwrt.commands_configure.log")
    def test_random_mode_sets_nothing_through_the_plan(
        self, _log, _iface, mock_load, mock_resolve, mock_apply,
            mock_install, mock_record, mock_ensure,
    ):
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)

        assert cmd_configure(_make_configure_args()) == 0

        assert mock_apply.call_args.kwargs["password"] is None
        audit = mock_ensure.call_args.kwargs
        assert audit["provided"] is None and audit["replace"] is False
        assert mock_record.call_args.kwargs["password_set"] is True, \
            "the audit passed, so the unit has a password"

    @patch("conwrt.commands_configure._ensure_root_password", return_value=True)
    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash", return_value="192.168.1.1")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface", return_value="")
    @patch("conwrt.commands_configure.log")
    def test_an_explicit_password_is_a_replacement_and_goes_through_the_audit(
        self, _log, _iface, mock_load, mock_resolve, mock_apply,
            mock_install, mock_record, mock_ensure,
    ):
        """`--password X` is the operator's choice: set, key-proven, recorded first."""
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("op-chosen-pw", "/k", "", "", False)

        assert cmd_configure(_make_configure_args()) == 0

        assert mock_apply.call_args.kwargs["password"] is None, "the plan never sets it"
        audit = mock_ensure.call_args.kwargs
        assert audit["provided"] == "op-chosen-pw" and audit["replace"] is True

    @patch("conwrt.commands_configure._ensure_root_password", return_value=True)
    @patch("conwrt.commands_configure._record_configure_inventory")
    @patch("conwrt.commands_configure._cfg_install_ssh_key")
    @patch("conwrt.commands_configure._apply_profile_post_flash", return_value="192.168.1.1")
    @patch("conwrt.commands_configure._resolve_configure_options")
    @patch("conwrt.commands_configure._load_config")
    @patch("conwrt.commands_configure.auto_detect_interface", return_value="")
    @patch("conwrt.commands_configure.log")
    def test_dry_run_shows_no_password_and_says_what_would_happen(
        self, mock_log, _iface, mock_load, mock_resolve, mock_apply,
            mock_install, mock_record, mock_ensure,
    ):
        """The dry run printed the plan's password step — base64 and all."""
        from conwrt.commands_configure import cmd_configure
        mock_load.return_value = _make_cfg()
        mock_resolve.return_value = ("", "/k", "", "", False)

        assert cmd_configure(_make_configure_args(dry_run=True)) == 0

        assert mock_apply.call_args.kwargs["password"] is None
        mock_ensure.assert_not_called()
        said = " ".join(str(c.args[0]) for c in mock_log.call_args_list)
        assert "root password: set only if the unit has none" in said
        assert "replaced" not in said
