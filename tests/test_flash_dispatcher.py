"""Tests for conwrt.flash_dispatcher — flash orchestration state machine.

Tests every pure function and handler in flash_dispatcher.py using mocks only.
No hardware-mutating code paths (no SSH, network, serial, etc.).
"""
from __future__ import annotations

import itertools
import queue
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import DEFAULT, MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from flash.context import (
    DEFAULT_IP,
    Event,
    State,
    RecoveryContext,
    Timeline,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_profile(**overrides):
    """Build a minimal profile object for testing."""
    defaults = dict(
        name="test-model",
        vendor="TestVendor",
        recovery_ip="192.168.1.1",
        openwrt_ip="192.168.1.1",
        client_ip="192.168.1.2",
        openwrt_client_ip="",
        flash_method="sysupgrade",
        is_serial_tftp=False,
        is_zycast=False,
        is_edgeos_kernel_swap=False,
        is_extreme_rdwr_tftp=False,
        description="Test Model",
        led_pattern="blink",
    )
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


def _make_ctx(state=State.DETECTING, **overrides):
    """Build a minimal RecoveryContext for testing."""
    profile = overrides.pop("profile", None) or _make_profile()
    defaults = dict(
        profile=profile,
        image_path="/tmp/test.bin",
        interface="en0",
        pcap_path="/tmp/test.pcap",
        _say_fn=MagicMock(),
        state=state,
        timeline=Timeline(),
    )
    defaults.update(overrides)
    return RecoveryContext(**defaults)


def _quiet_postflash_chain():
    """Patch the whole post-flash chain at once; yields the mocks by name.

    Same effect as the per-test decorator stacks: no step dials anything."""
    return patch.multiple(
        "conwrt.flash_dispatcher",
        _restore_port_isolation=DEFAULT, _record_inventory=DEFAULT,
        _deploy_tollgate_post_flash=DEFAULT, _register_wireguard_post_flash=DEFAULT,
        _apply_sticker_credentials_post_flash=DEFAULT, _apply_profile_post_flash=DEFAULT,
        _load_config=DEFAULT, _print_timeline=DEFAULT,
    )


# ===================================================================
# FlashModeConfig dataclass
# ===================================================================

class TestFlashModeConfig(TestCase):
    """Tests for the FlashModeConfig dataclass."""

    def test_default_values(self):
        from conwrt.flash_dispatcher import FlashModeConfig
        cfg = FlashModeConfig(initial_state=State.DETECTING)
        self.assertTrue(cfg.pcap_enabled)
        self.assertTrue(cfg.has_monitors)
        self.assertFalse(cfg.setup_interface)
        self.assertIsNone(cfg.cleanup)

    def test_custom_values_override_defaults(self):
        from conwrt.flash_dispatcher import FlashModeConfig
        cleanup = lambda ctx, p, i: None  # noqa: E731
        cfg = FlashModeConfig(
            initial_state=State.WAITING_FOR_POWER_OFF,
            pcap_enabled=False,
            has_monitors=False,
            setup_interface=True,
            cleanup=cleanup,
        )
        self.assertFalse(cfg.pcap_enabled)
        self.assertFalse(cfg.has_monitors)
        self.assertTrue(cfg.setup_interface)
        self.assertIs(cfg.cleanup, cleanup)

    def test_initial_state_is_required(self):
        from conwrt.flash_dispatcher import FlashModeConfig
        with self.assertRaises(TypeError):
            FlashModeConfig()  # type: ignore[call-arg]


# ===================================================================
# FLASH_MODES dict
# ===================================================================

class TestFlashModes(TestCase):
    """Tests for the FLASH_MODES constant dictionary."""

    def setUp(self):
        from conwrt.flash_dispatcher import FLASH_MODES
        self.modes = FLASH_MODES

    def test_six_modes_exist(self):
        expected = {"sysupgrade", "edgeos", "extreme", "serial", "zycast", "uboot"}
        self.assertEqual(set(self.modes.keys()), expected)

    def test_sysupgrade_initial_state(self):
        self.assertEqual(self.modes["sysupgrade"].initial_state, State.SYSUPGRADE_UPLOADING)

    def test_edgeos_initial_state(self):
        self.assertEqual(self.modes["edgeos"].initial_state, State.EDGEOS_STAGE1)

    def test_extreme_initial_state(self):
        self.assertEqual(self.modes["extreme"].initial_state, State.EXTREME_STOCK_PREFLIGHT)

    def test_serial_initial_state(self):
        self.assertEqual(self.modes["serial"].initial_state, State.SERIAL_WAITING_FOR_BOOTMENU)

    def test_zycast_initial_state(self):
        self.assertEqual(self.modes["zycast"].initial_state, State.ZYCAST_WAITING_FOR_DEVICE)

    def test_uboot_initial_state(self):
        self.assertEqual(self.modes["uboot"].initial_state, State.WAITING_FOR_POWER_OFF)

    def test_pcap_disabled_for_sysupgrade(self):
        self.assertFalse(self.modes["sysupgrade"].pcap_enabled)

    def test_pcap_disabled_for_edgeos(self):
        self.assertFalse(self.modes["edgeos"].pcap_enabled)

    def test_pcap_disabled_for_extreme(self):
        self.assertFalse(self.modes["extreme"].pcap_enabled)

    def test_pcap_enabled_for_uboot(self):
        self.assertTrue(self.modes["uboot"].pcap_enabled)

    def test_pcap_enabled_for_zycast(self):
        self.assertTrue(self.modes["zycast"].pcap_enabled)

    def test_has_monitors_false_for_serial(self):
        self.assertFalse(self.modes["serial"].has_monitors)

    def test_has_monitors_true_for_uboot(self):
        self.assertTrue(self.modes["uboot"].has_monitors)

    def test_setup_interface_true_for_uboot(self):
        self.assertTrue(self.modes["uboot"].setup_interface)

    def test_setup_interface_false_for_sysupgrade(self):
        self.assertFalse(self.modes["sysupgrade"].setup_interface)

    def test_extreme_cleanup_is_set(self):
        self.assertIsNotNone(self.modes["extreme"].cleanup)

    def test_serial_cleanup_is_set(self):
        self.assertIsNotNone(self.modes["serial"].cleanup)

    def test_zycast_cleanup_is_set(self):
        self.assertIsNotNone(self.modes["zycast"].cleanup)

    def test_uboot_cleanup_is_set(self):
        self.assertIsNotNone(self.modes["uboot"].cleanup)

    def test_sysupgrade_cleanup_is_none(self):
        self.assertIsNone(self.modes["sysupgrade"].cleanup)


# ===================================================================
# _resolve_flash_mode
# ===================================================================

class TestResolveFlashMode(TestCase):
    """Tests for _resolve_flash_mode decision tree."""

    def setUp(self):
        from conwrt.flash_dispatcher import _resolve_flash_mode
        self.resolve = _resolve_flash_mode
        self.args = SimpleNamespace()

    def test_use_sysupgrade_true_returns_sysupgrade(self):
        profile = _make_profile(is_edgeos_kernel_swap=True)
        result = self.resolve(profile, "openwrt", self.args, use_sysupgrade=True)
        self.assertEqual(result, "sysupgrade")

    def test_use_sysupgrade_overrides_all_profile_attrs(self):
        """sysupgrade takes priority over all profile attributes."""
        profile = _make_profile(
            is_serial_tftp=True,
            is_zycast=True,
            is_edgeos_kernel_swap=True,
            is_extreme_rdwr_tftp=True,
        )
        result = self.resolve(profile, "openwrt", self.args, use_sysupgrade=True)
        self.assertEqual(result, "sysupgrade")

    def test_edgeos_kernel_swap(self):
        profile = _make_profile(is_edgeos_kernel_swap=True)
        result = self.resolve(profile, "unknown", self.args, use_sysupgrade=False)
        self.assertEqual(result, "edgeos")

    def test_extreme_rdwr_tftp(self):
        profile = _make_profile(is_extreme_rdwr_tftp=True)
        result = self.resolve(profile, "unknown", self.args, use_sysupgrade=False)
        self.assertEqual(result, "extreme")

    def test_serial_tftp(self):
        profile = _make_profile(is_serial_tftp=True)
        result = self.resolve(profile, "unknown", self.args, use_sysupgrade=False)
        self.assertEqual(result, "serial")

    def test_zycast(self):
        profile = _make_profile(is_zycast=True)
        result = self.resolve(profile, "unknown", self.args, use_sysupgrade=False)
        self.assertEqual(result, "zycast")

    def test_all_false_returns_uboot(self):
        profile = _make_profile()
        result = self.resolve(profile, "unknown", self.args, use_sysupgrade=False)
        self.assertEqual(result, "uboot")

    def test_netboot_rescue_refuses_with_pi_netboot_pointer(self):
        """#266: never fall through to uboot for a netboot-rescue profile."""
        profile = _make_profile(flash_method="netboot-rescue")
        with self.assertRaises(ValueError) as cm:
            self.resolve(profile, "unknown", self.args, use_sysupgrade=False)
        self.assertIn("pi_netboot", str(cm.exception))

    def test_netboot_rescue_refusal_is_operator_error_not_traceback(self):
        """Review of #294: cmd_flash surfaces the refusal on stderr and
        returns "" (caller exits 1) instead of leaking a ValueError."""
        import contextlib
        import io
        from conwrt.flash_dispatcher import _resolve_flash_mode_or_refuse
        profile = _make_profile(flash_method="netboot-rescue")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            mode = _resolve_flash_mode_or_refuse(
                profile, "unknown", self.args, use_sysupgrade=False)
        self.assertEqual(mode, "")
        self.assertIn("ERROR:", err.getvalue())
        self.assertIn("pi_netboot", err.getvalue())

    def test_netboot_rescue_sysupgrade_state_still_sysupgrades(self):
        profile = _make_profile(flash_method="netboot-rescue")
        result = self.resolve(profile, "openwrt", self.args, use_sysupgrade=True)
        self.assertEqual(result, "sysupgrade")

    def test_priority_edgeos_over_extreme(self):
        """edgeos checked before extreme."""
        profile = _make_profile(is_edgeos_kernel_swap=True, is_extreme_rdwr_tftp=True)
        result = self.resolve(profile, "unknown", self.args, use_sysupgrade=False)
        self.assertEqual(result, "edgeos")

    def test_priority_extreme_over_serial(self):
        """extreme checked before serial."""
        profile = _make_profile(is_extreme_rdwr_tftp=True, is_serial_tftp=True)
        result = self.resolve(profile, "unknown", self.args, use_sysupgrade=False)
        self.assertEqual(result, "extreme")

    def test_priority_serial_over_zycast(self):
        """serial checked before zycast."""
        profile = _make_profile(is_serial_tftp=True, is_zycast=True)
        result = self.resolve(profile, "unknown", self.args, use_sysupgrade=False)
        self.assertEqual(result, "serial")

    def test_boot_state_not_used(self):
        """boot_state parameter is not consulted for the decision."""
        profile = _make_profile()
        r1 = self.resolve(profile, "openwrt", self.args, use_sysupgrade=False)
        r2 = self.resolve(profile, "uboot", self.args, use_sysupgrade=False)
        r3 = self.resolve(profile, "unknown", self.args, use_sysupgrade=False)
        self.assertEqual(r1, "uboot")
        self.assertEqual(r2, "uboot")
        self.assertEqual(r3, "uboot")

    def test_args_not_used(self):
        """args parameter is not consulted for the decision."""
        profile = _make_profile()
        args1 = SimpleNamespace()
        args2 = SimpleNamespace(force_uboot=True)
        r1 = self.resolve(profile, "unknown", args1, use_sysupgrade=False)
        r2 = self.resolve(profile, "unknown", args2, use_sysupgrade=False)
        self.assertEqual(r1, r2)


# ===================================================================
# _extreme_cleanup
# ===================================================================

class TestExtremeCleanup(TestCase):
    """Tests for _extreme_cleanup function."""

    @patch("conwrt.flash_dispatcher.remove_interface_ip")
    @patch("conwrt.flash_dispatcher._cleanup_extreme_tftp_assets")
    def test_always_calls_cleanup_tftp_assets(self, mock_cleanup, mock_remove_ip):
        from conwrt.flash_dispatcher import _extreme_cleanup
        ctx = _make_ctx()
        profile = _make_profile()
        _extreme_cleanup(ctx, profile, "en0")
        mock_cleanup.assert_called_once_with(ctx)

    @patch("conwrt.flash_dispatcher.remove_interface_ip")
    @patch("conwrt.flash_dispatcher._cleanup_extreme_tftp_assets")
    def test_removes_interface_ip_when_different(self, mock_cleanup, mock_remove_ip):
        from conwrt.flash_dispatcher import _extreme_cleanup
        ctx = _make_ctx()
        profile = _make_profile(openwrt_client_ip="10.0.0.1", client_ip="192.168.1.2")
        _extreme_cleanup(ctx, profile, "en0")
        mock_remove_ip.assert_called_once_with("en0", "10.0.0.1", "24")

    @patch("conwrt.flash_dispatcher.remove_interface_ip")
    @patch("conwrt.flash_dispatcher._cleanup_extreme_tftp_assets")
    def test_no_remove_when_openwrt_client_ip_empty(self, mock_cleanup, mock_remove_ip):
        from conwrt.flash_dispatcher import _extreme_cleanup
        ctx = _make_ctx()
        profile = _make_profile(openwrt_client_ip="", client_ip="192.168.1.2")
        _extreme_cleanup(ctx, profile, "en0")
        mock_remove_ip.assert_not_called()

    @patch("conwrt.flash_dispatcher.remove_interface_ip")
    @patch("conwrt.flash_dispatcher._cleanup_extreme_tftp_assets")
    def test_no_remove_when_ips_same(self, mock_cleanup, mock_remove_ip):
        from conwrt.flash_dispatcher import _extreme_cleanup
        ctx = _make_ctx()
        profile = _make_profile(openwrt_client_ip="192.168.1.2", client_ip="192.168.1.2")
        _extreme_cleanup(ctx, profile, "en0")
        mock_remove_ip.assert_not_called()


# ===================================================================
# _uboot_cleanup
# ===================================================================

class TestUbootCleanup(TestCase):
    """Tests for _uboot_cleanup — must not leave the recovery host route behind."""

    @patch("conwrt.flash_dispatcher.remove_interface_ip")
    @patch("conwrt.flash_dispatcher.remove_host_route")
    def test_removes_recovery_host_route(self, mock_route, mock_remove_ip):
        from conwrt.flash_dispatcher import _uboot_cleanup
        ctx = _make_ctx()
        profile = _make_profile(recovery_ip="192.168.1.1")
        _uboot_cleanup(ctx, profile, "en0")
        mock_route.assert_called_once_with("en0", "192.168.1.1")

    @patch("conwrt.flash_dispatcher.interface_addr_is_alias", return_value=True)
    @patch("conwrt.flash_dispatcher.remove_interface_ip")
    @patch("conwrt.flash_dispatcher.remove_host_route")
    def test_removes_alias_when_device_moved_subnet(self, mock_route, mock_remove_ip, mock_alias):
        from conwrt.flash_dispatcher import _uboot_cleanup
        ctx = _make_ctx()
        profile = _make_profile(
            recovery_ip="192.168.1.1", openwrt_ip="192.168.9.1", client_ip="192.168.1.254")
        _uboot_cleanup(ctx, profile, "en0")
        mock_remove_ip.assert_called_once_with("en0", "192.168.1.254", "24")

    @patch("conwrt.flash_dispatcher.interface_addr_is_alias", return_value=True)
    @patch("conwrt.flash_dispatcher.remove_interface_ip")
    @patch("conwrt.flash_dispatcher.remove_host_route")
    def test_keeps_alias_when_device_same_subnet(self, mock_route, mock_remove_ip, mock_alias):
        from conwrt.flash_dispatcher import _uboot_cleanup
        ctx = _make_ctx()
        profile = _make_profile(
            recovery_ip="192.168.1.1", openwrt_ip="192.168.1.1", client_ip="192.168.1.254")
        _uboot_cleanup(ctx, profile, "en0")
        mock_remove_ip.assert_not_called()

    @patch("conwrt.flash_dispatcher.interface_addr_is_alias", return_value=False)
    @patch("conwrt.flash_dispatcher.remove_interface_ip")
    @patch("conwrt.flash_dispatcher.remove_host_route")
    def test_operator_primary_address_never_removed(self, mock_route, mock_remove_ip, mock_alias):
        from conwrt.flash_dispatcher import _uboot_cleanup
        ctx = _make_ctx()
        profile = _make_profile(
            recovery_ip="192.168.1.1", openwrt_ip="192.168.9.1", client_ip="192.168.1.254")
        _uboot_cleanup(ctx, profile, "en0")
        mock_remove_ip.assert_not_called()

    @patch("conwrt.flash_dispatcher.remove_interface_ip")
    @patch("conwrt.flash_dispatcher.remove_host_route")
    def test_no_recovery_ip_skips_route(self, mock_route, mock_remove_ip):
        from conwrt.flash_dispatcher import _uboot_cleanup
        ctx = _make_ctx()
        profile = _make_profile(recovery_ip="")
        _uboot_cleanup(ctx, profile, "en0")
        mock_route.assert_not_called()


# ===================================================================
# _remove_stale_client_aliases
# ===================================================================

class TestRemoveStaleClientAliases(TestCase):
    """Leftover cleanup must only touch alias-style addresses."""

    @patch("conwrt.flash_dispatcher.interface_addr_is_alias", return_value=True)
    @patch("conwrt.flash_dispatcher.remove_interface_ip")
    def test_removes_alias_style_leftovers(self, mock_remove, mock_alias):
        from conwrt.flash_dispatcher import _remove_stale_client_aliases
        profile = _make_profile(client_ip="192.168.0.10", openwrt_client_ip="192.168.1.254")
        _remove_stale_client_aliases("en0", profile)
        mock_remove.assert_any_call("en0", "192.168.0.10", "24")
        mock_remove.assert_any_call("en0", "192.168.1.254", "24")
        self.assertEqual(mock_remove.call_count, 2)

    @patch("conwrt.flash_dispatcher.interface_addr_is_alias", return_value=False)
    @patch("conwrt.flash_dispatcher.remove_interface_ip")
    def test_operator_primary_addresses_survive(self, mock_remove, mock_alias):
        from conwrt.flash_dispatcher import _remove_stale_client_aliases
        profile = _make_profile(client_ip="192.168.1.254", openwrt_client_ip="")
        _remove_stale_client_aliases("en0", profile)
        mock_remove.assert_not_called()

    @patch("conwrt.flash_dispatcher.interface_addr_is_alias", return_value=True)
    @patch("conwrt.flash_dispatcher.remove_interface_ip")
    def test_no_client_ips_no_calls(self, mock_remove, mock_alias):
        from conwrt.flash_dispatcher import _remove_stale_client_aliases
        profile = _make_profile(client_ip="", openwrt_client_ip="")
        _remove_stale_client_aliases("en0", profile)
        mock_remove.assert_not_called()


# ===================================================================
# _serial_cleanup
# ===================================================================

class TestSerialCleanup(TestCase):
    """Tests for _serial_cleanup function."""

    def test_closes_serial_driver(self):
        from conwrt.flash_dispatcher import _serial_cleanup
        driver = MagicMock()
        ctx = _make_ctx()
        ctx._serial_driver = driver
        profile = _make_profile()
        _serial_cleanup(ctx, profile, "en0")
        driver.close.assert_called_once()

    def test_stops_tftp_manager(self):
        from conwrt.flash_dispatcher import _serial_cleanup
        tftp_mgr = MagicMock()
        ctx = _make_ctx()
        ctx._tftp_manager = tftp_mgr
        profile = _make_profile()
        _serial_cleanup(ctx, profile, "en0")
        tftp_mgr.stop.assert_called_once()

    def test_no_error_when_neither_exists(self):
        from conwrt.flash_dispatcher import _serial_cleanup
        ctx = _make_ctx()
        profile = _make_profile()
        # Should not raise
        _serial_cleanup(ctx, profile, "en0")

    def test_closes_both_driver_and_tftp(self):
        from conwrt.flash_dispatcher import _serial_cleanup
        driver = MagicMock()
        tftp_mgr = MagicMock()
        ctx = _make_ctx()
        ctx._serial_driver = driver
        ctx._tftp_manager = tftp_mgr
        profile = _make_profile()
        _serial_cleanup(ctx, profile, "en0")
        driver.close.assert_called_once()
        tftp_mgr.stop.assert_called_once()


# ===================================================================
# _zycast_cleanup
# ===================================================================

class TestZycastCleanup(TestCase):
    """Tests for _zycast_cleanup function."""

    def test_terminates_running_process(self):
        from conwrt.flash_dispatcher import _zycast_cleanup
        proc = MagicMock()
        proc.poll.return_value = None  # still running
        ctx = _make_ctx()
        ctx._zycast_proc = proc
        profile = _make_profile()
        _zycast_cleanup(ctx, profile, "en0")
        proc.terminate.assert_called_once()

    def test_does_not_terminate_exited_process(self):
        from conwrt.flash_dispatcher import _zycast_cleanup
        proc = MagicMock()
        proc.poll.return_value = 0  # already exited
        ctx = _make_ctx()
        ctx._zycast_proc = proc
        profile = _make_profile()
        _zycast_cleanup(ctx, profile, "en0")
        proc.terminate.assert_not_called()

    def test_does_nothing_when_no_process(self):
        from conwrt.flash_dispatcher import _zycast_cleanup
        ctx = _make_ctx()
        ctx._zycast_proc = None
        profile = _make_profile()
        # Should not raise
        _zycast_cleanup(ctx, profile, "en0")

    def test_does_not_terminate_when_poll_returns_nonzero(self):
        from conwrt.flash_dispatcher import _zycast_cleanup
        proc = MagicMock()
        proc.poll.return_value = 1  # exited with error
        ctx = _make_ctx()
        ctx._zycast_proc = proc
        profile = _make_profile()
        _zycast_cleanup(ctx, profile, "en0")
        proc.terminate.assert_not_called()


# ===================================================================
# _resolve_initial_state
# ===================================================================

class TestResolveInitialState(TestCase):
    """Tests for _resolve_initial_state function."""

    def setUp(self):
        from conwrt.flash_dispatcher import _resolve_initial_state
        self.resolve = _resolve_initial_state

    @patch("conwrt.flash_dispatcher.detect_uboot_http", return_value=(True, "HTTP 200"))
    def test_uboot_mode_boot_uboot_http_found(self, mock_detect):
        profile = _make_profile()
        result = self.resolve("uboot", profile, "uboot")
        self.assertEqual(result, State.UBOOT_UPLOADING)

    @patch("conwrt.flash_dispatcher.detect_uboot_http", return_value=(False, ""))
    def test_uboot_mode_boot_uboot_http_not_found(self, mock_detect):
        profile = _make_profile()
        result = self.resolve("uboot", profile, "uboot")
        self.assertEqual(result, State.WAITING_FOR_POWER_OFF)

    @patch("conwrt.flash_dispatcher.detect_uboot_http", return_value=(False, ""))
    def test_uboot_mode_boot_not_uboot_http_not_found(self, mock_detect):
        profile = _make_profile()
        result = self.resolve("uboot", profile, "openwrt")
        self.assertEqual(result, State.WAITING_FOR_POWER_OFF)

    @patch("conwrt.flash_dispatcher.detect_uboot_http", return_value=(True, "HTTP 200"))
    def test_uboot_mode_already_in_recovery_even_when_boot_state_unknown(self, mock_detect):
        profile = _make_profile()
        result = self.resolve("uboot", profile, "unknown")
        self.assertEqual(result, State.UBOOT_UPLOADING)

    def test_extreme_mode_boot_not_stock_extreme(self):
        profile = _make_profile()
        result = self.resolve("extreme", profile, "unknown")
        self.assertEqual(result, State.DETECTING)

    def test_extreme_mode_boot_stock_extreme(self):
        profile = _make_profile()
        result = self.resolve("extreme", profile, "stock-extreme")
        self.assertEqual(result, State.EXTREME_STOCK_PREFLIGHT)

    def test_sysupgrade_mode_returns_initial_state(self):
        profile = _make_profile()
        result = self.resolve("sysupgrade", profile, "openwrt")
        self.assertEqual(result, State.SYSUPGRADE_UPLOADING)

    def test_serial_mode_returns_initial_state(self):
        profile = _make_profile()
        result = self.resolve("serial", profile, "unknown")
        self.assertEqual(result, State.SERIAL_WAITING_FOR_BOOTMENU)

    def test_edgeos_mode_returns_initial_state(self):
        profile = _make_profile()
        result = self.resolve("edgeos", profile, "stock-edgeos")
        self.assertEqual(result, State.EDGEOS_STAGE1)

    @patch("conwrt.flash_dispatcher.detect_uboot_http", return_value=(False, ""))
    def test_uboot_probes_detect_even_when_boot_state_not_uboot(self, mock_detect):
        profile = _make_profile()
        self.resolve("uboot", profile, "openwrt")
        mock_detect.assert_called_once()


# ===================================================================
# _handle_detecting
# ===================================================================

class TestHandleDetecting(TestCase):
    """Tests for _handle_detecting — the boot-state detection handler."""

    def setUp(self):
        from conwrt.flash_dispatcher import _handle_detecting
        self.handler = _handle_detecting

    @patch("conwrt.flash_dispatcher._detect_boot_state", return_value="openwrt")
    def test_openwrt_detected_sysupgrade(self, mock_detect):
        ctx = _make_ctx(state=State.DETECTING, force_uboot=False)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.SYSUPGRADE_UPLOADING)
        self.assertEqual(ctx.boot_state, "openwrt")

    @patch("conwrt.flash_dispatcher._detect_boot_state", return_value="openwrt")
    def test_openwrt_mtd_write_path(self, mock_detect):
        profile = _make_profile(flash_method="mtd-write")
        ctx = _make_ctx(state=State.DETECTING, profile=profile, force_uboot=False)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.SYSUPGRADE_UPLOADING)
        # say_fn should be called with mtd-write message
        say_calls = [c[0][0] for c in ctx._say_fn.call_args_list]
        self.assertTrue(any("mtd-write" in m for m in say_calls))

    @patch("conwrt.flash_dispatcher._detect_boot_state", return_value="openwrt")
    def test_openwrt_force_uboot_skips_sysupgrade(self, mock_detect):
        ctx = _make_ctx(state=State.DETECTING, force_uboot=True)
        eq = queue.Queue()
        self.handler(ctx, eq)
        # force_uboot → falls through to the else branch → WAITING_FOR_POWER_OFF
        self.assertEqual(ctx.state, State.WAITING_FOR_POWER_OFF)

    @patch("conwrt.flash_dispatcher._detect_boot_state", return_value="stock-edgeos")
    def test_stock_edgeos_detected(self, mock_detect):
        ctx = _make_ctx(state=State.DETECTING)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.EDGEOS_STAGE1)

    @patch("conwrt.flash_dispatcher._detect_boot_state", return_value="stock-extreme")
    def test_stock_extreme_detected(self, mock_detect):
        ctx = _make_ctx(state=State.DETECTING)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.EXTREME_STOCK_PREFLIGHT)

    @patch("conwrt.flash_dispatcher._detect_boot_state", return_value="stock-zyxel")
    def test_stock_zyxel_detected(self, mock_detect):
        ctx = _make_ctx(state=State.DETECTING)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.OEM_LOGIN)

    @patch("conwrt.flash_dispatcher._detect_boot_state", return_value="unknown")
    def test_oem_flash_method_prefix(self, mock_detect):
        """flash_method starting with 'oem-' triggers OEM_LOGIN."""
        profile = _make_profile(flash_method="oem-zyxel")
        ctx = _make_ctx(state=State.DETECTING, profile=profile)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.OEM_LOGIN)

    @patch("conwrt.flash_dispatcher._detect_boot_state", return_value="stock-hnap")
    def test_stock_hnap_detected(self, mock_detect):
        ctx = _make_ctx(state=State.DETECTING)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.UBOOT_UPLOADING)

    @patch("conwrt.flash_dispatcher._detect_boot_state", return_value="unknown")
    def test_dlink_hnap_flash_method(self, mock_detect):
        """flash_method='dlink-hnap' triggers UBOOT_UPLOADING even with unknown boot_state."""
        profile = _make_profile(flash_method="dlink-hnap")
        ctx = _make_ctx(state=State.DETECTING, profile=profile)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.UBOOT_UPLOADING)

    @patch("conwrt.flash_dispatcher.detect_uboot_http", return_value=(True, "HTTP 200"))
    @patch("conwrt.flash_dispatcher._detect_boot_state", return_value="uboot")
    def test_uboot_http_already_live(self, mock_detect, mock_uboot_http):
        profile = _make_profile(recovery_ip="192.168.1.1")
        ctx = _make_ctx(state=State.DETECTING, profile=profile)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.UBOOT_UPLOADING)

    @patch("conwrt.flash_dispatcher.detect_uboot_http", return_value=(False, ""))
    @patch("conwrt.flash_dispatcher._detect_boot_state", return_value="uboot")
    def test_uboot_http_not_live(self, mock_detect, mock_uboot_http):
        profile = _make_profile(recovery_ip="192.168.1.1")
        ctx = _make_ctx(state=State.DETECTING, profile=profile)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.WAITING_FOR_POWER_OFF)

    @patch("conwrt.flash_dispatcher._detect_boot_state", return_value="unknown")
    def test_unknown_boot_state_force_uboot(self, mock_detect):
        ctx = _make_ctx(state=State.DETECTING, force_uboot=True)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.WAITING_FOR_POWER_OFF)

    @patch("conwrt.flash_dispatcher._detect_boot_state", return_value="unknown")
    def test_unknown_boot_state_not_force_uboot(self, mock_detect):
        ctx = _make_ctx(state=State.DETECTING, force_uboot=False)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.WAITING_FOR_POWER_OFF)

    @patch("conwrt.flash_dispatcher._detect_boot_state", return_value="openwrt")
    def test_say_fn_called_with_sysupgrade_message(self, mock_detect):
        ctx = _make_ctx(state=State.DETECTING, force_uboot=False)
        eq = queue.Queue()
        self.handler(ctx, eq)
        ctx._say_fn.assert_called()
        say_msg = ctx._say_fn.call_args[0][0]
        self.assertIn("sysupgrade", say_msg.lower())


# ===================================================================
# _handle_sysupgrade_uploading
# ===================================================================

class TestHandleSysupgradeUploading(TestCase):
    """Tests for _handle_sysupgrade_uploading handler."""

    def setUp(self):
        from conwrt.flash_dispatcher import _handle_sysupgrade_uploading
        self.handler = _handle_sysupgrade_uploading
        reader = patch("flash.context._read_boot_id", return_value="boot-a")
        self.read_boot_id = reader.start()
        self.addCleanup(reader.stop)

    @patch("conwrt.flash_dispatcher.sha256_file", return_value="abc123")
    @patch("conwrt.flash_dispatcher._flash_via_sysupgrade", return_value=True)
    def test_sysupgrade_success(self, mock_flash, mock_sha):
        ctx = _make_ctx(state=State.SYSUPGRADE_UPLOADING)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.SYSUPGRADE_REBOOTING)
        self.assertEqual(ctx.sha256_before, "abc123")

    @patch("conwrt.flash_dispatcher._flash_via_sysupgrade", return_value=False)
    def test_sysupgrade_failure(self, mock_flash):
        ctx = _make_ctx(state=State.SYSUPGRADE_UPLOADING)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.FAILED)

    @patch("conwrt.flash_dispatcher.load_model", return_value={
        "flash_methods": {"mtd-write": {"command": "mtd -r write /tmp/fw.bin firmware"}}
    })
    @patch("conwrt.flash_dispatcher.sha256_file", return_value="deadbeef")
    @patch("conwrt.flash_dispatcher._flash_via_mtd_write", return_value=True)
    def test_mtd_write_success(self, mock_mtd, mock_sha, mock_model):
        profile = _make_profile(flash_method="mtd-write", name="test-model")
        ctx = _make_ctx(state=State.SYSUPGRADE_UPLOADING, profile=profile)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.SYSUPGRADE_REBOOTING)
        self.assertEqual(ctx.sha256_before, "deadbeef")
        mock_mtd.assert_called_once()

    @patch("conwrt.flash_dispatcher.load_model", return_value={
        "flash_methods": {"mtd-write": {"command": "custom mtd command"}}
    })
    @patch("conwrt.flash_dispatcher._flash_via_mtd_write", return_value=False)
    def test_mtd_write_failure(self, mock_mtd, mock_model):
        profile = _make_profile(flash_method="mtd-write", name="test-model")
        ctx = _make_ctx(state=State.SYSUPGRADE_UPLOADING, profile=profile)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.FAILED)

    @patch("conwrt.flash_dispatcher.sha256_file", return_value="abc123")
    @patch("conwrt.flash_dispatcher._flash_via_sysupgrade", return_value=True)
    def test_uses_openwrt_ip_when_set(self, mock_flash, mock_sha):
        profile = _make_profile(openwrt_ip="10.0.0.1")
        ctx = _make_ctx(state=State.SYSUPGRADE_UPLOADING, profile=profile)
        eq = queue.Queue()
        self.handler(ctx, eq)
        # Verify the IP passed to _flash_via_sysupgrade
        call_args = mock_flash.call_args
        self.assertEqual(call_args[0][0], "10.0.0.1")

    @patch("conwrt.flash_dispatcher.sha256_file", return_value="abc123")
    @patch("conwrt.flash_dispatcher._flash_via_sysupgrade", return_value=True)
    def test_uses_default_ip_when_openwrt_ip_empty(self, mock_flash, mock_sha):
        profile = _make_profile(openwrt_ip="")
        ctx = _make_ctx(state=State.SYSUPGRADE_UPLOADING, profile=profile)
        eq = queue.Queue()
        self.handler(ctx, eq)
        call_args = mock_flash.call_args
        self.assertEqual(call_args[0][0], DEFAULT_IP)

    @patch("conwrt.flash_dispatcher.sha256_file", return_value="abc123")
    @patch("conwrt.flash_dispatcher._flash_via_sysupgrade", return_value=True)
    def test_reads_the_boot_id_before_the_flash_starts(self, mock_flash, mock_sha):
        order = MagicMock()
        order.attach_mock(self.read_boot_id, "read_boot_id")
        order.attach_mock(mock_flash, "flash")
        ctx = _make_ctx(state=State.SYSUPGRADE_UPLOADING)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual([c[0] for c in order.mock_calls], ["read_boot_id", "flash"])
        self.assertEqual(ctx.pre_flash_boot_id, "boot-a")
        self.assertTrue(ctx.flash_from_running_boot)
        self.assertEqual(self.read_boot_id.call_args[0][0], mock_flash.call_args[0][0])

    @patch("conwrt.flash_dispatcher.sha256_file", return_value="abc123")
    @patch("conwrt.flash_dispatcher._flash_via_sysupgrade", return_value=True)
    def test_flashes_even_when_the_boot_id_cannot_be_read(self, mock_flash, mock_sha):
        self.read_boot_id.return_value = ""
        ctx = _make_ctx(state=State.SYSUPGRADE_UPLOADING)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.SYSUPGRADE_REBOOTING)
        self.assertEqual(ctx.pre_flash_boot_id, "")

    @patch("conwrt.flash_dispatcher.load_model", return_value={
        "flash_methods": {"mtd-write": {"command": "mtd -r write /tmp/fw.bin firmware"}}
    })
    @patch("conwrt.flash_dispatcher.sha256_file", return_value="deadbeef")
    @patch("conwrt.flash_dispatcher._flash_via_mtd_write", return_value=True)
    def test_mtd_write_reads_the_boot_id_first(self, mock_mtd, mock_sha, mock_model):
        profile = _make_profile(flash_method="mtd-write", name="test-model", openwrt_ip="10.0.0.9")
        ctx = _make_ctx(state=State.SYSUPGRADE_UPLOADING, profile=profile)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.read_boot_id.assert_called_once_with("10.0.0.9")
        self.assertEqual(ctx.pre_flash_boot_id, "boot-a")


# ===================================================================
# _handle_sysupgrade_rebooting
# ===================================================================

class TestHandleSysupgradeRebooting(TestCase):
    """Tests for _handle_sysupgrade_rebooting handler."""

    def setUp(self):
        from conwrt.flash_dispatcher import _handle_sysupgrade_rebooting
        self.handler = _handle_sysupgrade_rebooting

    def test_sysupgrade_method(self):
        profile = _make_profile(flash_method="sysupgrade")
        ctx = _make_ctx(state=State.SYSUPGRADE_REBOOTING, profile=profile)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.SYSUPGRADE_BOOTING)
        ctx._say_fn.assert_called_with("Firmware flashing. Do not unplug.")

    def test_mtd_write_method(self):
        profile = _make_profile(flash_method="mtd-write")
        ctx = _make_ctx(state=State.SYSUPGRADE_REBOOTING, profile=profile)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.SYSUPGRADE_BOOTING)
        ctx._say_fn.assert_called_with("Firmware flashing. Do not unplug.")

    def test_state_transitions_to_booting(self):
        ctx = _make_ctx(state=State.SYSUPGRADE_REBOOTING)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.SYSUPGRADE_BOOTING)


# ===================================================================
# _handle_sysupgrade_booting
# ===================================================================

class TestHandleSysupgradeBooting(TestCase):
    """Tests for _handle_sysupgrade_booting handler."""

    def setUp(self):
        from conwrt.flash_dispatcher import _handle_sysupgrade_booting
        self.handler = _handle_sysupgrade_booting

    @patch("conwrt.flash_dispatcher.verify_router")
    @patch("conwrt.flash_dispatcher._wait_for_new_boot", return_value=True)
    def test_reboot_success_marks_complete(self, mock_wait, mock_verify):
        profile = _make_profile(openwrt_ip="192.168.1.1")
        ctx = _make_ctx(state=State.SYSUPGRADE_BOOTING, profile=profile)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.COMPLETE)

    @patch("conwrt.flash_dispatcher._wait_for_new_boot", return_value=False)
    def test_reboot_failure_sets_failed(self, mock_wait):
        ctx = _make_ctx(state=State.SYSUPGRADE_BOOTING)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.FAILED)

    @patch("conwrt.flash_dispatcher.verify_router")
    @patch("conwrt.flash_dispatcher._wait_for_new_boot", return_value=True)
    def test_uses_correct_openwrt_ip(self, mock_wait, mock_verify):
        profile = _make_profile(openwrt_ip="10.0.0.5")
        ctx = _make_ctx(state=State.SYSUPGRADE_BOOTING, profile=profile)
        eq = queue.Queue()
        self.handler(ctx, eq)
        mock_wait.assert_called_once_with("10.0.0.5", old_boot_id="", install_processes=())

    @patch("conwrt.flash_dispatcher.verify_router")
    @patch("conwrt.flash_dispatcher._wait_for_new_boot", return_value=True)
    def test_uses_default_ip_when_openwrt_ip_empty(self, mock_wait, mock_verify):
        profile = _make_profile(openwrt_ip="")
        ctx = _make_ctx(state=State.SYSUPGRADE_BOOTING, profile=profile)
        eq = queue.Queue()
        self.handler(ctx, eq)
        mock_wait.assert_called_once_with(DEFAULT_IP, old_boot_id="", install_processes=())

    @patch("conwrt.flash_dispatcher.verify_router")
    @patch("conwrt.flash_dispatcher._wait_for_new_boot", return_value=True)
    def test_prefers_post_flash_ip_over_override(self, mock_wait, mock_verify):
        """sysupgrade -n + --ip: poll the model default, not the pre-flash override."""
        profile = _make_profile(openwrt_ip="10.0.0.5", post_flash_ip="192.168.1.1")
        ctx = _make_ctx(state=State.SYSUPGRADE_BOOTING, profile=profile)
        eq = queue.Queue()
        self.handler(ctx, eq)
        mock_wait.assert_called_once_with("192.168.1.1", old_boot_id="", install_processes=())
        self.assertEqual(ctx.state, State.COMPLETE)

    @patch("conwrt.flash_dispatcher.verify_router")
    @patch("conwrt.flash_dispatcher._wait_for_new_boot", return_value=True)
    def test_success_verifies_at_post_flash_ip(self, mock_wait, mock_verify):
        """mark_success → verify_router targets the post-flash address."""
        profile = _make_profile(openwrt_ip="10.0.0.5", post_flash_ip="192.168.1.1")
        ctx = _make_ctx(state=State.SYSUPGRADE_BOOTING, profile=profile)
        eq = queue.Queue()
        self.handler(ctx, eq)
        mock_verify.assert_called_once()
        self.assertEqual(mock_verify.call_args[0][0], "192.168.1.1")

    @patch("conwrt.flash_dispatcher._wait_for_new_boot", return_value=False)
    def test_failure_calls_say_fn(self, mock_wait):
        ctx = _make_ctx(state=State.SYSUPGRADE_BOOTING)
        eq = queue.Queue()
        self.handler(ctx, eq)
        say_msg = ctx._say_fn.call_args[0][0]
        self.assertIn("did not come back", say_msg)

    @patch("conwrt.flash_dispatcher.verify_router")
    @patch("conwrt.flash_dispatcher._wait_for_new_boot", return_value=True)
    def test_passes_the_boot_id_from_before_the_flash(self, mock_wait, mock_verify):
        ctx = _make_ctx(state=State.SYSUPGRADE_BOOTING, pre_flash_boot_id="boot-a")
        eq = queue.Queue()
        self.handler(ctx, eq)
        mock_wait.assert_called_once_with("192.168.1.1", old_boot_id="boot-a", install_processes=())
        self.assertEqual(ctx.state, State.COMPLETE)


class _FakeUnit:
    """Answers each probe with the next scripted answer, "" once the script is spent.

    An answer is the boot id, or a ``(boot_id, processes)`` pair with the
    command lines the unit runs then: its install process is running when one
    of the names the wait looks for is a whole word on a line, the way the
    unit's own ``ps w | grep -w`` sees it. ``None`` instead of a list: the
    process list cannot be read.
    """

    def __init__(self, script):
        self.answers = list(script)
        self.reads = 0

    def _next(self):
        self.reads += 1
        return self.answers.pop(0) if self.answers else ""

    def read(self, device_ip):
        answer = self._next()
        return answer[0] if isinstance(answer, tuple) else answer

    def probe(self, device_ip, install_processes=()):
        answer = self._next()
        if not isinstance(answer, tuple):
            return answer, None
        boot_id, processes = answer
        running = None
        if processes is not None:
            words = {word for line in processes for word in re.split(r"[\W_]+", line)}
            running = bool(words.intersection(install_processes))
        return boot_id, running


class TestSysupgradeRebootGate(TestCase):
    """Uploading, rebooting and booting in sequence against a scripted unit."""

    MTD_COMMAND = "mtd write /tmp/firmware.bin firmware"

    def _run(self, unit, flash_method="sysupgrade", mtd_command=MTD_COMMAND):
        from conwrt.flash_dispatcher import (
            _handle_sysupgrade_booting, _handle_sysupgrade_rebooting, _handle_sysupgrade_uploading,
        )
        clock = itertools.count(0, 10)
        profile = _make_profile(flash_method=flash_method)
        eq = queue.Queue()
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            patch("conwrt.flash_dispatcher._flash_via_sysupgrade", return_value=True),
            patch("conwrt.flash_dispatcher._flash_via_mtd_write", return_value=True),
            patch("conwrt.flash_dispatcher.load_model",
                  return_value={"flash_methods": {"mtd-write": {"command": mtd_command}}}),
            patch("flash.context._read_boot_id", side_effect=unit.read),
            patch("conwrt.flash_utils._read_boot_state", side_effect=unit.probe),
            patch("conwrt.flash_utils.ts", side_effect=lambda: next(clock)),
            patch("conwrt.flash_utils.time.sleep"),
            patch("conwrt.flash_utils.log") as logged,
            patch("conwrt.flash_dispatcher.verify_router") as verify,
        ):
            image = Path(tmpdir) / "test.bin"
            image.write_bytes(b"\x00" * 1024)
            ctx = _make_ctx(state=State.SYSUPGRADE_UPLOADING, profile=profile, image_path=str(image))
            _handle_sysupgrade_uploading(ctx, eq)
            _handle_sysupgrade_rebooting(ctx, eq)
            _handle_sysupgrade_booting(ctx, eq)
        messages = " ".join(str(c.args[0]) for c in logged.call_args_list)
        return ctx, verify, messages

    def test_a_unit_that_stays_up_through_the_flash_window_is_not_complete(self):
        unit = _FakeUnit(["boot-a"] * 100)
        ctx, verify, _messages = self._run(unit)
        self.assertEqual(ctx.pre_flash_boot_id, "boot-a")
        self.assertEqual(ctx.state, State.FAILED)
        verify.assert_not_called()

    def test_a_unit_that_reboots_is_complete(self):
        unit = _FakeUnit(["boot-a", "boot-a", "boot-a", "", "", "boot-b"])
        ctx, verify, _messages = self._run(unit)
        self.assertEqual(ctx.state, State.COMPLETE)
        verify.assert_called_once()
        self.assertEqual(unit.reads, 6)

    def _failed_while(self, processes):
        """The unit keeps answering on its old boot with *processes* running."""
        unit = _FakeUnit([("boot-a", processes)] * 100)
        ctx, verify, messages = self._run(unit)
        self.assertEqual(ctx.state, State.FAILED)
        verify.assert_not_called()
        self.assertGreater(unit.reads, 10)
        self.assertNotIn("No install process is running", messages)
        return unit

    def _failed_once_done(self, processes, **run):
        """The unit runs *processes* for three polls, then nothing, and never
        reboots: the wait ends two polls after the process is gone."""
        unit = _FakeUnit([("boot-a", processes)] * 4 + [("boot-a", [])] * 10)
        ctx, verify, messages = self._run(unit, **run)
        self.assertEqual(ctx.state, State.FAILED)
        verify.assert_not_called()
        self.assertEqual(unit.reads, 6)
        self.assertIn("No install process is running and the boot id is still the one from before the flash",
                      messages)

    def test_an_install_that_exits_without_a_reboot_ends_the_wait_early(self):
        """A rejected image: sysupgrade is gone at once and the unit stays up."""
        unit = _FakeUnit([("boot-a", [])] * 10)
        ctx, verify, messages = self._run(unit)
        self.assertEqual(ctx.install_processes, ("sysupgrade",))
        self.assertEqual(ctx.state, State.FAILED)
        verify.assert_not_called()
        self.assertEqual(unit.reads, 3)
        self.assertIn("the flash did not take effect", messages)

    def test_a_unit_still_running_sysupgrade_is_not_failed_early(self):
        self._failed_while(["/bin/sh /sbin/sysupgrade -n /tmp/test.bin"])

    def test_a_unit_whose_process_list_cannot_be_read_is_not_failed_early(self):
        self._failed_while(None)

    def test_an_install_process_that_shows_again_keeps_the_wait_going(self):
        unit = _FakeUnit([("boot-a", [] if n % 2 else ["sysupgrade -n /tmp/test.bin"]) for n in range(100)])
        ctx, verify, messages = self._run(unit)
        self.assertEqual(ctx.state, State.FAILED)
        self.assertGreater(unit.reads, 10)
        self.assertNotIn("No install process is running", messages)

    def test_an_mtd_write_without_a_reboot_ends_the_wait_once_the_write_is_done(self):
        self._failed_once_done(["mtd write /tmp/test.bin firmware"], flash_method="mtd-write")

    def test_a_unit_still_running_its_mtd_write_is_not_failed_early(self):
        unit = _FakeUnit([("boot-a", ["mtd write /tmp/test.bin firmware"])] * 100)
        ctx, verify, messages = self._run(unit, flash_method="mtd-write")
        self.assertEqual(ctx.install_processes, ("mtd",))
        self.assertEqual(ctx.state, State.FAILED)
        self.assertGreater(unit.reads, 10)
        self.assertNotIn("No install process is running", messages)

    def test_a_custom_mtd_command_is_looked_for_by_its_own_tool(self):
        command = "dd if=/tmp/test.bin of=/dev/mtd3"
        self._failed_once_done(["dd if=/tmp/test.bin of=/dev/mtd3"], flash_method="mtd-write", mtd_command=command)


class TestFlashFromRunningBootRebootGate(TestCase):
    """Every flow that starts a flash from a running system ends in the
    OPENWRT_BOOTING boot-id gate (#1080), which ends early once the flow's
    install process is gone and the unit still runs the old boot (#1083)."""

    # What each flow leaves on the unit while it writes
    WRITING = {
        "oem-http": ["sysupgrade -n /tmp/sysupgrade.bin"],
        "oem-ftp": ["mtd write /tmp/sysupgrade.bin firmware"],
        "edgeos": ["dd of=/dev/mmcblk0p2 bs=4096"],
        "extreme": ["sysupgrade -n /tmp/sysupgrade.bin"],
    }

    def _flows(self):
        """The real first steps of the flows, their network calls stubbed."""
        from flash.oem_handlers import get_oem_install_processes, oem_reboot_wait_and_install
        from conwrt.handlers_edgeos import _handle_edgeos_stage2_flashing
        from conwrt.extreme import _handle_extreme_sysupgrade_flashing

        def oem_install(method):
            def install(ctx, eq):
                with (
                    patch("flash.oem_handlers.check_ssh", return_value=True),
                    patch("flash.oem_handlers.time.sleep"),
                ):
                    ctx.state = oem_reboot_wait_and_install(
                        ctx, ctx.profile.openwrt_ip, MagicMock(return_value=True),
                        get_oem_install_processes(method))
            return install

        def edgeos_flash(ctx, eq):
            with (
                patch("conwrt.handlers_edgeos.ts", return_value=4000.0),
                patch("conwrt.handlers_edgeos.ssh_cmd", return_value=["ssh", "flash"]),
                patch("conwrt.handlers_edgeos.subprocess.run",
                      return_value=MagicMock(stdout="Flash complete", stderr="", returncode=0)),
            ):
                _handle_edgeos_stage2_flashing(ctx, eq)

        def extreme_flash(ctx, eq):
            with (
                patch("platform_utils.detect_platform", return_value="linux"),
                patch("conwrt.extreme._extreme_openwrt_ssh",
                      return_value=MagicMock(returncode=0, stdout="Commencing upgrade", stderr="")),
            ):
                _handle_extreme_sysupgrade_flashing(ctx, eq)

        return {"oem-http": oem_install("oem-http"), "oem-ftp": oem_install("oem-ftp"),
                "edgeos": edgeos_flash, "extreme": extreme_flash}

    def _flash_then_wait(self, start_flash, unit):
        """Run the real start of the flash and then the OPENWRT_BOOTING wait against *unit*.

        The still-running unit answers SSH at once, the way the old wait liked it.
        """
        from conwrt.flash_dispatcher import _handle_openwrt_booting
        clock = itertools.count(0, 10)
        profile = _make_profile(flash_time_seconds=120, boot_partition="/dev/mmcblk0p1",
                                kernel_path="/vmlinux", md5_path="/vmlinux.md5")
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            patch("flash.context._read_boot_id", side_effect=unit.read),
            patch("conwrt.flash_utils._read_boot_state", side_effect=unit.probe),
            patch("conwrt.flash_utils.ts", side_effect=lambda: next(clock)),
            patch("conwrt.flash_utils.time.sleep"),
            patch("conwrt.flash_utils.log") as logged,
            patch("conwrt.flash_dispatcher.SSHMonitor") as monitor,
            patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=Event.SSH_UP) as old_wait,
            patch("conwrt.flash_dispatcher.verify_router") as verify,
        ):
            image = Path(tmpdir) / "sysupgrade.bin"
            image.write_bytes(b"\x00" * 1024)
            ctx = _make_ctx(profile=profile, image_path=str(image))
            eq = queue.Queue()
            start_flash(ctx, eq)
            self.assertEqual(ctx.state, State.OPENWRT_BOOTING)
            _handle_openwrt_booting(ctx, eq)
        messages = " ".join(str(c.args[0]) for c in logged.call_args_list)
        return ctx, verify, monitor, old_wait, messages

    def _not_complete(self, name, unit, reads):
        ctx, verify, monitor, old_wait, messages = self._flash_then_wait(self._flows()[name], unit)
        self.assertEqual(ctx.pre_flash_boot_id, "boot-a")
        self.assertEqual(ctx.state, State.FAILED)
        verify.assert_not_called()
        monitor.assert_not_called()
        old_wait.assert_not_called()
        self.assertEqual(unit.reads, reads)
        return ctx, messages

    def test_a_unit_that_never_reboots_is_not_complete(self):
        for name in self._flows():
            with self.subTest(flow=name):
                self._not_complete(name, _FakeUnit(["boot-a"] * 100), 90)

    def test_a_unit_that_reboots_is_complete(self):
        for name in self._flows():
            with self.subTest(flow=name):
                _ctx, verify, monitor, old_wait, _messages = self._flash_then_wait(
                    self._flows()[name], _FakeUnit(["boot-a", "", "boot-b"]))
                self.assertEqual(_ctx.state, State.COMPLETE)
                verify.assert_called_once()
                monitor.assert_not_called()
                old_wait.assert_not_called()

    def test_an_install_that_exits_without_a_reboot_ends_the_wait_early(self):
        for name, processes in self.WRITING.items():
            with self.subTest(flow=name):
                unit = _FakeUnit([("boot-a", processes)] * 2 + [("boot-a", [])] * 10)
                ctx, messages = self._not_complete(name, unit, 4)
                self.assertIn("No install process is running and the boot id is still the one from before the flash",
                              messages)

    def test_a_unit_still_writing_is_not_failed_early(self):
        for name, processes in self.WRITING.items():
            with self.subTest(flow=name):
                unit = _FakeUnit([("boot-a", processes)] * 100)
                _ctx, messages = self._not_complete(name, unit, 90)
                self.assertNotIn("No install process is running", messages)

    def test_the_edgeos_sync_after_the_write_is_not_the_end_of_the_flash(self):
        unit = _FakeUnit([("boot-a", self.WRITING["edgeos"])] * 3 + [("boot-a", ["sync"])] * 100)
        _ctx, messages = self._not_complete("edgeos", unit, 90)

    def test_a_unit_whose_process_list_cannot_be_read_is_not_failed_early(self):
        for name in self._flows():
            with self.subTest(flow=name):
                unit = _FakeUnit([("boot-a", None)] * 100)
                _ctx, messages = self._not_complete(name, unit, 90)
                self.assertNotIn("No install process is running", messages)

    def test_an_install_process_that_shows_again_keeps_the_wait_going(self):
        for name, processes in self.WRITING.items():
            with self.subTest(flow=name):
                unit = _FakeUnit([("boot-a", [] if n % 2 else processes) for n in range(100)])
                _ctx, messages = self._not_complete(name, unit, 90)
                self.assertNotIn("No install process is running", messages)


# ===================================================================
# _handle_rebooting
# ===================================================================

class TestHandleRebooting(TestCase):
    """Tests for _handle_rebooting — 2-phase event loop handler."""

    def setUp(self):
        from conwrt.flash_dispatcher import _handle_rebooting
        self.handler = _handle_rebooting

    @patch("conwrt.flash_dispatcher.verify_router")
    @patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=Event.LINK_UP)
    def test_phase1_link_up_proceeds(self, mock_wait, mock_verify):
        """LINK_UP in phase 1 proceeds to phase 2."""
        ctx = _make_ctx(state=State.REBOOTING)
        eq = queue.Queue()
        # Phase 2: put SSH_UP event immediately
        eq.put((Event.SSH_UP, time.time(), ""))
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.COMPLETE)

    @patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=None)
    def test_phase1_timeout_fails(self, mock_wait):
        """Phase 1 timeout → FAILED."""
        ctx = _make_ctx(state=State.REBOOTING)
        eq = queue.Queue()
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.FAILED)

    @patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=Event.LINK_UP)
    def test_phase2_icmpv6_sets_openwrt_booting(self, mock_wait):
        """ICMPV6_FROM_ROUTER in phase 2 → OPENWRT_BOOTING."""
        ctx = _make_ctx(state=State.REBOOTING)
        eq = queue.Queue()
        eq.put((Event.ICMPV6_FROM_ROUTER, time.time(), ""))
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.OPENWRT_BOOTING)

    @patch("conwrt.flash_dispatcher.verify_router")
    @patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=Event.LINK_UP)
    def test_phase2_ssh_up_sets_complete(self, mock_wait, mock_verify):
        """SSH_UP in phase 2 → COMPLETE."""
        ctx = _make_ctx(state=State.REBOOTING)
        eq = queue.Queue()
        eq.put((Event.SSH_UP, time.time(), ""))
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.COMPLETE)

    @patch("conwrt.flash_dispatcher.verify_router")
    @patch("conwrt.flash_dispatcher.check_ssh", return_value=True)
    @patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=Event.LINK_UP)
    def test_phase2_ssh_poll_success(self, mock_wait, mock_ssh, mock_verify):
        """check_ssh succeeds during phase 2 polling → COMPLETE.

        A LINK_UP event is pre-seeded so eq.get returns instantly; phase 2
        ignores LINK_UP while still in REBOOTING state."""
        ctx = _make_ctx(state=State.REBOOTING)
        eq = queue.Queue()
        eq.put((Event.LINK_UP, time.time(), ""))
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.COMPLETE)

    @patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=Event.LINK_UP)
    def test_phase2_says_link_detected(self, mock_wait):
        """After LINK_UP, say_fn is called with link detected message."""
        ctx = _make_ctx(state=State.REBOOTING)
        eq = queue.Queue()
        eq.put((Event.ICMPV6_FROM_ROUTER, time.time(), ""))
        self.handler(ctx, eq)
        say_messages = [c[0][0] for c in ctx._say_fn.call_args_list]
        self.assertTrue(any("Link detected" in m for m in say_messages))

    @patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=Event.LINK_UP)
    def test_phase1_says_rebooting_message(self, mock_wait):
        """Initial say_fn call with rebooting message."""
        ctx = _make_ctx(state=State.REBOOTING)
        eq = queue.Queue()
        eq.put((Event.ICMPV6_FROM_ROUTER, time.time(), ""))
        self.handler(ctx, eq)
        first_call = ctx._say_fn.call_args_list[0]
        self.assertIn("rebooting", first_call[0][0].lower())

    @patch("conwrt.flash_dispatcher.verify_router")
    @patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=Event.LINK_UP)
    def test_phase2_ssh_up_calls_verify_router(self, mock_wait, mock_verify):
        """SSH_UP event triggers verify_router."""
        ctx = _make_ctx(state=State.REBOOTING)
        eq = queue.Queue()
        eq.put((Event.SSH_UP, time.time(), ""))
        self.handler(ctx, eq)
        mock_verify.assert_called_once()

    @patch("conwrt.flash_dispatcher.check_ssh", return_value=False)
    @patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=Event.LINK_UP)
    def test_phase2_link_up_ignored_while_rebooting(self, mock_wait, mock_ssh):
        """LINK_UP during phase 2 is a no-op; a later ICMPv6 still breaks out."""
        ctx = _make_ctx(state=State.REBOOTING)
        eq = queue.Queue()
        eq.put((Event.LINK_UP, time.time(), ""))
        eq.put((Event.ICMPV6_FROM_ROUTER, time.time(), ""))
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.OPENWRT_BOOTING)

    @patch("conwrt.flash_dispatcher.check_ssh", return_value=False)
    @patch("conwrt.flash_dispatcher.ts", side_effect=[100.0, 701.0])
    @patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=Event.LINK_UP)
    def test_phase2_timeout_sets_failed(self, mock_wait, mock_ts, mock_ssh):
        """No ICMPv6/SSH within 600s after link up → FAILED."""
        ctx = _make_ctx(state=State.REBOOTING)
        eq = queue.Queue()
        eq.put((Event.LINK_UP, time.time(), ""))
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.FAILED)
        say_messages = [c[0][0] for c in ctx._say_fn.call_args_list]
        self.assertTrue(any("longer than expected" in m for m in say_messages))


# ===================================================================
# _handle_openwrt_booting
# ===================================================================

class TestHandleOpenwrtBooting(TestCase):
    """Tests for _handle_openwrt_booting handler."""

    def setUp(self):
        from conwrt.flash_dispatcher import _handle_openwrt_booting
        self.handler = _handle_openwrt_booting

    @patch("conwrt.flash_dispatcher.verify_router")
    @patch("conwrt.flash_dispatcher.SSHMonitor")
    @patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=Event.SSH_UP)
    def test_ssh_up_marks_complete(self, mock_wait, mock_ssh_mon, mock_verify):
        ctx = _make_ctx(state=State.OPENWRT_BOOTING)
        eq = queue.Queue()
        mock_ssh_inst = MagicMock()
        mock_ssh_mon.return_value = mock_ssh_inst
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.COMPLETE)
        mock_ssh_inst.stop.assert_called_once()

    @patch("conwrt.flash_dispatcher.check_ssh", return_value=True)
    @patch("conwrt.flash_dispatcher.verify_router")
    @patch("conwrt.flash_dispatcher.SSHMonitor")
    @patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=Event.LINK_UP)
    def test_link_up_fallback_ssh_success(self, mock_wait, mock_ssh_mon, mock_verify, mock_check):
        """LINK_UP + check_ssh succeeds → COMPLETE."""
        ctx = _make_ctx(state=State.OPENWRT_BOOTING)
        eq = queue.Queue()
        mock_ssh_inst = MagicMock()
        mock_ssh_mon.return_value = mock_ssh_inst
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.COMPLETE)

    @patch("conwrt.flash_dispatcher.check_ssh", return_value=False)
    @patch("conwrt.flash_dispatcher.SSHMonitor")
    @patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=Event.LINK_UP)
    def test_link_up_fallback_ssh_fails(self, mock_wait, mock_ssh_mon, mock_check):
        """LINK_UP + check_ssh fails → FAILED."""
        ctx = _make_ctx(state=State.OPENWRT_BOOTING)
        eq = queue.Queue()
        mock_ssh_inst = MagicMock()
        mock_ssh_mon.return_value = mock_ssh_inst
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.FAILED)

    @patch("conwrt.flash_dispatcher.check_ssh", return_value=False)
    @patch("conwrt.flash_dispatcher.SSHMonitor")
    @patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=None)
    def test_timeout_fails(self, mock_wait, mock_ssh_mon, mock_check):
        """Timeout → FAILED."""
        ctx = _make_ctx(state=State.OPENWRT_BOOTING)
        eq = queue.Queue()
        mock_ssh_inst = MagicMock()
        mock_ssh_mon.return_value = mock_ssh_inst
        self.handler(ctx, eq)
        self.assertEqual(ctx.state, State.FAILED)

    @patch("conwrt.flash_dispatcher.verify_router")
    @patch("conwrt.flash_dispatcher.SSHMonitor")
    @patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=Event.SSH_UP)
    def test_ssh_monitor_started_and_stopped(self, mock_wait, mock_ssh_mon, mock_verify):
        ctx = _make_ctx(state=State.OPENWRT_BOOTING)
        eq = queue.Queue()
        mock_ssh_inst = MagicMock()
        mock_ssh_mon.return_value = mock_ssh_inst
        self.handler(ctx, eq)
        mock_ssh_inst.run.assert_called_once()
        mock_ssh_inst.stop.assert_called_once()

    @patch("conwrt.flash_dispatcher._wait_for_new_boot")
    @patch("conwrt.flash_dispatcher.verify_router")
    @patch("conwrt.flash_dispatcher.SSHMonitor")
    @patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=Event.SSH_UP)
    def test_after_a_bootloader_flash_the_first_answer_counts(self, mock_wait, mock_ssh_mon, mock_verify,
                                                              mock_new_boot):
        ctx = _make_ctx(state=State.OPENWRT_BOOTING)
        self.handler(ctx, queue.Queue())
        self.assertEqual(ctx.state, State.COMPLETE)
        mock_new_boot.assert_not_called()


class TestOpenwrtBootingRebootGate(TestCase):
    """OPENWRT_BOOTING after a flash that was started from a running system (#1080)."""

    def setUp(self):
        from conwrt.flash_dispatcher import _handle_openwrt_booting
        self.handler = _handle_openwrt_booting

    def _boot(self, unit, **ctx_fields):
        clock = itertools.count(0, 10)
        ctx = _make_ctx(state=State.OPENWRT_BOOTING, **ctx_fields)
        with (
            patch("conwrt.flash_utils._read_boot_state", side_effect=unit.probe),
            patch("conwrt.flash_utils.ts", side_effect=lambda: next(clock)),
            patch("conwrt.flash_utils.time.sleep"),
            patch("conwrt.flash_dispatcher.SSHMonitor") as monitor,
            patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=Event.SSH_UP) as old_wait,
            patch("conwrt.flash_dispatcher.verify_router") as verify,
        ):
            self.handler(ctx, queue.Queue())
        return ctx, verify, monitor, old_wait

    def test_a_unit_still_on_the_boot_it_was_flashed_from_is_not_complete(self):
        unit = _FakeUnit(["boot-a"] * 100)
        ctx, verify, monitor, old_wait = self._boot(unit, pre_flash_boot_id="boot-a", flash_from_running_boot=True)
        self.assertEqual(ctx.state, State.FAILED)
        verify.assert_not_called()
        monitor.assert_not_called()
        old_wait.assert_not_called()

    def test_a_unit_that_reboots_is_complete(self):
        unit = _FakeUnit(["boot-a", "", "boot-b"])
        ctx, verify, monitor, old_wait = self._boot(unit, pre_flash_boot_id="boot-a", flash_from_running_boot=True)
        self.assertEqual(ctx.state, State.COMPLETE)
        verify.assert_called_once()
        monitor.assert_not_called()

    def test_an_unreadable_boot_id_does_not_let_the_old_boot_count(self):
        unit = _FakeUnit(["boot-a"] * 100)
        ctx, verify, monitor, old_wait = self._boot(unit, pre_flash_boot_id="", flash_from_running_boot=True)
        self.assertEqual(ctx.state, State.FAILED)
        verify.assert_not_called()
        monitor.assert_not_called()

    def test_an_unreadable_boot_id_accepts_a_drop_and_return(self):
        unit = _FakeUnit(["boot-a", "boot-a", "", "boot-a"])
        ctx, verify, monitor, old_wait = self._boot(unit, pre_flash_boot_id="", flash_from_running_boot=True)
        self.assertEqual(ctx.state, State.COMPLETE)
        verify.assert_called_once()

    def test_a_recorded_boot_id_gates_without_the_flag(self):
        unit = _FakeUnit(["boot-a"] * 100)
        ctx, verify, monitor, old_wait = self._boot(unit, pre_flash_boot_id="boot-a", flash_from_running_boot=False)
        self.assertEqual(ctx.state, State.FAILED)
        monitor.assert_not_called()

    @patch("conwrt.flash_dispatcher.verify_router")
    @patch("conwrt.flash_dispatcher._wait_for_new_boot", return_value=True)
    @patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=Event.SSH_UP)
    def test_the_wait_is_told_the_address_and_the_boot_id(self, mock_old_wait, mock_wait, mock_verify):
        profile = _make_profile(openwrt_ip="10.0.0.5")
        ctx = _make_ctx(state=State.OPENWRT_BOOTING, profile=profile,
                        pre_flash_boot_id="boot-a", flash_from_running_boot=True)
        self.handler(ctx, queue.Queue())
        mock_wait.assert_called_once_with("10.0.0.5", old_boot_id="boot-a", install_processes=())
        mock_old_wait.assert_not_called()
        self.assertEqual(ctx.state, State.COMPLETE)

    @patch("conwrt.flash_dispatcher.verify_router")
    @patch("conwrt.flash_dispatcher._wait_for_new_boot", return_value=True)
    @patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=Event.SSH_UP)
    def test_the_wait_is_told_what_the_flash_left_running(self, mock_old_wait, mock_wait, mock_verify):
        ctx = _make_ctx(state=State.OPENWRT_BOOTING, flash_from_running_boot=True,
                        pre_flash_boot_id="boot-a", install_processes=("dd", "sync"))
        self.handler(ctx, queue.Queue())
        mock_wait.assert_called_once_with("192.168.1.1", old_boot_id="boot-a", install_processes=("dd", "sync"))
        self.assertEqual(ctx.state, State.COMPLETE)

    @patch("conwrt.flash_dispatcher._wait_for_new_boot", return_value=False)
    @patch("conwrt.flash_dispatcher._wait_for_event_or_timeout", return_value=Event.SSH_UP)
    def test_failure_says_the_unit_did_not_come_back(self, mock_old_wait, mock_wait):
        ctx = _make_ctx(state=State.OPENWRT_BOOTING, flash_from_running_boot=True)
        self.handler(ctx, queue.Queue())
        mock_old_wait.assert_not_called()
        self.assertEqual(ctx.state, State.FAILED)
        self.assertIn("did not come back", ctx._say_fn.call_args[0][0])


# ===================================================================
# _run_state_machine
# ===================================================================

class TestRunStateMachine(TestCase):
    """Tests for _run_state_machine — the dispatch loop."""

    def setUp(self):
        from conwrt.flash_dispatcher import _run_state_machine
        self.runner = _run_state_machine
        # The post-flash chain ends with the root-password rung. Like its
        # siblings (patched per test below) it must never dial from a unit
        # test; patching it here once covers every chain test in this class.
        harden = patch("conwrt.flash_dispatcher._harden_root_password_post_flash")
        self.mock_harden = harden.start()
        self.addCleanup(harden.stop)

    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    @patch("conwrt.flash_dispatcher._record_inventory")
    @patch("conwrt.flash_dispatcher._deploy_tollgate_post_flash")
    @patch("conwrt.flash_dispatcher._register_wireguard_post_flash")
    @patch("conwrt.flash_dispatcher._apply_sticker_credentials_post_flash")
    @patch("conwrt.flash_dispatcher._apply_profile_post_flash")
    @patch("conwrt.flash_dispatcher._load_config")
    @patch("conwrt.flash_dispatcher._print_timeline")
    def test_complete_immediately_returns_0(self, mock_timeline, mock_config,
                                            mock_apply, mock_sticker, mock_wg,
                                            mock_tollgate, mock_inv, mock_restore):
        """State already COMPLETE → returns 0, no handlers."""
        mock_config.return_value = MagicMock()
        mock_apply.return_value = "192.168.1.1"
        ctx = _make_ctx(state=State.COMPLETE)
        eq = queue.Queue()
        result = self.runner(ctx, eq, None, None)
        self.assertEqual(result, 0)

    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    @patch("conwrt.flash_dispatcher._print_timeline")
    def test_failed_immediately_returns_1(self, mock_timeline, mock_restore):
        """State already FAILED → returns 1."""
        ctx = _make_ctx(state=State.FAILED)
        eq = queue.Queue()
        result = self.runner(ctx, eq, None, None)
        self.assertEqual(result, 1)

    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    @patch("conwrt.flash_dispatcher._record_inventory")
    @patch("conwrt.flash_dispatcher._deploy_tollgate_post_flash")
    @patch("conwrt.flash_dispatcher._register_wireguard_post_flash")
    @patch("conwrt.flash_dispatcher._apply_sticker_credentials_post_flash")
    @patch("conwrt.flash_dispatcher._apply_profile_post_flash")
    @patch("conwrt.flash_dispatcher._load_config")
    @patch("conwrt.flash_dispatcher._print_timeline")
    @patch("conwrt.flash_dispatcher._handle_detecting")
    def test_single_handler_transition(self, mock_detect, mock_timeline, mock_config,
                                       mock_apply, mock_sticker, mock_wg,
                                       mock_tollgate, mock_inv, mock_restore):
        """DETECTING handler transitions state → loop exits on COMPLETE."""
        mock_config.return_value = MagicMock()
        mock_apply.return_value = "192.168.1.1"
        def fake_handler(ctx, eq):
            ctx.state = State.COMPLETE
        mock_detect.side_effect = fake_handler
        ctx = _make_ctx(state=State.DETECTING)
        eq = queue.Queue()
        result = self.runner(ctx, eq, None, None)
        self.assertEqual(result, 0)
        mock_detect.assert_called_once()

    @patch("conwrt.flash_dispatcher._print_timeline")
    @patch("conwrt.flash_dispatcher._handle_detecting")
    def test_handler_transition_to_failed(self, mock_detect, mock_timeline):
        """Handler transitions to FAILED → returns 1."""
        def fake_handler(ctx, eq):
            ctx.state = State.FAILED
        mock_detect.side_effect = fake_handler
        ctx = _make_ctx(state=State.DETECTING)
        eq = queue.Queue()
        result = self.runner(ctx, eq, None, None)
        self.assertEqual(result, 1)

    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    @patch("conwrt.flash_dispatcher._record_inventory")
    @patch("conwrt.flash_dispatcher._print_timeline")
    def test_failed_with_sha256_records_inventory(self, mock_timeline, mock_inv, mock_restore):
        """FAILED with sha256_before records partial inventory."""
        ctx = _make_ctx(state=State.FAILED)
        ctx.sha256_before = "abc123"
        ctx.image_path = "/tmp/test.bin"
        eq = queue.Queue()
        result = self.runner(ctx, eq, None, None)
        self.assertEqual(result, 1)
        mock_inv.assert_called_once_with(ctx)

    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    @patch("conwrt.flash_dispatcher._print_timeline")
    def test_failed_without_sha256_no_inventory(self, mock_timeline, mock_restore):
        """FAILED without sha256_before → no inventory record."""
        ctx = _make_ctx(state=State.FAILED)
        ctx.sha256_before = ""
        ctx.image_path = "/tmp/test.bin"
        eq = queue.Queue()
        result = self.runner(ctx, eq, None, None)
        self.assertEqual(result, 1)

    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    @patch("conwrt.flash_dispatcher._print_timeline")
    def test_failed_without_image_path_no_inventory(self, mock_timeline, mock_restore):
        """FAILED with empty image_path → no inventory record."""
        ctx = _make_ctx(state=State.FAILED)
        ctx.sha256_before = "abc"
        ctx.image_path = ""
        eq = queue.Queue()
        result = self.runner(ctx, eq, None, None)
        self.assertEqual(result, 1)

    @patch("conwrt.flash_dispatcher._print_timeline")
    def test_no_upload_returns_0_without_postflash(self, mock_timeline):
        """no_upload=True → returns 0 without post-flash chain."""
        ctx = _make_ctx(state=State.COMPLETE, no_upload=True)
        eq = queue.Queue()
        result = self.runner(ctx, eq, None, None)
        self.assertEqual(result, 0)

    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    @patch("conwrt.flash_dispatcher._record_inventory")
    @patch("conwrt.flash_dispatcher._deploy_tollgate_post_flash")
    @patch("conwrt.flash_dispatcher._register_wireguard_post_flash")
    @patch("conwrt.flash_dispatcher._apply_sticker_credentials_post_flash")
    @patch("conwrt.flash_dispatcher._apply_profile_post_flash")
    @patch("conwrt.flash_dispatcher._load_config")
    @patch("conwrt.flash_dispatcher._print_timeline")
    def test_complete_runs_postflash_chain(self, mock_timeline, mock_config,
                                           mock_apply, mock_sticker, mock_wg,
                                           mock_tollgate, mock_inv, mock_restore):
        """COMPLETE with upload → runs full post-flash chain."""
        mock_config.return_value = MagicMock()
        mock_apply.return_value = "192.168.1.1"
        ctx = _make_ctx(state=State.COMPLETE)
        ctx.ssh_key_path = "/tmp/key.pub"
        # Need a handler to transition to COMPLETE
        def fake_complete(ctx, eq):
            ctx.state = State.COMPLETE
        eq = queue.Queue()
        # Already COMPLETE, so no handler needed
        result = self.runner(ctx, eq, None, None)
        self.assertEqual(result, 0)
        mock_apply.assert_called_once()

    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    @patch("conwrt.flash_dispatcher._record_inventory")
    @patch("conwrt.flash_dispatcher._deploy_tollgate_post_flash")
    @patch("conwrt.flash_dispatcher._register_wireguard_post_flash")
    @patch("conwrt.flash_dispatcher._apply_sticker_credentials_post_flash")
    @patch("conwrt.flash_dispatcher._apply_profile_post_flash")
    @patch("conwrt.flash_dispatcher._load_config")
    @patch("conwrt.flash_dispatcher._print_timeline")
    @patch("conwrt.flash_dispatcher._handle_detecting")
    def test_unhandled_state_fails(self, mock_detect, mock_timeline, mock_config,
                                   mock_apply, mock_sticker, mock_wg,
                                   mock_tollgate, mock_inv, mock_restore):
        """Dispatch loop processes handler correctly."""
        mock_config.return_value = MagicMock()
        mock_apply.return_value = "192.168.1.1"
        def fake_handler(ctx, eq):
            ctx.state = State.COMPLETE
        mock_detect.side_effect = fake_handler
        ctx = _make_ctx(state=State.DETECTING)
        eq = queue.Queue()
        result = self.runner(ctx, eq, None, None)
        self.assertEqual(result, 0)

    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    @patch("conwrt.flash_dispatcher._print_timeline")
    def test_sets_recovery_start_timestamp(self, mock_timeline, mock_restore):
        """_run_state_machine sets ctx.timeline.recovery_start."""
        ctx = _make_ctx(state=State.FAILED)
        self.assertIsNone(ctx.timeline.recovery_start)
        eq = queue.Queue()
        self.runner(ctx, eq, None, None)
        self.assertIsNotNone(ctx.timeline.recovery_start)

    @patch("conwrt.flash_dispatcher._handle_waiting_for_uboot")
    @patch("conwrt.flash_dispatcher._print_timeline")
    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    def test_waiting_for_uboot_wrapper_passes_link_monitor(
            self, mock_restore, mock_timeline, mock_uboot):
        """State.WAITING_FOR_UBOOT routes through the link-monitor wrapper."""
        mock_link = MagicMock()
        mock_uboot.side_effect = lambda c, eq, link: c.__dict__.update(state=State.FAILED)
        ctx = _make_ctx(state=State.WAITING_FOR_UBOOT)
        eq = queue.Queue()
        result = self.runner(ctx, eq, None, mock_link)
        self.assertEqual(result, 1)
        mock_uboot.assert_called_once_with(ctx, eq, mock_link)

    @patch("conwrt.flash_dispatcher._handle_uboot_flashing")
    @patch("conwrt.flash_dispatcher._print_timeline")
    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    def test_uboot_flashing_wrapper_passes_pcap_monitor(
            self, mock_restore, mock_timeline, mock_flashing):
        """State.UBOOT_FLASHING routes through the pcap-monitor wrapper."""
        mock_pcap = MagicMock()
        mock_flashing.side_effect = lambda c, eq, pcap: c.__dict__.update(state=State.FAILED)
        ctx = _make_ctx(state=State.UBOOT_FLASHING)
        eq = queue.Queue()
        result = self.runner(ctx, eq, mock_pcap, None)
        self.assertEqual(result, 1)
        mock_flashing.assert_called_once_with(ctx, eq, mock_pcap)

    @patch("conwrt.flash_dispatcher._print_timeline")
    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    def test_unhandled_state_fails_cleanly(self, mock_restore, mock_timeline):
        """A state with no registered handler logs and fails instead of looping."""
        ctx = _make_ctx(state=State.DETECTING)
        ctx.__dict__["state"] = "not-a-real-state"
        eq = queue.Queue()
        result = self.runner(ctx, eq, None, None)
        self.assertEqual(result, 1)

    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    @patch("conwrt.flash_dispatcher._load_config")
    @patch("conwrt.flash_dispatcher._apply_profile_post_flash")
    @patch("conwrt.flash_dispatcher._print_timeline")
    def test_postflash_profile_failure_returns_1(self, mock_timeline, mock_apply,
                                                  mock_config, mock_restore):
        """_apply_profile_post_flash returns empty → abort, return 1."""
        mock_config.return_value = MagicMock()
        mock_apply.return_value = ""  # empty = failure
        ctx = _make_ctx(state=State.COMPLETE)
        eq = queue.Queue()
        result = self.runner(ctx, eq, None, None)
        self.assertEqual(result, 1)

    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    @patch("conwrt.flash_dispatcher._load_config")
    @patch("conwrt.flash_dispatcher._apply_profile_post_flash")
    @patch("conwrt.flash_dispatcher._print_timeline")
    @patch("conwrt.flash_dispatcher.log")
    def test_postflash_profile_refusal_is_one_line_not_a_traceback(self, mock_log, mock_timeline,
                                                                   mock_apply, mock_config, mock_restore):
        """A `secret://kms/` value in the profile that is not a reference
        raises out of build_plan — after a flash that succeeded. One line,
        the isolation restored, the chain aborted with 1: no traceback."""
        from profile.plan import KmsReferenceError

        mock_config.return_value = MagicMock()
        mock_apply.side_effect = KmsReferenceError("[network.ap] key: a value that contains a reference")
        ctx = _make_ctx(state=State.COMPLETE)
        result = self.runner(ctx, queue.Queue(), None, None)
        self.assertEqual(result, 1)
        mock_restore.assert_called_once_with(ctx)
        said = " ".join(str(call.args[0]) for call in mock_log.call_args_list)
        self.assertIn("[network.ap] key: a value that contains a reference", said)
        self.assertIn("Aborting post-flash chain", said)

    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    @patch("conwrt.flash_dispatcher._record_inventory")
    @patch("conwrt.flash_dispatcher._deploy_tollgate_post_flash")
    @patch("conwrt.flash_dispatcher._register_wireguard_post_flash")
    @patch("conwrt.flash_dispatcher._apply_sticker_credentials_post_flash")
    @patch("conwrt.flash_dispatcher._apply_profile_post_flash")
    @patch("conwrt.flash_dispatcher._load_config")
    @patch("conwrt.flash_dispatcher._print_timeline")
    def test_postflash_wireguard_pubkey_stored(self, mock_timeline, mock_config,
                                                mock_apply, mock_sticker,
                                                mock_wg, mock_tollgate,
                                                mock_inv, mock_restore):
        """WireGuard public key is stored in ctx.wireguard_pubkey."""
        mock_config.return_value = MagicMock()
        mock_apply.return_value = "192.168.1.1"
        mock_wg.return_value = "wgpubkey123"
        ctx = _make_ctx(state=State.COMPLETE)
        eq = queue.Queue()
        result = self.runner(ctx, eq, None, None)
        self.assertEqual(result, 0)
        self.assertEqual(ctx.wireguard_pubkey, "wgpubkey123")

    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    @patch("conwrt.flash_dispatcher._record_inventory")
    @patch("conwrt.flash_dispatcher._deploy_tollgate_post_flash")
    @patch("conwrt.flash_dispatcher._register_wireguard_post_flash")
    @patch("conwrt.flash_dispatcher._apply_sticker_credentials_post_flash")
    @patch("conwrt.flash_dispatcher._apply_profile_post_flash")
    @patch("conwrt.flash_dispatcher._load_config")
    @patch("conwrt.flash_dispatcher._print_timeline")
    def test_postflash_ip_change_updates_profile(self, mock_timeline, mock_config,
                                                  mock_apply, mock_sticker,
                                                  mock_wg, mock_tollgate,
                                                  mock_inv, mock_restore):
        """When _apply_profile_post_flash returns different IP, profile.openwrt_ip is updated."""
        mock_config.return_value = MagicMock()
        mock_apply.return_value = "10.0.0.1"
        mock_wg.return_value = ""
        ctx = _make_ctx(state=State.COMPLETE)
        eq = queue.Queue()
        result = self.runner(ctx, eq, None, None)
        self.assertEqual(result, 0)
        self.assertEqual(ctx.profile.openwrt_ip, "10.0.0.1")

    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    @patch("conwrt.flash_dispatcher._record_inventory")
    @patch("conwrt.flash_dispatcher._deploy_tollgate_post_flash")
    @patch("conwrt.flash_dispatcher._register_wireguard_post_flash")
    @patch("conwrt.flash_dispatcher._apply_sticker_credentials_post_flash")
    @patch("conwrt.flash_dispatcher._apply_profile_post_flash")
    @patch("conwrt.flash_dispatcher._load_config")
    @patch("conwrt.flash_dispatcher._print_timeline")
    def test_postflash_chain_uses_post_flash_ip(self, mock_timeline, mock_config,
                                                mock_apply, mock_sticker,
                                                mock_wg, mock_tollgate,
                                                mock_inv, mock_restore):
        """sysupgrade -n + --ip: the post-flash chain SSHes to the model default."""
        mock_config.return_value = MagicMock()
        mock_apply.return_value = "192.168.1.1"
        profile = _make_profile(openwrt_ip="10.0.0.5", post_flash_ip="192.168.1.1")
        ctx = _make_ctx(state=State.COMPLETE, profile=profile)
        eq = queue.Queue()
        result = self.runner(ctx, eq, None, None)
        self.assertEqual(result, 0)
        self.assertEqual(mock_apply.call_args[0][0], "192.168.1.1")

    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    @patch("conwrt.flash_dispatcher._record_inventory")
    @patch("conwrt.flash_dispatcher._deploy_tollgate_post_flash")
    @patch("conwrt.flash_dispatcher._register_wireguard_post_flash")
    @patch("conwrt.flash_dispatcher._apply_sticker_credentials_post_flash")
    @patch("conwrt.flash_dispatcher._apply_profile_post_flash")
    @patch("conwrt.flash_dispatcher._load_config")
    @patch("conwrt.flash_dispatcher._print_timeline")
    def test_postflash_inventory_targets_actual_address(self, mock_timeline, mock_config,
                                                        mock_apply, mock_sticker,
                                                        mock_wg, mock_tollgate,
                                                        mock_inv, mock_restore):
        """sysupgrade -n + --ip: even when profile application keeps the address,
        profile.openwrt_ip is synced so _record_inventory fingerprints where the
        device actually is, not the stale pre-flash override."""
        mock_config.return_value = MagicMock()
        mock_apply.return_value = "192.168.1.1"  # unchanged from device_ip
        profile = _make_profile(openwrt_ip="10.0.0.5", post_flash_ip="192.168.1.1")
        ctx = _make_ctx(state=State.COMPLETE, profile=profile)
        eq = queue.Queue()
        result = self.runner(ctx, eq, None, None)
        self.assertEqual(result, 0)
        self.assertEqual(ctx.profile.openwrt_ip, "192.168.1.1")

    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    @patch("conwrt.flash_dispatcher._record_inventory")
    @patch("conwrt.flash_dispatcher._deploy_tollgate_post_flash")
    @patch("conwrt.flash_dispatcher._register_wireguard_post_flash")
    @patch("conwrt.flash_dispatcher._apply_sticker_credentials_post_flash")
    @patch("conwrt.flash_dispatcher._apply_profile_post_flash")
    @patch("conwrt.flash_dispatcher._load_config")
    @patch("conwrt.flash_dispatcher._print_timeline")
    def test_keep_config_passes_the_keep_shape_to_the_profile(self, mock_timeline,
                                                              mock_config, mock_apply,
                                                              mock_sticker, mock_wg,
                                                              mock_tollgate, mock_inv,
                                                              mock_restore):
        """#1132: --keep-config means keep. The post-flash profile application
        gets lan_ip_mode="keep" (no network.lan rewrite, no address move) and
        disable_dhcp=False (a kept configuration is already managed — the
        rogue-DHCP suppression exists for the fresh default an -n flash boots
        with, not for a unit that kept its config)."""
        mock_config.return_value = MagicMock()
        mock_apply.return_value = "192.168.1.1"
        ctx = _make_ctx(state=State.COMPLETE)
        ctx.keep_config = True
        eq = queue.Queue()
        result = self.runner(ctx, eq, None, None)
        self.assertEqual(result, 0)
        kwargs = mock_apply.call_args.kwargs
        self.assertEqual(kwargs.get("lan_ip_mode"), "keep")
        self.assertFalse(kwargs.get("disable_dhcp"))

    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    @patch("conwrt.flash_dispatcher._record_inventory")
    @patch("conwrt.flash_dispatcher._deploy_tollgate_post_flash")
    @patch("conwrt.flash_dispatcher._register_wireguard_post_flash")
    @patch("conwrt.flash_dispatcher._apply_sticker_credentials_post_flash")
    @patch("conwrt.flash_dispatcher._apply_profile_post_flash")
    @patch("conwrt.flash_dispatcher._load_config")
    @patch("conwrt.flash_dispatcher._print_timeline")
    def test_reset_flash_passes_the_default_shape_to_the_profile(self, mock_timeline,
                                                                 mock_config, mock_apply,
                                                                 mock_sticker, mock_wg,
                                                                 mock_tollgate, mock_inv,
                                                                 mock_restore):
        """The default (-n) shape is unchanged by #1132: no forced keep mode,
        DHCP suppression left to the config's own default."""
        mock_config.return_value = MagicMock()
        mock_apply.return_value = "192.168.1.1"
        ctx = _make_ctx(state=State.COMPLETE)
        ctx.keep_config = False
        eq = queue.Queue()
        result = self.runner(ctx, eq, None, None)
        self.assertEqual(result, 0)
        kwargs = mock_apply.call_args.kwargs
        self.assertEqual(kwargs.get("lan_ip_mode"), "")
        self.assertIsNone(kwargs.get("disable_dhcp"))

    # --- the root-password rung: how the chain ends since 2026-12-06 ---

    def test_postflash_chain_hardens_the_root_password(self):
        """A stock image comes up BLANK, and `flash` alone used to leave it so.
        The rung aims at the address the device answers at now, with whatever
        key the flash used (None when it used none)."""
        with _quiet_postflash_chain() as mocks:
            mocks["_load_config"].return_value = SimpleNamespace(
                password_literal=None, password_is_key_only=False)
            mocks["_apply_profile_post_flash"].return_value = "10.0.0.9"
            ctx = _make_ctx(state=State.COMPLETE)
            self.runner(ctx, queue.Queue(), None, None)
        self.mock_harden.assert_called_once_with(
            "10.0.0.9", ssh_key="", model_id="test-model", provided=None, expect_mac="",
            baked=False)

    def test_baked_password_is_passed_through_so_it_is_recorded(self):
        """A random password the image build was asked to bake existed only as
        a console banner. Passed as `provided`, the audit confirms and records
        it — or sets exactly that password if the build did not."""
        with _quiet_postflash_chain() as mocks:
            mocks["_load_config"].return_value = SimpleNamespace(
                password_literal=None, password_is_key_only=False)
            mocks["_apply_profile_post_flash"].return_value = "192.168.1.1"
            ctx = _make_ctx(state=State.COMPLETE)
            ctx.ssh_key_path = "/tmp/k"
            ctx.password_set = True            # the ASU request carried it
            ctx.generated_password = "baked-pw"
            self.runner(ctx, queue.Queue(), None, None)
        self.mock_harden.assert_called_once_with(
            "192.168.1.1", ssh_key="/tmp/k", model_id="test-model", provided="baked-pw", expect_mac="",
            baked=True)

    def test_configured_literal_password_is_passed_through(self):
        """A `[password]` literal baked into an ASU image: baked, so a password
        the unit already has is probably that one."""
        with _quiet_postflash_chain() as mocks:
            mocks["_load_config"].return_value = SimpleNamespace(
                password_literal="lit-pw", password_is_key_only=False)
            mocks["_apply_profile_post_flash"].return_value = "192.168.1.1"
            ctx = _make_ctx(state=State.COMPLETE)
            ctx.password_set = True
            self.runner(ctx, queue.Queue(), None, None)
        self.mock_harden.assert_called_once_with(
            "192.168.1.1", ssh_key="", model_id="test-model", provided="lit-pw", expect_mac="",
            baked=True)

    def test_key_only_is_the_explicit_opt_out(self):
        """--no-password / [password] mode = "key-only" is the operator's own
        decision; it is honoured (and the log says what that leaves behind)."""
        with _quiet_postflash_chain() as mocks:
            mocks["_load_config"].return_value = SimpleNamespace(
                password_literal=None, password_is_key_only=False)
            mocks["_apply_profile_post_flash"].return_value = "192.168.1.1"
            ctx = _make_ctx(state=State.COMPLETE)
            ctx.auth_type = "key-only"
            self.runner(ctx, queue.Queue(), None, None)
        self.mock_harden.assert_not_called()

    def test_an_explicit_password_on_the_command_line_beats_a_key_only_config(self):
        """`--request-image --password X` decided the auth type on the command
        line; a `[password] mode = "key-only"` config does not undo it."""
        with _quiet_postflash_chain() as mocks:
            mocks["_load_config"].return_value = SimpleNamespace(
                password_literal=None, password_is_key_only=True)
            mocks["_apply_profile_post_flash"].return_value = "192.168.1.1"
            ctx = _make_ctx(state=State.COMPLETE)
            ctx.auth_type = "key-and-password"
            ctx.password_set = True
            ctx.generated_password = "chosen"
            self.runner(ctx, queue.Queue(), None, None)
        self.mock_harden.assert_called_once_with(
            "192.168.1.1", ssh_key="", model_id="test-model", provided="chosen", expect_mac="",
            baked=True)

    def test_the_rung_is_told_which_unit_it_may_touch(self):
        """#1148: the rung sets a password only on THE unit. cmd_flash puts the
        specimen's address on the context (--expect-mac, else the router MAC);
        the chain hands it down, and the audit refuses any other unit."""
        with _quiet_postflash_chain() as mocks:
            mocks["_load_config"].return_value = SimpleNamespace(
                password_literal=None, password_is_key_only=False)
            mocks["_apply_profile_post_flash"].return_value = "192.168.1.1"
            ctx = _make_ctx(state=State.COMPLETE)
            ctx.expect_mac = "b4:2d:56:00:00:03"
            self.runner(ctx, queue.Queue(), None, None)
        self.mock_harden.assert_called_once_with(
            "192.168.1.1", ssh_key="", model_id="test-model", provided=None,
            expect_mac="b4:2d:56:00:00:03", baked=False)

    def test_a_literal_password_on_the_command_line_reaches_the_rung(self):
        """#1148: `flash --request-image --password X` with a literal Y in the
        config baked X — and the rung was handed Y. If the unit came up with
        X, the recovery record said Y; if it came up blank, the rung set Y.
        The command line wins where it speaks."""
        with _quiet_postflash_chain() as mocks:
            mocks["_load_config"].return_value = SimpleNamespace(
                password_literal="lit-pw", password_is_key_only=False)
            mocks["_apply_profile_post_flash"].return_value = "192.168.1.1"
            ctx = _make_ctx(state=State.COMPLETE)
            ctx.auth_type = "key-and-password"
            ctx.password_set = True
            ctx.explicit_password = "chosen"
            self.runner(ctx, queue.Queue(), None, None)
        self.mock_harden.assert_called_once_with(
            "192.168.1.1", ssh_key="", model_id="test-model", provided="chosen", expect_mac="",
            baked=True)

    def test_a_literal_password_reaches_the_rung_on_a_prebuilt_image_flash(self):
        """`--source-image --password X` passed validation and was silently
        unused. A prebuilt image cannot bake X: the rung sets it on a unit
        that came up blank — and must not record X for one that came up with
        a password of its own (`baked=False`)."""
        with _quiet_postflash_chain() as mocks:
            mocks["_load_config"].return_value = SimpleNamespace(
                password_literal="lit-pw", password_is_key_only=False)
            mocks["_apply_profile_post_flash"].return_value = "192.168.1.1"
            ctx = _make_ctx(state=State.COMPLETE)
            ctx.explicit_password = "chosen"      # what a sourced-image flash carries
            self.runner(ctx, queue.Queue(), None, None)
        self.mock_harden.assert_called_once_with(
            "192.168.1.1", ssh_key="", model_id="test-model", provided="chosen", expect_mac="",
            baked=False)

    def test_a_configured_literal_on_a_prebuilt_image_is_set_but_never_assumed(self):
        """The config's literal reaches the rung on every path (a stock image
        comes up blank); only an image that was ASKED to bake it makes a
        password the unit already has probably that one."""
        with _quiet_postflash_chain() as mocks:
            mocks["_load_config"].return_value = SimpleNamespace(
                password_literal="lit-pw", password_is_key_only=False)
            mocks["_apply_profile_post_flash"].return_value = "192.168.1.1"
            self.runner(_make_ctx(state=State.COMPLETE), queue.Queue(), None, None)
        self.mock_harden.assert_called_once_with(
            "192.168.1.1", ssh_key="", model_id="test-model", provided="lit-pw", expect_mac="",
            baked=False)

    def test_a_literal_password_beats_a_key_only_config_on_a_prebuilt_flash(self):
        """`--source-image --password X` with `[password] mode = "key-only"`:
        the command line spoke; the rung is not skipped."""
        with _quiet_postflash_chain() as mocks:
            mocks["_load_config"].return_value = SimpleNamespace(
                password_literal=None, password_is_key_only=True)
            mocks["_apply_profile_post_flash"].return_value = "192.168.1.1"
            ctx = _make_ctx(state=State.COMPLETE)
            ctx.explicit_password = "chosen"
            self.runner(ctx, queue.Queue(), None, None)
        self.mock_harden.assert_called_once()

    def test_the_rung_runs_after_the_inventory(self):
        """The inventory fingerprint dials without the flash key: on a stock
        unit it gets in through the blank-password door. The rung closes that
        door, so it must run last (2026-12-09: run first, it cost the record)."""
        order: list[str] = []
        with _quiet_postflash_chain() as mocks:
            mocks["_load_config"].return_value = SimpleNamespace(
                password_literal=None, password_is_key_only=False)
            mocks["_apply_profile_post_flash"].return_value = "192.168.1.1"
            mocks["_record_inventory"].side_effect = lambda ctx: order.append("inventory")
            self.mock_harden.side_effect = (
                lambda *a, **k: order.append("rung") or True)
            self.runner(_make_ctx(state=State.COMPLETE), queue.Queue(), None, None)
        self.assertEqual(order, ["inventory", "rung"])

    def test_config_key_only_opts_out_on_a_prebuilt_image_flash(self):
        """`flash --image` carries no auth_type; the config's mode must still
        be honoured there, or the rung would close a door the operator asked
        to keep open."""
        with _quiet_postflash_chain() as mocks:
            mocks["_load_config"].return_value = SimpleNamespace(
                password_literal=None, password_is_key_only=True)
            mocks["_apply_profile_post_flash"].return_value = "192.168.1.1"
            ctx = _make_ctx(state=State.COMPLETE)
            ctx.auth_type = ""          # what a prebuilt --image flash carries
            self.runner(ctx, queue.Queue(), None, None)
        self.mock_harden.assert_not_called()


class TestHardenRung(TestCase):
    """The rung itself (TestRunStateMachine patches it for every chain test)."""

    def test_reports_and_is_never_fatal(self):
        """The flash has succeeded by the time this runs: a declined or failed
        hardening is reported (False), never raised. No key = None, not ""."""
        from conwrt import flash_dispatcher as fd
        for ok in (True, False):
            with patch.object(fd, "ensure_root_password") as audit, patch.object(fd, "log") as log:
                audit.return_value = SimpleNamespace(ok=ok, reached=True, reason="failed to set",
                                                    left_blank=False)
                self.assertIs(fd._harden_root_password_post_flash("1.2.3.4", "", "m", provided="p"), ok)
                audit.assert_called_once_with("1.2.3.4", None, "p", model_id="m", source="flash",
                                              log_fn=fd.log, runner=fd.run_ssh, expect_mac="",
                                              delivered=False)
                self.assertNotIn("conwrt adopt", " ".join(str(c.args[0]) for c in log.call_args_list))

    def test_hands_the_expected_address_to_the_audit(self):
        from conwrt import flash_dispatcher as fd
        with patch.object(fd, "ensure_root_password") as audit, patch.object(fd, "log"):
            audit.return_value = SimpleNamespace(
                ok=False, reached=True, left_blank=False, not_the_specimen=True,
                reason="... specimen mismatch ...")
            self.assertFalse(fd._harden_root_password_post_flash(
                "1.2.3.4", "", "m", expect_mac="b4:2d:56:00:00:03"))
            audit.assert_called_once_with("1.2.3.4", None, None, model_id="m", source="flash",
                                          log_fn=fd.log, runner=fd.run_ssh,
                                          expect_mac="b4:2d:56:00:00:03", delivered=False)

    def test_points_at_adopt_when_the_unit_stayed_blank(self):
        """A stock image comes up with no key: the rung cannot get in, and
        the log says which command closes that unit instead."""
        from conwrt import flash_dispatcher as fd
        for audit_result in (
            SimpleNamespace(ok=False, reached=False, left_blank=False, reason="... did not answer ..."),
            SimpleNamespace(ok=False, reached=True, left_blank=True, reason="blank root password "
                           "left in place: no SSH key this host can use is on 192.168.1.1 ..."),
        ):
            with patch.object(fd, "ensure_root_password") as audit, patch.object(fd, "log") as log:
                audit.return_value = audit_result
                self.assertFalse(fd._harden_root_password_post_flash("1.2.3.4", "", "m"))
                self.assertIn("conwrt adopt", " ".join(str(c.args[0]) for c in log.call_args_list))

    def test_tells_the_audit_whether_the_image_carried_the_password(self):
        """`baked` is what makes the audit record a password the unit already
        has as probably the given one; a prebuilt image bakes nothing."""
        from conwrt import flash_dispatcher as fd
        with patch.object(fd, "ensure_root_password") as audit, patch.object(fd, "log"):
            audit.return_value = SimpleNamespace(ok=True, reached=True, reason="", left_blank=False)
            fd._harden_root_password_post_flash("1.2.3.4", "", "m", provided="p", baked=True)
            audit.assert_called_once_with("1.2.3.4", None, "p", model_id="m", source="flash",
                                          log_fn=fd.log, runner=fd.run_ssh, expect_mac="",
                                          delivered=True)

    def test_a_failed_dial_is_reported_never_raised(self):
        """The flash has succeeded by the time this runs: a dial that timed
        out or could not start is reported, never raised."""
        from conwrt import flash_dispatcher as fd
        for boom in (subprocess.TimeoutExpired(["ssh"], 30), OSError("ssh: No such file")):
            with patch.object(fd, "ensure_root_password", side_effect=boom):
                self.assertFalse(fd._harden_root_password_post_flash("1.2.3.4", "", "m"))


# ===================================================================
# _wait_for_event_or_timeout (alias)
# ===================================================================

class TestWaitForEventOrTimeout(TestCase):
    """Verify _wait_for_event_or_timeout is an alias for wait_for_event."""

    def test_is_alias_for_wait_for_event(self):
        from conwrt.flash_dispatcher import _wait_for_event_or_timeout
        from flash.context import wait_for_event
        self.assertIs(_wait_for_event_or_timeout, wait_for_event)


# ===================================================================
# Integration: multi-step state transitions
# ===================================================================

class TestMultiStepTransitions(TestCase):
    """Tests for multi-step state machine transitions."""

    @patch("conwrt.flash_dispatcher._harden_root_password_post_flash")
    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    @patch("conwrt.flash_dispatcher._record_inventory")
    @patch("conwrt.flash_dispatcher._deploy_tollgate_post_flash")
    @patch("conwrt.flash_dispatcher._register_wireguard_post_flash")
    @patch("conwrt.flash_dispatcher._apply_sticker_credentials_post_flash")
    @patch("conwrt.flash_dispatcher._apply_profile_post_flash")
    @patch("conwrt.flash_dispatcher._load_config")
    @patch("conwrt.flash_dispatcher._print_timeline")
    @patch("conwrt.flash_dispatcher._handle_sysupgrade_booting")
    @patch("conwrt.flash_dispatcher._handle_sysupgrade_rebooting")
    @patch("conwrt.flash_dispatcher._handle_sysupgrade_uploading")
    @patch("conwrt.flash_dispatcher._handle_detecting")
    def test_full_detecting_to_complete_chain(self, mock_detect, mock_upload,
                                               mock_reboot, mock_boot, mock_timeline,
                                               mock_config, mock_apply, mock_sticker,
                                               mock_wg, mock_tollgate, mock_inv, mock_restore,
                                               mock_harden):
        """DETECTING → UPLOADING → REBOOTING → BOOTING → COMPLETE."""
        mock_config.return_value = MagicMock()
        mock_apply.return_value = "192.168.1.1"


        def make_transition(target_state):
            def handler(ctx, eq):
                ctx.state = target_state
            return handler

        mock_detect.side_effect = make_transition(State.SYSUPGRADE_UPLOADING)
        mock_upload.side_effect = make_transition(State.SYSUPGRADE_REBOOTING)
        mock_reboot.side_effect = make_transition(State.SYSUPGRADE_BOOTING)
        mock_boot.side_effect = make_transition(State.COMPLETE)

        ctx = _make_ctx(state=State.DETECTING)
        eq = queue.Queue()
        from conwrt.flash_dispatcher import _run_state_machine
        result = _run_state_machine(ctx, eq, None, None)
        self.assertEqual(result, 0)
        mock_detect.assert_called_once()
        mock_upload.assert_called_once()
        mock_reboot.assert_called_once()
        mock_boot.assert_called_once()

    @patch("conwrt.flash_dispatcher._restore_port_isolation")
    @patch("conwrt.flash_dispatcher._print_timeline")
    @patch("conwrt.flash_dispatcher._handle_detecting")
    def test_detecting_to_failed_chain(self, mock_detect, mock_timeline, mock_restore):
        """DETECTING → FAILED → returns 1."""
        def handler(ctx, eq):
            ctx.state = State.FAILED
        mock_detect.side_effect = handler
        ctx = _make_ctx(state=State.DETECTING)
        eq = queue.Queue()
        from conwrt.flash_dispatcher import _run_state_machine
        result = _run_state_machine(ctx, eq, None, None)
        self.assertEqual(result, 1)


# ===================================================================
# FLASH_MODES cleanup functions wired correctly
# ===================================================================

class TestFlashModesCleanup(TestCase):
    """Verify cleanup functions in FLASH_MODES are correctly wired."""

    def test_extreme_cleanup_is_extreme_cleanup_function(self):
        from conwrt.flash_dispatcher import FLASH_MODES, _extreme_cleanup
        self.assertIs(FLASH_MODES["extreme"].cleanup, _extreme_cleanup)

    def test_serial_cleanup_is_serial_cleanup_function(self):
        from conwrt.flash_dispatcher import FLASH_MODES, _serial_cleanup
        self.assertIs(FLASH_MODES["serial"].cleanup, _serial_cleanup)

    def test_zycast_cleanup_is_zycast_cleanup_function(self):
        from conwrt.flash_dispatcher import FLASH_MODES, _zycast_cleanup
        self.assertIs(FLASH_MODES["zycast"].cleanup, _zycast_cleanup)


class TestProfileFallbackForNonUnattendedModels(TestCase):
    """#382: a model whose only methods are non-unattended (the Pi's
    netboot-rescue) must still produce a profile so boot-state detection
    can route an OpenWrt-running unit to sysupgrade."""

    def test_pi_profile_falls_back_to_first_method(self):
        from conwrt.flash_dispatcher import _build_profile_or_first_method
        profile, err, _fb = _build_profile_or_first_method(
            "raspberrypi-4b", serial_method="", flash_method="")
        self.assertIsNone(err)
        self.assertEqual(profile.flash_method, "netboot-rescue")

    def test_normal_model_builds_normally(self):
        from conwrt.flash_dispatcher import _build_profile_or_first_method
        profile, err, _fb = _build_profile_or_first_method(
            "zyxel-gs1920-24", serial_method="", flash_method="")
        self.assertIsNone(err)
        self.assertEqual(profile.flash_method, "oem-ftp")

    def test_unknown_model_returns_error(self):
        from conwrt.flash_dispatcher import _build_profile_or_first_method
        profile, err, _fb = _build_profile_or_first_method(
            "no-such-model", serial_method="", flash_method="")
        self.assertIsNone(profile)
        self.assertIn("no-such-model", err)

    def test_fallback_flags_first_method_use(self):
        from conwrt.flash_dispatcher import _build_profile_or_first_method
        _p, _e, fb = _build_profile_or_first_method(
            "raspberrypi-4b", serial_method="", flash_method="")
        self.assertTrue(fb)  # the gate key: only this route is specimen-gated
        _p, _e, fb_plain = _build_profile_or_first_method(
            "dlink-covr-x1860-a1", serial_method="", flash_method="")
        self.assertFalse(fb_plain)

    def test_fallback_specimen_gate(self):
        """#388 review P1: the fallback-enabled sysupgrade route demands an
        explicit specimen match against the live fingerprint."""
        from conwrt.flash_dispatcher import _verify_fallback_specimen
        args = SimpleNamespace(expect_mac="")
        fp = {"network": {"macs": {"br-lan": "DC:A6:32:11:22:33"}}}
        ok, detail = _verify_fallback_specimen(args, fp, "192.168.1.1")
        self.assertFalse(ok)
        self.assertIn("--expect-mac is required", detail)

        args = SimpleNamespace(expect_mac="dc:a6:32:11:22:33")
        ok, detail = _verify_fallback_specimen(args, fp, "192.168.1.1")
        self.assertTrue(ok)
        self.assertIn("dc:a6:32:11:22:33", detail)

        args = SimpleNamespace(expect_mac="e4:5f:01:12:34:56")
        ok, detail = _verify_fallback_specimen(args, fp, "192.168.1.1")
        self.assertFalse(ok)
        self.assertIn("specimen mismatch", detail)

        ok, detail = _verify_fallback_specimen(
            SimpleNamespace(expect_mac="dc:a6:32:11:22:33"), None, "192.168.1.1")
        self.assertFalse(ok)
        self.assertIn("no live br-lan MAC", detail)

    def test_fallback_profile_routes_openwrt_pi_to_sysupgrade(self):
        from conwrt.flash_dispatcher import (
            _build_profile_or_first_method, _resolve_flash_mode_or_refuse)
        profile, _, _fb = _build_profile_or_first_method(
            "raspberrypi-4b", serial_method="", flash_method="")
        mode = _resolve_flash_mode_or_refuse(
            profile, "openwrt", SimpleNamespace(), use_sysupgrade=True)
        self.assertEqual(mode, "sysupgrade")

    def test_fallback_profile_refuses_non_openwrt_pi_cleanly(self):
        from conwrt.flash_dispatcher import (
            _build_profile_or_first_method, _resolve_flash_mode_or_refuse)
        profile, _, _fb = _build_profile_or_first_method(
            "raspberrypi-4b", serial_method="", flash_method="")
        mode = _resolve_flash_mode_or_refuse(
            profile, "unknown", SimpleNamespace(), use_sysupgrade=False)
        self.assertEqual(mode, "")
