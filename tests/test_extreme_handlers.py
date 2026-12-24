"""Tests for conwrt.extreme state handlers and profile helpers."""
from __future__ import annotations


import contextlib
import json
import queue
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from flash.context import State, Timeline
from conwrt.extreme import (
    _resolve_extreme_uboot_value,
    _extreme_tftp_server_ip,
    _extreme_stock_ssh_options,
    _setup_interface_ips,
    _write_json_file,
)


NO_SUCH_DIR = "/nonexistent/conwrt-extreme-test"
"""A directory that never exists, so the handler's cleanup cannot remove a real file."""


def _unit(rc=0, out="", err=""):
    """What the initramfs answers to the flash command."""
    return MagicMock(returncode=rc, stdout=out, stderr=err)


def _mock_answering(answer):
    """A mock that returns *answer*, or raises it when it is an exception."""
    if isinstance(answer, BaseException):
        return MagicMock(side_effect=answer)
    return MagicMock(return_value=answer)


class TestExtremeSysupgradeFlashing(TestCase):
    DO_NOT_UNPLUG = "Flashing firmware. Do not unplug."

    def _make_ctx(self, openwrt_ip="192.168.1.1", **members):
        defaults = dict(
            profile=SimpleNamespace(openwrt_ip=openwrt_ip),
            image_path="/tmp/sysupgrade.bin",
            timeline=Timeline(),
            _say_fn=MagicMock(),
        )
        defaults.update(members)
        return SimpleNamespace(**defaults)

    def _flash(self, host="linux", answer=None, ctx=None, overlay_dir=None, upload=None,
               build_error=None, identity_error=None):
        """Run the flashing handler with every network call replaced.

        *answer* is what the initramfs gives the flash command: a result, or
        an exception to raise. With *overlay_dir* the host is an OpenWrt box
        that builds the identity overlay in it and uploads it; *upload*
        scripts that upload the same way, and *build_error* /
        *identity_error* make the overlay step raise.
        Returns what the run used and said, also when the handler raised:
        ctx, error, flash (the mock given the flash command), upload and
        build (the overlay mocks), and the handler's log lines.
        """
        from conwrt.extreme import _handle_extreme_sysupgrade_flashing
        overlay = str(Path(overlay_dir) / "overlay.tar.gz") if overlay_dir else None
        identity = _mock_answering(identity_error or ("10.0.0.9", "ssh-ed25519 AAAAIDENTITY"))
        build = MagicMock(return_value=overlay, side_effect=build_error)
        upload_mock = _mock_answering(upload or _unit())
        seen = SimpleNamespace(ctx=ctx or self._make_ctx(), logs=[], build=build, upload=upload_mock)
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch("platform_utils.detect_platform",
                                      return_value="openwrt" if overlay_dir else host))
            stack.enter_context(patch("flash.context._read_boot_id", return_value="boot-a"))
            stack.enter_context(patch("flash.context.log"))
            seen.flash = stack.enter_context(
                patch("conwrt.extreme._extreme_openwrt_ssh", new=_mock_answering(answer or _unit())))
            stack.enter_context(patch("conwrt.extreme.log", side_effect=seen.logs.append))
            if overlay_dir:
                stack.enter_context(patch("profile.overlay.resolve_overlay_identity", new=identity))
                stack.enter_context(patch("profile.overlay.build_overlay_tarball", new=build))
                stack.enter_context(patch("conwrt.extreme._extreme_openwrt_scp_to_remote", new=upload_mock))
            try:
                _handle_extreme_sysupgrade_flashing(seen.ctx, queue.Queue())
                seen.error = None
            except Exception as exc:
                seen.error = exc
        return seen

    @patch("platform_utils.detect_platform", return_value="linux")
    @patch("flash.context._read_boot_id", return_value="boot-a")
    @patch("conwrt.extreme._extreme_openwrt_ssh",
           return_value=MagicMock(returncode=0, stdout="Commencing upgrade", stderr=""))
    def test_the_boot_is_noted_before_the_flash_command(self, mock_ssh, mock_read, mock_platform):
        """The flash reboots the initramfs answering now (#1080): its boot is recorded first."""
        from conwrt.extreme import _handle_extreme_sysupgrade_flashing
        order = MagicMock()
        order.attach_mock(mock_read, "read_boot_id")
        order.attach_mock(mock_ssh, "ssh")
        ctx = self._make_ctx(openwrt_ip="10.0.0.5")
        _handle_extreme_sysupgrade_flashing(ctx, queue.Queue())
        self.assertEqual([c[0] for c in order.mock_calls], ["read_boot_id", "ssh"])
        mock_read.assert_called_once_with("10.0.0.5")
        self.assertEqual(ctx.pre_flash_boot_id, "boot-a")
        self.assertTrue(ctx.flash_from_running_boot)
        self.assertEqual(mock_ssh.call_args[0][0], ctx)
        self.assertEqual(mock_ssh.call_args[0][1], "sysupgrade -n /tmp/sysupgrade.bin")
        self.assertEqual(ctx.state, State.OPENWRT_BOOTING)
        self.assertIsNotNone(ctx.timeline.flash_triggered)

    @patch("platform_utils.detect_platform", return_value="linux")
    @patch("flash.context._read_boot_id", return_value="boot-a")
    @patch("conwrt.extreme._extreme_openwrt_ssh", side_effect=subprocess.TimeoutExpired("ssh", 60))
    def test_a_flash_command_that_outlives_its_timeout_still_waits_for_the_reboot(self, mock_ssh, mock_read,
                                                                                  mock_platform):
        from conwrt.extreme import _handle_extreme_sysupgrade_flashing
        ctx = self._make_ctx()
        _handle_extreme_sysupgrade_flashing(ctx, queue.Queue())
        self.assertEqual(ctx.pre_flash_boot_id, "boot-a")
        self.assertEqual(ctx.state, State.OPENWRT_BOOTING)

    @patch("platform_utils.detect_platform", return_value="openwrt")
    @patch("profile.overlay.resolve_overlay_identity", return_value=("10.0.0.9", ["key"]))
    @patch("conwrt.extreme._extreme_openwrt_scp_to_remote", return_value=MagicMock(returncode=0))
    @patch("flash.context._read_boot_id", return_value="boot-a")
    @patch("conwrt.extreme._extreme_openwrt_ssh", return_value=MagicMock(returncode=0, stdout="", stderr=""))
    def test_the_overlay_is_uploaded_before_the_boot_is_noted(
        self, mock_ssh, mock_read, mock_scp, mock_identity, mock_platform,
    ):
        from conwrt.extreme import _handle_extreme_sysupgrade_flashing
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            patch("profile.overlay.build_overlay_tarball", return_value=str(Path(tmpdir) / "overlay.tar.gz")),
        ):
            order = MagicMock()
            order.attach_mock(mock_scp, "scp")
            order.attach_mock(mock_read, "read_boot_id")
            order.attach_mock(mock_ssh, "ssh")
            ctx = self._make_ctx()
            _handle_extreme_sysupgrade_flashing(ctx, queue.Queue())
        self.assertEqual([c[0] for c in order.mock_calls], ["scp", "read_boot_id", "ssh"])
        self.assertEqual(mock_ssh.call_args[0][1], "sysupgrade -n -f /tmp/overlay.tar.gz /tmp/sysupgrade.bin")
        self.assertEqual(ctx.pre_flash_boot_id, "boot-a")
        self.assertEqual(ctx.state, State.OPENWRT_BOOTING)

    def test_a_rejected_image_is_logged_and_left_to_the_reboot_wait(self):
        """sysupgrade can refuse the image outright.

        Pins the current behaviour (conwrt#1083): the refusal is only logged
        here. The run goes on to the reboot wait, which fails after its full
        900 s because the unit never leaves this boot.
        """
        seen = self._flash(answer=_unit(rc=1, err="Image check failed"))
        self.assertIn("Extreme sysupgrade output (exit 1): Image check failed", seen.logs)
        self.assertEqual(seen.ctx.state, State.OPENWRT_BOOTING)

    def test_a_closed_connection_counts_as_a_started_flash(self):
        """The unit kills the session once the upgrade starts, with nothing printed."""
        seen = self._flash(answer=_unit(rc=255))
        self.assertIn("Extreme sysupgrade initiated (connection closed by remote — expected).", seen.logs)
        self.assertEqual(seen.ctx.state, State.OPENWRT_BOOTING)

    def test_the_upgrade_banner_counts_as_started_on_a_nonzero_exit(self):
        seen = self._flash(answer=_unit(rc=255, out="Commencing upgrade"))
        self.assertIn("Extreme sysupgrade initiated successfully.", seen.logs)
        self.assertEqual(seen.ctx.state, State.OPENWRT_BOOTING)

    def test_the_image_path_is_quoted_in_the_flash_command(self):
        seen = self._flash(ctx=self._make_ctx(image_path="/tmp/upgrade image (1).bin"))
        self.assertEqual(seen.flash.call_args[0][1], "sysupgrade -n '/tmp/upgrade image (1).bin'")

    def test_every_outcome_waits_for_the_reboot_and_stops_the_tftp_server(self):
        """The TFTP root held the initramfs. Once the flash is started it is not needed."""
        outcomes = {
            "banner": _unit(rc=0, out="Commencing upgrade"),
            "closed connection": _unit(rc=255),
            "refused image": _unit(rc=1, err="Image check failed"),
        }
        for name, answer in outcomes.items():
            with self.subTest(name):
                tftp = MagicMock()
                ctx = self._make_ctx(_extreme_tftp_manager=tftp, _extreme_tftp_root="")
                seen = self._flash(answer=answer, ctx=ctx)
                self.assertIsNone(seen.error)
                self.assertEqual(ctx.state, State.OPENWRT_BOOTING)
                self.assertIsNotNone(ctx.timeline.flash_triggered)
                tftp.stop.assert_called_once()
                self.assertIsNone(ctx._extreme_tftp_manager)
                ctx._say_fn.assert_called_once_with(self.DO_NOT_UNPLUG)

    def test_the_overlay_silences_dhcp_and_carries_the_identity(self):
        """The overlay is what keeps the next boot from serving DHCP.

        It is also what gives the unit its address and its key.
        """
        seen = self._flash(overlay_dir=NO_SUCH_DIR)
        self.assertIsNone(seen.error)
        self.assertEqual(seen.build.call_args.kwargs,
                         {"disable_dhcp": True, "lan_ip": "10.0.0.9",
                          "authorized_keys": "ssh-ed25519 AAAAIDENTITY"})
        self.assertEqual(seen.upload.call_args[0][2], "/tmp/overlay.tar.gz")

    def test_a_failed_overlay_upload_still_flashes_without_it(self):
        """Pins conwrt#1085.

        When the overlay upload fails, the image is flashed with plain
        `sysupgrade -n`. On its next boot the unit serves DHCP and RA and has
        neither the address nor the key the overlay carries. The fallback is
        deliberate (f2c283aa); whether it should stay is an open decision.
        """
        seen = self._flash(overlay_dir=NO_SUCH_DIR, upload=_unit(rc=1, err="scp: refused"))
        self.assertIsNone(seen.error)
        self.assertIn("Overlay upload failed, falling back to sysupgrade -n without overlay.", seen.logs)
        self.assertEqual(seen.flash.call_args[0][1], "sysupgrade -n /tmp/sysupgrade.bin")
        self.assertEqual(seen.ctx.state, State.OPENWRT_BOOTING)

    def test_an_overlay_upload_that_cannot_run_also_flashes_without_it(self):
        """Pins conwrt#1085: the run goes on, and the log blames the build step."""
        seen = self._flash(overlay_dir=NO_SUCH_DIR,
                           upload=OSError(2, "No such file or directory"))
        self.assertIsNone(seen.error)
        self.assertIn("Overlay generation failed, falling back to sysupgrade -n without overlay.", seen.logs)
        self.assertEqual(seen.flash.call_args[0][1], "sysupgrade -n /tmp/sysupgrade.bin")

    def test_an_overlay_upload_that_times_out_ends_the_run(self):
        """Pins conwrt#1085: a slow upload is not a failed one.

        `except OSError` does not catch `TimeoutExpired`, so the run ends
        here with a traceback and nothing is flashed.
        """
        seen = self._flash(overlay_dir=NO_SUCH_DIR,
                           upload=subprocess.TimeoutExpired("scp", 30))
        self.assertIsInstance(seen.error, subprocess.TimeoutExpired)
        seen.flash.assert_not_called()
        self.assertIsNone(seen.ctx.timeline.flash_triggered)
        self.assertFalse(hasattr(seen.ctx, "state"))

    def test_an_overlay_that_cannot_be_built_ends_the_run(self):
        """Pins conwrt#1085: nothing is flashed, but not on purpose.

        The overlay is built outside the `try` that promises a fallback, so
        the error escapes. Not flashing is the safe half of the outcome.
        """
        failures = {
            "identity lookup": (dict(identity_error=ValueError("lan_ip must be an IPv4 literal")),
                                ValueError),
            "tarball build": (dict(build_error=OSError(28, "No space left on device")), OSError),
        }
        for name, (failure, error_type) in failures.items():
            with self.subTest(name):
                seen = self._flash(overlay_dir=NO_SUCH_DIR, **failure)
                self.assertIsInstance(seen.error, error_type)
                seen.upload.assert_not_called()
                seen.flash.assert_not_called()

    def test_the_local_overlay_tarball_is_removed_after_the_run(self):
        """The tarball carries the key. It is a temporary file the run owns."""
        uploads = {"uploaded": None, "refused": _unit(rc=1)}
        for name, upload in uploads.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as overlay_dir:
                tarball = Path(overlay_dir, "overlay.tar.gz")
                tarball.write_bytes(b"")
                seen = self._flash(overlay_dir=overlay_dir, upload=upload)
                self.assertIsNone(seen.error)
                self.assertFalse(tarball.exists())


class TestResolveExtremeUbootValue(TestCase):
    def test_placeholder_resolved(self):
        profile = SimpleNamespace(openwrt_client_ip="10.0.0.1")
        self.assertEqual(
            _resolve_extreme_uboot_value(profile, "<CONWRT_TFTP_SERVER_IP>"),
            "10.0.0.1",
        )

    def test_literal_passthrough(self):
        profile = SimpleNamespace(openwrt_client_ip="10.0.0.1")
        self.assertEqual(
            _resolve_extreme_uboot_value(profile, "some_literal"),
            "some_literal",
        )

    def test_empty_value(self):
        profile = SimpleNamespace(openwrt_client_ip="10.0.0.1")
        self.assertEqual(_resolve_extreme_uboot_value(profile, ""), "")


class TestExtremeTftpServerIp(TestCase):
    def test_openwrt_client_ip_preferred(self):
        profile = SimpleNamespace(openwrt_client_ip="10.0.0.5", client_ip="10.0.0.1")
        self.assertEqual(_extreme_tftp_server_ip(profile), "10.0.0.5")

    def test_fallback_to_client_ip(self):
        profile = SimpleNamespace(openwrt_client_ip="", client_ip="10.0.0.1")
        self.assertEqual(_extreme_tftp_server_ip(profile), "10.0.0.1")

    def test_neither_returns_empty(self):
        profile = SimpleNamespace()
        self.assertEqual(_extreme_tftp_server_ip(profile), "")


class TestExtremeStockSshOptions(TestCase):
    def test_with_options(self):
        profile = SimpleNamespace(stock_legacy_ssh_options=["-o", "KexAlgorithms=+legacy"])
        result = _extreme_stock_ssh_options(profile)
        self.assertEqual(result, ["-o", "KexAlgorithms=+legacy"])

    def test_without_options(self):
        profile = SimpleNamespace()
        self.assertEqual(_extreme_stock_ssh_options(profile), [])

    def test_none_options(self):
        profile = SimpleNamespace(stock_legacy_ssh_options=None)
        self.assertEqual(_extreme_stock_ssh_options(profile), [])

    def test_empty_list(self):
        profile = SimpleNamespace(stock_legacy_ssh_options=[])
        self.assertEqual(_extreme_stock_ssh_options(profile), [])


class TestSetupInterfaceIps(TestCase):
    @patch("conwrt.extreme.configure_interface_ip", return_value=True)
    def test_client_ip_set(self, mock_cfg):
        profile = SimpleNamespace(client_ip="10.0.0.1", openwrt_client_ip="")
        _setup_interface_ips("en0", profile)
        mock_cfg.assert_called_once_with("en0", "10.0.0.1", "24")

    @patch("conwrt.extreme.configure_interface_ip", return_value=True)
    def test_both_ips_different(self, mock_cfg):
        profile = SimpleNamespace(client_ip="10.0.0.1", openwrt_client_ip="10.0.0.5")
        _setup_interface_ips("en0", profile)
        self.assertEqual(mock_cfg.call_count, 2)
        mock_cfg.assert_any_call("en0", "10.0.0.1", "24")
        mock_cfg.assert_any_call("en0", "10.0.0.5", "24")

    @patch("conwrt.extreme.configure_interface_ip", return_value=True)
    def test_same_ip_not_duplicated(self, mock_cfg):
        profile = SimpleNamespace(client_ip="10.0.0.1", openwrt_client_ip="10.0.0.1")
        _setup_interface_ips("en0", profile)
        mock_cfg.assert_called_once_with("en0", "10.0.0.1", "24")

    @patch("conwrt.extreme.configure_interface_ip", return_value=True)
    def test_no_client_ip(self, mock_cfg):
        profile = SimpleNamespace(client_ip="", openwrt_client_ip="")
        _setup_interface_ips("en0", profile)
        mock_cfg.assert_not_called()


class TestWriteJsonFile(TestCase):
    def test_writes_json_file(self):
        tmpdir = tempfile.mkdtemp()
        try:
            path = Path(tmpdir) / "sub" / "test.json"
            data = {"key": "value", "number": 42}
            _write_json_file(path, data)
            self.assertTrue(path.exists())
            loaded = json.loads(path.read_text())
            self.assertEqual(loaded, data)
        finally:
            shutil.rmtree(tmpdir)

    def test_sorted_keys(self):
        tmpdir = tempfile.mkdtemp()
        try:
            path = Path(tmpdir) / "sorted.json"
            _write_json_file(path, {"z": 1, "a": 2})
            content = path.read_text()
            z_pos = content.index('"z"')
            a_pos = content.index('"a"')
            self.assertLess(a_pos, z_pos)
        finally:
            shutil.rmtree(tmpdir)


class TestExtremeStockPreflight(TestCase):
    """Test _handle_extreme_stock_preflight via conwrt module (re-exported names)."""

    def _make_ctx(self, **overrides):
        defaults = dict(
            profile=SimpleNamespace(
                name="test-model",
                stock_default_ip="192.168.1.1",
                stock_default_user="admin",
                stock_default_password="secret",
                openwrt_client_ip="10.0.0.5",
                client_ip="10.0.0.1",
                initramfs_tftp_name="initramfs.bin",
                required_uboot_vars={"bootcmd": "run boot_flash"},
                stock_ssh_timeout_disable_commands=[],
                stock_legacy_ssh_options=[],
                rdwr_boot_cfg_binary="rdwr_boot_cfg",
            ),
            interface="en0",
            initramfs_path="/tmp/initramfs.bin",
            image_path="/tmp/sysupgrade.bin",
            no_upload=False,
            assume_yes=True,
            _say_fn=lambda _msg: None,
        )
        defaults.update(overrides)
        return SimpleNamespace(**defaults)

    @patch("conwrt.extreme.os.path.isfile", return_value=True)
    @patch("conwrt.extreme.configure_interface_ip", return_value=True)
    @patch("conwrt.extreme._write_json_file")
    @patch("conwrt.extreme._ensure_extreme_backup_dir")
    @patch("conwrt.extreme._setup_interface_ips")
    @patch("conwrt.extreme._prepare_extreme_tftp_root")
    @patch("conwrt.extreme._ssh_with_password")
    @patch("conwrt.extreme.TFTPServerManager")
    def test_preflight_success_sets_next_state(
        self, mock_tftp, mock_ssh, mock_prepare_tftp, mock_setup, mock_backup_dir,
        mock_write_json, mock_cfg_ip, mock_isfile,
    ):
        from conwrt.extreme import _handle_extreme_stock_preflight

        ctx = self._make_ctx()
        event_queue = queue.Queue()
        tmpdir = tempfile.mkdtemp()
        tftp_tmpdir = tempfile.mkdtemp()
        try:
            tftp_root = Path(tftp_tmpdir)
            (tftp_root / "initramfs.bin").write_bytes(b"\x00" * 64)
            mock_prepare_tftp.return_value = (tftp_root, tftp_root / "initramfs.bin")
            mock_backup_dir.return_value = Path(tmpdir)
            mock_tftp_inst = MagicMock()
            mock_tftp_inst.start.return_value = True
            mock_tftp.return_value = mock_tftp_inst

            def ssh_side_effect(_ip, _user, _pw, command, timeout=30, *, extra_ssh_options=None):
                if command.startswith("which"):
                    return MagicMock(returncode=0, stdout="/usr/bin/rdwr_boot_cfg\n", stderr="")
                if "read_all" in command:
                    return MagicMock(returncode=255, stdout="", stderr="broken")
                return MagicMock(returncode=0, stdout="ok\n", stderr="")

            mock_ssh.side_effect = ssh_side_effect
            _handle_extreme_stock_preflight(ctx, event_queue)

            self.assertEqual(ctx.state, State.EXTREME_STOCK_WRITING_UBOOT)
        finally:
            shutil.rmtree(tmpdir, True)
            shutil.rmtree(tftp_tmpdir, True)


class TestEnsureExtremeBackupDir(TestCase):
    @patch("conwrt.extreme.TFTPServerManager")
    def test_uses_serial_for_device_id(self, _mock_tftp):
        from conwrt.extreme import _ensure_extreme_backup_dir

        ctx = SimpleNamespace(
            profile=SimpleNamespace(name="test-model"),
            _extreme_backup_dir="",
        )
        preflight = {"serial": "SN12345", "hostname": "", "primary_mac": ""}
        # the dumps go under scripts/data/backups unless a test says
        # otherwise (#1406): a directory of this test's own
        with tempfile.TemporaryDirectory() as own, \
                patch("conwrt.extreme._BACKUP_DIR", Path(own)):
            result = _ensure_extreme_backup_dir(ctx, preflight)
            self.assertEqual(ctx._extreme_device_id, "SN12345")
            self.assertIn("test-model", str(result))
            self.assertTrue(str(result).startswith(own), result)
