from __future__ import annotations

import itertools
import json
import os
import subprocess
import tempfile
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

# Every test in this file dials nothing: one that lets a dial reach the
# tier's ssh stub fails at teardown (#1394).
pytestmark = pytest.mark.usefixtures("no_dial_leaves")



def _mock_result(returncode: int = 0, stdout: str = "", stderr: str = "") -> MagicMock:
    m = MagicMock()
    m.returncode = returncode
    m.stdout = stdout
    m.stderr = stderr
    return m


def _identity_stdout(board_json: str = "", board_name: str = "",
                     board_json_raw: str | None = None) -> str:
    if board_json_raw is None:
        board_json_raw = json.dumps({"model": {"id": board_json}}) if board_json else ""
    return f"===BOARD_JSON===\n{board_json_raw}\n===BOARD_NAME===\n{board_name}\n"


class TestScpUpload:
    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.os.path.getsize", return_value=5 * 1024 * 1024)
    @patch("conwrt.flash_utils.scp_cmd", return_value=["scp", "src", "dst"])
    def test_success_returns_true(self, mock_scp_cmd, mock_getsize, mock_run):
        from conwrt.flash_utils import _scp_upload
        mock_run.return_value = _mock_result(0)
        ok, remote = _scp_upload("1.2.3.4", "/path/to/firmware.bin")
        assert ok is True
        assert remote == "/tmp/firmware.bin"

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.os.path.getsize", return_value=1024)
    @patch("conwrt.flash_utils.scp_cmd", return_value=["scp", "src", "dst"])
    def test_failure_returns_false(self, mock_scp_cmd, mock_getsize, mock_run):
        from conwrt.flash_utils import _scp_upload
        mock_run.return_value = _mock_result(1, stderr="some error")
        ok, remote = _scp_upload("1.2.3.4", "/fw.bin")
        assert ok is False
        assert remote == "/tmp/fw.bin"

    @patch("conwrt.flash_utils.subprocess.run", side_effect=__import__("subprocess").TimeoutExpired("scp", 120))
    @patch("conwrt.flash_utils.os.path.getsize", return_value=1024)
    @patch("conwrt.flash_utils.scp_cmd", return_value=["scp", "src", "dst"])
    def test_timeout_returns_false(self, mock_scp_cmd, mock_getsize, mock_run):
        from conwrt.flash_utils import _scp_upload
        ok, remote = _scp_upload("1.2.3.4", "/fw.bin")
        assert ok is False

    @patch("conwrt.flash_utils.subprocess.run", side_effect=OSError("network down"))
    @patch("conwrt.flash_utils.os.path.getsize", return_value=1024)
    @patch("conwrt.flash_utils.scp_cmd", return_value=["scp", "src", "dst"])
    def test_generic_exception_returns_false(self, mock_scp_cmd, mock_getsize, mock_run):
        from conwrt.flash_utils import _scp_upload
        ok, remote = _scp_upload("1.2.3.4", "/fw.bin")
        assert ok is False

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.os.path.getsize", return_value=1024)
    @patch("conwrt.flash_utils.scp_cmd", return_value=["scp", "src", "dst"])
    def test_permission_denied_returns_false(self, mock_scp_cmd, mock_getsize, mock_run):
        from conwrt.flash_utils import _scp_upload
        mock_run.return_value = _mock_result(255, stderr="Permission denied (publickey)")
        ok, remote = _scp_upload("1.2.3.4", "/fw.bin")
        assert ok is False

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.os.path.getsize", return_value=1024)
    @patch("conwrt.flash_utils.scp_cmd", return_value=["scp", "src", "dst"])
    def test_remote_path_uses_basename(self, mock_scp_cmd, mock_getsize, mock_run):
        from conwrt.flash_utils import _scp_upload
        mock_run.return_value = _mock_result(0)
        ok, remote = _scp_upload("1.2.3.4", "/some/deep/path/myimage.bin")
        assert remote == "/tmp/myimage.bin"

    @patch("conwrt.flash_utils.os.path.getsize", return_value=1024)
    @patch("conwrt.flash_utils.scp_cmd", return_value=["scp", "src", "dst"])
    @patch("conwrt.flash_utils.subprocess.run")
    def test_the_upload_hands_scp_cmd_plain_paths(self, mock_run, mock_scp_cmd, mock_getsize):
        """The starter writes no operand: scp_cmd names the unit (conwrt#1086).

        The argv that reaches subprocess.run is pinned end to end in
        tests/test_scp_site_argv.py; here nothing is uploaded — the test is
        about the arguments, so scp does not run (#1394).
        """
        mock_run.return_value = _mock_result(0)
        from conwrt.flash_utils import _scp_upload
        _scp_upload("1.2.3.4", "/some/deep/path/myimage.bin")
        assert mock_scp_cmd.call_args.args == (
            "1.2.3.4", "/some/deep/path/myimage.bin", "/tmp/myimage.bin")
        mock_run.assert_called_once_with(["scp", "src", "dst"], capture_output=True, text=True,
                                         timeout=120, check=False)


class TestFlashViaSysupgrade:
    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils.detect_platform", return_value="darwin")
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_success_rc0(self, mock_upload, mock_platform, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_sysupgrade
        mock_run.return_value = _mock_result(0, stdout="Commencing upgrade")
        assert _flash_via_sysupgrade("1.2.3.4", "/fw.bin") is True

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils.detect_platform", return_value="darwin")
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_success_upgrading_in_output(self, mock_upload, mock_platform, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_sysupgrade
        mock_run.return_value = _mock_result(0, stderr="Upgrading firmware...")
        assert _flash_via_sysupgrade("1.2.3.4", "/fw.bin") is True

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils.detect_platform", return_value="darwin")
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_success_rebooting_in_output(self, mock_upload, mock_platform, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_sysupgrade
        mock_run.return_value = _mock_result(0, stderr="Rebooting...")
        assert _flash_via_sysupgrade("1.2.3.4", "/fw.bin") is True

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils.detect_platform", return_value="darwin")
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_connection_closed_treated_as_success(self, mock_upload, mock_platform, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_sysupgrade
        mock_run.return_value = _mock_result(1, stdout="", stderr="")
        assert _flash_via_sysupgrade("1.2.3.4", "/fw.bin") is True

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils.detect_platform", return_value="darwin")
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_connection_refused_returns_false(self, mock_upload, mock_platform, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_sysupgrade
        mock_run.return_value = _mock_result(1, stderr="Connection refused")
        assert _flash_via_sysupgrade("1.2.3.4", "/fw.bin") is False

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils.detect_platform", return_value="darwin")
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_connection_timed_out_returns_false(self, mock_upload, mock_platform, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_sysupgrade
        mock_run.return_value = _mock_result(1, stderr="Connection timed out")
        assert _flash_via_sysupgrade("1.2.3.4", "/fw.bin") is False

    @patch("conwrt.flash_utils.subprocess.run", side_effect=__import__("subprocess").TimeoutExpired("ssh", 30))
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils.detect_platform", return_value="darwin")
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_timeout_treated_as_success(self, mock_upload, mock_platform, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_sysupgrade
        assert _flash_via_sysupgrade("1.2.3.4", "/fw.bin") is True

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils.detect_platform", return_value="darwin")
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_unexpected_nonzero_with_output_returns_false(self, mock_upload, mock_platform, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_sysupgrade
        mock_run.return_value = _mock_result(1, stdout="error: bad image", stderr="some details")
        assert _flash_via_sysupgrade("1.2.3.4", "/fw.bin") is False

    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils.detect_platform", return_value="darwin")
    @patch("conwrt.flash_utils._scp_upload", return_value=(False, "/tmp/fw.bin"))
    def test_upload_failure_returns_false(self, mock_upload, mock_platform, mock_ssh_cmd):
        from conwrt.flash_utils import _flash_via_sysupgrade
        assert _flash_via_sysupgrade("1.2.3.4", "/fw.bin") is False

    @patch("conwrt.flash_utils.subprocess.run", side_effect=OSError("broken"))
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils.detect_platform", return_value="darwin")
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_generic_exception_returns_false(self, mock_upload, mock_platform, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_sysupgrade
        assert _flash_via_sysupgrade("1.2.3.4", "/fw.bin") is False


class TestFlashViaMtdWrite:
    # conwrt#374 item 3c (PR #45 review debt): the direct guard that a
    # FAILED UPLOAD stops the flash — otherwise a regression could execute
    # mtd against an absent or stale remote image. Every other test in
    # this class patches the upload to succeed; this is the stop case.
    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils._scp_upload", return_value=(False, None))
    def test_failed_upload_stops_before_mtd(self, mock_upload, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_mtd_write
        assert _flash_via_mtd_write("1.2.3.4", "/fw.bin") is False
        mock_run.assert_not_called()

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_success_rc0(self, mock_upload, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_mtd_write
        mock_run.return_value = _mock_result(0, stdout="Writing firmware...")
        assert _flash_via_mtd_write("1.2.3.4", "/fw.bin") is True

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_success_rebooting_in_output(self, mock_upload, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_mtd_write
        mock_run.return_value = _mock_result(0, stderr="Rebooting...")
        assert _flash_via_mtd_write("1.2.3.4", "/fw.bin") is True

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_connection_closed_treated_as_success(self, mock_upload, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_mtd_write
        mock_run.return_value = _mock_result(1, stdout="", stderr="")
        assert _flash_via_mtd_write("1.2.3.4", "/fw.bin") is True

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_connection_refused_returns_false(self, mock_upload, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_mtd_write
        mock_run.return_value = _mock_result(1, stderr="Connection refused")
        assert _flash_via_mtd_write("1.2.3.4", "/fw.bin") is False

    @patch("conwrt.flash_utils.subprocess.run", side_effect=__import__("subprocess").TimeoutExpired("ssh", 60))
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_timeout_treated_as_success(self, mock_upload, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_mtd_write
        assert _flash_via_mtd_write("1.2.3.4", "/fw.bin") is True

    @patch("conwrt.flash_utils.subprocess.run", side_effect=OSError("ssh binary missing"))
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_oserror_returns_false(self, mock_upload, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_mtd_write
        assert _flash_via_mtd_write("1.2.3.4", "/fw.bin") is False

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_generic_failure_with_output_returns_false(self, mock_upload, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_mtd_write
        mock_run.return_value = _mock_result(1, stderr="mtd: write failure")
        assert _flash_via_mtd_write("1.2.3.4", "/fw.bin") is False

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_connection_timed_out_returns_false(self, mock_upload, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_mtd_write
        mock_run.return_value = _mock_result(1, stderr="Connection timed out")
        assert _flash_via_mtd_write("1.2.3.4", "/fw.bin") is False


NO_SUCH_OVERLAY = "/nonexistent/conwrt-flash-utils/overlay.tar.gz"
"""A path that never exists, so the starter's cleanup cannot remove a real file."""


class TestFlashViaSysupgradeOverlay:
    """Router-to-router flashing (platform=openwrt) uploads a DHCP-disabled
    overlay tarball alongside the firmware and runs sysupgrade -n -f."""

    def _run_on_an_openwrt_host(self, build_error=None, run=()):
        """Run the starter on an "OpenWrt" host with every call replaced.

        *build_error* is what `build_overlay_tarball` raises, and *run* is
        what `subprocess.run` returns or raises, in call order. Returns the
        overlay build, the calls `subprocess.run` was given, the mock that
        receives the flash command, and the error that ended the run.
        """
        from conwrt.flash_utils import _flash_via_sysupgrade
        error = None
        with (
            patch("conwrt.flash_utils.detect_platform", return_value="openwrt"),
            patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin")),
            patch("profile.overlay.resolve_overlay_identity",
                  return_value=("10.0.0.9", "ssh-ed25519 AAAAIDENTITY")),
            patch("profile.overlay.build_overlay_tarball",
                  return_value=NO_SUCH_OVERLAY, side_effect=build_error) as build,
            patch("conwrt.flash_utils.subprocess.run", side_effect=list(run)) as calls,
            patch("conwrt.flash_utils.ssh_cmd",
                  side_effect=lambda ip, cmd, **kw: ["ssh", cmd]) as flash,
        ):
            try:
                _flash_via_sysupgrade("1.2.3.4", "/fw.bin")
            except Exception as exc:
                error = exc
        return SimpleNamespace(build=build, calls=calls, flash=flash, error=error)

    def test_with_nothing_failing_the_overlay_is_attached(self):
        """The control for the two pins below: the same run, with nothing failing.

        It is also the control for conwrt#1086 on this starter: the overlay
        upload names the unit.
        """
        seen = self._run_on_an_openwrt_host(
            run=[_mock_result(0), _mock_result(0, stdout="Commencing upgrade")])
        assert seen.error is None
        assert seen.build.call_args.kwargs == {
            "disable_dhcp": True, "lan_ip": "10.0.0.9",
            "authorized_keys": "ssh-ed25519 AAAAIDENTITY"}
        assert seen.calls.call_args_list[0].args[0] == (
            ["scp", "-O", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
               "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", NO_SUCH_OVERLAY, "root@1.2.3.4:/tmp/overlay.tar.gz"])
        assert seen.flash.call_args[0][1] == "sysupgrade -n -f /tmp/overlay.tar.gz /tmp/fw.bin"

    def test_an_overlay_upload_that_times_out_ends_the_run(self):
        """Pins conwrt#1085: a slow upload is not a failed one.

        `except OSError` does not catch `TimeoutExpired`. The run ends here
        with a traceback and nothing is flashed.
        """
        seen = self._run_on_an_openwrt_host(run=[subprocess.TimeoutExpired("scp", 30)])
        assert isinstance(seen.error, subprocess.TimeoutExpired)
        seen.flash.assert_not_called()

    def test_an_overlay_that_cannot_be_built_ends_the_run(self):
        """Pins conwrt#1085: nothing is flashed, but not on purpose.

        The overlay is built outside the `try` that promises a fallback, so
        the error escapes.
        """
        seen = self._run_on_an_openwrt_host(build_error=OSError(28, "No space left on device"))
        assert isinstance(seen.error, OSError)
        seen.flash.assert_not_called()

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd")
    @patch("conwrt.flash_utils.detect_platform", return_value="openwrt")
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    @patch("profile.overlay.build_overlay_tarball", return_value="/tmp/overlay.tar.gz")
    def test_overlay_uploaded_runs_sysupgrade_with_f(
            self, mock_overlay, mock_upload, mock_platform, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_sysupgrade
        mock_ssh_cmd.side_effect = lambda ip, cmd, **kw: ["ssh", cmd]
        mock_run.side_effect = [
            _mock_result(0),
            _mock_result(0, stdout="Commencing upgrade"),
        ]
        assert _flash_via_sysupgrade("1.2.3.4", "/fw.bin") is True
        remote_cmd = mock_ssh_cmd.call_args[0][1]
        assert remote_cmd == "sysupgrade -n -f /tmp/overlay.tar.gz /tmp/fw.bin", remote_cmd

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd")
    @patch("conwrt.flash_utils.detect_platform", return_value="openwrt")
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    @patch("profile.overlay.build_overlay_tarball", return_value="/tmp/overlay.tar.gz")
    def test_overlay_scp_failure_falls_back_to_plain_n(
            self, mock_overlay, mock_upload, mock_platform, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_sysupgrade
        mock_ssh_cmd.side_effect = lambda ip, cmd, **kw: ["ssh", cmd]
        mock_run.side_effect = [
            _mock_result(1, stderr="scp failed"),
            _mock_result(0, stdout="Commencing upgrade"),
        ]
        assert _flash_via_sysupgrade("1.2.3.4", "/fw.bin") is True
        remote_cmd = mock_ssh_cmd.call_args[0][1]
        assert remote_cmd == "sysupgrade -n /tmp/fw.bin", remote_cmd

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd")
    @patch("conwrt.flash_utils.detect_platform", return_value="openwrt")
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    @patch("profile.overlay.build_overlay_tarball", return_value="/tmp/overlay.tar.gz")
    def test_overlay_scp_oserror_falls_back_to_plain_n(
            self, mock_overlay, mock_upload, mock_platform, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_sysupgrade
        mock_ssh_cmd.side_effect = lambda ip, cmd, **kw: ["ssh", cmd]
        mock_run.side_effect = [
            OSError("scp not found"),
            _mock_result(0, stdout="Commencing upgrade"),
        ]
        assert _flash_via_sysupgrade("1.2.3.4", "/fw.bin") is True
        remote_cmd = mock_ssh_cmd.call_args[0][1]
        assert remote_cmd == "sysupgrade -n /tmp/fw.bin", remote_cmd

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd")
    @patch("conwrt.flash_utils.detect_platform", return_value="openwrt")
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_overlay_tarball_removed_after_use(
            self, mock_upload, mock_platform, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_sysupgrade
        fd, overlay_path = tempfile.mkstemp(suffix=".tar.gz")
        os.write(fd, b"overlay")
        os.close(fd)
        mock_ssh_cmd.side_effect = lambda ip, cmd, **kw: ["ssh", cmd]
        mock_run.side_effect = [
            _mock_result(0),
            _mock_result(0, stdout="Commencing upgrade"),
        ]
        with patch("profile.overlay.build_overlay_tarball", return_value=overlay_path):
            assert _flash_via_sysupgrade("1.2.3.4", "/fw.bin") is True
        assert not os.path.exists(overlay_path)

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_custom_mtd_command(self, mock_upload, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_mtd_write
        mock_run.return_value = _mock_result(0, stdout="Writing...")
        _flash_via_mtd_write("1.2.3.4", "/fw.bin", mtd_command="mtd -r write /tmp/fw.bin linux")
        args_passed = mock_ssh_cmd.call_args
        assert "mtd -r write /tmp/fw.bin linux" in str(args_passed)


class TestWaitForSysupgradeReboot:
    @patch("conwrt.flash_utils.time.sleep")
    @patch("conwrt.flash_utils.check_ssh", return_value=True)
    @patch("conwrt.flash_utils.ts", side_effect=[0, 5])
    def test_ssh_comes_back_returns_true(self, mock_ts, mock_check, mock_sleep):
        from conwrt.flash_utils import _wait_for_sysupgrade_reboot
        assert _wait_for_sysupgrade_reboot("1.2.3.4") is True

    @patch("conwrt.flash_utils.time.sleep")
    @patch("conwrt.flash_utils.check_ssh", return_value=False)
    @patch("conwrt.flash_utils.ts", side_effect=[0, 10, 190])
    def test_timeout_returns_false(self, mock_ts, mock_check, mock_sleep):
        from conwrt.flash_utils import _wait_for_sysupgrade_reboot
        assert _wait_for_sysupgrade_reboot("1.2.3.4", timeout=180) is False


class TestNoteBootIdBeforeFlash:
    def _note(self, boot_id):
        from flash.context import RecoveryContext, _note_boot_id_before_flash
        ctx = RecoveryContext(profile=SimpleNamespace(), image_path="/tmp/test.bin",
                              interface="en0", pcap_path="/tmp/test.pcap")
        with (
            patch("flash.context._read_boot_id", return_value=boot_id) as read,
            patch("flash.context.log") as logged,
        ):
            _note_boot_id_before_flash(ctx, "1.2.3.4")
        messages = " ".join(str(c.args[0]) for c in logged.call_args_list)
        return ctx, read, messages

    def test_records_the_boot_the_flash_is_started_from(self):
        ctx, read, messages = self._note("boot-a")
        read.assert_called_once_with("1.2.3.4")
        assert ctx.pre_flash_boot_id == "boot-a"
        assert ctx.flash_from_running_boot is True
        assert "Boot id before the flash: boot-a" in messages

    def test_an_unreadable_boot_id_still_marks_a_flash_from_a_running_boot(self):
        ctx, _read, messages = self._note("")
        assert ctx.pre_flash_boot_id == ""
        assert ctx.flash_from_running_boot is True
        assert "Boot id before the flash not readable" in messages

    def test_a_fresh_context_is_not_marked(self):
        from flash.context import RecoveryContext
        ctx = RecoveryContext(profile=SimpleNamespace(), image_path="", interface="", pcap_path="")
        assert ctx.pre_flash_boot_id == ""
        assert ctx.flash_from_running_boot is False


def _polls(boot_ids, installing=None):
    """Poll answers for the wait: each a boot id, on a unit whose install
    process state is *installing* (None: its process list cannot be read)."""
    return ((boot_id, installing) for boot_id in boot_ids)


class TestWaitForNewBoot:
    PROCESSES = ("sysupgrade",)

    def _wait(self, answers, old_boot_id, timeout=900, install_processes=PROCESSES):
        from conwrt.flash_utils import _wait_for_new_boot
        clock = itertools.count(0, 10)
        with (
            patch("conwrt.flash_utils._read_boot_state", side_effect=answers) as read,
            patch("conwrt.flash_utils.ts", side_effect=lambda: next(clock)),
            patch("conwrt.flash_utils.time.sleep"),
            patch("conwrt.flash_utils.log") as logged,
        ):
            seen = _wait_for_new_boot("1.2.3.4", old_boot_id=old_boot_id, timeout=timeout,
                                      install_processes=install_processes)
        messages = " ".join(str(c.args[0]) for c in logged.call_args_list)
        return seen, read.call_count, messages

    def test_a_unit_that_never_drops_off_is_not_a_reboot(self):
        seen, polls, messages = self._wait(_polls(itertools.repeat("boot-a")), "boot-a")
        assert seen is False
        assert polls > 10
        assert "still on the boot from before the flash" in messages

    def test_a_different_boot_id_ends_the_wait(self):
        seen, polls, messages = self._wait(_polls(["boot-a", "", "boot-b"]), "boot-a")
        assert seen is True
        assert polls == 3

    def test_an_ssh_blip_without_a_reboot_is_not_a_reboot(self):
        answers = _polls(itertools.chain(["boot-a", "", "boot-a"], itertools.repeat("boot-a")))
        seen, polls, messages = self._wait(answers, "boot-a")
        assert seen is False
        assert "still on the boot from before the flash" in messages

    def test_a_unit_that_never_answers_is_not_a_reboot(self):
        seen, polls, messages = self._wait(_polls(itertools.repeat("")), "boot-a")
        assert seen is False
        assert "did not come back" in messages

    def test_without_a_boot_id_the_unit_from_before_the_flash_does_not_count(self):
        seen, polls, messages = self._wait(_polls(itertools.repeat("boot-a")), "")
        assert seen is False
        assert "answered on every poll" in messages

    def test_without_a_boot_id_a_drop_and_return_counts(self):
        seen, polls, messages = self._wait(_polls(["boot-a", "boot-a", "", "boot-a"]), "")
        assert seen is True
        assert polls == 4

    def test_without_a_boot_id_a_unit_already_down_counts_when_it_answers(self):
        seen, polls, messages = self._wait(_polls(["", "boot-a"]), "")
        assert seen is True
        assert polls == 2

    def test_no_install_process_on_two_polls_in_a_row_ends_the_wait_early(self):
        seen, polls, messages = self._wait(_polls(itertools.repeat("boot-a"), False), "boot-a")
        assert seen is False
        assert polls == 2
        assert "No install process is running and the boot id is still the one from before the flash" in messages
        assert "did not take effect" in messages
        assert "after 900s" not in messages

    def test_the_wait_is_told_what_to_look_for(self):
        from conwrt.flash_utils import _wait_for_new_boot
        with (
            patch("conwrt.flash_utils._read_boot_state", side_effect=_polls(itertools.repeat("boot-a"))) as read,
            patch("conwrt.flash_utils.ts", side_effect=[0, 0, 900]),
            patch("conwrt.flash_utils.time.sleep"),
            patch("conwrt.flash_utils.log"),
        ):
            _wait_for_new_boot("1.2.3.4", old_boot_id="boot-a", install_processes=("dd", "sync"))
        assert read.call_args.args == ("1.2.3.4", ("dd", "sync"))

    def test_a_unit_still_running_its_install_is_not_failed_early(self):
        seen, polls, messages = self._wait(_polls(itertools.repeat("boot-a"), True), "boot-a")
        assert seen is False
        assert polls > 10
        assert "still on the boot from before the flash" in messages
        assert "No install process is running" not in messages

    def test_a_unit_whose_process_list_cannot_be_read_is_not_failed_early(self):
        seen, polls, messages = self._wait(_polls(itertools.repeat("boot-a"), None), "boot-a")
        assert seen is False
        assert polls > 10
        assert "No install process is running" not in messages

    def _not_failed_early(self, answers):
        seen, polls, messages = self._wait(answers, "boot-a")
        assert seen is False
        assert polls > 10
        assert "No install process is running" not in messages

    def test_an_install_process_that_shows_again_keeps_the_wait_going(self):
        self._not_failed_early([("boot-a", False if n % 2 else True) for n in range(100)])

    def test_a_poll_that_cannot_read_the_process_list_breaks_the_row(self):
        self._not_failed_early([("boot-a", False if n % 2 else None) for n in range(100)])

    def test_a_unit_that_drops_and_returns_on_the_old_boot_with_no_install_process_is_done(self):
        seen, polls, messages = self._wait([("boot-a", False), ("", None), ("boot-a", False), ("boot-a", False)],
                                           "boot-a")
        assert seen is False
        assert polls == 4
        assert "No install process is running" in messages

    def test_a_new_boot_ends_the_wait_whatever_the_install_process_does(self):
        seen, polls, messages = self._wait([("boot-a", True), ("", None), ("boot-b", False)], "boot-a")
        assert seen is True
        assert polls == 3

    def test_without_a_boot_id_from_before_the_flash_nothing_ends_the_wait_early(self):
        seen, polls, messages = self._wait(_polls(itertools.repeat("boot-a"), False), "")
        assert seen is False
        assert polls > 10
        assert "answered on every poll" in messages


class TestInstallProcessesOf:
    def test_the_default_command_leaves_mtd(self):
        from conwrt.flash_utils import _install_processes_of
        assert _install_processes_of("mtd -r write /tmp/firmware.bin firmware") == ("mtd",)

    def test_a_custom_command_is_looked_for_by_its_own_tool_too(self):
        from conwrt.flash_utils import _install_processes_of
        assert _install_processes_of("dd if=/tmp/firmware.bin of=/dev/mtd3") == ("mtd", "dd")
        assert _install_processes_of("/sbin/flashcp -v /tmp/fw.bin /dev/mtd3") == ("mtd", "flashcp")

    def test_nothing_named_still_leaves_mtd(self):
        from conwrt.flash_utils import _install_processes_of
        assert _install_processes_of("") == ("mtd",)


class TestFindModelIdByBoard:
    @patch("conwrt.flash_utils.find_model_by_board_name", return_value={"id": "test-model-1"})
    def test_found_returns_id(self, mock_find):
        from conwrt.flash_utils import _find_model_id_by_board
        assert _find_model_id_by_board("vendor,board") == "test-model-1"

    @patch("conwrt.flash_utils.find_model_by_board_name", return_value=None)
    def test_not_found_returns_none(self, mock_find):
        from conwrt.flash_utils import _find_model_id_by_board
        assert _find_model_id_by_board("unknown,board") is None


class TestDetectSshKeyPath:
    @patch("conwrt.flash_utils._load_config")
    def test_returns_config_key_path(self, mock_load):
        from conwrt.flash_utils import _detect_ssh_key_path
        mock_cfg = MagicMock()
        mock_cfg.ssh_private_key_path = "/home/user/.ssh/id_ed25519"
        mock_load.return_value = mock_cfg
        assert _detect_ssh_key_path() == "/home/user/.ssh/id_ed25519"


class TestFlashViaSysupgradeKeepConfig:
    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd")
    @patch("conwrt.flash_utils.detect_platform", return_value="darwin")
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_keep_config_runs_sysupgrade_without_reset(self, mock_upload, mock_platform, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_sysupgrade
        mock_ssh_cmd.side_effect = lambda ip, cmd, **kw: ["ssh", cmd]
        mock_run.return_value = _mock_result(0, stdout="Commencing upgrade")
        assert _flash_via_sysupgrade("1.2.3.4", "/fw.bin", keep_config=True) is True
        remote_cmd = mock_ssh_cmd.call_args[0][1]
        assert remote_cmd == "sysupgrade /tmp/fw.bin", remote_cmd

    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd")
    @patch("conwrt.flash_utils.detect_platform", return_value="darwin")
    @patch("conwrt.flash_utils._scp_upload", return_value=(True, "/tmp/fw.bin"))
    def test_default_resets_config(self, mock_upload, mock_platform, mock_ssh_cmd, mock_run):
        from conwrt.flash_utils import _flash_via_sysupgrade
        mock_ssh_cmd.side_effect = lambda ip, cmd, **kw: ["ssh", cmd]
        mock_run.return_value = _mock_result(0, stdout="Commencing upgrade")
        assert _flash_via_sysupgrade("1.2.3.4", "/fw.bin") is True
        remote_cmd = mock_ssh_cmd.call_args[0][1]
        assert remote_cmd == "sysupgrade -n /tmp/fw.bin", remote_cmd


class TestVerifyDeviceIdentity:
    """AGENTS.md 'Always Identify Before Flashing' gate for the --ip override."""

    @patch("conwrt.flash_utils.find_model_by_board_name")
    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    def test_matching_identity_passes(self, mock_ssh_cmd, mock_run, mock_find):
        from conwrt.flash_utils import _verify_device_identity
        mock_run.return_value = _mock_result(
            0, stdout=_identity_stdout("vendor,board", "vendor,board"))
        mock_find.return_value = {"id": "vendor-board"}
        ok, detail = _verify_device_identity("1.2.3.4", "vendor-board")
        assert ok is True
        assert "matches model vendor-board" in detail
        mock_find.assert_called_once_with("vendor,board")

    @patch("conwrt.flash_utils.find_model_by_board_name")
    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    def test_board_name_only_match_passes(self, mock_ssh_cmd, mock_run, mock_find):
        from conwrt.flash_utils import _verify_device_identity
        mock_run.return_value = _mock_result(0, stdout=_identity_stdout(board_name="vendor,board"))
        mock_find.return_value = {"id": "vendor-board"}
        ok, detail = _verify_device_identity("1.2.3.4", "vendor-board")
        assert ok is True

    @patch("conwrt.flash_utils.find_model_by_board_name")
    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    def test_board_json_only_match_passes(self, mock_ssh_cmd, mock_run, mock_find):
        from conwrt.flash_utils import _verify_device_identity
        mock_run.return_value = _mock_result(
            0, stdout=_identity_stdout(board_json="vendor,board"))
        mock_find.return_value = {"id": "vendor-board"}
        ok, _detail = _verify_device_identity("1.2.3.4", "vendor-board")
        assert ok is True

    @patch("conwrt.flash_utils.find_model_by_board_name")
    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    def test_wrong_device_refuses_flash(self, mock_ssh_cmd, mock_run, mock_find):
        from conwrt.flash_utils import _verify_device_identity
        mock_run.return_value = _mock_result(
            0, stdout=_identity_stdout("other,device", "other,device"))
        mock_find.return_value = {"id": "other-device"}
        ok, detail = _verify_device_identity("1.2.3.4", "vendor-board")
        assert ok is False
        assert "does not match selected model 'vendor-board'" in detail

    @patch("conwrt.flash_utils.find_model_by_board_name")
    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    def test_unknown_board_refuses_flash(self, mock_ssh_cmd, mock_run, mock_find):
        from conwrt.flash_utils import _verify_device_identity
        mock_run.return_value = _mock_result(
            0, stdout=_identity_stdout("mystery,board", "mystery,board"))
        mock_find.return_value = None
        ok, detail = _verify_device_identity("1.2.3.4", "vendor-board")
        assert ok is False
        assert "does not match selected model" in detail

    @patch("conwrt.flash_utils.find_model_by_board_name")
    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    def test_disagreeing_identity_sources_refuse_flash(self, mock_ssh_cmd, mock_run, mock_find):
        from conwrt.flash_utils import _verify_device_identity
        mock_run.return_value = _mock_result(
            0, stdout=_identity_stdout("vendor,board", "other,board"))
        ok, detail = _verify_device_identity("1.2.3.4", "vendor-board")
        assert ok is False
        assert "identity sources disagree" in detail
        mock_find.assert_not_called()

    @patch("conwrt.flash_utils.find_model_by_board_name")
    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    def test_unreadable_identity_refuses_flash(self, mock_ssh_cmd, mock_run, mock_find):
        from conwrt.flash_utils import _verify_device_identity
        mock_run.return_value = _mock_result(0, stdout=_identity_stdout())
        ok, detail = _verify_device_identity("1.2.3.4", "vendor-board")
        assert ok is False
        assert "could not read device identity" in detail

    @patch("conwrt.flash_utils.find_model_by_board_name")
    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    def test_malformed_board_json_falls_back_to_board_name(self, mock_ssh_cmd, mock_run, mock_find):
        from conwrt.flash_utils import _verify_device_identity
        mock_run.return_value = _mock_result(
            0, stdout=_identity_stdout(board_json_raw="<truncated>", board_name="vendor,board"))
        mock_find.return_value = {"id": "vendor-board"}
        ok, _detail = _verify_device_identity("1.2.3.4", "vendor-board")
        assert ok is True

    @patch("conwrt.flash_utils.find_model_by_board_name")
    @patch("conwrt.flash_utils.subprocess.run")
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    def test_ssh_failure_refuses_flash(self, mock_ssh_cmd, mock_run, mock_find):
        from conwrt.flash_utils import _verify_device_identity
        mock_run.return_value = _mock_result(255, stderr="Permission denied")
        ok, detail = _verify_device_identity("1.2.3.4", "vendor-board")
        assert ok is False
        assert "rc=255" in detail

    @patch("conwrt.flash_utils.find_model_by_board_name")
    @patch("conwrt.flash_utils.subprocess.run", side_effect=OSError("network down"))
    @patch("conwrt.flash_utils.ssh_cmd", return_value=["ssh", "cmd"])
    def test_ssh_exception_refuses_flash(self, mock_ssh_cmd, mock_run, mock_find):
        from conwrt.flash_utils import _verify_device_identity
        ok, detail = _verify_device_identity("1.2.3.4", "vendor-board")
        assert ok is False
        assert "SSH identity probe failed" in detail
