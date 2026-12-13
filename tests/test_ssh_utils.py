"""Tests for SSH/SCP command builders."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from ssh_utils import (
    DROPBEAR_AUTH_KEYS_PATH,
    DROPBEAR_SSH_OPTIONS,
    _read_boot_id,
    _read_boot_state,
    check_ssh,
    run_ssh,
    scp_cmd,
    ssh_cmd,
)


class TestSshCmd(TestCase):
    def test_basic_command(self):
        cmd = ssh_cmd("192.168.1.1", "uname -a")
        self.assertEqual(cmd[0], "ssh")
        self.assertIn("root@192.168.1.1", cmd)
        self.assertIn("uname -a", cmd)

    def test_batch_mode(self):
        cmd = ssh_cmd("192.168.1.1", "ls")
        self.assertIn("BatchMode=yes", cmd)

    def test_password_auth_disabled(self):
        cmd = ssh_cmd("192.168.1.1", "ls")
        self.assertIn("PasswordAuthentication=no", cmd)

    def test_with_ssh_key(self):
        cmd = ssh_cmd("192.168.1.1", "ls", key="/tmp/key")
        self.assertIn("-i", cmd)
        self.assertIn("/tmp/key", cmd)

    def test_without_ssh_key(self):
        cmd = ssh_cmd("192.168.1.1", "ls")
        self.assertNotIn("-i", cmd)

    def test_connect_timeout(self):
        cmd = ssh_cmd("192.168.1.1", "ls", connect_timeout=30)
        self.assertIn("ConnectTimeout=30", cmd)

    def test_sequence_command(self):
        cmd = ssh_cmd("192.168.1.1", ["sysupgrade", "-n", "/tmp/fw.bin"])
        self.assertIn("sysupgrade", cmd)
        self.assertIn("-n", cmd)
        self.assertIn("/tmp/fw.bin", cmd)

    def test_no_host_key_checking(self):
        cmd = ssh_cmd("192.168.1.1", "ls")
        self.assertIn("StrictHostKeyChecking=no", cmd)
        self.assertIn("UserKnownHostsFile=/dev/null", cmd)

    def test_default_user_is_root(self):
        # OpenWrt and the Pi rescue shell are root-only; the default must not
        # change when a target-specific user is not requested.
        self.assertIn("root@192.168.1.1", ssh_cmd("192.168.1.1", "ls"))

    def test_user_override(self):
        # Raspberry Pi OS / Ubuntu images log in as pi / ubuntu.
        cmd = ssh_cmd("192.168.1.1", "ls", user="pi")
        self.assertIn("pi@192.168.1.1", cmd)
        self.assertNotIn("root@192.168.1.1", cmd)

    def test_run_ssh_threads_user_through(self):
        with patch("ssh_utils.subprocess.run") as run:
            run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            run_ssh("192.168.1.1", "ls", user="ubuntu")
        self.assertIn("ubuntu@192.168.1.1", run.call_args[0][0])


class TestScpCmd(TestCase):
    def test_basic_scp(self):
        cmd = scp_cmd("192.168.1.1", "/tmp/fw.bin", "/tmp/fw.bin")
        self.assertEqual(cmd[0], "scp")
        self.assertIn("-O", cmd)
        self.assertIn("/tmp/fw.bin", cmd)

    def test_uses_legacy_protocol(self):
        cmd = scp_cmd("192.168.1.1", "/tmp/fw.bin", "/tmp/fw.bin")
        self.assertIn("-O", cmd)

    def test_with_ssh_key(self):
        cmd = scp_cmd("192.168.1.1", "/tmp/fw.bin", "/tmp/fw.bin", key="/tmp/key")
        self.assertIn("-i", cmd)
        self.assertIn("/tmp/key", cmd)

    def test_without_ssh_key(self):
        cmd = scp_cmd("192.168.1.1", "/tmp/fw.bin", "/tmp/fw.bin")
        self.assertNotIn("-i", cmd)

    def test_no_host_key_checking(self):
        cmd = scp_cmd("192.168.1.1", "/tmp/fw.bin", "/tmp/fw.bin")
        self.assertIn("StrictHostKeyChecking=no", cmd)
        self.assertIn("UserKnownHostsFile=/dev/null", cmd)

    def test_connect_timeout(self):
        cmd = scp_cmd("192.168.1.1", "/tmp/fw.bin", "/tmp/fw.bin", connect_timeout=15)
        self.assertIn("ConnectTimeout=15", cmd)

    def test_dropbear_target_adds_options(self):
        cmd = scp_cmd("192.168.1.1", "/tmp/fw.bin", "/tmp/fw.bin", dropbear_target=True)
        for opt in DROPBEAR_SSH_OPTIONS:
            self.assertIn(opt, cmd)

    def test_no_dropbear_target_omits_options(self):
        cmd = scp_cmd("192.168.1.1", "/tmp/fw.bin", "/tmp/fw.bin", dropbear_target=False)
        self.assertNotIn("HostKeyAlgorithms=+ssh-rsa,ssh-ed25519", cmd)

    def test_the_unit_is_the_last_operand(self):
        cmd = scp_cmd("10.0.0.1", "/local/fw.bin", "/remote/fw.bin")
        self.assertEqual(cmd[-2], "/local/fw.bin")
        self.assertEqual(cmd[-1], "root@10.0.0.1:/remote/fw.bin")

    def test_a_download_puts_the_unit_first(self):
        cmd = scp_cmd("10.0.0.1", "/local/fw.bin", "/remote/fw.bin", from_remote=True)
        self.assertEqual(cmd[-2:], ["root@10.0.0.1:/remote/fw.bin", "/local/fw.bin"])

    def test_several_uploads_end_in_one_operand(self):
        cmd = scp_cmd("10.0.0.1", ["/a", "/b"], "/remote/")
        self.assertEqual(cmd[-3:], ["/a", "/b", "root@10.0.0.1:/remote/"])


class TestDropbearConstants(TestCase):
    def test_auth_keys_path(self):
        self.assertEqual(DROPBEAR_AUTH_KEYS_PATH, "/etc/dropbear/authorized_keys")

    def test_ssh_options_is_list(self):
        self.assertIsInstance(DROPBEAR_SSH_OPTIONS, list)
        self.assertTrue(len(DROPBEAR_SSH_OPTIONS) > 0)

    def test_ssh_options_contains_host_key_algos(self):
        self.assertTrue(
            any("HostKeyAlgorithms" in opt for opt in DROPBEAR_SSH_OPTIONS)
        )


class TestSshCmdDropbear(TestCase):
    def test_dropbear_target_adds_options(self):
        cmd = ssh_cmd("192.168.1.1", "ls", dropbear_target=True)
        for opt in DROPBEAR_SSH_OPTIONS:
            self.assertIn(opt, cmd)

    def test_no_dropbear_target_omits_options(self):
        cmd = ssh_cmd("192.168.1.1", "ls", dropbear_target=False)
        self.assertNotIn("HostKeyAlgorithms=+ssh-rsa,ssh-ed25519", cmd)

    def test_dropbear_with_key_and_sequence(self):
        cmd = ssh_cmd(
            "192.168.1.1",
            ["sysupgrade", "-n", "/tmp/fw.bin"],
            key="/tmp/id_dropbear",
            dropbear_target=True,
        )
        self.assertIn("-i", cmd)
        self.assertIn("/tmp/id_dropbear", cmd)
        self.assertIn("HostKeyAlgorithms=+ssh-rsa,ssh-ed25519", cmd)
        self.assertIn("sysupgrade", cmd)


class TestRunSsh(TestCase):
    @patch("ssh_utils.subprocess.run")
    def test_calls_subprocess_run(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="ok", stderr="")
        run_ssh("192.168.1.1", "uname -a")
        mock_run.assert_called_once()
        args = mock_run.call_args
        cmd = args[0][0]
        self.assertEqual(cmd[0], "ssh")
        self.assertIn("root@192.168.1.1", cmd)
        self.assertIn("uname -a", cmd)

    @patch("ssh_utils.subprocess.run")
    def test_passes_timeout(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        run_ssh("192.168.1.1", "ls", timeout=60)
        _, kwargs = mock_run.call_args
        self.assertEqual(kwargs["timeout"], 60)

    @patch("ssh_utils.subprocess.run")
    def test_capture_output_and_text(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        run_ssh("192.168.1.1", "ls")
        _, kwargs = mock_run.call_args
        self.assertTrue(kwargs["capture_output"])
        self.assertTrue(kwargs["text"])

    @patch("ssh_utils.subprocess.run")
    def test_check_is_false(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        run_ssh("192.168.1.1", "ls")
        _, kwargs = mock_run.call_args
        self.assertFalse(kwargs["check"])

    @patch("ssh_utils.subprocess.run")
    def test_ssh_options_prepended(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        run_ssh("192.168.1.1", "ls", ssh_options=["-o", "ProxyCommand=nc %h %p"])
        cmd = mock_run.call_args[0][0]
        self.assertIn("-o", cmd)
        self.assertIn("ProxyCommand=nc %h %p", cmd)

    @patch("ssh_utils.subprocess.run")
    def test_dropbear_target_forwarded(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        run_ssh("192.168.1.1", "ls", dropbear_target=True)
        cmd = mock_run.call_args[0][0]
        self.assertIn("HostKeyAlgorithms=+ssh-rsa,ssh-ed25519", cmd)

    @patch("ssh_utils.subprocess.run")
    def test_returns_completed_process(self, mock_run):
        expected = MagicMock(returncode=0, stdout="Linux", stderr="")
        mock_run.return_value = expected
        result = run_ssh("192.168.1.1", "uname")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "Linux")


class TestCheckSsh(TestCase):
    @patch("ssh_utils.run_ssh")
    def test_returns_true_on_success(self, mock_run_ssh):
        mock_run_ssh.return_value = MagicMock(returncode=0, stdout="SSH_OK\n")
        self.assertTrue(check_ssh("192.168.1.1"))

    @patch("ssh_utils.run_ssh")
    def test_returns_false_on_nonzero_returncode(self, mock_run_ssh):
        mock_run_ssh.return_value = MagicMock(returncode=1, stdout="", stderr="error")
        self.assertFalse(check_ssh("192.168.1.1"))

    @patch("ssh_utils.run_ssh")
    def test_returns_false_when_sentinel_missing(self, mock_run_ssh):
        mock_run_ssh.return_value = MagicMock(returncode=0, stdout="something_else\n")
        self.assertFalse(check_ssh("192.168.1.1"))

    @patch("ssh_utils.run_ssh")
    def test_returns_false_on_exception(self, mock_run_ssh):
        mock_run_ssh.side_effect = subprocess.TimeoutExpired(cmd="ssh", timeout=10)
        self.assertFalse(check_ssh("192.168.1.1"))

    @patch("ssh_utils.run_ssh")
    def test_custom_sentinel(self, mock_run_ssh):
        mock_run_ssh.return_value = MagicMock(returncode=0, stdout="CUSTOM_PONG\n")
        self.assertTrue(check_ssh("192.168.1.1", sentinel="CUSTOM_PONG"))

    @patch("ssh_utils.run_ssh")
    def test_passes_connect_timeout(self, mock_run_ssh):
        mock_run_ssh.return_value = MagicMock(returncode=0, stdout="SSH_OK\n")
        check_ssh("192.168.1.1", connect_timeout=5)
        _, kwargs = mock_run_ssh.call_args
        self.assertEqual(kwargs["connect_timeout"], 5)

    @patch("ssh_utils.run_ssh")
    def test_timeout_is_connect_timeout_plus_five(self, mock_run_ssh):
        mock_run_ssh.return_value = MagicMock(returncode=0, stdout="SSH_OK\n")
        check_ssh("192.168.1.1", connect_timeout=7)
        _, kwargs = mock_run_ssh.call_args
        self.assertEqual(kwargs["timeout"], 12)


class TestReadBootId(TestCase):
    @patch("ssh_utils.run_ssh")
    def test_reads_the_kernel_boot_id(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="boot-a\n", stderr="")
        self.assertEqual(_read_boot_id("192.168.1.1"), "boot-a")
        self.assertEqual(mock_run.call_args[0][1], "cat /proc/sys/kernel/random/boot_id")

    @patch("ssh_utils.run_ssh")
    def test_probes_the_unit_like_the_reachability_check(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="boot-a\n", stderr="")
        _read_boot_id("192.168.1.1")
        self.assertEqual(mock_run.call_args.kwargs, {"connect_timeout": 3, "timeout": 8})

    @patch("ssh_utils.subprocess.run")
    def test_reaches_the_unit_through_the_same_door_as_check_ssh(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="SSH_OK\n", stderr="")
        check_ssh("192.168.1.1")
        reach = mock_run.call_args[0][0]
        mock_run.return_value = MagicMock(returncode=0, stdout="boot-a\n", stderr="")
        _read_boot_id("192.168.1.1")
        probe = mock_run.call_args[0][0]
        self.assertEqual(probe[:-1], reach[:-1])
        self.assertNotIn("-i", probe)

    @patch("ssh_utils.run_ssh")
    def test_empty_when_the_command_fails(self, mock_run):
        mock_run.return_value = MagicMock(returncode=255, stdout="", stderr="Permission denied")
        self.assertEqual(_read_boot_id("192.168.1.1"), "")

    @patch("ssh_utils.run_ssh")
    def test_empty_when_nothing_is_printed(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout=" \n", stderr="")
        self.assertEqual(_read_boot_id("192.168.1.1"), "")

    @patch("ssh_utils.run_ssh",
           side_effect=[subprocess.TimeoutExpired("ssh", 8), OSError("ssh: not found")])
    def test_empty_when_ssh_cannot_run(self, mock_run):
        self.assertEqual(_read_boot_id("192.168.1.1"), "")
        self.assertEqual(_read_boot_id("192.168.1.1"), "")


class TestReadBootState(TestCase):
    """The boot id and the install process come over ONE SSH invocation (#1083)."""

    def _read(self, processes, stdout, rc=0):
        with patch("ssh_utils.run_ssh") as mock_run:
            mock_run.return_value = MagicMock(returncode=rc, stdout=stdout, stderr="")
            answer = _read_boot_state("192.168.1.1", processes)
        return answer, mock_run.call_args[0][1]

    def test_no_process_named_reads_the_boot_id_alone(self):
        answer, command = self._read((), "boot-a\n")
        self.assertEqual(answer, ("boot-a", None))
        self.assertEqual(command, "cat /proc/sys/kernel/random/boot_id")

    def test_the_processes_are_named_in_the_same_invocation(self):
        answer, command = self._read(("sysupgrade", "mtd"), "boot-a\nINSTALL=0\n")
        self.assertEqual(answer, ("boot-a", True))
        self.assertTrue(command.startswith("cat /proc/sys/kernel/random/boot_id; "))
        self.assertIn("[s]ysupgrade", command)
        self.assertIn("[m]td", command)

    def test_no_install_process_running(self):
        answer, _command = self._read(("sysupgrade",), "boot-a\nINSTALL=1\n")
        self.assertEqual(answer, ("boot-a", False))

    def test_an_unreadable_process_list_is_no_evidence(self):
        for tail in ("INSTALL=unknown", "INSTALL=2", ""):
            with self.subTest(tail=tail):
                answer, _command = self._read(("sysupgrade",), "boot-a\n" + tail + "\n")
                self.assertEqual(answer, ("boot-a", None))

    def test_an_unreadable_boot_id(self):
        answer, _command = self._read(("sysupgrade",), "INSTALL=0\n")
        self.assertEqual(answer[0], "")
        answer, _command = self._read(("sysupgrade",), "boot-a\nINSTALL=0\n", rc=255)
        self.assertEqual(answer, ("", None))

    def _unit_answer(self, processes, process_lines):
        """The real probe command under a local shell against a scripted
        process list, the way a unit answers it. The list ends with the
        command line of the shell running the probe, which names the process
        it looks for."""
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp)
            (fake / "boot_id").write_text("boot-a\n")
            (fake / "listing").write_text("".join(line + "\n" for line in process_lines))
            (fake / "cat").write_text(
                "#!/bin/sh\n"
                f'[ "$1" = /proc/sys/kernel/random/boot_id ] && exec /bin/cat "{tmp}/boot_id"\n'
                'exec /bin/cat "$@"\n')
            (fake / "ps").write_text(
                "#!/bin/sh\n"
                f'cat "{tmp}/listing"; tr "\\0" " " < /proc/$PPID/cmdline 2>/dev/null; echo\n')
            for name in ("cat", "ps"):
                (fake / name).chmod(0o755)
            env = {**os.environ, "PATH": tmp + os.pathsep + os.environ.get("PATH", "")}

            def run(ip, command, **kwargs):
                return subprocess.run(["sh", "-c", command], capture_output=True, text=True,
                                      timeout=20, check=False, env=env)

            with patch("ssh_utils.run_ssh", side_effect=run):
                return _read_boot_state("192.168.1.1", processes)

    def test_the_command_runs_and_finds_the_install_process(self):
        answer = self._unit_answer(("sysupgrade",), [" 417 root     908 S    /bin/sh /sbin/sysupgrade -n /tmp/test.bin"])
        self.assertEqual(answer, ("boot-a", True))

    def test_the_command_runs_and_sees_the_install_process_gone(self):
        answer = self._unit_answer(("sysupgrade",), [" 417 root     908 S    /bin/sh /sbin/mtd -r write /tmp/test.bin firmware"])
        self.assertEqual(answer, ("boot-a", False))

    def test_the_command_does_not_match_itself(self):
        """The probe's own command line names the process it looks for."""
        answer = self._unit_answer(("sysupgrade",), [])
        self.assertEqual(answer, ("boot-a", False))

    def test_unsafe_process_names_are_dropped(self):
        answer, command = self._read(("bad'name", "-rf", ""), "boot-a\n")
        self.assertEqual(answer, ("boot-a", None))
        self.assertEqual(command, "cat /proc/sys/kernel/random/boot_id")

    def test_an_install_name_with_a_dash_still_matches(self):
        answer, command = self._read(("mtd-write",), "boot-a\nINSTALL=0\n")
        self.assertEqual(answer, ("boot-a", True))
        self.assertIn("[m]td-write", command)


class TestPortSupport:
    """Venue-fed ports (PRTA plan S3): hardware venues have no ssh-config
    entry to lean on — the port must be injectable."""

    def test_ssh_cmd_no_port_by_default(self):
        from ssh_utils import ssh_cmd
        cmd = ssh_cmd("192.168.1.1", "uptime")
        assert "-p" not in cmd

    def test_ssh_cmd_explicit_port(self):
        from ssh_utils import ssh_cmd
        cmd = ssh_cmd("127.0.0.1", "uptime", port=2322)
        i = cmd.index("-p")
        assert cmd[i + 1] == "2322"

    def test_ssh_cmd_env_port_fallback(self, monkeypatch):
        from ssh_utils import ssh_cmd
        monkeypatch.setenv("CONWRT_SSH_PORT", "2422")
        cmd = ssh_cmd("127.0.0.1", "uptime")
        i = cmd.index("-p")
        assert cmd[i + 1] == "2422"

    def test_ssh_cmd_explicit_port_beats_env(self, monkeypatch):
        from ssh_utils import ssh_cmd
        monkeypatch.setenv("CONWRT_SSH_PORT", "2422")
        cmd = ssh_cmd("127.0.0.1", "uptime", port=2322)
        i = cmd.index("-p")
        assert cmd[i + 1] == "2322"

    def test_scp_cmd_explicit_port(self):
        from ssh_utils import scp_cmd
        cmd = scp_cmd("127.0.0.1", "a", "b", port=2322)
        assert "-P" in cmd  # scp uses capital -P
        i = cmd.index("-P")
        assert cmd[i + 1] == "2322"

    def test_env_port_invalid_ignored(self, monkeypatch):
        from ssh_utils import ssh_cmd
        monkeypatch.setenv("CONWRT_SSH_PORT", "not-a-port")
        cmd = ssh_cmd("192.168.1.1", "uptime")
        assert "-p" not in cmd
