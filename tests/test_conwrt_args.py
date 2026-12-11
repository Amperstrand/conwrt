from __future__ import annotations

import py_compile
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT / "scripts"))


def test_conwrt_script_compiles() -> None:
    py_compile.compile(str(ROOT / "scripts" / "conwrt" / "__init__.py"), doraise=True)


def test_firmware_manager_script_compiles() -> None:
    py_compile.compile(str(ROOT / "scripts" / "firmware-manager.py"), doraise=True)


def test_shim_propagates_nonzero_exit_code() -> None:
    # scripts/conwrt.py must surface the flasher's exit code (a silent rc=0 on
    # failure makes wrappers report a bogus success).
    shim = ROOT / "scripts" / "conwrt.py"
    r = subprocess.run(
        [sys.executable, str(shim), "flash", "--model-id", "glinet-mt3000",
         "--no-source-image"],
        capture_output=True, text=True,
    )
    assert r.returncode != 0, r.stdout + r.stderr


def test_shim_returns_zero_on_version() -> None:
    shim = ROOT / "scripts" / "conwrt.py"
    r = subprocess.run(
        [sys.executable, str(shim), "--version"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stdout + r.stderr


class TestFlashParser:
    def _parse(self, *args: str):
        import conwrt
        with patch("sys.argv", ["conwrt", "flash", *args]):
            return conwrt._build_parser().parse_args()

    def test_image_flag(self):
        args = self._parse("--image", "/tmp/fw.bin")
        assert args.image == "/tmp/fw.bin"

    def test_model_id_flag(self):
        args = self._parse("--model-id", "zyxel-gs1920-24")
        assert args.model_id == "zyxel-gs1920-24"

    def test_request_image_flag(self):
        args = self._parse("--request-image")
        assert args.request_image is True

    def test_no_upload_flag(self):
        args = self._parse("--no-upload")
        assert args.no_upload is True

    def test_wan_ssh_flag(self):
        args = self._parse("--request-image", "--wan-ssh")
        assert args.wan_ssh is True

    def test_flash_method_flag(self):
        args = self._parse("--flash-method", "oem-ftp")
        assert args.flash_method == "oem-ftp"

    def test_defaults(self):
        args = self._parse("--image", "/tmp/fw.bin")
        assert args.no_upload is False
        assert args.no_voice is False
        assert args.force_uboot is False


class TestSubcommandRouting:
    def test_flash_command(self):
        import conwrt
        with patch("sys.argv", ["conwrt", "flash", "--image", "/tmp/fw.bin"]):
            args = conwrt._build_parser().parse_args()
            assert args.command == "flash"

    def test_list_command(self):
        import conwrt
        with patch("sys.argv", ["conwrt", "list"]):
            args = conwrt._build_parser().parse_args()
            assert args.command == "list"

    def test_cache_command_removed(self):
        # 1.x `cache` retired (parity-matrix §3, retirement queue #3):
        # the Rust `conwrt cache list|clean` is the successor surface.
        import pytest

        import conwrt
        with patch("sys.argv", ["conwrt", "cache", "list"]):
            with pytest.raises(SystemExit):
                conwrt._build_parser().parse_args()

    def test_backup_command(self):
        import conwrt
        with patch("sys.argv", ["conwrt", "backup"]):
            args = conwrt._build_parser().parse_args()
            assert args.command == "backup"

    def test_profile_command(self):
        import conwrt
        with patch("sys.argv", ["conwrt", "profile", "plan"]):
            args = conwrt._build_parser().parse_args()
            assert args.command == "profile"


class TestConfigureParser:
    def _parse(self, *args: str):
        import conwrt
        with patch("sys.argv", ["conwrt", "configure", *args]):
            return conwrt._build_parser().parse_args()

    def test_transport_default_ssh(self):
        args = self._parse("--ip", "192.168.1.1")
        assert args.transport == "ssh"

    def test_transport_ubus(self):
        args = self._parse("--ip", "192.168.1.1", "--transport", "ubus")
        assert args.transport == "ubus"

    def test_ubus_user_default(self):
        args = self._parse("--ip", "192.168.1.1", "--transport", "ubus")
        assert args.ubus_user == "root"

    def test_ubus_password_default(self):
        args = self._parse("--ip", "192.168.1.1", "--transport", "ubus")
        assert args.ubus_password == ""

    def test_ubus_credentials(self):
        args = self._parse("--ip", "192.168.1.1", "--transport", "ubus",
                           "--ubus-user", "admin", "--ubus-password", "secret")
        assert args.ubus_user == "admin"
        assert args.ubus_password == "secret"

    def test_transport_invalid_rejected(self):
        import pytest
        with pytest.raises(SystemExit):
            self._parse("--ip", "192.168.1.1", "--transport", "telnet")


class TestFlashIpAndKeepConfig:
    def _parse(self, *args: str):
        import conwrt
        with patch("sys.argv", ["conwrt", "flash", *args]):
            return conwrt._build_parser().parse_args()

    def test_ip_flag(self):
        args = self._parse("--ip", "10.0.0.5")
        assert args.ip == "10.0.0.5"

    def test_ip_defaults_to_none(self):
        args = self._parse("--image", "/tmp/fw.bin")
        assert args.ip is None

    def test_keep_config_flag(self):
        args = self._parse("--keep-config")
        assert args.keep_config is True

    def test_keep_config_defaults_false(self):
        args = self._parse("--image", "/tmp/fw.bin")
        assert args.keep_config is False


class TestFlashSerialMonitorFlag:
    """--serial (boot-milestone monitor spec) — distinct from --serial-port."""

    def _parse(self, *args: str):
        import conwrt
        with patch("sys.argv", ["conwrt", "flash", *args]):
            return conwrt._build_parser().parse_args()

    def test_serial_tcp_with_baud(self):
        args = self._parse("--image", "/tmp/fw.bin",
                           "--serial", "tcp://127.0.0.1:4002,57600")
        assert args.serial == "tcp://127.0.0.1:4002,57600"

    def test_serial_tcp_plain(self):
        args = self._parse("--image", "/tmp/fw.bin", "--serial", "tcp://127.0.0.1:4002")
        assert args.serial == "tcp://127.0.0.1:4002"

    def test_serial_dev_path(self):
        args = self._parse("--image", "/tmp/fw.bin",
                           "--serial", "/dev/cu.usbserial-BG02QAPG,57600")
        assert args.serial == "/dev/cu.usbserial-BG02QAPG,57600"

    def test_serial_defaults_none(self):
        args = self._parse("--image", "/tmp/fw.bin")
        assert args.serial is None

    def test_serial_distinct_from_serial_port(self):
        args = self._parse("--image", "/tmp/fw.bin",
                           "--serial", "tcp://127.0.0.1:4002",
                           "--serial-port", "/dev/cu.usbserial-A50285BI")
        assert args.serial == "tcp://127.0.0.1:4002"
        assert args.serial_port == "/dev/cu.usbserial-A50285BI"

    def test_flash_help_documents_serial_flag(self, capsys):
        import pytest
        import conwrt
        parser = conwrt._build_parser()
        with patch("sys.argv", ["conwrt", "flash", "--help"]):
            with pytest.raises(SystemExit):
                parser.parse_args()
        out = capsys.readouterr().out
        assert "--serial" in out
        assert "tcp://HOST:PORT" in out


class TestFlashVersionFlag:
    """`--version X.Y.Z` on the flash subparser — distinct from the top-level
    `conwrt --version`, which stays the tool's own version."""

    def _parse(self, *args: str):
        import conwrt
        with patch("sys.argv", ["conwrt", "flash", *args]):
            return conwrt._build_parser().parse_args()

    def test_version_with_request_image(self):
        assert self._parse("--request-image", "--version", "24.10.8").version == "24.10.8"

    def test_version_defaults_to_none(self):
        assert self._parse("--request-image").version is None

    def test_source_image_records_being_given(self):
        # --source-image is on by default: its value alone cannot say the
        # operator asked for it (what --version is refused against).
        args = self._parse("--request-image")
        assert args.source_image is True and args.source_image_explicit is False
        assert self._parse("--request-image", "--source-image").source_image_explicit is True
        args = self._parse("--request-image", "--no-source-image")
        assert args.source_image is False and args.source_image_explicit is False

    def test_source_image_still_exclusive_with_its_negation(self):
        import pytest
        with pytest.raises(SystemExit):
            self._parse("--source-image", "--no-source-image")

    def test_top_level_version_is_still_the_tool_version(self, capsys):
        import pytest
        import conwrt
        with patch("sys.argv", ["conwrt", "--version"]), pytest.raises(SystemExit) as exc:
            conwrt._build_parser().parse_args()
        assert exc.value.code == 0
        assert capsys.readouterr().out.startswith("conwrt ")


def _flash_main_guarded(*argv: str) -> subprocess.CompletedProcess:
    """conwrt's real main() with *argv* in a child process whose socket layer
    refuses every connection: a refusal that came too late fails with
    'network attempted' here instead of reaching the LAN or ASU."""
    code = (
        "import socket, sys\n"
        "import conwrt, conwrt.flash_dispatcher\n"     # heavy imports, real sockets
        "def refuse(*a, **k):\n"
        "    raise AssertionError('network attempted')\n"
        "socket.socket = socket.create_connection = socket.getaddrinfo = refuse\n"
        "sys.argv = ['conwrt'] + sys.argv[1:]\n"
        "raise SystemExit(conwrt.main())\n"
    )
    return subprocess.run([sys.executable, "-c", code, *argv], cwd=ROOT / "scripts",
                          capture_output=True, text=True, timeout=120)


@pytest.mark.parametrize("argv, message", [
    (["flash", "--request-image", "--version", "25"], "full OpenWrt release only"),
    (["flash", "--request-image", "--version", ""], "full OpenWrt release only"),
    (["flash", "--request-image", "--source-image", "--version", "24.10.8"],
     "--version and --source-image are mutually exclusive"),
    (["flash", "--version", "24.10.8"], "--version only valid with --request-image"),
    (["--request-image", "--version", ""], "full OpenWrt release only"),  # default subcommand
])
def test_flash_refuses_a_bad_version_before_any_network(argv, message):
    r = _flash_main_guarded(*argv)
    assert r.returncode == 2, r.stdout + r.stderr
    assert message in r.stderr
    assert r.stdout == ""                      # nothing announced, nothing probed
    assert "network attempted" not in r.stderr
