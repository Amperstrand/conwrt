"""Tests for conwrt.flash_dispatcher.cmd_flash — the flash CLI entry point.

cmd_flash is the ~340-line orchestration function that resolves the model,
builds the profile, runs preflight, picks the flash mode, and drives the
state machine. These tests mock every external effect (SSH, fingerprinting,
preflight, monitors, the state machine itself) and verify the wiring:
argument validation, auto-detection fallbacks, request-image auth branches,
initramfs requirements, mode resolution, and cleanup invocation.

The machine that runs them is not among the effects: see `_SpawnGuard` —
a command that would change the host is refused before it starts, and the
test that reached it fails.
"""
from __future__ import annotations

import functools
import importlib
import io
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from typing import NoReturn
from unittest import TestCase
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from flash.context import State


# ---------------------------------------------------------------------------
# The host these tests run on is not theirs to change.
#
# cmd_flash reaches it: platform_utils asks `ip addr show`/`ifconfig` whether
# an address is on the interface, and runs `sudo -n ip addr del`,
# `sudo -n ip route del`, `route delete` to take off what a flash left. The
# stand-ins in CmdFlashTestCase.setUp answer for those call sites — and the
# guard below is what makes a stand-in nobody wrote a FAILED TEST instead of
# a command. It was not always so (found 2026-12-26 in review of #1457):
# `detect_platform` was replaced in the dispatcher's namespace alone, so
# platform_utils saw the real one, and on a Linux workstation with
# passwordless sudo every uboot-mode test here ended with a real
# `sudo -n ip route del … dev en0`. A test suite never changes the machine
# it runs on; a lane of the same host was using such an interface.
# ---------------------------------------------------------------------------

#: The programs that change the machine they run on, matched on the basename of
#: any of the first three argv words. What an `ssh` stand-in carries for the
#: unit (`uci`, `apk`, an `mtd write` inside the remote command line) is the
#: unit's, not this host's, and goes on.
_HOST_MUTATING_PROGRAMS = frozenset({
    "ip", "sudo", "ifconfig", "route", "nft", "iptables", "ip6tables", "ebtables",
    "sysctl", "mtd", "flashcp", "flash_erase", "sysupgrade", "fw_setenv", "dd",
    "mount", "umount", "reboot",
    # the host's own Wi-Fi, which `--suspend-wifi` switches off and on again
    # (cmd_flash → platform_utils.suspend_wifi / restore_wifi) — on a
    # workstation that can be the uplink itself
    "nmcli", "networksetup",
})
_SHELLS = frozenset({"sh", "bash"})
#: one of them as a whole word: `ip addr`, `/sbin/ip` — not `ship`, not `ip_addr`
_HOST_PROGRAM_IN_A_SHELL_COMMAND = re.compile(
    r"\b(?:%s)\b" % "|".join(sorted(_HOST_MUTATING_PROGRAMS)))
#: a shell line writing where the system is configured or booted from, with no
#: listed program in it: `echo 1 > /proc/sys/net/ipv4/ip_forward`. The sinks
#: under /dev are not a change — `2>/dev/null` is on every second shell line.
_HOST_PATH_REDIRECT = re.compile(
    r""">>?\s*["']?(?:/proc/sys/|/sys/|/etc/|/boot/"""
    r"|/dev/(?!null\b|stdout\b|stderr\b|zero\b|full\b))")


class HostCommandRefused(AssertionError):
    """A test reached a command that changes the host. Nothing was run."""


def _words(args) -> list[str]:
    argv = [args] if isinstance(args, (str, bytes)) else list(args)
    return [part.decode(errors="replace") if isinstance(part, bytes) else str(part)
            for part in argv]


def _shell_command_reason(command: str) -> str | None:
    found = _HOST_PROGRAM_IN_A_SHELL_COMMAND.search(command)
    if found is not None:
        return f"its command line names `{found.group(0)}`: {command[:160]!r}"
    found = _HOST_PATH_REDIRECT.search(command)
    if found is not None:
        return f"its command line redirects into the system ({found.group(0)}): {command[:160]!r}"
    return None


def _argv_reason(argv: list[str], shell: bool) -> str | None:
    for position, word in enumerate(argv[:3]):
        program = os.path.basename(word)
        if program in _HOST_MUTATING_PROGRAMS:
            behind = "" if position == 0 else f" (behind `{argv[0]}`)"
            return f"`{program}` changes the host it runs on{behind}"
    if shell:
        return _shell_command_reason(" ".join(argv))
    if os.path.basename(argv[0]) in _SHELLS:
        for position, flag in enumerate(argv[1:], start=1):
            if flag.startswith("-") and not flag.startswith("--") and "c" in flag:
                after = position + 1
                return _shell_command_reason(argv[after] if after < len(argv) else "")
    return None


def host_command_reason(args, shell: bool = False, executable: str | None = None) -> str | None:
    """Why *args* must not run under these tests, or None when they may.

    * a program that changes the host is any of the first three argv words,
      by basename: argv[0] itself, or behind a wrapper that takes no options
      of its own (`env sudo …`, `nohup ip …`, `timeout 5 ip …`, `xargs sudo
      …`; so also `exec`, `time`, `nice`, `setsid`, `stdbuf`). `sudo` is
      listed, so nothing reaches `ip` through it either. A wrapper with
      options puts the program fourth or later (`nice -n 10 sudo …`) — not
      seen;
    * `executable=` (Popen): the program actually run, in place of argv[0];
    * `shell=True`, or an `sh -c`/`bash -c` invocation, whose command line
      names one of them as a word or redirects into /proc/sys, /sys, /etc,
      /boot or /dev.
    """
    argv = _words(args)
    if not argv:
        return None
    if executable is not None:
        in_place_of_argv0 = _argv_reason([str(executable), *argv[1:]], shell)
        if in_place_of_argv0 is not None:
            return in_place_of_argv0
    return _argv_reason(argv, shell)


def _shown(args) -> str:
    """*args* as the command line a reader recognises."""
    return shlex.join(_words(args))


class _SpawnGuard:
    """Between the code under test and every process it could start.

    Each entry point the conwrt code spawns through — `subprocess.run`,
    `Popen`, `call`, `check_call`, `check_output`, and `os.system` — is
    replaced for the life of one test by a recorder. It writes down what it
    is asked to run (`asked`); a command that would change the host is
    refused — `HostCommandRefused` is raised BEFORE anything starts, and it
    is written to `refusals` — and everything else goes on to whatever the
    entry point held before (`start()` sits on top of an outer stub too).
    `stop()` puts that back. `refusals` is what CmdFlashTestCase fails a
    test on at cleanup, so a refusal the code under test swallowed (an
    `except Exception`, a `finally`) still fails it — once: one that got out
    and failed the test where it was raised is not reported again.

    What it covers is the code `cmd_flash` reaches, which spawns through
    `subprocess.run` and `Popen` only (`call`, `check_call`, `check_output`
    and `os.popen` run through them, and each is replaced in its own name as
    well) and uses none of os.spawn*/os.exec*. Two standalone scripts do
    (`os.execvp` in scripts/er6p_redeploy.py and scripts/fieldlab/
    forward_cmd.py) and are not reachable from a flash. os.system is here as
    the one a shell line reaches without importing subprocess.

    Its limits, plainly: a process started without these entry points —
    os.fork + exec, pty, ctypes — is invisible to it, as is a listed program
    fourth or later behind a wrapper with options of its own, a shell line
    that changes the host with neither a listed word nor a redirect into the
    system (say `tee`), and anything another interpreter is told to run.
    """

    ENTRY_POINTS = (
        ("subprocess", "run"), ("subprocess", "Popen"), ("subprocess", "call"),
        ("subprocess", "check_call"), ("subprocess", "check_output"), ("os", "system"),
    )

    def __init__(self) -> None:
        self.asked: list[tuple[str, object]] = []        # (entry point, args), in order
        self.refusals: list[tuple[str, str]] = []        # (command line, reason)
        self.raised: list[HostCommandRefused] = []       # the exception of each, same order
        self._patches: list = []

    def start(self) -> None:
        assert not self._patches, "the spawn guard is already started"
        for module_name, name in self.ENTRY_POINTS:
            module = importlib.import_module(module_name)
            self._patches.append(
                patch.object(module, name, new=self._recorder(name, getattr(module, name))))
        for one in self._patches:
            one.start()

    def stop(self) -> None:
        while self._patches:
            self._patches.pop().stop()

    def refuse(self, args, reason: str) -> NoReturn:
        """Refused: nothing starts. Raises — and the command is written down
        first, so the test's cleanup can fail it on the record."""
        self.refusals.append((_shown(args), reason))
        refused = HostCommandRefused(
            f"refused to run a command that changes the host: {_shown(args)} — {reason}. "
            "The flash tests never touch the machine that runs them: mock the call "
            "site that reaches it (CmdFlashTestCase.setUp).")
        self.raised.append(refused)
        raise refused

    # -- what stands in for an entry point --------------------------------
    def _asked(self, entry: str, args, shell: bool, executable: str | None = None) -> None:
        """A request reached *entry*: written down, and refused if it would
        change the host. Returns only when the command may go on."""
        self.asked.append((entry, args))
        reason = host_command_reason(args, shell, executable)
        if reason is not None:
            self.refuse(args, reason)

    def _recorder(self, name: str, real):
        if name == "Popen":
            return self._guarded_popen(real)
        if name == "system":
            # os.system(command) is /bin/sh -c command: asked as that.
            def system(command):
                self._asked("os.system", ["sh", "-c", command], shell=False)
                return real(command)
            return system

        def run(args, *more, **kwargs):
            self._asked(f"subprocess.{name}", args, kwargs.get("shell", False),
                        kwargs.get("executable"))
            return real(args, *more, **kwargs)
        return run

    def _guarded_popen(self, real_popen):
        guard = self
        if not isinstance(real_popen, type):
            def popen(args, *more, **kwargs):
                guard._asked("subprocess.Popen", args, kwargs.get("shell", False),
                             kwargs.get("executable"))
                return real_popen(args, *more, **kwargs)
            return popen
        # A subclass of the real class, so an isinstance() check in the code
        # under test still holds; the question is asked before __init__ is.
        class GuardedPopen(real_popen):
            def __init__(self, args, *more, **kwargs):
                # A refusal raises before the real __init__ runs: "no child"
                # is said first, so Popen's own __del__ has nothing to look for.
                self._child_created = False
                guard._asked("subprocess.Popen", args, kwargs.get("shell", False),
                             kwargs.get("executable"))
                super().__init__(args, *more, **kwargs)
        return GuardedPopen


def _make_profile(**overrides):
    """Profile object with every attribute cmd_flash touches."""
    defaults = dict(
        name="test-model",
        vendor="TestVendor",
        description="Test Model",
        led_pattern="blink",
        flash_method="sysupgrade",
        recovery_ip="192.168.1.1",
        openwrt_ip="192.168.1.1",
        client_ip="192.168.1.2",
        openwrt_client_ip="",
        is_serial_tftp=False,
        is_zycast=False,
        is_edgeos_kernel_swap=False,
        is_extreme_rdwr_tftp=False,
        serial_baud=115200,
        lan_port="",
        uboot_commands=["bootm 0x82000000"],
        zycast_multicast_group="239.255.76.78",
        zycast_multicast_port=50076,
    )
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


_DEFAULT_IMAGE = "/tmp/conwrt-test-firmware.bin"


def _make_args(**overrides):
    """argparse.Namespace shaped like `conwrt flash`."""
    defaults = dict(
        model_id="test-model",
        image=_DEFAULT_IMAGE,
        request_image=False,
        ssh_key=None,
        password=None,
        no_password=False,
        wan_ssh=False,
        no_voice=True,
        no_upload=False,
        force_uboot=False,
        interface="en0",
        capture="/tmp/conwrt-test.pcap",
        initramfs=None,
        serial_method="",
        serial_port="",
        serial_baud=None,
        tftp_root="",
        router_mac=None,
        uboot_mac=None,
        keep_config=False,
        isolate_port=None,
        no_pcap=False,
        yes=False,
        source_image=True,
        release=None,
        version=None,
        image_suffix=None,
        suspend_wifi=False,
    )
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


def _make_cfg(**overrides):
    cfg = MagicMock()
    cfg.ssh_public_key_path = overrides.pop("ssh_public_key_path", "")
    cfg.password_is_key_only = overrides.pop("password_is_key_only", False)
    cfg.password_is_random = overrides.pop("password_is_random", False)
    cfg.password_literal = overrides.pop("password_literal", "")
    cfg.wan_ssh = overrides.pop("wan_ssh", False)
    for k, v in overrides.items():
        setattr(cfg, k, v)
    return cfg


def _passing_preflight():
    return [SimpleNamespace(status="pass", name="check", message="ok")]


class CmdFlashTestCase(TestCase):
    """Base: patches every external effect cmd_flash touches.

    Subclasses call self.run_cmd_flash(args); it returns the rc (or raises
    SystemExit for parser.error paths).

    The host's own interfaces, addresses and routes are among those effects
    (see `_SpawnGuard`): what cmd_flash asks of them is answered by stand-ins
    — the client-alias cleanup, and the `platform_utils` primitives the mode
    cleanups reach — and the guard turns any call site a test leaves
    unmocked into a failure.
    """

    def setUp(self):
        # Started first, so it is stopped last: from here to the end of the
        # test nothing cmd_flash can reach starts a process unasked.
        self.spawn_guard = _SpawnGuard()
        self.spawn_guard.start()
        self.addCleanup(self._spawn_guard_verdict)

        patches = {
            # Not this host's addresses to read or remove.
            "_remove_stale_client_aliases": patch(
                "conwrt.flash_dispatcher._remove_stale_client_aliases"),
            "interface_addr_is_alias": patch(
                "conwrt.flash_dispatcher.interface_addr_is_alias", return_value=False),
            "remove_interface_ip": patch("conwrt.flash_dispatcher.remove_interface_ip"),
            "remove_host_route": patch("conwrt.flash_dispatcher.remove_host_route"),
            "_build_parser": patch("conwrt.flash_dispatcher._build_parser"),
            "_validate_args": patch(
                "conwrt.flash_dispatcher._validate_args", return_value=None),
            "detect_platform": patch(
                "conwrt.flash_dispatcher.detect_platform", return_value="darwin"),
            "check_external_deps": patch(
                "conwrt.flash_dispatcher.check_external_deps", return_value=[]),
            "_load_config": patch(
                "conwrt.flash_dispatcher._load_config", return_value=_make_cfg()),
            "_detect_ssh_key_path": patch(
                "conwrt.flash_dispatcher._detect_ssh_key_path", return_value="/tmp/key"),
            "fingerprint_router": patch(
                "conwrt.flash_dispatcher.fingerprint_router", return_value=None),
            "_find_model_id_by_board": patch(
                "conwrt.flash_dispatcher._find_model_id_by_board", return_value=None),
            "_active_fingerprint": patch(
                "conwrt.flash_dispatcher._active_fingerprint",
                return_value=SimpleNamespace(candidates=[])),
            "_match_models": patch(
                "conwrt.flash_dispatcher._match_models", return_value=[]),
            "_build_profile_from_model": patch(
                "conwrt.flash_dispatcher._build_profile_from_model"),
            "load_model": patch("conwrt.flash_dispatcher.load_model", return_value={}),
            "_detect_boot_state": patch(
                "conwrt.flash_dispatcher._detect_boot_state", return_value="openwrt"),
            "_verify_device_identity": patch(
                "conwrt.flash_dispatcher._verify_device_identity",
                return_value=(True, "device identity 'board' matches model test-model")),
            "_request_custom_image": patch(
                "conwrt.flash_dispatcher._request_custom_image", return_value=("", {})),
            "run_preflight_checks": patch(
                "conwrt.flash_dispatcher.run_preflight_checks",
                return_value=_passing_preflight()),
            "auto_detect_interface": patch(
                "conwrt.flash_dispatcher.auto_detect_interface", return_value="en0"),
            "monitor_lifecycle": patch("conwrt.flash_dispatcher.monitor_lifecycle"),
            "_run_state_machine": patch(
                "conwrt.flash_dispatcher._run_state_machine", return_value=0),
            "detect_uboot_http": patch(
                "conwrt.flash_dispatcher.detect_uboot_http", return_value=(False, "")),
            "_setup_interface_ips": patch("conwrt.flash_dispatcher._setup_interface_ips"),
            "_restore_port_isolation": patch(
                "conwrt.flash_dispatcher._restore_port_isolation"),
            "_record_inventory": patch("conwrt.flash_dispatcher._record_inventory"),
            "_generate_random_password": patch(
                "conwrt.flash_dispatcher._generate_random_password",
                return_value="rand-pw"),
            "_fetch_image": patch(
                "conwrt.flash_dispatcher._fetch_image"),
            "_declared_image_suffix": patch(
                "conwrt.flash_dispatcher._declared_image_suffix",
                return_value="squashfs-sysupgrade.bin"),
            "suspend_wifi": patch(
                "conwrt.flash_dispatcher.suspend_wifi"),
            "restore_wifi": patch(
                "conwrt.flash_dispatcher.restore_wifi"),
        }
        self.mocks = {}
        for name, p in patches.items():
            self.mocks[name] = p.start()
            self.addCleanup(p.stop)

        parser = MagicMock()
        parser.error.side_effect = SystemExit(2)
        self.mocks["_build_parser"].return_value = parser

        monitor_cm = self.mocks["monitor_lifecycle"].return_value
        monitor_cm.__enter__.return_value = (None, None)
        monitor_cm.__exit__.return_value = None

        # Real temp image file so cmd_flash's os.path.isfile check passes.
        fd, self.image_path = tempfile.mkstemp(suffix=".bin")
        os.write(fd, b"firmware")
        os.close(fd)
        self.addCleanup(os.unlink, self.image_path)
        self.mocks["_build_profile_from_model"].return_value = _make_profile()
        self.mocks["_fetch_image"].return_value = self.image_path

    def run(self, result=None):
        """The test method with one question added on its way out: did a
        refusal get this far? Then unittest has it, and the cleanup's verdict
        does not report it a second time. (Asked here because where unittest
        keeps a part's exception before reporting it differs by version:
        3.13 hands it to the result at once, 3.10–3.12 after the cleanups.)
        Everything else is TestCase's own. pytest puts the test method on the
        instance too, around its run; what was there is put back."""
        name = self._testMethodName
        had_own = name in self.__dict__
        own = self.__dict__.get(name)
        method = getattr(self, name)

        @functools.wraps(method)          # keeps unittest's skip / expected-failure marks
        def recording(*args, **kwargs):
            try:
                return method(*args, **kwargs)
            except HostCommandRefused as refused:
                self._refusal_that_got_out = refused
                raise

        self._refusal_that_got_out = None
        setattr(self, name, recording)
        try:
            return super().run(result)
        finally:
            if had_own:
                setattr(self, name, own)
            else:
                delattr(self, name)

    def _spawn_guard_verdict(self):
        """The guard's account of the test that just ran. A refusal that got
        out of the code under test already failed the test where it was
        raised; this is for one the code swallowed (an `except Exception`, a
        `finally`) — the test fails here, by name, with each command."""
        guard, self.spawn_guard = self.spawn_guard, None
        guard.stop()
        got_out = self._refusal_that_got_out
        swallowed = [
            refusal for refusal, raised in zip(guard.refusals, guard.raised, strict=True)
            if raised is not got_out]
        if swallowed:
            self.fail("a command that changes the host was asked of this test and refused — "
                      "mock the call site that reaches it: "
                      + "; ".join(f"{command} ({reason})" for command, reason in swallowed))

    def run_cmd_flash(self, args=None):
        from conwrt.flash_dispatcher import cmd_flash
        args = args or _make_args()
        if not args.request_image and args.image == _DEFAULT_IMAGE:
            args.image = self.image_path
        return cmd_flash(args)

    def captured_ctx(self):
        """Capture fields of the RecoveryContext handed to _run_state_machine."""
        captured = SimpleNamespace()

        def capture(c, eq, pcap, link):
            captured.state = c.state
            captured.no_upload = c.no_upload
            captured.keep_config = c.keep_config
            captured.profile = c.profile
            captured.force_uboot = c.force_uboot
            captured.auth_type = c.auth_type
            captured.password_set = c.password_set
            captured.wan_ssh_enabled = c.wan_ssh_enabled
            captured.expect_mac = c.expect_mac
            captured.explicit_password = c.explicit_password
            return 0

        self.mocks["_run_state_machine"].side_effect = capture
        return captured


class TestCmdFlashValidation(CmdFlashTestCase):
    def test_validation_error_calls_parser_error(self):
        self.mocks["_validate_args"].return_value = "some error"
        with self.assertRaises(SystemExit):
            self.run_cmd_flash()

    def test_missing_image_on_disk_returns_1(self):
        rc = self.run_cmd_flash(_make_args(image="/nonexistent/fw.bin"))
        self.assertEqual(rc, 1)

    def test_no_interface_returns_1(self):
        self.mocks["auto_detect_interface"].return_value = ""
        rc = self.run_cmd_flash(_make_args(interface=None))
        self.assertEqual(rc, 1)
        self.mocks["run_preflight_checks"].assert_not_called()

    def test_preflight_failure_returns_1(self):
        self.mocks["run_preflight_checks"].return_value = [
            SimpleNamespace(status="fail", name="image", message="bad image")]
        rc = self.run_cmd_flash()
        self.assertEqual(rc, 1)
        self.mocks["_run_state_machine"].assert_not_called()


class TestCmdFlashRefusesAProfileItCannotRead(CmdFlashTestCase):
    """A `secret://` value where the root password is wanted: said in one
    line before any device contact — as `conwrt configure` says it — never
    a traceback from the key lookup, and never a flash started with it.
    Every effect is the harness's stand-in: nothing here could flash."""

    def _assert_refused_before_anything(self, rc, said, needle, value):
        self.assertEqual(rc, 2)
        self.assertEqual(said.count("✗"), 1, said)
        self.assertIn(needle, said)
        self.assertNotIn("Traceback", said)
        self.assertNotIn(value, said)
        for name in ("fingerprint_router", "_active_fingerprint", "_detect_boot_state",
                     "_verify_device_identity", "_request_custom_image", "run_preflight_checks",
                     "_setup_interface_ips", "_run_state_machine"):
            self.mocks[name].assert_not_called()

    def _refuse_with_profile(self, mode, needle):
        # The real key lookup and, behind it, the real profile reader: the
        # read a flash makes before anything else is the one that refuses.
        from contextlib import redirect_stderr
        from unittest.mock import patch

        from conwrt import flash_utils

        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "config.toml"
            profile.write_text(f'[password]\nmode = "{mode}"\n')
            with (
                patch.dict(os.environ, {"CONWRT_CONFIG": str(profile)}),
                patch("conwrt.flash_dispatcher._detect_ssh_key_path",
                      new=flash_utils._detect_ssh_key_path),
                redirect_stdout(io.StringIO()) as out,
                redirect_stderr(io.StringIO()) as err,
            ):
                rc = self.run_cmd_flash()
        self._assert_refused_before_anything(
            rc, out.getvalue() + err.getvalue(), needle, mode.removeprefix("secret://"))

    def test_a_reference_in_the_passwords_place_in_the_profile(self):
        self._refuse_with_profile(
            "secret://kms/mac:020000000001/root_pw",
            "the root password cannot be a key service reference yet")

    def test_a_value_of_another_scheme_too(self):
        self._refuse_with_profile(
            "secret://env/ROOT_PW", "nor a value of any other secret:// scheme")

    def test_the_same_from_the_request_image_branch(self):
        from contextlib import redirect_stderr

        from profile.plan import KmsReferenceError

        self.mocks["_load_config"].side_effect = KmsReferenceError(
            "[password] mode: the root password cannot be a key service reference yet")
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            rc = self.run_cmd_flash(_make_args(request_image=True, ssh_key=None))
        self._assert_refused_before_anything(
            rc, out.getvalue() + err.getvalue(), "cannot be a key service reference yet", "root_pw")

    def test_a_reference_as_the_password_flag(self):
        # A prebuilt --image flash would carry the flag to the password
        # audit after the flash: a unit flashed, and not with the password
        # that was asked for. Refused here, before anything.
        from contextlib import redirect_stderr

        for value in ("secret://kms/mac:020000000001/root_pw", "secret://env/ROOT_PW"):
            with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                rc = self.run_cmd_flash(_make_args(password=value))
            self._assert_refused_before_anything(
                rc, out.getvalue() + err.getvalue(), "--password: the root password cannot be",
                value.removeprefix("secret://"))
        # With --request-image too: before any image is requested.
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            rc = self.run_cmd_flash(_make_args(password="secret://kms/mac:020000000001/root_pw",
                                               request_image=True, ssh_key="/tmp/key"))
        self._assert_refused_before_anything(
            rc, out.getvalue() + err.getvalue(), "--password: the root password cannot be",
            "mac:020000000001")
        # A password that spells no reference goes on as before: past the
        # refusal, into the key lookup and the (stand-in) state machine.
        lookups = self.mocks["_detect_ssh_key_path"].call_count
        self.assertEqual(self.mocks["_run_state_machine"].call_count, 0)
        with redirect_stdout(io.StringIO()):
            rc = self.run_cmd_flash(_make_args(password="example-password"))
        self.assertEqual(rc, 0)
        self.assertEqual(self.mocks["_detect_ssh_key_path"].call_count, lookups + 1)
        self.assertEqual(self.mocks["_run_state_machine"].call_count, 1)


class TestCmdFlashModelAutoDetect(CmdFlashTestCase):
    def test_board_fingerprint_autodetects_model(self):
        self.mocks["fingerprint_router"].return_value = {
            "identity": {"board": "test-board,name"},
        }
        self.mocks["_find_model_id_by_board"].return_value = "detected-model"
        rc = self.run_cmd_flash(_make_args(model_id=None))
        self.assertEqual(rc, 0)
        self.mocks["_build_profile_from_model"].assert_called_once_with(
            "detected-model", serial_method="", flash_method="")

    def test_active_fingerprint_autodetects_model(self):
        self.mocks["_active_fingerprint"].return_value = SimpleNamespace(candidates=["c"])
        self.mocks["_match_models"].return_value = [
            SimpleNamespace(model_id="active-model", confidence=0.9, evidence=["mac"])]
        rc = self.run_cmd_flash(_make_args(model_id=None))
        self.assertEqual(rc, 0)
        build_args = self.mocks["_build_profile_from_model"].call_args[0]
        self.assertEqual(build_args[0], "active-model")

    def test_no_autodetect_errors(self):
        with self.assertRaises(SystemExit):
            self.run_cmd_flash(_make_args(model_id=None))

    def test_ip_override_probed_first_in_board_autodetect(self):
        self.mocks["fingerprint_router"].side_effect = (
            lambda ip: {"identity": {"board": "test-board,name"}} if ip == "10.0.0.9" else None)
        self.mocks["_find_model_id_by_board"].return_value = "detected-model"
        rc = self.run_cmd_flash(_make_args(model_id=None, ip="10.0.0.9"))
        self.assertEqual(rc, 0)
        self.assertEqual(self.mocks["fingerprint_router"].call_args_list[0][0][0], "10.0.0.9")
        self.mocks["_build_profile_from_model"].assert_called_once_with(
            "detected-model", serial_method="", flash_method="")

    def test_ip_override_probed_first_in_active_fingerprint(self):
        self.mocks["fingerprint_router"].return_value = None
        self.mocks["_active_fingerprint"].side_effect = (
            lambda ip, timeout=5.0: SimpleNamespace(
                candidates=["c"] if ip == "10.0.0.9" else []))
        self.mocks["_match_models"].return_value = [
            SimpleNamespace(model_id="active-model", confidence=0.9, evidence=["mac"])]
        rc = self.run_cmd_flash(_make_args(model_id=None, ip="10.0.0.9"))
        self.assertEqual(rc, 0)
        self.assertEqual(self.mocks["_active_fingerprint"].call_args_list[0][0][0], "10.0.0.9")
        build_args = self.mocks["_build_profile_from_model"].call_args[0]
        self.assertEqual(build_args[0], "active-model")

    def test_autodetect_without_ip_still_probes_defaults(self):
        self.mocks["fingerprint_router"].side_effect = (
            lambda ip: {"identity": {"board": "test-board,name"}} if ip == "192.168.0.1" else None)
        self.mocks["_find_model_id_by_board"].return_value = "detected-model"
        rc = self.run_cmd_flash(_make_args(model_id=None))
        self.assertEqual(rc, 0)
        # Probe loop covers PROBE_IPS in order (the trailing call is the
        # post-detection fingerprint block, not part of the loop).
        probed = [c[0][0] for c in self.mocks["fingerprint_router"].call_args_list]
        self.assertEqual(probed[:2], ["192.168.1.1", "192.168.0.1"])


class TestCmdFlashSourcedImageAuth(CmdFlashTestCase):
    """`--source-image` (a vanilla image, nothing baked) is a flash path with
    no ASU request, so none of the request-image auth branches run. The
    operator's --no-password still has to reach the post-flash root-password
    rung. (With --image the flag is rejected by validation; there the opt-out
    is [password] mode = "key-only", see test_flash_dispatcher.)"""

    def test_the_rung_is_on_by_default(self):
        ctx = self.captured_ctx()
        self.assertEqual(self.run_cmd_flash(_make_args(image=None)), 0)
        self.assertEqual(ctx.auth_type, "")

    def test_no_password_flag_is_key_only(self):
        ctx = self.captured_ctx()
        self.assertEqual(self.run_cmd_flash(_make_args(image=None, no_password=True)), 0)
        self.assertEqual(ctx.auth_type, "key-only")
        self.mocks["_request_custom_image"].assert_not_called()


class TestCmdFlashRequestImage(CmdFlashTestCase):
    def _request_args(self, **overrides):
        overrides.setdefault("request_image", True)
        overrides.setdefault("image", None)
        overrides.setdefault("ssh_key", "/tmp/key.pub")
        return _make_args(**overrides)

    def test_key_only_auth(self):
        cfg = _make_cfg(password_is_key_only=True)
        self.mocks["_load_config"].return_value = cfg
        self.mocks["_request_custom_image"].return_value = (
            self.image_path, {"request_hash": "h"})
        ctx = self.captured_ctx()
        rc = self.run_cmd_flash(self._request_args())
        self.assertEqual(rc, 0)
        self.assertIsNone(self.mocks["_request_custom_image"].call_args.kwargs["password"])
        self.assertEqual(ctx.auth_type, "key-only")
        self.assertFalse(ctx.password_set)

    def test_config_mode_none_is_key_only_not_a_baked_password(self):
        """``[password] mode = "none"`` is not a password to bake: until
        2026-12-11 an image requested with that config carried the root
        password "none"."""
        from config import ConwrtConfig
        self.mocks["_load_config"].return_value = ConwrtConfig(password_mode="none")
        self.mocks["_request_custom_image"].return_value = (
            self.image_path, {"request_hash": "h"})
        ctx = self.captured_ctx()
        rc = self.run_cmd_flash(self._request_args())
        self.assertEqual(rc, 0)
        self.assertIsNone(self.mocks["_request_custom_image"].call_args.kwargs["password"])
        self.assertEqual(ctx.auth_type, "key-only")
        self.assertFalse(ctx.password_set)

    def test_random_password_auth(self):
        cfg = _make_cfg(password_is_random=True)
        self.mocks["_load_config"].return_value = cfg
        self.mocks["_request_custom_image"].return_value = (self.image_path, {})
        ctx = self.captured_ctx()
        rc = self.run_cmd_flash(self._request_args())
        self.assertEqual(rc, 0)
        self.mocks["_generate_random_password"].assert_called_once()
        self.assertEqual(
            self.mocks["_request_custom_image"].call_args.kwargs["password"], "rand-pw")
        self.assertEqual(ctx.auth_type, "key-and-password")
        self.assertTrue(ctx.password_set)

    def test_config_literal_password_auth(self):
        cfg = _make_cfg(password_literal="secret-pw")
        self.mocks["_load_config"].return_value = cfg
        self.mocks["_request_custom_image"].return_value = (self.image_path, {})
        rc = self.run_cmd_flash(self._request_args())
        self.assertEqual(rc, 0)
        self.assertEqual(
            self.mocks["_request_custom_image"].call_args.kwargs["password"], "secret-pw")

    def test_password_flag_auth(self):
        self.mocks["_request_custom_image"].return_value = (self.image_path, {})
        rc = self.run_cmd_flash(self._request_args(password="flag-pw"))
        self.assertEqual(rc, 0)
        self.assertEqual(
            self.mocks["_request_custom_image"].call_args.kwargs["password"], "flag-pw")

    def test_no_password_flag_key_only(self):
        self.mocks["_request_custom_image"].return_value = (self.image_path, {})
        ctx = self.captured_ctx()
        rc = self.run_cmd_flash(self._request_args(no_password=True))
        self.assertEqual(rc, 0)
        self.assertIsNone(self.mocks["_request_custom_image"].call_args.kwargs["password"])
        self.assertEqual(ctx.auth_type, "key-only")

    def test_request_failure_returns_1(self):
        self.mocks["_request_custom_image"].return_value = ("", {})
        rc = self.run_cmd_flash(self._request_args())
        self.assertEqual(rc, 1)

    def test_no_ssh_key_errors(self):
        cfg = _make_cfg(ssh_public_key_path="")
        self.mocks["_load_config"].return_value = cfg
        with self.assertRaises(SystemExit):
            self.run_cmd_flash(self._request_args(ssh_key=None))

    def test_wan_ssh_enabled_propagates(self):
        self.mocks["_request_custom_image"].return_value = (self.image_path, {})
        ctx = self.captured_ctx()
        rc = self.run_cmd_flash(self._request_args(wan_ssh=True))
        self.assertEqual(rc, 0)
        self.assertTrue(ctx.wan_ssh_enabled)

    def test_mtd_write_profile_keeps_flash_method(self):
        """With an mtd-write profile on an OpenWrt device, the requested
        image keeps flash_method=mtd-write (not rewritten to sysupgrade)."""
        self.mocks["_build_profile_from_model"].return_value = _make_profile(
            flash_method="mtd-write")
        self.mocks["_request_custom_image"].return_value = (self.image_path, {})
        rc = self.run_cmd_flash(self._request_args())
        self.assertEqual(rc, 0)
        self.assertEqual(
            self.mocks["_request_custom_image"].call_args.kwargs["flash_method"],
            "mtd-write")

    def test_non_mtd_profile_requests_sysupgrade_image(self):
        self.mocks["_request_custom_image"].return_value = (self.image_path, {})
        rc = self.run_cmd_flash(self._request_args())
        self.assertEqual(rc, 0)
        self.assertEqual(
            self.mocks["_request_custom_image"].call_args.kwargs["flash_method"],
            "sysupgrade")


class TestCmdFlashVersionOverride(CmdFlashTestCase):
    """`conwrt flash --request-image --version X.Y.Z`: the override reaches the
    ASU request, and is on stdout before the first probe or request."""

    VERSION = "24.10.8"       # a full release

    def _override_args(self, **overrides):
        overrides.setdefault("request_image", True)
        overrides.setdefault("image", None)
        overrides.setdefault("ssh_key", "/tmp/key.pub")
        overrides.setdefault("version", self.VERSION)
        return _make_args(**overrides)

    def test_override_reaches_the_request(self):
        self.mocks["_request_custom_image"].return_value = (self.image_path, {})
        rc = self.run_cmd_flash(self._override_args())
        self.assertEqual(rc, 0)
        self.assertEqual(
            self.mocks["_request_custom_image"].call_args.kwargs["version"], self.VERSION)

    def test_without_the_flag_the_request_gets_no_version(self):
        self.mocks["_request_custom_image"].return_value = (self.image_path, {})
        rc = self.run_cmd_flash(self._override_args(version=None))
        self.assertEqual(rc, 0)
        self.assertIsNone(
            self.mocks["_request_custom_image"].call_args.kwargs["version"])

    def test_override_is_announced_before_the_first_probe_and_request(self):
        """Everything cmd_flash asks of the network comes after the announcement:
        the router boot-state probe (ping/ARP) and the ASU request. Each mock
        snapshots stdout at the moment it is called."""
        seen = {}

        def boot_state(*_a, **_k):
            seen["boot_state"] = self.out.getvalue()
            return "openwrt"

        def request(**_kwargs):
            seen["request"] = self.out.getvalue()
            return (self.image_path, {})

        self.mocks["_detect_boot_state"].side_effect = boot_state
        self.mocks["_request_custom_image"].side_effect = request
        rc = self._run_capturing_stdout(self._override_args())
        self.assertEqual(rc, 0)
        line = (f"ASU version override: {self.VERSION} replaces "
                "the model's openwrt.version (test-model)")
        first = self.out.getvalue().strip().splitlines()[0]
        self.assertIn(line, first)          # the first line of the run
        self.assertIn(line, seen["boot_state"])
        self.assertIn(line, seen["request"])

    def test_announcement_names_the_pin_it_replaces(self):
        self.mocks["load_model"].return_value = {"openwrt": {"version": "25"}}
        self.mocks["_request_custom_image"].return_value = (self.image_path, {})
        rc = self._run_capturing_stdout(self._override_args())
        self.assertEqual(rc, 0)
        self.assertIn(
            "ASU version override: 24.10.8 replaces the model's openwrt.version "
            '"25" (test-model)', self.out.getvalue())

    def test_announcement_survives_an_unknown_model(self):
        # The profile build reports an unknown model; the announcement must
        # not be the thing that dies on it.
        self.mocks["load_model"].side_effect = FileNotFoundError("no such model")
        self.mocks["_request_custom_image"].return_value = (self.image_path, {})
        rc = self._run_capturing_stdout(self._override_args())
        self.assertEqual(rc, 0)
        self.assertIn("ASU version override: 24.10.8 replaces the model's openwrt.version "
                      "(test-model)", self.out.getvalue())

    def test_without_the_flag_nothing_is_announced(self):
        self.mocks["_request_custom_image"].return_value = (self.image_path, {})
        rc = self._run_capturing_stdout(self._override_args(version=None))
        self.assertEqual(rc, 0)
        self.assertNotIn("ASU version override", self.out.getvalue())

    def _run_capturing_stdout(self, args):
        from conwrt.flash_dispatcher import cmd_flash
        self.out = io.StringIO()
        with redirect_stdout(self.out):
            return cmd_flash(args)


class TestCmdFlashVersionRefused(CmdFlashTestCase):
    """The real parser and the real _validate_args, through cmd_flash (the
    setUp patches are delegated to the real ones): a refused --version exits 2
    with nothing printed and before any probe or request."""

    def _run_real(self, argv):
        import conwrt
        from conwrt.flash_dispatcher import cmd_flash
        from conwrt.infrastructure import _validate_args as real_validate
        self.mocks["_validate_args"].side_effect = real_validate
        args = conwrt._build_parser().parse_args(argv)
        self.out = io.StringIO()
        with redirect_stdout(self.out):
            return cmd_flash(args)

    def _refused(self, *argv):
        with self.assertRaises(SystemExit) as exc:
            self._run_real(["flash", *argv])
        self.assertEqual(exc.exception.code, 2)
        self.mocks["_build_parser"].return_value.error.assert_called_once()
        for name in ("fingerprint_router", "_active_fingerprint", "_detect_boot_state",
                     "_request_custom_image", "_fetch_image", "run_preflight_checks"):
            self.mocks[name].assert_not_called()
        self.assertEqual(self.out.getvalue(), "")       # no announcement, no probe output
        return self.mocks["_build_parser"].return_value.error.call_args[0][0]

    def test_branch_track_is_refused(self):
        msg = self._refused("--request-image", "--version", "25")
        self.assertIn("full OpenWrt release only", msg)
        self.assertIn("'25'", msg)

    def test_empty_version_is_refused_not_ignored(self):
        # `--version "$UNSET_VAR"` must not quietly flash the model's own version.
        msg = self._refused("--request-image", "--version", "")
        self.assertIn("full OpenWrt release only", msg)
        self.assertIn("''", msg)

    def test_explicit_source_image_is_refused(self):
        msg = self._refused("--request-image", "--source-image", "--version", "24.10.8")
        self.assertIn("--version and --source-image are mutually exclusive", msg)

    def test_vanilla_path_is_refused(self):
        # No --request-image: --source-image is the default there.
        msg = self._refused("--version", "24.10.8")
        self.assertIn("--version only valid with --request-image", msg)
        self.assertIn("--release", msg)

    def test_local_image_is_refused(self):
        msg = self._refused("--image", "/tmp/fw.bin", "--version", "24.10.8")
        self.assertIn("--version only valid with --request-image, not with --image.", msg)

    _OK = ("--model-id", "test-model", "--no-password", "--no-voice",
           "--ssh-key", "/tmp/key.pub", "--capture", "/tmp/conwrt-version-test.pcap")

    def test_full_release_passes_real_validation_and_is_announced_first(self):
        self.mocks["_request_custom_image"].return_value = (self.image_path, {})
        rc = self._run_real(["flash", "--request-image", "--version", "24.10.8", *self._OK])
        self.assertEqual(rc, 0)
        self.assertEqual(
            self.mocks["_request_custom_image"].call_args.kwargs["version"], "24.10.8")
        first = self.out.getvalue().strip().splitlines()[0]
        self.assertIn("ASU version override: 24.10.8 replaces the model's openwrt.version "
                      "(test-model)", first)

    def test_default_subcommand_form_reaches_the_request(self):
        # `conwrt --request-image --version X` (no `flash` word): main() inserts
        # the subcommand, and the flag still lands on the flash parser.
        import conwrt
        from conwrt.infrastructure import _validate_args as real_validate
        self.mocks["_validate_args"].side_effect = real_validate
        self.mocks["_request_custom_image"].return_value = (self.image_path, {})
        argv = ["conwrt", "--request-image", "--version", "24.10.8", *self._OK]
        with patch("sys.argv", argv), redirect_stdout(io.StringIO()):
            self.assertEqual(conwrt.main(), 0)
        self.assertEqual(
            self.mocks["_request_custom_image"].call_args.kwargs["version"], "24.10.8")


class TestCmdFlashSerialMode(CmdFlashTestCase):
    def _serial_profile(self):
        return _make_profile(is_serial_tftp=True, flash_method="serial-tftp-base64")

    def test_single_serial_method_autoselected(self):
        self.mocks["_build_profile_from_model"].return_value = self._serial_profile()
        self.mocks["load_model"].return_value = {
            "flash_methods": {"serial-tftp-base64": {}}}
        rc = self.run_cmd_flash(_make_args(serial_method=""))
        self.assertEqual(rc, 0)
        # Profile rebuilt with the auto-selected method suffix
        calls = self.mocks["_build_profile_from_model"].call_args_list
        self.assertEqual(calls[-1].kwargs.get("serial_method"), "base64")
        # Serial mode has no monitors: state machine gets (None, None)
        sm_args = self.mocks["_run_state_machine"].call_args[0]
        self.assertIsNone(sm_args[2])
        self.assertIsNone(sm_args[3])
        self.mocks["monitor_lifecycle"].assert_not_called()

    def test_multiple_serial_methods_error(self):
        self.mocks["_build_profile_from_model"].return_value = self._serial_profile()
        self.mocks["load_model"].return_value = {
            "flash_methods": {"serial-tftp-base64": {}, "serial-tftp-xmodem": {}}}
        rc = self.run_cmd_flash(_make_args(serial_method=""))
        self.assertEqual(rc, 1)


class TestCmdFlashModeResolution(CmdFlashTestCase):
    def test_sysupgrade_mode_wiring(self):
        ctx = self.captured_ctx()
        rc = self.run_cmd_flash(_make_args(keep_config=True, no_upload=True))
        self.assertEqual(rc, 0)
        self.assertEqual(ctx.state, State.SYSUPGRADE_UPLOADING)
        self.assertTrue(ctx.keep_config)
        self.assertTrue(ctx.no_upload)
        ml_kwargs = self.mocks["monitor_lifecycle"].call_args.kwargs
        self.assertFalse(ml_kwargs["pcap_enabled"])

    def test_uboot_mode_wiring(self):
        self.mocks["_detect_boot_state"].return_value = "unknown"
        ctx = self.captured_ctx()
        rc = self.run_cmd_flash()
        self.assertEqual(rc, 0)
        self.assertEqual(ctx.state, State.WAITING_FOR_POWER_OFF)
        self.mocks["_setup_interface_ips"].assert_called_once()
        ml_kwargs = self.mocks["monitor_lifecycle"].call_args.kwargs
        self.assertTrue(ml_kwargs["pcap_enabled"])
        # The cleanup is a stand-in now (it deleted a route on the host): this
        # says cmd_flash still reaches it, with the interface and the recovery IP.
        self.mocks["remove_host_route"].assert_called_once_with("en0", ctx.profile.recovery_ip)

    def test_the_stale_alias_cleanup_is_reached_before_the_boot_state_probe(self):
        """A stand-in too (it read the host's addresses): cmd_flash still asks
        for it — once, for the interface and the profile — and before it
        probes the boot state."""
        order = []
        self.mocks["_remove_stale_client_aliases"].side_effect = (
            lambda *_a: order.append("aliases"))
        self.mocks["_detect_boot_state"].side_effect = (
            lambda *_a, **_k: (order.append("boot_state"), "openwrt")[1])
        rc = self.run_cmd_flash()
        self.assertEqual(rc, 0)
        self.mocks["_remove_stale_client_aliases"].assert_called_once_with(
            "en0", self.mocks["_build_profile_from_model"].return_value)
        self.assertEqual(order, ["aliases", "boot_state"])

    def test_recovery_interface_setup_runs_before_detection(self):
        # A device already in U-Boot must be detected on the first probe, which
        # requires the recovery interface/route to be up first.
        order = []
        self.mocks["_detect_boot_state"].return_value = "unknown"
        self.mocks["_setup_interface_ips"].side_effect = lambda *a, **k: order.append("setup")
        self.mocks["detect_uboot_http"].side_effect = (
            lambda *a, **k: (order.append("detect"), (False, ""))[1])
        self.captured_ctx()
        self.run_cmd_flash()
        self.assertIn("setup", order)
        self.assertIn("detect", order)
        self.assertLess(order.index("setup"), order.index("detect"))

    def test_force_uboot_overrides_openwrt(self):
        self.mocks["_detect_boot_state"].return_value = "openwrt"
        self.mocks["detect_uboot_http"].return_value = (True, "HTTP 200")
        ctx = self.captured_ctx()
        rc = self.run_cmd_flash(_make_args(force_uboot=True))
        self.assertEqual(rc, 0)
        # Recovery HTTP live → skip power cycle
        self.assertEqual(ctx.state, State.UBOOT_UPLOADING)

    def test_extreme_requires_initramfs_returns_1(self):
        self.mocks["_build_profile_from_model"].return_value = _make_profile(
            is_extreme_rdwr_tftp=True)
        self.mocks["_detect_boot_state"].return_value = "stock-extreme"
        rc = self.run_cmd_flash()
        self.assertEqual(rc, 1)

    def test_ip_flag_overrides_profile_ips(self):
        self.mocks["_detect_boot_state"].return_value = "unknown"
        ctx = self.captured_ctx()
        rc = self.run_cmd_flash(_make_args(ip="10.0.0.9"))
        self.assertEqual(rc, 0)
        self.assertEqual(ctx.profile.openwrt_ip, "10.0.0.9")
        self.assertEqual(ctx.profile.recovery_ip, "10.0.0.9")

    def test_ip_override_identity_mismatch_aborts_before_flash(self):
        self.mocks["_verify_device_identity"].return_value = (
            False, "device at 10.0.0.9 reports board 'other,device' which does not "
            "match selected model 'test-model' — refusing to flash")
        rc = self.run_cmd_flash(_make_args(ip="10.0.0.9"))
        self.assertEqual(rc, 1)
        self.mocks["_verify_device_identity"].assert_called_once_with(
            "10.0.0.9", "test-model", "/tmp/key")
        self.mocks["_run_state_machine"].assert_not_called()

    def test_ip_override_identity_match_proceeds(self):
        rc = self.run_cmd_flash(_make_args(ip="10.0.0.9"))
        self.assertEqual(rc, 0)
        self.mocks["_verify_device_identity"].assert_called_once()
        self.mocks["_run_state_machine"].assert_called_once()

    def test_identity_check_skipped_without_ip_override(self):
        rc = self.run_cmd_flash()
        self.assertEqual(rc, 0)
        self.mocks["_verify_device_identity"].assert_not_called()

    def test_identity_check_skipped_when_not_sysupgrade(self):
        """--ip + --force-uboot: no live sysupgrade path ⇒ no identity gate."""
        self.mocks["_detect_boot_state"].return_value = "unknown"
        rc = self.run_cmd_flash(_make_args(ip="10.0.0.9", force_uboot=True))
        self.assertEqual(rc, 0)
        self.mocks["_verify_device_identity"].assert_not_called()

    def test_ip_override_reset_mode_expects_model_default_after_flash(self):
        """--ip + sysupgrade -n: override for the flash, model default after."""
        ctx = self.captured_ctx()
        rc = self.run_cmd_flash(_make_args(ip="10.0.0.9"))
        self.assertEqual(rc, 0)
        self.assertEqual(ctx.profile.openwrt_ip, "10.0.0.9")
        self.assertEqual(ctx.profile.post_flash_ip, "192.168.1.1")

    def test_ip_override_keep_config_expects_override_after_flash(self):
        """--ip + --keep-config sysupgrade: device retains the override address."""
        ctx = self.captured_ctx()
        rc = self.run_cmd_flash(_make_args(ip="10.0.0.9", keep_config=True))
        self.assertEqual(rc, 0)
        self.assertEqual(ctx.profile.openwrt_ip, "10.0.0.9")
        self.assertEqual(ctx.profile.post_flash_ip, "10.0.0.9")

    def test_ip_override_mtd_write_resets_even_with_keep_config(self):
        """mtd write ignores keep_config — post-flash address is the model default."""
        self.mocks["_build_profile_from_model"].return_value = _make_profile(
            flash_method="mtd-write")
        ctx = self.captured_ctx()
        rc = self.run_cmd_flash(_make_args(ip="10.0.0.9", keep_config=True))
        self.assertEqual(rc, 0)
        self.assertEqual(ctx.profile.post_flash_ip, "192.168.1.1")

    def test_no_ip_override_sets_no_post_flash_ip(self):
        ctx = self.captured_ctx()
        rc = self.run_cmd_flash()
        self.assertEqual(rc, 0)
        self.assertFalse(hasattr(ctx.profile, "post_flash_ip"))

    def test_state_machine_keyboard_interrupt_returns_1(self):
        self.mocks["_run_state_machine"].side_effect = KeyboardInterrupt
        rc = self.run_cmd_flash()
        self.assertEqual(rc, 1)

    def test_zycast_mode_calls_cleanup(self):
        from conwrt.flash_dispatcher import FLASH_MODES, FlashModeConfig
        self.mocks["_detect_boot_state"].return_value = "unknown"
        self.mocks["_build_profile_from_model"].return_value = _make_profile(is_zycast=True)
        cleanup = MagicMock()
        zycast_cfg = FlashModeConfig(
            initial_state=State.ZYCAST_WAITING_FOR_DEVICE, cleanup=cleanup)
        with patch.dict(FLASH_MODES, {"zycast": zycast_cfg}):
            rc = self.run_cmd_flash()
        self.assertEqual(rc, 0)
        cleanup.assert_called_once()
        # cleanup(ctx, profile, interface)
        self.assertEqual(cleanup.call_args[0][2], "en0")

    def test_openwrt_platform_missing_deps_only_warns(self):
        self.mocks["detect_platform"].return_value = "openwrt"
        self.mocks["check_external_deps"].return_value = ["scapy"]
        rc = self.run_cmd_flash()
        self.assertEqual(rc, 0)


class TestCmdFlashFingerprintLog(CmdFlashTestCase):
    def test_fingerprint_block_logs_and_sets_router_mac(self):
        self.mocks["fingerprint_router"].return_value = {
            "identity": {"model": "Test Model", "board": "test-board"},
            "firmware": {"version": "24.10.2", "target": "x86/64", "kernel": "6.1"},
            "hardware": {"memory_mb": {"total": "512000", "free": "400000"}},
            "network": {"macs": {"br-lan": "AA:BB:CC:DD:EE:FF"}},
            "security": {"packages_installed": 12},
            "diagnostics": {"uptime": "1 day"},
        }
        args = _make_args(image=self.image_path)
        rc = self.run_cmd_flash(args)
        self.assertEqual(rc, 0)
        # br-lan MAC adopted as router_mac when not explicitly given
        self.assertEqual(args.router_mac, "AA:BB:CC:DD:EE:FF")


class TestCmdFlashSpecimenForThePasswordRung(CmdFlashTestCase):
    """#1148: the post-flash password rung may only touch THE unit. cmd_flash
    hands it the specimen's address: `--expect-mac`, else the router MAC the
    flash already works with (given, or read off the unit before the flash)."""

    def test_an_expected_mac_is_handed_to_the_rung(self):
        ctx = self.captured_ctx()
        self.run_cmd_flash(_make_args(image=self.image_path,
                                      expect_mac="aa:bb:cc:00:11:22", router_mac="11:22:33:44:55:66"))
        self.assertEqual(ctx.expect_mac, "aa:bb:cc:00:11:22")

    def test_the_router_mac_stands_in_when_no_expected_mac_is_given(self):
        ctx = self.captured_ctx()
        self.run_cmd_flash(_make_args(image=self.image_path, router_mac="11:22:33:44:55:66"))
        self.assertEqual(ctx.expect_mac, "11:22:33:44:55:66")

    def test_a_br_lan_mac_read_before_the_flash_stands_in_too(self):
        """The fingerprint's br-lan address becomes router_mac when none was
        given: a live read of the unit that is about to be flashed is the
        specimen as far as this run knows it."""
        self.mocks["fingerprint_router"].return_value = {
            "network": {"macs": {"br-lan": "AA:BB:CC:DD:EE:FF"}}}
        ctx = self.captured_ctx()
        self.run_cmd_flash(_make_args(image=self.image_path))
        self.assertEqual(ctx.expect_mac, "AA:BB:CC:DD:EE:FF")

    def test_nothing_known_no_gate(self):
        ctx = self.captured_ctx()
        self.run_cmd_flash(_make_args(image=self.image_path))
        self.assertEqual(ctx.expect_mac, "")


class TestCmdFlashLiteralPassword(CmdFlashTestCase):
    """#1148: a literal --password is what the operator asked the unit to end
    up with. It used to feed the ASU request only; the post-flash rung (which
    sets it on a unit that came up blank, and records it) never saw it."""

    def _request_args(self, **overrides):
        overrides.setdefault("request_image", True)
        overrides.setdefault("image", None)
        overrides.setdefault("ssh_key", "/tmp/key.pub")
        return _make_args(**overrides)

    def test_a_request_image_flash_carries_the_literal_to_the_context(self):
        self.mocks["_request_custom_image"].return_value = (self.image_path, {})
        ctx = self.captured_ctx()
        rc = self.run_cmd_flash(self._request_args(password="chosen"))
        self.assertEqual(rc, 0)
        self.assertEqual(ctx.explicit_password, "chosen")
        self.assertTrue(ctx.password_set, "the image was asked to bake it")
        self.assertEqual(self.mocks["_request_custom_image"].call_args.kwargs["password"], "chosen")

    def test_a_sourced_image_flash_carries_the_literal_too(self):
        """`--source-image --password X` passes validation; it is not unused."""
        ctx = self.captured_ctx()
        rc = self.run_cmd_flash(_make_args(image=None, request_image=False, password="chosen"))
        self.assertEqual(rc, 0)
        self.assertEqual(ctx.explicit_password, "chosen")
        self.assertEqual(ctx.password_set, False, "nothing was asked to bake it")

    def test_a_random_password_is_not_a_literal(self):
        self.mocks["_load_config"].return_value = _make_cfg(password_is_random=True)
        self.mocks["_request_custom_image"].return_value = (self.image_path, {})
        ctx = self.captured_ctx()
        rc = self.run_cmd_flash(self._request_args())
        self.assertEqual(rc, 0)
        self.assertEqual(ctx.explicit_password, "")
        self.assertTrue(ctx.password_set)


class TestCmdFlashSourceImage(CmdFlashTestCase):
    def test_explicit_image_skips_sourcing(self):
        rc = self.run_cmd_flash(_make_args(image=self.image_path))
        self.assertEqual(rc, 0)
        self.mocks["_fetch_image"].assert_not_called()

    def test_sources_image_when_none_given(self):
        ctx = self.captured_ctx()
        rc = self.run_cmd_flash(_make_args(image=None, request_image=False))
        self.assertEqual(rc, 0)
        self.mocks["_fetch_image"].assert_called_once()
        self.assertEqual(self.mocks["_fetch_image"].call_args[0][0], "test-model")
        # sourced path flows into the RecoveryContext
        self.assertEqual(ctx.profile.name, "test-model")

    def test_source_failure_errors(self):
        self.mocks["_fetch_image"].side_effect = RuntimeError("no such image")
        with self.assertRaises(SystemExit):
            self.run_cmd_flash(_make_args(image=None, request_image=False))

    def test_no_source_image_errors(self):
        with self.assertRaises(SystemExit):
            self.run_cmd_flash(_make_args(
                image=None, request_image=False, source_image=False))

    def test_release_passed_through(self):
        self.run_cmd_flash(_make_args(image=None, request_image=False, release="25.12.5"))
        self.assertEqual(
            self.mocks["_fetch_image"].call_args.kwargs.get("release"), "25.12.5")

    def test_image_suffix_passed_through(self):
        self.run_cmd_flash(_make_args(
            image=None, request_image=False, image_suffix="squashfs-factory.bin"))
        self.assertEqual(
            self.mocks["_fetch_image"].call_args.kwargs.get("suffix"), "squashfs-factory.bin")

    def test_a_unit_that_runs_openwrt_is_given_the_sysupgrade_flavour(self):
        """#1125: a model's `openwrt.image_suffix` is its recovery artefact (for
        the COVR-X1860 a factory image for the D-Link upload). On a unit that
        runs OpenWrt the flash is a `sysupgrade`, and that is not its image."""
        self.mocks["_detect_boot_state"].return_value = "openwrt"
        self.run_cmd_flash(_make_args(image=None, request_image=False))
        self.assertEqual(
            self.mocks["_fetch_image"].call_args.kwargs.get("suffix"), "squashfs-sysupgrade.bin")

    def test_a_recovery_flash_keeps_the_models_declared_flavour(self):
        for boot_state, extra in (("unknown", {}), ("openwrt", {"force_uboot": True})):
            with self.subTest(boot_state=boot_state, **extra):
                self.mocks["_detect_boot_state"].return_value = boot_state
                self.mocks["_fetch_image"].reset_mock()
                self.run_cmd_flash(_make_args(image=None, request_image=False, **extra))
                self.assertEqual(self.mocks["_fetch_image"].call_args.kwargs.get("suffix"), None)

    def test_mtd_write_keeps_the_models_declared_flavour(self):
        self.mocks["_detect_boot_state"].return_value = "openwrt"
        self.mocks["_build_profile_from_model"].return_value = _make_profile(
            flash_method="mtd-write")
        self.run_cmd_flash(_make_args(image=None, request_image=False))
        self.assertEqual(self.mocks["_fetch_image"].call_args.kwargs.get("suffix"), None)

    def test_the_env_decides_the_flavour_on_a_unit_that_runs_openwrt(self):
        self.mocks["_detect_boot_state"].return_value = "openwrt"
        with patch.dict("os.environ", {"CONWRT_IMAGE_SUFFIX": "squashfs-factory.bin"}):
            self.run_cmd_flash(_make_args(image=None, request_image=False))
        self.assertEqual(
            self.mocks["_fetch_image"].call_args.kwargs.get("suffix"), "squashfs-factory.bin")

    def test_the_flavour_change_is_said(self):
        """The model declares a factory image and the unit runs OpenWrt: the
        operator is told which flavour was sourced and why."""
        self.mocks["_detect_boot_state"].return_value = "openwrt"
        self.mocks["_declared_image_suffix"].return_value = "squashfs-factory.bin"
        out = io.StringIO()
        with redirect_stdout(out):
            rc = self.run_cmd_flash(_make_args(image=None, request_image=False))
        self.assertEqual(rc, 0)
        self.assertIn("squashfs-sysupgrade.bin (written by sysupgrade; squashfs-factory.bin "
                      "is the model's recovery image)", out.getvalue())

    def test_suspend_wifi_wraps_and_restores(self):
        self.mocks["suspend_wifi"].return_value = "nmcli"
        rc = self.run_cmd_flash(_make_args(suspend_wifi=True))
        self.assertEqual(rc, 0)
        self.mocks["suspend_wifi"].assert_called_once()
        self.mocks["restore_wifi"].assert_called_once_with("nmcli")

    def test_no_suspend_wifi_by_default(self):
        self.run_cmd_flash(_make_args(suspend_wifi=False))
        self.mocks["suspend_wifi"].assert_not_called()
        self.mocks["restore_wifi"].assert_not_called()


class TestCmdFlashNothingAnswered(CmdFlashTestCase):
    """#1144: with no --ip the probe asks the model's default address. A unit
    that runs elsewhere never hears it, and the operator was told only that a
    router needs recovery."""

    def _saying_nothing_answers(self, **overrides):
        self.mocks["_detect_boot_state"].return_value = "unknown"
        out = io.StringIO()
        with redirect_stdout(out):
            rc = self.run_cmd_flash(_make_args(image=self.image_path, **overrides))
        self.assertEqual(rc, 0)
        return out.getvalue()

    def test_the_address_asked_is_named_with_the_hint(self):
        self.mocks["_build_profile_from_model"].return_value = _make_profile(
            openwrt_ip="192.168.1.1")
        said = self._saying_nothing_answers()
        self.assertIn("No router answered at 192.168.1.1, the model's default address", said)
        self.assertIn("If the unit runs elsewhere, pass --ip <addr>. Nothing was written yet.", said)
        self.assertNotIn("No running router detected at this IP", said)

    def test_with_an_explicit_address_there_is_no_hint(self):
        said = self._saying_nothing_answers(ip="10.0.0.9", force_uboot=True)
        self.assertIn("No router answered at 10.0.0.9 (--ip; expected", said)
        self.assertNotIn("pass --ip <addr>", said)
        self.assertNotIn("the model's default address", said)


class TestCmdFlashRealValidation(CmdFlashTestCase):
    """Exercise the real _validate_args (the patch in setUp is bypassed) so the
    --source-image path is guarded end-to-end. Regression for the bug where
    _validate_args rejected the no-image case before sourcing ran."""

    def test_source_image_passes_real_validation(self):
        from conwrt.infrastructure import _validate_args as real_validate
        self.mocks["_validate_args"].side_effect = real_validate
        rc = self.run_cmd_flash(_make_args(
            image=None, request_image=False, source_image=True))
        self.assertEqual(rc, 0)
        self.mocks["_fetch_image"].assert_called_once()

    def test_no_image_no_source_fails_real_validation(self):
        from conwrt.infrastructure import _validate_args as real_validate
        self.mocks["_validate_args"].side_effect = real_validate
        with self.assertRaises(SystemExit):
            self.run_cmd_flash(_make_args(
                image=None, request_image=False, source_image=False))


# ---------------------------------------------------------------------------
# The guard itself. Nothing here starts a process — not even by accident, and
# not if the guard were broken: the entry points each test below finds are
# stand-ins installed BEFORE the guard (so they are what it lets a command
# through to), which write down what reached them and raise their own name.
# ---------------------------------------------------------------------------


class TestWhatCountsAsAHostCommand(TestCase):
    """The guard's rule, asked directly: a function of the argv alone."""

    def test_sudo_ip_route_del_is_refused(self):
        reason = host_command_reason(["sudo", "-n", "ip", "route", "del", "x", "dev", "en0"])
        self.assertIn("`sudo`", reason)

    def test_a_shell_line_that_adds_an_address_is_refused(self):
        reason = host_command_reason(["sh", "-c", "ip addr add 1.2.3.4/24 dev en0"])
        self.assertIn("`ip`", reason)
        self.assertIn("ip addr add 1.2.3.4/24 dev en0", reason)

    def test_the_program_is_matched_on_its_basename(self):
        for argv in (["/usr/sbin/ip", "addr", "show", "en0"],
                     ["/sbin/ifconfig", "en0"],
                     ["bash", "-lc", "sudo -n reboot"],
                     ["nmcli", "radio", "wifi", "off"],
                     ["networksetup", "-setairportpower", "en0", "off"],
                     ["umount", "/mnt/boot"]):
            with self.subTest(argv=argv):
                self.assertIsNotNone(host_command_reason(argv), argv)

    def test_a_listed_program_behind_a_wrapper_is_refused(self):
        """Any of the first three argv words, not argv[0] alone: what env,
        nohup, timeout, xargs — and exec, time, nice, setsid, stdbuf — put there."""
        for argv in (["env", "sudo", "-n", "ip", "route", "del", "x", "dev", "en0"],
                     ["nohup", "ip", "link", "set", "en0", "up"],
                     ["timeout", "5", "ip", "addr", "add", "1.2.3.4/24", "dev", "en0"],
                     ["xargs", "sudo", "reboot"],
                     ["/usr/bin/env", "nmcli", "radio", "wifi", "off"]):
            with self.subTest(argv=argv):
                self.assertIsNotNone(host_command_reason(argv), argv)
        # The limit, pinned: a wrapper with options of its own puts the
        # program fourth, and that is not looked at.
        self.assertIsNone(host_command_reason(["nice", "-n", "10", "sudo", "reboot"]))

    def test_popen_executable_is_what_is_classified(self):
        """Popen(executable=…) runs that program in place of argv[0]; both are asked."""
        self.assertIsNotNone(host_command_reason(["true"], executable="/usr/bin/sudo"))
        self.assertIsNotNone(
            host_command_reason(["/usr/bin/sudo", "-n", "true"], executable="/bin/true"))
        self.assertIsNone(host_command_reason(["ls"], executable="/bin/ls"))

    def test_a_shell_line_that_redirects_into_the_system_is_refused(self):
        """With no listed program in it: the redirect is the change."""
        for command in ("echo 1 > /proc/sys/net/ipv4/ip_forward",
                        "echo x >> /etc/fstab",
                        "echo b > /boot/vmlinuz",
                        "cat img > /dev/sda",
                        "echo 1 > '/sys/class/net/en0/flags'"):
            with self.subTest(command=command):
                self.assertIsNotNone(host_command_reason(["sh", "-c", command]), command)
        self.assertIsNotNone(
            host_command_reason("echo 1 > /proc/sys/net/ipv4/ip_forward", shell=True))
        # the sinks under /dev are not a change
        for command in ("echo x 2>/dev/null", "echo y >>/dev/null", "printf z >/dev/stderr"):
            with self.subTest(command=command):
                self.assertIsNone(host_command_reason(["sh", "-c", command]), command)

    def test_shell_true_is_asked_the_same_question(self):
        self.assertIsNotNone(
            host_command_reason("ip addr add 1.2.3.4/24 dev en0", shell=True))

    def test_the_word_is_a_word(self):
        # `ship` and `ip_addr` are not `ip`; after a `;` it is.
        self.assertIsNone(host_command_reason(["sh", "-c", "echo shipping ip_addr"]))
        self.assertIsNotNone(host_command_reason(["sh", "-c", "cd /tmp; ip link set en0 up"]))

    def test_what_the_tests_may_stub_goes_on(self):
        """An `ssh` stand-in carrying the unit's own commands is not this
        host's: argv[0] is looked at, and it is `ssh`."""
        for argv in (["ssh", "-i", "/tmp/key", "root@192.168.1.1", "uci get network.lan"],
                     ["ssh", "root@192.168.1.1", "mtd write /tmp/fw.bin kernel"],
                     ["scp", "-O", "fw.bin", "root@192.168.1.1:/tmp/"],
                     ["sh", "-c", "echo done"],
                     ["git", "status"]):
            with self.subTest(argv=argv):
                self.assertIsNone(host_command_reason(argv), argv)


class TestTheSpawnGuardFailsTheTestThatReachesTheHost(TestCase):
    """The guard as CmdFlashTestCase starts it — over stand-ins of ours."""

    def setUp(self):
        reached = self.reached = []
        Reached = self.Reached = type("Reached", (Exception,), {})

        def stand_in(entry):
            def run(args, *more, **kwargs):
                reached.append((entry, args))
                raise Reached
            return run

        real_popen = subprocess.Popen

        class StandInPopen(real_popen):
            def __init__(self, args, *more, **kwargs):
                reached.append(("subprocess.Popen", args))
                raise Reached

        self.stand_ins = {
            "subprocess.run": stand_in("subprocess.run"),
            "subprocess.Popen": StandInPopen,
            "subprocess.call": stand_in("subprocess.call"),
            "subprocess.check_call": stand_in("subprocess.check_call"),
            "subprocess.check_output": stand_in("subprocess.check_output"),
            "os.system": stand_in("os.system"),
        }
        for entry, stand_in_fn in self.stand_ins.items():
            module_name, name = entry.rsplit(".", 1)
            one = patch.object(importlib.import_module(module_name), name, new=stand_in_fn)
            one.start()
            self.addCleanup(one.stop)

    def _run(self, test_case):
        """One nested test, under the guard its setUp starts."""
        stream = io.StringIO()
        runner = unittest.TextTestRunner(stream=stream, verbosity=0)
        result = runner.run(unittest.TestSuite([test_case("test_it")]))
        return result, stream.getvalue()

    def _entry_points(self) -> dict:
        return {f"{module_name}.{name}": getattr(importlib.import_module(module_name), name)
                for module_name, name in _SpawnGuard.ENTRY_POINTS}

    def test_sudo_ip_route_del_fails_the_test_and_nothing_starts(self):
        class AsksForSudoIp(CmdFlashTestCase):
            def test_it(self):
                subprocess.run(["sudo", "-n", "ip", "route", "del", "x", "dev", "en0"])

        result, said = self._run(AsksForSudoIp)
        self.assertEqual(self.reached, [], "a command went past the guard")
        self.assertEqual(result.testsRun, 1)
        self.assertFalse(result.wasSuccessful(), said)
        self.assertIn("HostCommandRefused", said)
        self.assertIn("sudo -n ip route del x dev en0", said)
        # Once: the refusal got out and failed the test where it was raised,
        # and the cleanup's verdict does not report it a second time.
        self.assertEqual((len(result.failures), len(result.errors)), (1, 0), said)

    def test_wrappers_executable_and_a_system_redirect_refuse_too(self):
        class AsksThreeMoreWays(CmdFlashTestCase):
            def test_it(self):
                with self.assertRaises(HostCommandRefused):
                    subprocess.run(["env", "sudo", "-n", "ip", "route", "del", "x", "dev", "en0"])
                with self.assertRaises(HostCommandRefused):
                    subprocess.Popen(["true"], executable="/usr/bin/sudo")
                with self.assertRaises(HostCommandRefused):
                    subprocess.run(["sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward"])

        result, said = self._run(AsksThreeMoreWays)
        self.assertEqual(self.reached, [], "a command went past the guard")
        self.assertEqual(len(result.failures), 1, said)
        for command in ("env sudo -n ip route del x dev en0",
                        "sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'"):
            self.assertIn(command, said)
        self.assertIn("`sudo` changes the host it runs on", said)     # the executable= one

    def test_popen_shell_true_and_os_system_refuse_too(self):
        class AsksThreeWays(CmdFlashTestCase):
            def test_it(self):
                with self.assertRaises(HostCommandRefused):
                    subprocess.Popen(["sh", "-c", "ip addr add 1.2.3.4/24 dev en0"])
                with self.assertRaises(HostCommandRefused):
                    subprocess.run("sudo -n reboot", shell=True)
                with self.assertRaises(HostCommandRefused):
                    os.system("mount -o remount,ro /")

        result, said = self._run(AsksThreeWays)
        self.assertEqual(self.reached, [], "a command went past the guard")
        # The test caught each refusal itself and its body passed — and the
        # guard's account of them still fails it, at cleanup, by command.
        self.assertEqual(len(result.failures), 1, said)
        for command in ("sh -c 'ip addr add 1.2.3.4/24 dev en0'", "sudo -n reboot",
                        "mount -o remount,ro /"):
            self.assertIn(command, said)

    def test_a_refusal_the_code_under_test_swallowed_still_fails_the_test(self):
        class SwallowsIt(CmdFlashTestCase):
            def test_it(self):
                try:
                    subprocess.run(["ip", "addr", "show", "en0"])
                except Exception:           # the shape of a broad handler in the code
                    pass

        result, said = self._run(SwallowsIt)
        self.assertEqual(self.reached, [])
        self.assertEqual(len(result.failures), 1, said)
        self.assertIn("ip addr show en0", said)
        self.assertIn("changes the host", said)

    def test_a_command_that_may_run_goes_on_to_what_was_there(self):
        Reached = self.Reached

        class AsksForAStub(CmdFlashTestCase):
            def test_it(self):
                with self.assertRaises(Reached):
                    subprocess.run(["ssh", "-i", "/tmp/key", "root@192.168.1.1", "true"])
                with self.assertRaises(Reached):
                    subprocess.Popen(["ssh", "-V"])
                with self.assertRaises(Reached):
                    subprocess.run("echo ok", shell=True)
                self.assertEqual(self.spawn_guard.refusals, [])

        result, said = self._run(AsksForAStub)
        self.assertTrue(result.wasSuccessful(), said)
        self.assertEqual(self.reached, [
            ("subprocess.run", ["ssh", "-i", "/tmp/key", "root@192.168.1.1", "true"]),
            ("subprocess.Popen", ["ssh", "-V"]),
            ("subprocess.run", "echo ok"),
        ])

    def test_the_entry_points_are_put_back_after_the_test(self):
        before = self._entry_points()
        seen = {}

        class AsksNothing(CmdFlashTestCase):
            def test_it(self):
                seen.update(self_outer._entry_points())

        self_outer = self
        result, said = self._run(AsksNothing)
        self.assertTrue(result.wasSuccessful(), said)
        for entry in before:
            with self.subTest(entry=entry):
                self.assertIsNot(seen[entry], before[entry], "not replaced during the test")
        self.assertEqual(self._entry_points(), before, "not put back after the test")

    def test_a_skipped_test_is_still_skipped(self):
        """run() wraps the test method to see a refusal out; unittest's skip
        mark travels with the wrapper, so a skipped test does not run."""
        class Skipped(CmdFlashTestCase):
            @unittest.skip("not for this run")
            def test_it(self):
                raise AssertionError("a skipped test ran")

        result, said = self._run(Skipped)
        self.assertEqual(len(result.skipped), 1, said)
        self.assertTrue(result.wasSuccessful(), said)
        self.assertNotIn("a skipped test ran", said)

    def test_what_was_on_the_instance_is_put_back(self):
        """pytest puts the test method on the instance around its run and
        takes it off after (`TestCaseFunction.runtest`); run() must put back
        exactly that, not take it off itself — 85 tests failed that way."""
        class Plain(CmdFlashTestCase):
            def test_it(self):
                pass

        case = Plain("test_it")
        what_pytest_puts = lambda *args, **kwargs: None    # noqa: E731
        case.test_it = what_pytest_puts
        stream = io.StringIO()
        result = unittest.TextTestRunner(stream=stream, verbosity=0).run(case)
        self.assertTrue(result.wasSuccessful(), stream.getvalue())
        self.assertIs(case.__dict__.get("test_it"), what_pytest_puts)
        del case.test_it                                     # as pytest does afterwards

    def _run_without_a_wifi_stand_in(self, gone, token, platform):
        """A flash test with --suspend-wifi and ONLY the named Wi-Fi stand-in
        gone: the real platform_utils function is back in its place."""
        import conwrt.flash_dispatcher as fd
        import platform_utils

        class OnlyTheWifiStandInGone(CmdFlashTestCase):
            def setUp(self):
                super().setUp()
                for name in gone:
                    setattr(fd, name, getattr(platform_utils, name))
                self.mocks["suspend_wifi"].return_value = token

            def test_it(self):
                with (patch("platform_utils.detect_platform", return_value=platform),
                      patch("platform_utils._which", return_value=True),
                      patch("platform_utils._macos_wifi_device", return_value="en0")):
                    self.run_cmd_flash(_make_args(suspend_wifi=True))

        return self._run(OnlyTheWifiStandInGone)

    def test_the_host_wifi_is_never_switched_off_or_on_by_a_test(self):
        """cmd_flash's own --suspend-wifi path: platform_utils.suspend_wifi /
        restore_wifi run `nmcli radio wifi off/on`, or on macOS
        `networksetup -setairportpower … off/on` — on a workstation the
        uplink itself. Both are stand-ins in setUp; with only one of them
        gone, the guard refuses before the program is reached."""
        for gone, token, platform, refused in (
                (("suspend_wifi",), "nmcli", "linux", "nmcli radio wifi off"),
                (("restore_wifi",), "nmcli", "linux", "nmcli radio wifi on"),
                (("suspend_wifi",), "en0", "darwin", "networksetup -setairportpower en0 off"),
                (("restore_wifi",), "en0", "darwin", "networksetup -setairportpower en0 on")):
            with self.subTest(gone=gone, platform=platform):
                self.reached.clear()
                result, said = self._run_without_a_wifi_stand_in(gone, token, platform)
                self.assertEqual(self.reached, [], "a program went past the guard")
                self.assertFalse(result.wasSuccessful(), said)
                self.assertIn("HostCommandRefused", said)
                self.assertIn(refused, said)


def test_every_test_class_in_this_module_runs_under_the_guard():
    """The guard is started by CmdFlashTestCase.setUp; a test class of this
    module that does not derive from it would run cmd_flash with none — and
    nothing else would say so. The guard's own classes are the ones that
    stand outside it, by name."""
    outside = {"CmdFlashTestCase", "TestWhatCountsAsAHostCommand",
               "TestTheSpawnGuardFailsTheTestThatReachesTheHost"}
    here = sys.modules[__name__]
    unguarded = [name for name, obj in vars(here).items()
                 if isinstance(obj, type) and obj.__module__ == __name__
                 and issubclass(obj, TestCase) and name not in outside
                 and not issubclass(obj, CmdFlashTestCase)]
    assert not unguarded, f"derive these from CmdFlashTestCase: {unguarded}"
