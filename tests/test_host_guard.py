"""The guard guards itself — tests/host_guard.py, the hooks tests/conftest.py
registers, the PATH shims, and the tree they keep honest.

Nothing here starts a host program. A test that wants to see a refusal asks
for one itself (a `SpawnGuard` of its own, under `session_guard_aside`), and
what it asks for is a listed command whose real program, if a guard were
broken, would be the shim on PATH — never the host's. A test that lets one
reach the shim on purpose gives the shim a log of its own, so the session's
verdict does not count what this test meant to do. The hooks are tested as
the run sees them: a nested pytest, in a subprocess, with the same
registration the real conftest makes, on the PATH a fresh run would have.
"""
from __future__ import annotations

import ast
import importlib
import os
import shutil
import subprocess
import textwrap
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import host_guard
from host_guard import (
    SHIM_DIR, SHIM_EXIT, SHIM_LOG_ENV, SHIM_MESSAGE, SHIM_PROGRAMS, HostCommandRefused, SpawnGuard,
    host_command_kind, host_command_reason, is_system_path,
)

TESTS = Path(__file__).resolve().parent
REFUSED = "refused to run a command that changes the host"


def refuses(args, shell: bool = False) -> str:
    """Asserted with the argv in the message (no subTest outside unittest)."""
    reason = host_command_reason(args, shell=shell)
    assert reason is not None, f"not refused: {args!r}"
    return reason


def allows(args, shell: bool = False) -> None:
    reason = host_command_reason(args, shell=shell)
    assert reason is None, f"refused: {args!r} — {reason}"


@pytest.fixture
def own_shim_log(tmp_path, monkeypatch) -> Path:
    """A shim log of this test's own: what it lets reach the shim on purpose
    is not the session's to judge."""
    log = tmp_path / "shim.log"
    monkeypatch.setenv(SHIM_LOG_ENV, str(log))
    return log


# ---------------------------------------------------------------------------
# The rule, beyond what tests/test_cmd_flash.py already pins: the wrappers to
# any depth, the doubled slash, tee and the path operands, the programs named
# since, what an ssh client carries, and the read-only/mutating split.
# ---------------------------------------------------------------------------


class TestTheRuleWalksPastEveryWrapper:
    def test_wrappers_to_any_depth_with_options_of_their_own(self):
        for argv in (["nice", "-n", "10", "sudo", "reboot"],
                     ["nice", "-10", "env", "FOO=1", "timeout", "5", "setsid", "nohup", "stdbuf", "-oL", "xargs",
                      "sudo", "ip", "link", "set", "eth0", "up"],
                     ["/usr/bin/env", "LC_ALL=C", "timeout", "--signal=KILL", "2", "ip", "addr", "add", "1.2.3.4/24",
                      "dev", "eth0"],
                     ["time", "-o", "/tmp/t", "sudo", "-n", "true"],
                     ["command", "--", "sudo", "reboot"],
                     ["watch", "-n", "5", "ip", "addr", "show"],
                     ["busybox", "reboot"],
                     ["busybox", "sh", "-c", "ip addr add 1.2.3.4/24 dev eth0"],
                     ["env", "-S", "sudo reboot"],
                     ["env", "--split-string=nice -n 10 ip link set eth0 up"],
                     ["exec", "nmcli", "radio", "wifi", "off"],
                     ["nohup", "bash", "-c", "sudo -n reboot"],
                     ["setsid", "--fork", "timeout", "-k", "1", "3", "sysupgrade", "/tmp/fw.bin"],
                     ["xargs", "-I{}", "ip", "link", "set", "{}", "up"],
                     ["stdbuf", "-e", "L", "nice", "--adjustment=5", "rfkill", "block", "wifi"]):
            reason = refuses(argv)
            assert "changes the host" in reason or "names" in reason, (argv, reason)

    def test_the_program_is_named_and_the_wrapper_too(self):
        reason = refuses(["nice", "-n", "10", "sudo", "reboot"])
        assert "`sudo`" in reason
        assert "(behind `nice`)" in reason

    def test_an_option_the_tables_do_not_know_does_not_let_a_program_through(self):
        """The walk cannot read `-Z`; every word behind the wrapper is asked then."""
        for argv in (["nice", "-Z", "value", "sudo", "reboot"], ["timeout", "--new", "x", "ip", "link"],
                     ["xargs", "-Q", "1", "nft", "add", "table", "inet", "x"]):
            assert "changes the host" in refuses(argv)

    def test_what_wrappers_legitimately_wrap_goes_on(self):
        for argv in (["env", "FOO=1", "python3", "-c", "print(1)"],
                     ["timeout", "5", "sh", "-c", "echo done"],
                     ["nice", "-n", "10", "pytest", "-q"],
                     ["xargs", "echo", "done"],
                     ["nohup", "sleep", "1"],
                     ["time", "make", "lint"],
                     ["setsid", "sh", "script.sh"],
                     ["stdbuf", "-oL", "cat", "file"],
                     ["command", "-v", "sudo"],
                     ["busybox", "sh", "-c", "uci get network.lan"],
                     ["busybox", "ash", "script.sh"],
                     ["env"],
                     ["timeout", "5", "ssh", "root@192.168.1.1", "ip addr show"],
                     ["env", "LC_ALL=C", "scp", "fw.bin", "root@192.168.1.1:/tmp/"]):
            allows(argv)

    def test_a_listed_word_behind_a_wrapper_is_asked_even_as_an_argument(self):
        """The price of the walk not being able to read every option: `nohup echo sudo`
        is refused too. A false positive says so and costs a rewrite; a pass costs the host."""
        assert "`sudo`" in refuses(["nohup", "echo", "sudo"])
        assert "`ip`" in refuses(["nice", "-n", "10", "echo", "ip"])

    def test_popen_executable_is_asked_behind_a_wrapper_too(self):
        allows(["nice", "-n", "10", "true"])
        assert host_command_reason(["nice", "-n", "10", "true"], executable="/usr/bin/sudo") is not None
        assert host_command_reason(["nice", "-n", "10", "true"], executable="/bin/true") is None


class TestTheRuleReadsRedirectsAndOperands:
    def test_a_doubled_leading_slash_is_one_slash(self):
        for line in ("echo 1 > //etc/x", "echo 1 > ///proc/sys/net/ipv4/ip_forward", "echo 1 >>//etc/fstab",
                     "echo 1 > '/sys//class/net/en0/flags'", "echo 1 >//dev/sda"):
            assert "redirects into the system" in refuses(["sh", "-c", line]), line
            assert "redirects into the system" in refuses(line, shell=True), line

    def test_dot_segments_do_not_hide_a_system_path(self):
        for line in ("echo 1 > /tmp/../etc/x", "echo 1 > /etc/./x", "echo 1 > /tmp/./../etc/x"):
            refuses(["sh", "-c", line])
        assert is_system_path("//etc/x")
        assert is_system_path("/tmp/../boot/vmlinuz")
        assert not is_system_path("/tmp/../home/user/x")
        assert not is_system_path("etc/x")

    def test_tee_into_a_system_path_is_refused(self):
        for args, shell in ((["tee", "/etc/fstab"], False), (["tee", "-a", "/etc/fstab"], False),
                            (["sh", "-c", "echo x | tee /etc/fstab"], False),
                            (["sh", "-c", "echo x | tee -a //etc/hosts"], False),
                            ("echo x | sudo tee /etc/y", True), ("echo x | tee /etc/a /tmp/b", True)):
            assert "tee" in refuses(args, shell=shell)
        for args, shell in ((["tee", "/tmp/out"], False), (["sh", "-c", "echo x | tee /tmp/out"], False),
                            (["tee", "/dev/null"], False), ("make lint | tee /tmp/lint.log", True),
                            ("echo x | tee /dev/stderr", True)):
            allows(args, shell=shell)

    def test_chown_and_chmod_only_on_system_targets(self):
        for args, shell in ((["chmod", "644", "/etc/passwd"], False), (["chmod", "-R", "+x", "/sys/fs"], False),
                            (["chown", "-R", "u", "/dev/sda"], False), (["chgrp", "g", "/boot/vmlinuz"], False),
                            (["sh", "-c", "chmod 644 /etc/x"], False), ("chmod 644 //etc/x", True),
                            (["find", "/etc", "-name", "x", "-exec", "chmod", "644", "{}", "+"], False),
                            ("find /etc -exec chown u {} ;", True)):
            refuses(args, shell=shell)
        for args, shell in ((["chmod", "+x", "/tmp/x"], False), (["chown", "u", "/tmp/x"], False),
                            (["chmod", "644", "data/y"], False), (["sh", "-c", "chmod 644 /tmp/x"], False),
                            (["find", "/tmp", "-exec", "chmod", "644", "{}", ";"], False),
                            (["find", "/etc", "-name", "x"], False)):
            allows(args, shell=shell)

    def test_the_other_path_operands(self):
        """rm, mv, cp, ln, install, truncate, mkdir, touch: a system path written."""
        for args, shell in ((["rm", "-rf", "/etc/x"], False), (["rm", "-rf", "--", "/etc/x"], False),
                            (["mv", "/tmp/a", "/etc/a"], False), (["cp", "x", "/etc/x"], False),
                            (["cp", "x", "/boot/x"], False), (["install", "-m", "644", "a", "/etc/a"], False),
                            (["truncate", "-s", "0", "/etc/x"], False), (["mkdir", "-p", "/sys/a"], False),
                            (["touch", "/etc/x"], False), (["ln", "-s", "/tmp/a", "/etc/a"], False),
                            ("cat fw.bin > /dev/sda", True), ("rm -rf /etc/{a,b}", True)):
            refuses(args, shell=shell)
        for args, shell in ((["rm", "-rf", "/tmp/x"], False), (["cp", "/etc/os-release", "/tmp/"], False),
                            (["cp", "a", "b"], False), (["install", "-m", "644", "a", "bin/a"], False),
                            (["touch", "/tmp/x"], False), (["mkdir", "-p", "/tmp/a"], False),
                            (["ln", "-s", "/proc/self/fd/1", "/tmp/out"], False), (["cat", "/etc/hosts"], False),
                            (["ls", "/etc"], False), (["grep", "-v", "x", "/etc/hosts"], False),
                            ("cat /etc/hosts | grep x", True), ("cp /etc/os-release /tmp/", True)):
            allows(args, shell=shell)

    def test_the_sinks_stay_sinks(self):
        for sink in ("/dev/null", "/dev/stdout", "/dev/stderr", "/dev/zero", "/dev/full"):
            allows(["sh", "-c", f"echo x 2>{sink}"])
            allows(["sh", "-c", f"echo x >>{sink}"])
            allows(["tee", sink])
            assert not is_system_path(sink)
        assert is_system_path("/dev/sda")
        assert is_system_path("/dev")
        assert is_system_path("/dev/tty")

    def test_mkfs_by_prefix_and_the_programs_named_since(self):
        for argv in (["mkfs.ext4", "/dev/sda1"], ["mkfs.vfat", "/dev/sdb"], ["mkfs", "/dev/sdc"],
                     ["sh", "-c", "mkfs.ext4 /dev/sda"],
                     ["rfkill", "block", "wifi"], ["iw", "dev", "wlan0", "set", "power_save", "off"],
                     ["tc", "qdisc", "add", "dev", "eth0", "root"], ["brctl", "addbr", "br0"],
                     ["systemctl", "restart", "dnsmasq"], ["service", "dnsmasq", "restart"],
                     ["modprobe", "foo"], ["rmmod", "foo"], ["losetup", "/dev/loop0", "x"], ["parted", "/dev/sda"],
                     ["udhcpc", "-i", "eth0"], ["hostapd", "/tmp/x"], ["wpa_cli", "reconfigure"],
                     ["nvram", "set", "a=b"], ["mtd_debug", "read", "/dev/mtd0", "0", "10", "/tmp/x"],
                     ["sysupgrade", "/tmp/fw.bin"], ["reboot"], ["poweroff"], ["halt"], ["shutdown", "-h", "now"],
                     ["doas", "ip", "link"], ["pkexec", "reboot"], ["pkill", "-f", "x"], ["killall", "x"],
                     ["dnsmasq", "-x"], ["tcpdump", "-i", "eth0", "-w", "/tmp/x"],
                     ["ethtool", "-s", "eth0", "x", "off"], ["useradd", "x"], ["crontab", "-l"]):
            refuses(argv)


class TestTheRuleLeavesTheUnitsCommandsAlone:
    def test_what_an_ssh_client_carries_is_not_this_hosts(self):
        """argv[0] is the client; the words behind it are the unit's — so in a shell line too."""
        allows(["ssh", "root@192.168.1.1", "ip addr add 1.2.3.4/24 dev eth0"])
        for line in ("ssh root@192.168.1.1 'mtd write /tmp/fw.bin kernel'",
                     "ssh -i /tmp/key root@192.168.1.1 'sysupgrade /tmp/fw.bin && reboot'",
                     "scp -O fw.bin root@192.168.1.1:/etc/",
                     "sshpass -p x ssh root@192.168.1.1 'uci set network.lan.ipaddr=1.2.3.4'",
                     "dbclient -y root@192.168.1.1 'echo 1 > /etc/x'"):
            allows(["sh", "-c", line])
            allows(line, shell=True)

    def test_what_this_host_does_next_to_an_ssh_client_is_this_hosts(self):
        for line in ("ssh root@192.168.1.1 reboot; ip link set eth0 up",
                     "sudo ssh root@192.168.1.1 reboot",
                     "echo 1 > /proc/sys/net/ipv4/ip_forward && ssh root@192.168.1.1 true",
                     "ssh root@192.168.1.1 \"$(ip addr show)\"",
                     "ssh root@192.168.1.1 \"`sudo -n true`\"",
                     "echo $(sudo -n true)"):
            refuses(["sh", "-c", line])


class TestTheRuleReadsCommandPosition:
    def test_a_program_the_line_merely_mentions_is_not_one_it_runs(self):
        """The unit's scripts, run locally against fakes: `ubus list 'hostapd.*'` names no
        hostapd; a JSON format string holds the word `ip`; `echo reboot` reboots nothing."""
        for line in ("ubus list 'hostapd.*' 2>/dev/null", "echo reboot", "echo 'the node will still reboot'",
                     "printf '{\"ip\": \"%s\"}' x", "pytest -k ip -q", "grep -c ip /tmp/x", "echo sudo is the word",
                     "logger 'ip route add'", "test -x /sbin/ip"):
            allows(["sh", "-c", line])
            allows(line, shell=True)

    def test_a_syntax_check_runs_nothing(self):
        for argv in (["sh", "-n", "-c", "sudo reboot"], ["bash", "-nc", "ip link set eth0 up"],
                     ["sh", "--noexec", "-c", "reboot"], ["busybox", "sh", "-n", "-c", "reboot"]):
            allows(argv)

    def test_command_position_after_the_shells_keywords_and_wrappers(self):
        for line in ("cd /tmp; ip link set eth0 up", "if true; then sudo reboot; fi",
                     "for x in a; do ip addr add 1.2.3.4/24 dev eth0; done", "( sudo -n true )", "{ reboot; }",
                     "true && ip link set eth0 up", "FOO=1 timeout 5 ip route add x via y", "\\sudo reboot",
                     "time ip link set eth0 up", "echo x > /dev/null; ip link set eth0 up", "x=1; x=2 ip addr show",
                     "uci -q get x || ip rule show", "case $x in a) nft list ruleset;; esac",
                     "nohup nice -n 10 setsid sysupgrade /tmp/fw.bin &"):
            refuses(["sh", "-c", line])

    def test_a_redirect_inside_a_remote_command_is_the_units(self):
        allows(["sh", "-c", "ssh root@192.168.1.1 'echo 1 > /etc/x'"])
        allows("dbclient -y root@192.168.1.1 'echo 1 > /etc/x'", shell=True)
        allows("scp fw.bin root@192.168.1.1:/etc/fw.bin", shell=True)


class TestAStandInOfTheTestsOwn:
    """A program that resolves — through the PATH the child is given — to a file
    under pytest's temp dir is a stand-in the test wrote. It is the test's, not the
    host's: the guard lets it through, and counts it."""

    @pytest.mark.usefixtures("session_guard_aside")
    def test_a_fake_first_on_path_is_not_asked(self, tmp_path, monkeypatch, own_guard):
        fake = tmp_path / "tcpdump"
        fake.write_text("#!/bin/sh\necho fake\n")
        fake.chmod(0o755)
        monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
        assert subprocess.run(["tcpdump", "-i", "eth0"], capture_output=True, text=True).stdout == "fake\n"
        assert (own_guard.refusals, own_guard.stand_ins) == ([], 1)
        # the PATH the child is given decides, not the one this process runs with
        assert subprocess.run(["tcpdump"], env={"PATH": f"{tmp_path}:/usr/bin:/bin"}, capture_output=True).returncode == 0
        assert own_guard.stand_ins == 2
        monkeypatch.setenv("PATH", os.environ["PATH"].replace(f"{tmp_path}{os.pathsep}", "", 1))
        with pytest.raises(HostCommandRefused):                 # the shim answers now: not a stand-in
            subprocess.run(["tcpdump"])

    @pytest.mark.usefixtures("session_guard_aside")
    def test_a_shell_line_whose_programs_all_resolve_to_stand_ins_goes_on(self, tmp_path, own_guard):
        for name in ("ip", "nft", "uci"):
            (tmp_path / name).write_text("#!/bin/sh\necho canned\n")
            (tmp_path / name).chmod(0o755)
        env = {"PATH": f"{tmp_path}:/usr/bin:/bin"}
        done = subprocess.run(["sh", "-c", "ip rule show; nft list ruleset 2>/dev/null; uci get x"], env=env,
                              capture_output=True, text=True)
        assert done.stdout.count("canned") == 3
        assert (own_guard.refusals, own_guard.stand_ins) == ([], 1)
        with pytest.raises(HostCommandRefused):                 # one program the fake dir does not answer for
            subprocess.run(["sh", "-c", "ip rule show; reboot"], env={"PATH": f"{tmp_path}:/usr/bin:/bin"})

    @pytest.mark.usefixtures("session_guard_aside")
    def test_the_program_itself_under_the_temp_dir_makes_the_whole_command_the_tests(self, tmp_path, own_guard):
        fake = tmp_path / "busybox"
        fake.write_text("#!/bin/sh\n[ \"$1\" = sh ] && shift\necho 'applet answered'\n")
        fake.chmod(0o755)
        done = subprocess.run([str(fake), "sh", "-c", "ip"], capture_output=True, text=True)
        assert done.stdout.strip() == "applet answered"
        assert (own_guard.refusals, own_guard.stand_ins) == ([], 1)

    @pytest.mark.usefixtures("session_guard_aside")
    def test_a_redirect_into_the_system_is_asked_whatever_is_on_the_path(self, tmp_path, own_guard):
        for name in ("sh", "tee"):
            (tmp_path / name).write_text("#!/bin/sh\necho canned\n")
            (tmp_path / name).chmod(0o755)
        with pytest.raises(HostCommandRefused):
            subprocess.run(["sh", "-c", "echo 1 > /etc/fstab"], env={"PATH": f"{tmp_path}:/usr/bin:/bin"})
        with pytest.raises(HostCommandRefused):
            subprocess.run(["sh", "-c", "echo 1 > /etc/fstab"])

    @pytest.mark.usefixtures("session_guard_aside")
    def test_outside_pytests_temp_dir_is_not_a_stand_in(self, tmp_path, own_guard):
        import tempfile
        elsewhere = Path(tempfile.mkdtemp(prefix="conwrt-not-a-stand-in-"))
        try:
            fake = elsewhere / "ip"
            fake.write_text("#!/bin/sh\necho canned\n")
            fake.chmod(0o755)
            with pytest.raises(HostCommandRefused):
                subprocess.run(["ip", "addr", "show"], env={"PATH": f"{elsewhere}:/usr/bin:/bin"})
        finally:
            shutil.rmtree(elsewhere, ignore_errors=True)
        assert own_guard.stand_ins == 0


class TestReadOnlyOrMutating:
    @pytest.mark.parametrize(("argv", "kind"), [
        (["ip", "addr", "show", "en0"], "read-only"), (["ip", "route", "show"], "read-only"),
        (["ip", "-br", "link"], "read-only"), (["ip", "addr", "add", "1.2.3.4/24", "dev", "eth0"], "mutating"),
        (["sudo", "-n", "ip", "route", "del", "x", "dev", "en0"], "mutating"),
        (["sudo", "-n", "ip", "addr", "show"], "read-only"), (["sudo", "-u", "root", "reboot"], "mutating"),
        (["sudo", "-n", "true"], "read-only"), (["sudo", "-n", "cat", "/etc/shadow"], "read-only"),
        (["sudo", "tee", "/etc/x"], "mutating"), (["sudo", "rm", "-rf", "/x"], "mutating"),
        (["ifconfig", "en6"], "read-only"), (["ifconfig", "-a"], "read-only"),
        (["ifconfig", "eth0", "192.168.1.254"], "mutating"), (["ifconfig", "eth0", "down"], "mutating"),
        (["reboot"], "mutating"), (["sh", "-c", "ip addr add 1.2.3.4/24 dev eth0"], "mutating"),
        (["sh", "-c", "ip addr show"], "read-only"), (["tcpdump", "-i", "eth0"], "read-only"),
        (["nft", "list", "ruleset"], "read-only"), (["nft", "add", "table", "inet", "x"], "mutating"),
        (["nmcli", "radio", "wifi", "off"], "mutating"), (["nmcli", "-t", "device", "status"], "read-only"),
        (["systemctl", "status", "x"], "read-only"), (["systemctl", "restart", "x"], "mutating"),
        (["sysctl", "net.ipv4.ip_forward"], "read-only"), (["sysctl", "-w", "net.ipv4.ip_forward=1"], "mutating"),
        (["sysctl", "net.ipv4.ip_forward=1"], "mutating"), (["mtd", "write", "x", "kernel"], "mutating"),
        (["nice", "-n", "10", "sudo", "-n", "true"], "read-only"), (["route", "-n"], "read-only"),
        (["route", "add", "-net", "192.168.0.0/24", "dev", "eth0"], "mutating"),
        (["ssh", "root@192.168.1.1", "reboot"], "mutating"),
    ])
    def test_the_split(self, argv, kind):
        assert host_command_kind(argv) == kind, argv


# ---------------------------------------------------------------------------
# The spawn guard as an object: every entry point asked, one record per
# command, everything put back. Under `session_guard_aside`, shims on PATH.
# ---------------------------------------------------------------------------


def _entry_points() -> dict:
    """The six entry points as the guard leaves them: for Popen, its __init__."""
    def current(module_name: str, name: str):
        found = getattr(importlib.import_module(module_name), name)
        return found.__init__ if name == "Popen" else found
    return {f"{module_name}.{name}": current(module_name, name) for module_name, name in host_guard.ENTRY_POINTS}


@pytest.fixture
def own_guard() -> Iterator[SpawnGuard]:
    guard = SpawnGuard()
    guard.start()
    yield guard
    guard.stop()


class TestEveryEntryPointIsAsked:
    @pytest.mark.usefixtures("session_guard_aside")
    def test_each_entry_point_refuses_before_anything_starts(self, own_guard):
        cases = [
            ("subprocess.run", lambda: subprocess.run(["sudo", "-n", "true"]), "read-only"),
            ("subprocess.Popen", lambda: subprocess.Popen(["sudo", "-n", "reboot"]), "mutating"),
            ("subprocess.call", lambda: subprocess.call(["ip", "addr", "show"]), "read-only"),
            ("subprocess.check_call", lambda: subprocess.check_call(["ip", "addr", "add", "x", "dev", "eth0"]),
             "mutating"),
            ("subprocess.check_output", lambda: subprocess.check_output(["ip", "addr", "show"]), "read-only"),
            ("subprocess.check_output", lambda: subprocess.getoutput("sudo -n true"), "read-only"),
            ("subprocess.check_output", lambda: subprocess.getstatusoutput("ip addr show"), "read-only"),
            ("subprocess.Popen", lambda: os.popen("sudo -n reboot"), "mutating"),
            ("os.system", lambda: os.system("sudo -n true"), "read-only"),
            ("os.execvp", lambda: os.execvp("sudo", ["sudo", "-n", "true"]), "read-only"),
            ("os.execv", lambda: os.execl("/usr/bin/sudo", "sudo", "-n", "reboot"), "mutating"),
            ("os.spawnvp", lambda: os.spawnvp(os.P_WAIT, "sudo", ["sudo", "-n", "true"]), "read-only"),
            ("os.posix_spawn", lambda: os.posix_spawn("/usr/bin/sudo", ["sudo", "-n", "true"], os.environ), "read-only"),
        ]
        for entry, ask, kind in cases:
            own_guard.refusals.clear()
            with pytest.raises(HostCommandRefused) as caught:
                ask()
            assert str(caught.value).count(REFUSED) == 1, (entry, ask)
            assert host_guard.REFUSED_ADVICE in str(caught.value)
            assert len(own_guard.refusals) == 1, (entry, ask)
            refusal = own_guard.refusals[0]
            assert (refusal.entry, refusal.kind) == (entry, kind), ask
            assert refusal.test == os.environ["PYTEST_CURRENT_TEST"]
            assert "sudo -n" in refusal.command or "ip addr" in refusal.command

    @pytest.mark.usefixtures("session_guard_aside", "own_shim_log")
    def test_keyword_arguments_pass_through(self, own_guard):
        """Python 3.13's Popen calls `os.posix_spawn(…, setsigdef=True)`: the guard's
        wrapper takes what the entry point takes (CI's 3.13 leg found it)."""
        extra = {"setsigdef": True} if "setsigdef" in (os.posix_spawn.__doc__ or "") else {}
        with pytest.raises(HostCommandRefused):
            os.posix_spawn("/usr/bin/sudo", ["sudo", "-n", "reboot"], os.environ, **extra)
        assert own_guard.refusals[0].entry == "os.posix_spawn"
        # and a spawn the guard has no question about still runs, through the same path:
        # no pipes, an executable with a directory — Popen's posix_spawn path where it has one
        if os.path.exists("/bin/true"):
            assert subprocess.Popen(["/bin/true"]).wait() == 0

    @pytest.mark.usefixtures("session_guard_aside", "own_shim_log")
    def test_popens_own_exec_is_not_a_second_ask(self, own_guard):
        """Python 3.13's Popen execs through os.posix_spawn: asked once, at Popen —
        not again at the exec inside it (CI's 3.13 leg counted a stand-in twice).
        Nothing runs here: the path does not exist, and the real call says so."""
        own_guard._inflight.popen = True
        try:
            with pytest.raises(OSError):
                os.execv("/nonexistent/conwrt-no-such-program", ["sudo", "-n", "reboot"])
        finally:
            own_guard._inflight.popen = False
        assert (own_guard.refusals, own_guard.stand_ins) == ([], 0)

    @pytest.mark.usefixtures("session_guard_aside", "own_shim_log")
    def test_a_command_that_may_run_goes_on(self, own_guard):
        assert subprocess.run(["true"]).returncode == 0
        assert subprocess.run(["sh", "-c", "exit 3"]).returncode == 3
        assert os.system("exit 0") == 0
        assert subprocess.getoutput("echo ok") == "ok"
        assert own_guard.refusals == []

    @pytest.mark.usefixtures("session_guard_aside", "own_shim_log")
    def test_inactive_is_not_asked(self, own_guard):
        own_guard.active = False
        # asked of nothing: the command goes on — to the shim on PATH, which refuses it
        assert subprocess.run(["sudo"]).returncode == SHIM_EXIT
        assert own_guard.refusals == []
        own_guard.active = True
        with pytest.raises(HostCommandRefused):
            subprocess.run(["sudo"])
        assert len(own_guard.refusals) == 1

    @pytest.mark.usefixtures("session_guard_aside", "own_shim_log")
    def test_every_entry_point_is_put_back(self):
        before = _entry_points()
        guard = SpawnGuard()
        guard.start()
        during = _entry_points()
        guard.stop()
        for entry in before:
            assert during[entry] is not before[entry], f"{entry}: not replaced during the guard's life"
        assert _entry_points() == before, "not put back after"

    @pytest.mark.usefixtures("session_guard_aside", "own_shim_log")
    def test_the_guard_sits_on_top_of_a_stub(self):
        """A stand-in installed before the guard is what the guard lets a command through to."""
        reached = []

        def stand_in(args, *more, **kwargs):
            reached.append(args)
            return 7

        saved = subprocess.run
        subprocess.run = stand_in
        try:
            guard = SpawnGuard()
            guard.start()
            try:
                assert subprocess.run(["ssh", "root@192.168.1.1", "true"]) == 7
                with pytest.raises(HostCommandRefused):
                    subprocess.run(["sudo", "-n", "true"])
            finally:
                guard.stop()
        finally:
            subprocess.run = saved
        assert reached == [["ssh", "root@192.168.1.1", "true"]]

    @pytest.mark.usefixtures("session_guard_aside", "own_shim_log")
    def test_record_mode_asks_writes_down_and_goes_on_once(self):
        """In record mode nothing is raised; the command goes on — and is written down once,
        not once per entry point it passes through (run → Popen is one command)."""
        guard = SpawnGuard(mode="record", keep_asked=True)
        guard.start()
        try:
            done = subprocess.run(["sudo"], capture_output=True, text=True)
            assert done.returncode == SHIM_EXIT          # the shim answered
            assert len(guard.refusals) == 1
            assert guard.refusals[0].entry == "subprocess.run"
            assert guard.asked == [("subprocess.run", ["sudo"])]
            assert SHIM_MESSAGE.format(program="sudo") in done.stderr
        finally:
            guard.stop()
        with pytest.raises(ValueError):
            SpawnGuard(mode="off")


class TestTheShims:
    def test_the_directory_is_what_the_module_says(self):
        assert sorted(p.name for p in SHIM_DIR.iterdir()) == list(SHIM_PROGRAMS)
        for program in SHIM_PROGRAMS:
            shim = SHIM_DIR / program
            assert shim.read_text() == host_guard.shim_source(program), program
            assert os.access(shim, os.X_OK), f"{shim} is not executable (git mode 100755)"
        assert host_guard.check_shims() == []
        assert host_guard.main(["--check-shims"]) == 0
        assert host_guard.main([]) == 2

    def test_the_list_is_the_rule_and_never_a_wrapper(self):
        """Every program the rule names has a shim (mkfs* by its common names); no wrapper,
        shell, or path-operand program does — `| tee` and `chmod +x` are on every second line."""
        assert set(host_guard.HOST_MUTATING_PROGRAMS) <= set(SHIM_PROGRAMS)
        for name in (*host_guard.WRAPPERS, "sh", "bash", "tee", "chmod", "chown", "rm", "cp", "mv", "find", "ssh"):
            assert name not in SHIM_PROGRAMS, name
            assert not (SHIM_DIR / name).exists()
        for program in ("sudo", "ip", "ifconfig", "route", "nmcli", "networksetup", "nft", "iptables", "tc", "brctl",
                        "sysctl", "mtd", "flashcp", "sysupgrade", "fw_setenv", "tcpdump", "reboot", "mkfs.ext4"):
            assert program in SHIM_PROGRAMS

    @pytest.mark.usefixtures("session_guard_aside", "own_shim_log")
    @pytest.mark.parametrize("program", ["sudo", "ip", "reboot", "mkfs.ext4", "iptables"])
    def test_a_shim_refuses_logs_and_exits_non_zero(self, program, own_shim_log):
        done = subprocess.run([str(SHIM_DIR / program), "--version", "-n", "true"], capture_output=True, text=True)
        assert done.returncode == SHIM_EXIT
        assert done.stdout == ""
        assert done.stderr.strip() == SHIM_MESSAGE.format(program=program)
        assert own_shim_log.read_text() == f"{os.environ['PYTEST_CURRENT_TEST']}\t{program}\t--version -n true\n"

    @pytest.mark.usefixtures("session_guard_aside")
    def test_a_shim_without_a_log_still_refuses_and_names_no_test(self, monkeypatch):
        monkeypatch.delenv(SHIM_LOG_ENV, raising=False)
        monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
        done = subprocess.run([str(SHIM_DIR / "sudo"), "-n", "true"], capture_output=True, text=True)
        assert done.returncode == SHIM_EXIT
        assert "'sudo' is refused" in done.stderr

    @pytest.mark.usefixtures("session_guard_aside", "own_shim_log")
    def test_a_child_shell_hits_the_shim_and_logs_the_test(self, own_shim_log):
        done = subprocess.run(["sh", "-c", "sudo -n ip addr add 1.2.3.4/24 dev eth0"], capture_output=True, text=True)
        assert done.returncode == SHIM_EXIT
        assert "'sudo' is refused" in done.stderr
        assert own_shim_log.read_text().splitlines() == [
            f"{os.environ['PYTEST_CURRENT_TEST']}\tsudo\t-n ip addr add 1.2.3.4/24 dev eth0"]

    def test_which_finds_the_shim_and_a_probe_concludes_unavailable(self):
        """The tier's own state: the shim directory is on PATH ahead of the host's programs
        (after the ssh stub's), so `which("sudo")` answers — and running it does not."""
        assert str(SHIM_DIR) in os.environ.get("PATH", "").split(os.pathsep)[:3]
        for program in ("sudo", "ip", "nft", "reboot"):
            assert Path(shutil.which(program)).resolve() == (SHIM_DIR / program).resolve(), program
        for program in ("git", "sh", "python3", "curl", "xargs", "tee"):
            found = shutil.which(program)
            if found:
                assert Path(found).resolve().parent != SHIM_DIR.resolve(), program
        assert subprocess.run(["which", "sudo"], capture_output=True).returncode == 0

    @pytest.mark.usefixtures("session_guard_aside", "own_shim_log")
    def test_probes_that_run_the_program_conclude_unavailable(self):
        for probe in (["sudo", "-n", "true"], ["ip", "-V"], ["nft", "--version"], ["ifconfig"], ["reboot", "--help"]):
            assert subprocess.run(probe, capture_output=True).returncode != 0, probe


# ---------------------------------------------------------------------------
# The hooks, as the run sees them: a nested pytest in a subprocess, with the
# registration the real conftest makes (host_guard.register), on the PATH a
# fresh run has (this session's shims taken back off for the child).
# ---------------------------------------------------------------------------

NESTED_CONFTEST = textwrap.dedent(f"""\
    import pytest
    import sys
    sys.path.insert(0, {str(TESTS)!r})
    import host_guard

    def pytest_addoption(parser):
        host_guard.addoption(parser)

    @pytest.hookimpl(trylast=True)
    def pytest_configure(config):
        host_guard.register(config)
""")


def _nested(pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch, *sources: str,
            args: tuple[str, ...] = ()) -> Any:
    monkeypatch.setenv("PATH", host_guard._without_shims(os.environ["PATH"]))   # the child starts as a fresh run does
    pytester.path.joinpath("conftest.py").write_text(NESTED_CONFTEST)
    for index, source in enumerate(sources):
        pytester.makepyfile(**{f"test_probe{index}": textwrap.dedent(source)})
    return pytester.runpytest_subprocess("-p", "no:cacheprovider", *args)


class TestTheHooksAsTheRunSeesThem:
    def test_a_module_whose_import_runs_a_host_command_fails_collection(self, pytester, monkeypatch):
        result = _nested(pytester, monkeypatch, """
            import subprocess
            PROBES = subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0

            def test_it():
                pass
        """)
        assert result.ret == pytest.ExitCode.INTERRUPTED
        out = result.stdout.str()
        assert "ERROR collecting test_probe0.py" in out
        assert "Interrupted: 1 error during collection" in out
        assert "HostCommandRefused" in out
        assert REFUSED + ": sudo -n true" in out
        assert "1 error" in out.splitlines()[-1]

    def test_a_skipif_at_import_time_probing_sudo_fails_collection_too(self, pytester, monkeypatch):
        result = _nested(pytester, monkeypatch, """
            import subprocess
            import pytest
            pytestmark = pytest.mark.skipif(subprocess.run(["sudo", "-n", "true"]).returncode != 0, reason="x")

            def test_it():
                pass
        """)
        assert result.ret == pytest.ExitCode.INTERRUPTED
        assert REFUSED in result.stdout.str()

    def test_a_refusal_that_escapes_is_one_failure(self, pytester, monkeypatch):
        result = _nested(pytester, monkeypatch, """
            import subprocess

            def test_it():
                subprocess.run(["sudo", "-n", "ip", "route", "del", "x", "dev", "en0"])
        """)
        result.assert_outcomes(failed=1)
        out = result.stdout.str()
        assert out.count("FAILED ") == 1          # one report: the failure where it was raised
        assert "sudo -n ip route del x dev en0" in out
        assert "stub the call site" in out
        assert "also, a command that changes the host" not in out     # not appended a second time

    def test_a_swallowed_refusal_fails_the_test_from_the_record(self, pytester, monkeypatch):
        result = _nested(pytester, monkeypatch, """
            import subprocess

            def test_it():
                try:
                    subprocess.run(["ip", "addr", "show", "en0"])
                except Exception:
                    pass
        """)
        result.assert_outcomes(failed=1)
        out = result.stdout.str()
        assert "a command that changes the host was asked of this test and refused" in out
        assert "ip addr show en0 (`ip` changes the host it runs on) [read-only]" in out
        assert "HostCommandRefused: a command that changes the host was asked" in out     # the record's, not an escape
        assert out.count("FAILED ") == 1

    def test_a_refusal_in_a_fixture_fails_the_test_at_setup(self, pytester, monkeypatch):
        result = _nested(pytester, monkeypatch, """
            import subprocess
            import pytest

            @pytest.fixture(scope="module")
            def net():
                subprocess.run(["sudo", "-n", "ip", "netns", "add", "x"])

            def test_it(net):
                pass
        """)
        result.assert_outcomes(errors=1)
        assert "sudo -n ip netns add x" in result.stdout.str()

    def test_a_child_process_reaching_a_shim_fails_the_test(self, pytester, monkeypatch):
        """The outer layer: a python child is allowed to start (it is not a listed program);
        the sudo IT runs reaches the shim, and the test fails on that line."""
        result = _nested(pytester, monkeypatch, """
            import subprocess
            import sys

            def test_it():
                subprocess.run([sys.executable, "-c",
                                "import subprocess; subprocess.run(['sudo', '-n', 'true'])"])

            def test_clean():
                pass
        """)
        result.assert_outcomes(failed=1, passed=1)
        out = result.stdout.str()
        assert "a child process ran `sudo -n true` (refused by the PATH shim)" in out
        assert "FAILED test_probe0.py::test_it" in out
        assert "test_clean" not in out.split("short test summary info")[-1]

    def test_the_marker_opts_in_with_a_reason(self, pytester, monkeypatch):
        result = _nested(pytester, monkeypatch, """
            import os
            import shutil
            import subprocess
            import pytest
            import host_guard

            @pytest.mark.host_command(reason="the test is about what sudo prints")
            def test_opted_in():
                session = host_guard._session()
                assert session.opted_in == "host_command(reason='the test is about what sudo prints')"
                assert session.guard.active is False
                assert "host-guard-shims" not in os.environ["PATH"]
                found = shutil.which("sudo")
                assert found is None or "host-guard-shims" not in found
                assert subprocess.run(["sh", "-c", "exit 0"]).returncode == 0

            def test_after():
                session = host_guard._session()
                assert session.opted_in is None
                assert session.guard.active is True
                assert os.environ["PATH"].split(os.pathsep)[0].endswith("host-guard-shims")
        """)
        result.assert_outcomes(passed=2)

    def test_the_marker_without_a_reason_is_refused_at_setup(self, pytester, monkeypatch):
        result = _nested(pytester, monkeypatch, """
            import pytest

            @pytest.mark.host_command
            def test_it():
                pass
        """)
        result.assert_outcomes(errors=1)
        assert "@pytest.mark.host_command needs a reason" in result.stdout.str() + result.stderr.str()

    def test_a_blank_reason_is_no_reason(self, pytester, monkeypatch):
        result = _nested(pytester, monkeypatch, """
            import pytest

            @pytest.mark.host_command(reason="  ")
            def test_it():
                pass
        """)
        result.assert_outcomes(errors=1)
        assert "needs a reason" in result.stdout.str() + result.stderr.str()

    @pytest.mark.parametrize("marker", host_guard.TIER_MARKERS)
    def test_a_tier_marker_opts_in_and_only_for_its_own_test(self, pytester, monkeypatch, marker):
        result = _nested(pytester, monkeypatch, f"""
            import os
            import pytest
            import host_guard

            @pytest.mark.{marker}
            def test_tier():
                assert host_guard._session().opted_in == "tier marker `{marker}`"
                assert not os.environ["PATH"].split(os.pathsep)[0].endswith("host-guard-shims")

            def test_unit():
                assert host_guard._session().opted_in is None
                assert os.environ["PATH"].split(os.pathsep)[0].endswith("host-guard-shims")
        """)
        result.assert_outcomes(passed=2)

    def test_allow_host_opts_the_whole_run_in(self, pytester, monkeypatch):
        result = _nested(pytester, monkeypatch, """
            import host_guard

            def test_it():
                assert host_guard._session().opted_in == "--allow-host"
                assert host_guard._session().guard.active is False
        """, args=("--allow-host",))
        result.assert_outcomes(passed=1)

    def test_record_mode_fails_nothing_and_says_what_was_asked(self, pytester, monkeypatch):
        monkeypatch.setenv(host_guard.MODE_ENV, "record")
        result = _nested(pytester, monkeypatch, """
            import subprocess

            def test_it():
                done = subprocess.run(["sudo", "-n", "true"], capture_output=True)
                assert done.returncode == 126
        """)
        result.assert_outcomes(passed=1)
        out = result.stdout.str()
        assert ("[conwrt] host guard (record mode): 1 command(s) that change the host was asked of the tier "
                "and would have been refused, from 1 module(s):") in out
        assert "[conwrt]   test_probe0.py: 1 read-only" in out
        assert "host shims refused 1 call(s)" in out

    def test_a_bad_mode_is_a_usage_error(self, pytester, monkeypatch):
        monkeypatch.setenv(host_guard.MODE_ENV, "off")
        result = _nested(pytester, monkeypatch, "def test_it(): pass")
        assert result.ret == pytest.ExitCode.USAGE_ERROR
        assert "CONWRT_HOST_GUARD='off' is not one of" in result.stdout.str() + result.stderr.str()

    def test_the_shims_are_first_on_path_for_a_test_and_its_children(self, pytester, monkeypatch):
        result = _nested(pytester, monkeypatch, """
            import os
            import pathlib
            import shutil
            import subprocess
            import sys

            def test_it(tmp_path):
                first = os.environ["PATH"].split(os.pathsep)[0]
                assert first.endswith("host-guard-shims"), first
                assert shutil.which("ip").endswith("/host-guard-shims/ip")
                child = subprocess.run([sys.executable, "-c", "import shutil; print(shutil.which('sudo'))"],
                                       capture_output=True, text=True)
                assert child.stdout.strip().endswith("/host-guard-shims/sudo"), child.stdout
                log = pathlib.Path(os.environ["CONWRT_HOST_GUARD_LOG"])
                assert log.name.startswith("conwrt-host-guard.") and log.suffix == ".log"
                assert tmp_path.resolve().is_relative_to(log.parent.resolve()), (tmp_path, log)
        """)
        result.assert_outcomes(passed=1)

    def test_a_checkout_whose_shims_are_lost_does_not_run_unprotected(self, tmp_path, monkeypatch):
        """Says so, and stops — rather than running the tier with no outer layer."""
        incomplete = tmp_path / "shims"
        incomplete.mkdir()
        for name in SHIM_PROGRAMS[:-1]:
            shutil.copy(SHIM_DIR / name, incomplete / name)
        monkeypatch.setattr(host_guard, "SHIM_DIR", incomplete)
        session = host_guard._Session(SimpleNamespace(getoption=lambda name: False))
        with pytest.raises(pytest.UsageError) as caught:
            session.start()
        assert "host shims are not in place" in str(caught.value)
        assert f"{incomplete / SHIM_PROGRAMS[-1]} is missing" in str(caught.value)

    def test_start_and_stop_touch_the_shims_and_nothing_else(self, monkeypatch):
        """The shims go on at start and come off at stop — and only the shims:
        whatever was put on PATH in between (the ssh stub's directory, which a
        nested run's late dial must still reach after the run) stays. A PATH
        saved at the start and put back at stop took that with it."""
        monkeypatch.setenv("PATH", host_guard._without_shims(os.environ["PATH"]))   # this session's shims off
        before = os.environ["PATH"]
        had_log = os.environ.get(SHIM_LOG_ENV)
        session = host_guard._Session(SimpleNamespace(getoption=lambda name: False))
        session.start()
        try:
            assert os.environ["PATH"] == f"{SHIM_DIR}{os.pathsep}{before}"
            assert os.environ[SHIM_LOG_ENV] == str(session.shim_log)
            assert session.guard.active is True
            session.opt_in(SimpleNamespace(get_closest_marker=lambda name: None))
            assert session.opted_in is None and os.environ["PATH"] != before
            os.environ["PATH"] = f"/tmp/a-stub-of-someone-else{os.pathsep}{os.environ['PATH']}"
        finally:
            session.stop()
            if had_log is None:
                os.environ.pop(SHIM_LOG_ENV, None)
            else:
                os.environ[SHIM_LOG_ENV] = had_log
        assert os.environ["PATH"] == f"/tmp/a-stub-of-someone-else{os.pathsep}{before}"


# ---------------------------------------------------------------------------
# The session this very test runs in, and the tree.
# ---------------------------------------------------------------------------


def test_the_guard_is_on_in_this_session(request):
    assert request.config.pluginmanager.hasplugin("conwrt-host-guard")
    session = host_guard._session()
    assert session is not None and session.guard.active and session.mode == "enforce"
    assert session.opted_in is None
    assert any(line.startswith("host_command(reason):") for line in request.config.getini("markers"))
    assert os.environ.get(SHIM_LOG_ENV), "the tier's shim log is not placed"
    assert subprocess.run.__qualname__ == "SpawnGuard._recorder.<locals>.run"
    assert os.system.__qualname__ == "SpawnGuard._system.<locals>.system"


def test_the_real_conftest_registers_the_guard_and_nothing_else_installs_it():
    """One installation: tests/conftest.py's two hooks, and no copy of the rule."""
    source = (TESTS / "conftest.py").read_text()
    assert "host_guard.addoption(parser)" in source
    assert "host_guard.register(config)" in source
    assert source.count("def pytest_configure(") == 1
    assert source.count("def pytest_addoption(") == 1
    for lifted in ("_HOST_MUTATING_PROGRAMS", "def host_command_reason", "class _SpawnGuard",
                   "class HostCommandRefused"):
        assert lifted not in source, f"{lifted} lives in tests/host_guard.py, not in the conftest"


_SPAWN_NAMES = {("subprocess", n) for n in ("run", "call", "check_call", "check_output", "Popen", "getoutput",
                                             "getstatusoutput")} | {("os", n) for n in ("system", "popen")}


class _ImportTimeCalls(ast.NodeVisitor):
    """Every call the import of a module evaluates: the module's own statements
    and its classes' — not what a function body does when called, but yes its
    decorators and its defaults, which the import evaluates too."""

    def __init__(self) -> None:
        self.calls: list[ast.Call] = []
        self.spawn_names: set[str] = set()

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module in ("subprocess", "os"):
            self.spawn_names.update(alias.name for alias in node.names)
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for expression in [*node.decorator_list, *node.args.defaults, *node.args.kw_defaults]:
            if expression is not None:
                self.visit(expression)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for expression in [*node.args.defaults, *node.args.kw_defaults]:
            if expression is not None:
                self.visit(expression)

    def visit_Call(self, node: ast.Call) -> None:
        self.calls.append(node)
        self.generic_visit(node)


def _is_spawn(call: ast.Call, spawn_names: set[str]) -> bool:
    function = call.func
    if isinstance(function, ast.Attribute) and isinstance(function.value, ast.Name):
        return (function.value.id, function.attr) in _SPAWN_NAMES
    return isinstance(function, ast.Name) and function.id in spawn_names


def _literal_argv(call: ast.Call) -> list[str] | None:
    if not call.args:
        return None
    first = call.args[0]
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        return [first.value]
    if isinstance(first, ast.List) and all(isinstance(item, ast.Constant) and isinstance(item.value, str)
                                           for item in first.elts):
        return [item.value for item in first.elts]     # type: ignore[misc]
    return None


def _which_literals(node: ast.AST) -> list[str]:
    """Every `….which("X")` under *node* with a literal X that names a shim."""
    return sorted({call.args[0].value for call in ast.walk(node)
                   if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                   and call.func.attr == "which" and call.args
                   and isinstance(call.args[0], ast.Constant) and call.args[0].value in SHIM_PROGRAMS})


def _module_level_integration_mark(tree: ast.Module) -> bool:
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "pytestmark" for t in stmt.targets):
            for node in ast.walk(stmt.value):
                if (isinstance(node, ast.Attribute) and node.attr == "integration"
                        and isinstance(node.value, ast.Attribute) and node.value.attr == "mark"):
                    return True
    return False


def test_no_test_module_probes_a_host_program_at_import_time():
    """The collection-time class cannot come back: a spawn at import — a module-level
    `skipif`, a constant, a decorator — runs for EVERY run, `--collect-only` and
    `-m "not integration"` included, before any test can opt in. Probing a host
    program there fails here, by file and line; the probe belongs in a fixture."""
    offenders = []
    for path in sorted(TESTS.rglob("*.py")):
        if not (path.name.startswith("test_") or path.name == "conftest.py"):
            continue
        tree = ast.parse(path.read_text(), filename=str(path))
        visitor = _ImportTimeCalls()
        visitor.visit(tree)
        for call in visitor.calls:
            where = f"{path.relative_to(TESTS)}:{call.lineno}"
            if not _is_spawn(call, visitor.spawn_names):
                found = _which_literals(call)
                if found:
                    offenders.append(f"{where}: shutil.which({found[0]!r}) at import time finds "
                                     "the tier's shim, not the host's program — ask in a fixture")
                continue
            argv = _literal_argv(call)
            if argv is None:
                offenders.append(f"{where}: a process is started at import time, and the scan cannot tell what it runs")
            elif any(os.path.basename(word) in SHIM_PROGRAMS for word in argv):
                offenders.append(f"{where}: {argv!r} probes a host program at import time — move the probe into a "
                                 "fixture, which runs for the selected tests only")
    assert not offenders, "\n".join(offenders)


def test_which_based_skips_of_shimmed_programs_live_only_in_a_tier_that_opts_in():
    """With the shims first on PATH, `shutil.which("ip")` answers on every machine. A skip
    built on it skips nowhere, and the test runs where it should have skipped. The only
    modules that may ask are the integration tier's, whose tests get the real PATH."""
    offenders = []
    for path in sorted(TESTS.rglob("test_*.py")):
        tree = ast.parse(path.read_text(), filename=str(path))
        asked_for = _which_literals(tree)
        if not asked_for:
            continue
        if TESTS / "integration" not in path.parents and not _module_level_integration_mark(tree):
            offenders.append(f"{path.relative_to(TESTS)}: asks which({', '.join(map(repr, asked_for))}) — a shim "
                             "answers; stub the lookup, or ask inside an opted-in test")
    assert not offenders, "\n".join(offenders)


def test_the_docs_name_the_guard_and_the_namespace():
    """Where test authors read — the AGENTS rule next to "Test Before You Commit": the rule,
    the opt-in, the limits, and the namespace command. And no account, host or lane in it."""
    doc = (TESTS.parent / "AGENTS.md").read_text()
    section = doc.split("## The Unit Tier Never Changes the Host", 1)[1].split("\n## ", 1)[0]
    for needle in ("never changes the machine it runs on", "host_command(reason=", "unshare -U -r -n",
                   "tests/host_guard.py", "host-guard-shims", "--allow-host", "Limits, plainly"):
        assert needle in section, needle
    for private in ("x280", "ai-legion", "NOPASSWD", "/home/", "lane H3"):
        assert private not in section, private
