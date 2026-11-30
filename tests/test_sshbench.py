"""The bench-SSH helper's shape tests (#895's seed): the three live-paid-for
classes — the DUT opts presence, the v6 scp bracket form (ssh must NOT get
brackets), and the root@-double-prefix guard (#893)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from conwrt.sshbench import SSH_OPTS, ssh_cmd, scp_cmd, scp_target, ssh_target


class TestOpts:
    def test_dut_opts_present(self):
        joined = " ".join(SSH_OPTS)
        assert "StrictHostKeyChecking=no" in joined
        assert "UserKnownHostsFile=/dev/null" in joined
        assert "ConnectTimeout=" in joined


class TestV6Bracket:
    def test_scp_brackets_bare_v6(self):
        assert scp_target("root", "fe80::4ec5:3eff:feb6:1d90%enp2s0.1005") == \
            "root@[fe80::4ec5:3eff:feb6:1d90%enp2s0.1005]"

    def test_ssh_never_brackets(self):
        assert ssh_target("root", "fe80::4ec5:3eff:feb6:1d90%enp2s0.1005") == \
            "root@fe80::4ec5:3eff:feb6:1d90%enp2s0.1005"

    def test_v4_untouched(self):
        assert scp_target("root", "192.168.1.1") == "root@192.168.1.1"
        assert ssh_target("root", "192.168.1.1") == "root@192.168.1.1"

    def test_scp_cmd_carries_the_bracket(self):
        cmd = scp_cmd("root", "fe80::1%eth0", "/tmp/a", "/tmp/b")
        assert cmd[-1].startswith("root@[fe80::1%eth0]:/tmp/b")
        assert "-O" in cmd  # the dropbear-sftp class

    def test_ssh_cmd_shape(self):
        cmd = ssh_cmd("root", "192.168.1.1", "uname -a")
        assert cmd[0] == "ssh" and cmd[-1] == "uname -a"
        assert "root@192.168.1.1" in cmd


class TestDoublePrefix:
    def test_host_with_user_wins(self):
        # the #893 class: the host ALREADY carries root@ — never double it
        assert ssh_target("root", "root@192.168.1.1") == "root@192.168.1.1"
        assert scp_target("root", "root@fe80::1") == "root@[fe80::1]"

    def test_no_user_no_at(self):
        assert ssh_target(None, "192.168.1.1") == "192.168.1.1"
