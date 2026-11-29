"""Tests for sshbench — the bench-standard SSH/SCP shapes (#895)."""
from __future__ import annotations

import subprocess

import pytest

from scripts.conwrt.sshbench import BENCH_SSH_OPTS, scp_user_at, ssh_opts


class TestSshOpts:
    def test_base_opts_carry_host_key_disarm(self):
        opts = " ".join(ssh_opts())
        assert "StrictHostKeyChecking=no" in opts
        assert "UserKnownHostsFile=/dev/null" in opts

    def test_timeout_is_wired(self):
        assert "-o ConnectTimeout=7" in " ".join(ssh_opts(timeout=7))

    def test_batch_mode_opt_in(self):
        assert "BatchMode=yes" in " ".join(ssh_opts(batch=True))
        assert "BatchMode=yes" not in " ".join(ssh_opts())

    def test_opts_shape_is_flag_list_safe(self):
        # consumers splice these into an argv list — pairs must be even
        opts = ssh_opts(batch=True)
        assert len(opts) % 2 == 0


class TestScpUserAt:
    def test_v4_unchanged(self):
        assert scp_user_at("192.168.12.2") == "root@192.168.12.2"

    def test_bare_v6_gets_brackets(self):
        assert scp_user_at("fe80::7ac5:7dff:fe13:919c") == \
            "root@[fe80::7ac5:7dff:fe13:919c]"

    def test_v6_with_zone_gets_brackets(self):
        # the live failure shape from #894: the zone rides inside the
        # brackets, scp resolves it, ssh accepts the same form
        assert scp_user_at("fe80::7ac5:7dff:fe13:919c%enp2s0.999") == \
            "root@[fe80::7ac5:7dff:fe13:919c%enp2s0.999]"

    def test_user_prefix_preserved(self):
        assert scp_user_at("root@192.168.1.1") == "root@192.168.1.1"
        assert scp_user_at("admin@fe80::1") == "admin@[fe80::1]"

    def test_already_bracketed_not_doubled(self):
        assert scp_user_at("root@[fe80::1]") == "root@[fe80::1]"

    def test_custom_user(self):
        assert scp_user_at("192.168.1.1", user="op") == "op@192.168.1.1"


class TestBracketsActuallyParse:
    """The bracketed form must be accepted by the real binaries —
    the whole point of the class is that only live execution catches
    the quoting-shape bugs."""

    def test_ssh_accepts_bracketed_v6_loopback(self):
        r = subprocess.run(
            ["ssh", *ssh_opts(timeout=3, batch=True),
             "root@[::1]", "true"],
            capture_output=True, text=True, timeout=10,
        )
        # ::1 with no sshd is fine — we are asserting the ADDRESS
        # PARSED (a connect attempt), not a shell
        assert "Could not resolve hostname" not in (r.stderr or "")
