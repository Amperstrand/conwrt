"""Tests for sshbench — the bench-standard SSH/SCP shapes (#895)."""
from __future__ import annotations

import subprocess

import pytest

from conwrt.sshbench import BENCH_SSH_OPTS, scp_user_at, ssh_opts

# Every test in this file dials nothing: one that lets a dial reach the
# tier's ssh stub fails at teardown (#1394).
pytestmark = pytest.mark.usefixtures("no_dial_leaves")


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
        # brackets, and scp resolves it (ssh takes the address bare —
        # TestBracketsActuallyParse, against the real clients)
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
    """The bracket rule, against the real clients: brackets for scp, bare
    for ssh. Only live execution catches the quoting-shape bugs.

    Against the tier's ssh stub this class could not fail — the stub answers
    every form the same way — and the one test it had said ssh ACCEPTS
    brackets, which it does not (#1394). Both clients are taken real: each
    dial goes to the loopback and nowhere else (scp reaches ssh by its own
    path, not by PATH, so the stub never sees it) — and the operator's ssh
    configuration is not read (`-F /dev/null`): a ProxyCommand or ProxyJump
    in it would answer for the loopback, and take the dial off it.
    """

    def _ran(self, binary, *argv):
        return subprocess.run(
            [str(binary), "-F", "/dev/null", *ssh_opts(timeout=3, batch=True), *argv],
            capture_output=True, text=True, timeout=10,
        )

    def test_ssh_parses_a_bare_v6_address(self, real_client):
        r = self._ran(real_client("ssh"), "root@::1", "true")
        # a connect attempt is the proof: refused, or no key accepted, is fine
        assert "Could not resolve hostname" not in (r.stderr or ""), r.stderr
        assert "conwrt-test-stub" not in (r.stderr or ""), "the stub answered: nothing was parsed"

    def test_ssh_rejects_the_bracketed_v6_form(self, real_client):
        """Why an ssh target stays bare: the real client does not parse brackets."""
        r = self._ran(real_client("ssh"), "root@[::1]", "true")
        assert "Could not resolve hostname [::1]" in (r.stderr or ""), r.stderr

    def test_the_operator_s_ssh_configuration_is_not_read(self, real_client, monkeypatch):
        """`-F /dev/null`, for both clients (scp hands its options to ssh): a
        ProxyCommand or ProxyJump in the operator's configuration would
        answer for the loopback — and take these tests' dials off it."""
        seen: list[list[str]] = []
        monkeypatch.setattr(subprocess, "run", lambda argv, **kw: seen.append([str(a) for a in argv]))
        self._ran(real_client("ssh"), "root@::1", "true")
        self._ran(real_client("scp"), "probe.txt", "root@[::1]:/tmp/probe.txt")
        assert [argv[1:3] for argv in seen] == [["-F", "/dev/null"], ["-F", "/dev/null"]]

    def test_scp_parses_the_bracketed_v6_form(self, real_client, tmp_path):
        src = tmp_path / "probe.txt"
        src.write_text("probe\n")
        r = self._ran(real_client("scp"), str(src), "root@[::1]:/tmp/conwrt-probe.txt")
        assert "Could not resolve hostname" not in (r.stderr or ""), r.stderr

    def test_scp_rejects_a_bare_v6_address(self, real_client, tmp_path):
        """Why a scp target is bracketed: bare, the colons read as host:path."""
        src = tmp_path / "probe.txt"
        src.write_text("probe\n")
        r = self._ran(real_client("scp"), str(src), "root@::1:/tmp/conwrt-probe.txt")
        assert "Could not resolve hostname" in (r.stderr or ""), r.stderr
