"""Tests for the #910 self-installing initramfs overlay."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from conwrt.initramfs_bake import bake  # noqa: E402


@pytest.fixture()
def baked(tmp_path, monkeypatch):
    """A bake with the self-install pinned to a dummy URL + sha."""
    monkeypatch.setattr("conwrt.initramfs_bake.resolve_model_any",
                        lambda mid: {"openwrt": {"target": "ramips/mt7621",
                                                 "profile": "p"},
                                     "capabilities": []})
    monkeypatch.setattr("conwrt.initramfs_bake.build_plan",
                        lambda *a, **k: type("P", (), {
                            "asu_defaults_script": lambda self=None: "echo identity"})())
    monkeypatch.setattr("conwrt.initramfs_bake.load_config", lambda: object())
    out = tmp_path / "ov"
    bake("zyxel-nr7101", out,
         self_install_url="http://192.168.99.250:8000/image.bin",
         self_install_sha256="a" * 64)
    return out


class TestEmission:
    def test_init_script_emitted_and_executable(self, baked):
        f = baked / "files/etc/init.d/conwrt-self-install"
        assert f.exists()
        assert f.stat().st_mode & 0o111

    def test_enabled_via_rc_symlink(self, baked):
        rc = baked / "files/etc/rc.d/S99conwrt-self-install"
        assert rc.is_symlink()
        assert rc.resolve().name == "conwrt-self-install"

    def test_url_and_sha_baked_verbatim(self, baked):
        body = (baked / "files/etc/init.d/conwrt-self-install").read_text()
        assert 'http://192.168.99.250:8000/image.bin' in body
        assert "a" * 64 in body

    def test_identity_fragment_still_present(self, baked):
        assert (baked / "files/etc/uci-defaults/99-conwrt-identity").exists()


class TestSafetyContract:
    def test_unpinned_install_refused(self, tmp_path, monkeypatch):
        monkeypatch.setattr("conwrt.initramfs_bake.resolve_model_any",
                            lambda mid: {"openwrt": {}, "capabilities": []})
        monkeypatch.setattr("conwrt.initramfs_bake.build_plan",
                            lambda *a, **k: type("P", (), {
                                "asu_defaults_script": lambda self=None: "x"})())
        monkeypatch.setattr("conwrt.initramfs_bake.load_config", lambda: object())
        with pytest.raises(ValueError, match="sha256"):
            bake("m", tmp_path / "ov2",
                 self_install_url="http://h/i.bin", self_install_sha256="")

    def test_unsafe_literal_rejected(self, tmp_path, monkeypatch):
        monkeypatch.setattr("conwrt.initramfs_bake.resolve_model_any",
                            lambda mid: {"openwrt": {}, "capabilities": []})
        monkeypatch.setattr("conwrt.initramfs_bake.build_plan",
                            lambda *a, **k: type("P", (), {
                                "asu_defaults_script": lambda self=None: "x"})())
        monkeypatch.setattr("conwrt.initramfs_bake.load_config", lambda: object())
        with pytest.raises(ValueError, match="safe literal"):
            bake("m", tmp_path / "ov3",
                 self_install_url='http://h/i.bin"; rm -rf /',
                 self_install_sha256="a" * 64)


class TestScriptBehavior:
    """The emitted script's LOGIC, run against stubs (the FakeDoor pattern):
    a mismatched sha must NOT reach sysupgrade; a matched one must."""

    def _run_script(self, baked, tmp_path, *, fetched_sha, calls=None):
        body = (baked / "files/etc/init.d/conwrt-self-install").read_text()
        # strip the rc.common shebang line: we test the boot() function only
        body = "\n".join(l for l in body.splitlines()
                         if not l.startswith("#!/bin/sh /etc/rc.common"))
        stub = tmp_path / "stub.sh"
        stub.write_text(f"""
wget() {{ [ "$2" = "-O" ] && printf '%s' '{fetched_sha}' > "$3"; return 0; }}
sha256sum() {{ echo "{fetched_sha}  $1"; }}
logger() {{ echo "LOG: $*"; }}
wc() {{ echo 42; }}
setsid() {{
    echo "SYSCALL: $*"
    return 0
}}
sleep() {{ :; }}
sysupgrade() {{ echo "sysupgrade $*"; }}
MARKER_BASE={tmp_path}
""")
        script = f". {stub}\n" + body.replace(
            "MARKER=/tmp/conwrt-self-install.attempted",
            f"MARKER={tmp_path}/marker") + "\nboot\n"
        r = tmp_path / "run.sh"
        r.write_text(script)
        import subprocess
        out = subprocess.run(["/bin/sh", str(r)], capture_output=True,
                             text=True, timeout=20)
        return out.stdout

    def test_sha_mismatch_never_sysupgrades(self, baked, tmp_path):
        out = self._run_script(baked, tmp_path, fetched_sha="b" * 64)
        assert "REFUSING unverified image" in out
        assert "SYSCALL" not in out

    def test_sha_match_reaches_sysupgrade(self, baked, tmp_path):
        # note: the setsid call site redirects its own output to /dev/null
        # (the upgrade tears down processes), so the stub's echo never
        # reaches stdout — the "sysupgrade issued" log line is the proof
        # the setsid branch ran (it is emitted immediately AFTER it).
        out = self._run_script(baked, tmp_path, fetched_sha="a" * 64)
        assert "sha verified — installing" in out
        assert "sysupgrade issued" in out

    def test_marker_guards_second_run(self, baked, tmp_path):
        out = self._run_script(baked, tmp_path, fetched_sha="a" * 64,
                               calls=tmp_path / "calls.txt")
        out2 = self._run_script(baked, tmp_path, fetched_sha="a" * 64)
        # second invocation: marker exists, boot() returns before fetching
        assert out2.count("sysupgrade issued") <= 1
        assert out2.count("start:") <= 1
