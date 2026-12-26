"""Tests for firmware-manager's ASU request flow + cache presentation
(#794 lane 3). Network seams stubbed at module level (_http_post_json,
_http_get_json, urlopen for downloads); hashes, classification, and
metadata are exercised for real. No wire.
"""
from __future__ import annotations

import hashlib
import io
import json
import urllib.error
from pathlib import Path
from types import SimpleNamespace

import importlib
import sys

import pytest
from profile.target import MIN_SUPPORTED_RELEASE as MINIMUM

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

fm = importlib.import_module("firmware-manager")


IMG_BYTES = b"IMAGEDATA-0123456789"
IMG_SHA = hashlib.sha256(IMG_BYTES).hexdigest()


class _FakeResp:
    """Streaming-shaped: read(n) yields the NEXT chunk, b'' at EOF."""

    def __init__(self, body: bytes):
        self._body = body
        self._pos = 0

    def read(self, n=-1):
        if self._pos >= len(self._body):
            return b""
        chunk = self._body[self._pos:] if n < 0 else self._body[self._pos:self._pos + n]
        self._pos += len(chunk)
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _stub_network(monkeypatch, tmp_path, *, build_reply=None, poll_replies=None,
                  download_body=IMG_BYTES):
    """Stub every network seam; returns call logs."""
    posts, gets, downloads = [], [], []
    poll_iter = iter(poll_replies or [{"status": "done"}])

    def fake_post(url, data, timeout=30):
        posts.append((url, data))
        if isinstance(build_reply, Exception):
            raise build_reply
        return build_reply or {"request_hash": "hash123"}

    def fake_get(url, timeout=15):
        gets.append(url)
        r = next(poll_iter)
        if isinstance(r, Exception):
            raise r
        return r

    def fake_urlopen(req, timeout=120):
        downloads.append(req.full_url)
        return _FakeResp(download_body)

    monkeypatch.setattr(fm, "_http_post_json", fake_post)
    monkeypatch.setattr(fm, "_http_get_json", fake_get)
    monkeypatch.setattr(fm.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(fm, "IMAGES_DIR", tmp_path / "images")
    monkeypatch.setattr(fm.time, "sleep", lambda s: None)
    return posts, gets, downloads


def _args(**kw):
    base = dict(profile="virtual-x86-64", version=MINIMUM, target=None,
                packages=None, ssh_key=None, password=None, wan_ssh=False,
                tofb=False, model_capabilities=None, dry_run=False,
                netconsole=None)
    base.update(kw)
    return SimpleNamespace(**base)


def _stub_plan(monkeypatch):
    # `steps` since the fleet-secret gate (2026-12-25): cmd_request asks the
    # plan which steps carry fleet-wide secret material, and a plan it cannot
    # inspect is refused by crashing — never by being sent.
    plan = SimpleNamespace(
        mode="asu_build",
        steps=[],
        asu_defaults_script=lambda: "# defaults\n",
        all_packages=lambda: [],
        all_packages_remove=lambda: [],
        ssh_key_cleaned=None, ssh_key_source="none")
    monkeypatch.setattr(fm, "build_plan", lambda *a, **kw: plan)
    monkeypatch.setattr(fm, "_load_config",
                        lambda: SimpleNamespace(ssh_public_key_path=None,
                                                ssh_all_keys=[], extra_packages=[],
                                                wan_ssh=False, tofb=False,
                                                disable_lan_dhcp=True))
    return plan


def cache_key_of(out: str):
    """The cache key printed by a dry run, if it is printed."""
    import re
    m = re.search(r"cache_key=([0-9a-f]{64})", out)
    return m.group(1) if m else None


class TestCmdRequest:
    def test_happy_path_downloads_verifies_and_writes_metadata(self, monkeypatch, tmp_path, capsys):
        _stub_plan(monkeypatch)
        posts, gets, downloads = _stub_network(
            monkeypatch, tmp_path,
            build_reply={"request_hash": "rq1"},
            poll_replies=[{"status": "pending"}, {"status": "done", "bin_dir": "bd",
                                                  "images": [{"name": "fw-sysupgrade.bin",
                                                              "sha256": IMG_SHA, "size": len(IMG_BYTES)}],
                                                  "version": MINIMUM, "target": "x86/64",
                                                  "profile": "virtual"}])
        rc = fm.cmd_request(_args())
        assert rc == 0, capsys.readouterr().out
        # request submitted once, polled twice, downloaded once
        assert len(posts) == 1 and len(gets) == 2 and downloads[0].endswith("fw-sysupgrade.bin")
        out = Path(capsys.readouterr().out.strip().splitlines()[-1])
        assert out.exists()
        meta = json.loads((out / "build.metadata.json").read_text())
        assert meta["images"][0]["verified"] is True
        assert meta["images"][0]["type"] == "sysupgrade"
        assert meta["images"][0]["sha256"] == IMG_SHA
        assert (out / "fw-sysupgrade.bin").read_bytes() == IMG_BYTES

    def test_cache_hit_skips_network(self, monkeypatch, tmp_path, capsys):
        _stub_plan(monkeypatch)
        # run the happy path once to populate the cache, then re-request
        posts, gets, _ = _stub_network(monkeypatch, tmp_path,
                      build_reply={"request_hash": "rq1"},
                      poll_replies=[{"status": "done", "bin_dir": "bd",
                                     "images": [{"name": "fw.bin", "sha256": IMG_SHA,
                                                 "size": len(IMG_BYTES)}]}])
        fm.cmd_request(_args())
        rc2 = fm.cmd_request(_args())
        out = capsys.readouterr().out
        assert rc2 == 0
        assert len(posts) == 1, "second request must not hit ASU (cache)"

    def test_sha_mismatch_deletes_and_fails(self, monkeypatch, tmp_path, capsys):
        _stub_plan(monkeypatch)
        _stub_network(monkeypatch, tmp_path,
                      build_reply={"request_hash": "rq1"},
                      poll_replies=[{"status": "done", "bin_dir": "bd",
                                     "images": [{"name": "fw.bin",
                                                 "sha256": "0" * 64,  # wrong digest
                                                 "size": len(IMG_BYTES)}]}])
        rc = fm.cmd_request(_args())
        assert rc == 1
        leaked = list((tmp_path / "images").rglob("fw.bin"))
        assert not leaked, "mismatched image must be deleted, not left behind"

    def test_build_failure_status_fails(self, monkeypatch, tmp_path):
        _stub_plan(monkeypatch)
        _stub_network(monkeypatch, tmp_path,
                      build_reply={"request_hash": "rq1"},
                      poll_replies=[{"status": "failed", "message": "bad target"}])
        assert fm.cmd_request(_args()) == 1

    def test_no_request_hash_fails(self, monkeypatch, tmp_path):
        _stub_plan(monkeypatch)
        _stub_network(monkeypatch, tmp_path, build_reply={})
        assert fm.cmd_request(_args()) == 1

    def test_asu_http_error_fails_cleanly(self, monkeypatch, tmp_path):
        _stub_plan(monkeypatch)
        _stub_network(monkeypatch, tmp_path,
                      build_reply=urllib.error.HTTPError("u", 500, "boom", {}, None))
        assert fm.cmd_request(_args()) == 1

    def test_dry_run_prints_plan_and_cache_key_no_network(self, monkeypatch, tmp_path, capsys):
        _stub_plan(monkeypatch)
        posts, gets, _ = _stub_network(monkeypatch, tmp_path)
        monkeypatch.setattr(fm, "print_plan", lambda p: print("PLAN-PRINTED"))
        rc = fm.cmd_request(_args(dry_run=True))
        assert rc == 0
        out = capsys.readouterr().out
        assert "PLAN-PRINTED" in out and "cache_key=" in out
        assert not posts and not gets

    def test_dry_run_never_prints_the_root_password(self, monkeypatch, tmp_path, capsys):
        """The dry-run text carried the password three times over — the request,
        the defaults script, the plan — and a cache key derived from it: an
        offline guess oracle. The wizard's preview never did; the CLI does no
        longer."""
        import base64

        from profile.builder import _password_ops
        from profile.ops import render_shell

        password = "Fleet-Passw0rd-1"
        plan = _stub_plan(monkeypatch)
        plan.asu_defaults_script = lambda: "# defaults\n" + render_shell(_password_ops(password)) + "\n"
        monkeypatch.setattr(fm, "print_plan", lambda p: print("PLAN-PRINTED"))
        _stub_network(monkeypatch, tmp_path)

        assert fm.cmd_request(_args(dry_run=True, password=password)) == 0

        out = capsys.readouterr().out
        blob = base64.b64encode(password.encode()).decode()
        assert password not in out and blob not in out
        assert "root password withheld" in out
        assert out.count("root password withheld") == 2, "the request and the defaults script"
        assert "cache_key=<withheld" in out
        assert cache_key_of(out) is None or cache_key_of(out) not in out

    def test_a_drawn_password_is_no_secret_so_its_cache_key_is_shown(self, monkeypatch, tmp_path, capsys):
        plan = _stub_plan(monkeypatch)
        monkeypatch.setattr(fm, "print_plan", lambda p: print("PLAN-PRINTED"))
        _stub_network(monkeypatch, tmp_path)

        assert fm.cmd_request(_args(dry_run=True, password="drawn", password_is_random=True)) == 0

        assert "cache_key=<withheld" not in capsys.readouterr().out

    def test_a_use_case_secret_hides_the_cache_key_too(self, monkeypatch, tmp_path, capsys):
        """The cache key is a hash over the defaults script. A WiFi PSK or a
        VPN key in that script makes it an offline guess oracle for that
        secret, exactly as a literal root password does."""
        plan = _stub_plan(monkeypatch)
        plan.asu_defaults_script = lambda: (
            "# defaults\nuci set network.wg0.private_key='DUMMY-WG-PRIV-789='\n")
        monkeypatch.setattr(fm, "print_plan", lambda p: print("PLAN-PRINTED"))
        _stub_network(monkeypatch, tmp_path)

        assert fm.cmd_request(
            _args(dry_run=True, password="drawn", password_is_random=True)) == 0

        out = capsys.readouterr().out
        assert "DUMMY-WG-PRIV-789" not in out
        assert out.count("private_key='<redacted>'") == 2, "the request and the defaults script"
        assert "cache_key=<withheld" in out and cache_key_of(out) is None

    def test_netconsole_block_reaches_asu_request(self, monkeypatch, tmp_path):
        _stub_plan(monkeypatch)
        posts, _, _ = _stub_network(
            monkeypatch, tmp_path,
            build_reply={"request_hash": "rq1"},
            poll_replies=[{"status": "done", "bin_dir": "bd",
                           "images": [{"name": "fw.bin", "sha256": IMG_SHA,
                                       "size": len(IMG_BYTES)}]}])
        fm.cmd_request(_args(netconsole="192.168.77.9"))
        body = json.dumps(posts[0][1])
        # the baked block is the PROVEN logd streaming path (the modules.d
        # netconsole form never configured a target — core_param is
        # cmdline-only; found by live-testing 2026-11-28)
        assert "log_ip" in body and "192.168.77.9" in body
        assert "system.@system[0].log_port='514'" in body
        assert "modules.d/netconsole" not in body


class TestImageClassification:
    @pytest.mark.parametrize("name,expected", [
        ("fw-sysupgrade.bin", "sysupgrade"),
        ("fw-factory.img", "factory"),
        ("fw-recovery.bin", "recovery"),
        ("fw-mystery.bin", "unknown"),
    ])
    def test_by_filename(self, monkeypatch, tmp_path, name, expected):
        _stub_plan(monkeypatch)
        _stub_network(monkeypatch, tmp_path,
                      build_reply={"request_hash": "rq1"},
                      poll_replies=[{"status": "done", "bin_dir": "bd",
                                     "images": [{"name": name, "sha256": IMG_SHA,
                                                 "size": len(IMG_BYTES)}]}])
        fm.cmd_request(_args())
        # find the metadata written under the temp images dir
        meta = next((tmp_path / "images").rglob("build.metadata.json"))
        assert json.loads(meta.read_text())["images"][0]["type"] == expected


class TestLanIpFlag:
    """#828 parity leg: --lan-ip pins the request's LAN IP (flag > config)."""

    def _cfg_stub(self, monkeypatch, lan_ip_mode="mac-hash", lan_ip=""):
        from config import ConwrtConfig
        cfg = ConwrtConfig(lan_ip_mode=lan_ip_mode, lan_ip=lan_ip,
                           ssh_public_key_path=None)
        monkeypatch.setattr(fm, "_load_config", lambda: cfg)
        return cfg

    def test_flag_bakes_static_ip_over_mac_hash(self, monkeypatch, tmp_path, capsys):
        # real build_plan (network stubbed only): the flag must reach the
        # ASU defaults script as a static pin
        self._cfg_stub(monkeypatch)
        posts, _, _ = _stub_network(monkeypatch, tmp_path)
        fm.cmd_request(_args(lan_ip="192.168.9.1"))
        payload = posts[0][1]
        assert "192.168.9.1" in json.dumps(payload), \
            "flag IP must be baked into the ASU request defaults script"

    def test_no_flag_mac_hash_default_preserved(self, monkeypatch, tmp_path):
        self._cfg_stub(monkeypatch)
        posts, _, _ = _stub_network(monkeypatch, tmp_path)
        fm.cmd_request(_args())
        payload = json.dumps(posts[0][1])
        assert "10.$_o2.$_o3.1" in payload, "mac-hash derivation stays default"
        assert "192.168.9.1" not in payload

    def test_invalid_ip_fails_before_submission(self, monkeypatch, tmp_path, capsys):
        self._cfg_stub(monkeypatch)
        posts, gets, downloads = _stub_network(monkeypatch, tmp_path)
        rc = fm.cmd_request(_args(lan_ip="not-an-ip"))
        assert rc == 1
        assert not posts, "invalid IP must never reach ASU"

    def test_ipv6_rejected(self, monkeypatch, tmp_path):
        self._cfg_stub(monkeypatch)
        assert fm.cmd_request(_args(lan_ip="fd00::1")) == 1


# --- the minimum supported release: a track is judged by what it resolves to ---

def test_a_track_that_resolves_below_the_minimum_is_refused(monkeypatch, tmp_path, capsys):
    """The label "25" passes the floor; a lagging ASU latest.json can still
    name 25.12.3 for it. The ASU path judges the release it would ask for,
    as the flow path does — refused, once, before any request is built."""
    _stub_plan(monkeypatch)
    posts, _gets, _downloads = _stub_network(monkeypatch, tmp_path)
    monkeypatch.setattr(fm, "_latest_versions_cache", ["25.12.3", "24.10.8"])
    ns = _args(version="25", dry_run=True)
    assert fm.cmd_request(ns) == 1
    assert posts == []
    err = capsys.readouterr().err
    assert err.startswith(
        "ERROR: OpenWrt 25.12.3 is below the minimum supported release 25.12.7 "
        "(owner ruling 2026-12-25")
    assert err.count("25.12.3") == 1 and "WARNING" not in err


def test_a_track_that_resolves_below_the_minimum_warns_once_under_the_override(monkeypatch, tmp_path, capsys):
    _stub_plan(monkeypatch)
    _stub_network(monkeypatch, tmp_path)
    monkeypatch.setattr(fm, "_latest_versions_cache", ["25.12.3", "24.10.8"])
    monkeypatch.setenv("CONWRT_ALLOW_UNSUPPORTED_OPENWRT", "1")
    ns = _args(version="25", dry_run=True)
    assert fm.cmd_request(ns) == 0
    err = capsys.readouterr().err
    assert err.count("WARNING") == 1 and "OpenWrt 25.12.3 is below the minimum" in err, err


def test_an_explicit_older_version_warns_once_under_the_override(monkeypatch, tmp_path, capsys):
    # judged once, by the first gate; the resolved-version gate skips what
    # the label gate already judged
    _stub_plan(monkeypatch)
    _stub_network(monkeypatch, tmp_path)
    monkeypatch.setenv("CONWRT_ALLOW_UNSUPPORTED_OPENWRT", "1")
    ns = _args(version="24.10.8", dry_run=True)
    assert fm.cmd_request(ns) == 0
    err = capsys.readouterr().err
    assert err.count("WARNING") == 1 and "OpenWrt 24.10.8 is below the minimum" in err, err

