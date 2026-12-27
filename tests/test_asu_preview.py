"""Offline ASU preview + the flash↔firmware-manager request seam.

Covers three things that each failed silently before:

* the seam — ``conwrt flash --request-image`` handed ``cmd_request`` a
  Namespace without ``tofb`` and died with AttributeError on every flash;
* offline parity — the preview must print the request the flash POSTs,
  without opening a socket;
* redaction — a preview is pasted into issues, so no password (plain or
  base64) and no cache key derived from one may leave the process;
* ``--version X.Y.Z`` — the flash's override must POST, byte for byte, the
  document ``asu-preview --version`` prints, and change nothing else.

No wire: every network seam is stubbed at module level.
"""
from __future__ import annotations

import base64
import hashlib
import importlib
import json
import socket
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

fm = importlib.import_module("firmware-manager")
from conwrt import asu_preview, firmware  # noqa: E402
import profile.target as target
from conwrt import asu_preview as ap  # noqa: E402
from profile.target import MIN_SUPPORTED_RELEASE as MINIMUM

IMG_BYTES = b"IMAGEDATA-0123456789"
IMG_SHA = hashlib.sha256(IMG_BYTES).hexdigest()
IMG_NAME = "openwrt-25.12.6-abc-ramips-mt7621-zyxel_nr7101-squashfs-sysupgrade.bin"
MODEL = "zyxel-nr7101"            # registry id (what --model-id takes)
PROFILE = "zyxel_nr7101"          # the ASU ImageBuilder profile
KEY_TEXT = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIUnitTestUnitTestUnitTestUnitTestUnitTestUni test\n"

# What ASU lists in these tests is what the committed wizard bundle was
# baked with — the project's record of the latest stable releases — read
# from it and never written here. The literals this replaced were a pin of
# upstream's release clock: they said 25.12.6 through the 25.12.7 release.
RECORDED = target.bundle_releases()


def _recorded(track: str) -> str:
    """The release the committed bundle records for *track*. Asked for inside
    the test that needs it: a bundle that records none fails THAT test, by
    name. (An assert at import failed the collection of the whole file, and
    pytest ran nothing else in the run.)"""
    release = target.newest_release(RECORDED, track)
    assert release, f"the wizard bundle records no {track}.x release"
    return release


class _FakeResp:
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


def _key(tmp_path: Path) -> str:
    key = tmp_path / "id_test.pub"
    key.write_text(KEY_TEXT)
    return str(key)


def _defaults(tmp_path: Path, monkeypatch) -> None:
    # No operator config: password_mode="random", lan_ip_mode="mac-hash".
    monkeypatch.setenv("CONWRT_CONFIG", str(tmp_path / "does-not-exist.toml"))


def _stub_network(monkeypatch, images_dir: Path, *, poll=None):
    """Stub every network seam of firmware-manager; returns the POST log."""
    posts, gets = [], []
    replies = iter(poll or [{"status": "pending"},
                            {"status": "done", "bin_dir": "bd",
                             "images": [{"name": IMG_NAME, "sha256": IMG_SHA,
                                         "size": len(IMG_BYTES)}]}])

    def fake_post(url, data, timeout=30):
        posts.append(data)
        return {"request_hash": "rq1"}

    def fake_get(url, timeout=15):
        gets.append(url)
        return next(replies)

    def fake_urlopen(req, timeout=120):
        return _FakeResp(IMG_BYTES)

    monkeypatch.setattr(fm, "_http_post_json", fake_post)
    monkeypatch.setattr(fm, "_http_get_json", fake_get)
    monkeypatch.setattr(fm.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(fm, "IMAGES_DIR", images_dir)
    monkeypatch.setattr(firmware, "IMAGES_DIR", images_dir)
    monkeypatch.setattr(fm.time, "sleep", lambda s: None)
    monkeypatch.setattr(fm, "_latest_versions_cache", [_recorded("25")])     # the 25.x line: all the bundle records
    return posts, gets


def _block_every_socket(monkeypatch) -> list[str]:
    """Independent of the preview's own guard: record any socket-layer use."""
    attempts: list[str] = []

    def _refuse(name):
        def inner(*_a, **_k):
            attempts.append(name)
            raise AssertionError(f"socket-layer call during an offline preview: {name}")
        return inner

    monkeypatch.setattr(socket, "socket", _refuse("socket"))
    monkeypatch.setattr(socket, "create_connection", _refuse("create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", _refuse("getaddrinfo"))
    return attempts


# ---------------------------------------------------------------------------
# 1. The offline guarantee
# ---------------------------------------------------------------------------

class TestOffline:
    def test_preview_opens_no_socket_and_calls_no_http(self, tmp_path, monkeypatch):
        _defaults(tmp_path, monkeypatch)
        _stub_network(monkeypatch, tmp_path / "images")     # IMAGES_DIR + counters
        calls: list[str] = []
        monkeypatch.setattr(fm, "_http_post_json", lambda *a, **k: calls.append("post"))
        monkeypatch.setattr(fm, "_http_get_json", lambda *a, **k: calls.append("get"))
        attempts = _block_every_socket(monkeypatch)

        p = ap.build_preview(MODEL, ssh_key_path=_key(tmp_path), no_password=True)

        assert attempts == [] and calls == []
        assert p["offline"] is True
        assert p["request"]["version"] == _recorded("25")
        assert p["version_source"] == "pinned-fallback"

    def test_guard_itself_refuses_a_real_urlopen(self, monkeypatch):
        # The guard must be real on its own: with NO stubs, urlopen raises
        # NetworkAttempt instead of reaching the network.
        monkeypatch.setattr(fm, "_latest_versions_cache", None)
        with pytest.raises(ap.NetworkAttempt):
            with ap.no_network():
                fm.urllib.request.urlopen("https://sysupgrade.openwrt.org/json/v1/latest.json", timeout=5)

    def test_guard_restores_the_socket_layer(self):
        real = (socket.socket, socket.create_connection, socket.getaddrinfo)
        with ap.no_network():
            pass
        assert (socket.socket, socket.create_connection, socket.getaddrinfo) == real

    def test_all_models_resolves_offline(self, tmp_path, monkeypatch):
        _defaults(tmp_path, monkeypatch)
        attempts = _block_every_socket(monkeypatch)
        rows = ap.all_models()
        assert attempts == []
        models = __import__("model_loader").list_models()
        assert len(rows) == len(models)
        by_model = {r["model"]: r for r in rows}
        # What a track means offline is what the committed wizard bundle was
        # baked with — read from it, never a literal here: the literal this
        # replaced said 25.12.6 through the 25.12.7 release and nothing
        # disagreed.
        recorded = target.bundle_releases()
        latest_25 = target.newest_release(recorded, "25")
        assert latest_25, "the bundle records no 25.x release"
        assert by_model[MODEL]["asu_version"] == latest_25
        # The ASU path reads openwrt.version and never the vanilla-image pin
        # (openwrt.release). The COVR-X1860 A1 is qualified on 25 and bakes
        # the latest 25.x, the release its pin names; the two fields used to
        # disagree (#1139). zyxel-gs1900-24e is qualified on 25 but pinned to
        # 24.10.2 for its image, and bakes the latest 25.x all the same.
        assert by_model["dlink-covr-x1860-a1"]["asu_version"] == latest_25
        assert by_model["zyxel-gs1900-24e"]["asu_version"] == latest_25
        # The bundle records the 25.x line only (#1433). Offline it resolves
        # nothing for a species qualified on another line — the Pi carries a
        # minor track, not a major one, and used to bake the 24.10.x the
        # bundle recorded. The row is left as asked and marked unresolved:
        # never a release guessed from elsewhere.
        declared = {m["id"]: str(m.get("openwrt", {}).get("version", "")) for m in models}
        off_line = sorted(mid for mid, v in declared.items() if v and v != "snapshot" and not v.startswith("25"))
        on_line = sorted(mid for mid, v in declared.items() if v.startswith("25"))
        assert off_line and on_line, "this file no longer reaches both kinds of row"
        unresolved = {r["model"]: r for r in rows if r["version_source"] == "unresolved"}
        assert sorted(unresolved) == off_line
        for mid in off_line:
            assert (unresolved[mid]["requested_version"], unresolved[mid]["asu_version"]) == (declared[mid], declared[mid]), mid
        assert [by_model[mid]["asu_version"] for mid in on_line] == [latest_25] * len(on_line)
        assert by_model["zyxel-gs1920-24"]["asu_version"] == "SNAPSHOT"
        assert {r["version_source"] for r in rows} == {"pinned-fallback", "alias", "unresolved"}


class TestResolveAsuVersionOffline:
    def test_offline_never_consults_asu(self, monkeypatch):
        def _boom(*a, **k):
            raise AssertionError("network")
        monkeypatch.setattr(fm, "_http_get_json", _boom)
        monkeypatch.setattr(fm, "_latest_versions_cache", None)
        recorded = target.bundle_releases()
        assert fm.resolve_asu_version("25", offline=True) == target.newest_release(recorded, "25")
        # The bundle records the 25.x line only (#1433): offline, that is all
        # it can answer for. A 24.x track comes back as asked, as "23" does.
        assert target.newest_release(recorded, "24.10") == ""
        assert fm.resolve_asu_version("24", offline=True) == "24"
        assert fm.resolve_asu_version("24.10", offline=True) == "24.10"
        assert fm.resolve_asu_version("snapshot", offline=True) == "SNAPSHOT"
        assert fm.resolve_asu_version("25.12.6", offline=True) == "25.12.6"
        assert fm.resolve_asu_version("23", offline=True) == "23"
        assert fm.version_source("25", fm.resolve_asu_version("25", offline=True), offline=True) == "pinned-fallback"
        assert fm.version_source("24.10", fm.resolve_asu_version("24.10", offline=True), offline=True) == "unresolved"

    def test_version_source_labels(self, monkeypatch):
        monkeypatch.setattr(fm, "_latest_versions_cache", ["25.12.6", "24.10.8"])
        src = fm.version_source
        assert src("25", "25.12.6", offline=True) == "pinned-fallback"
        assert src("25", "25.12.6") == "asu-latest"
        assert src("25.12.6", "25.12.6") == "explicit"
        assert src(" 25.12.6 ", "25.12.6") == "explicit"
        assert src("snapshot", "SNAPSHOT") == "alias"
        assert src("23", "23") == "unresolved"
        assert src("24.10", "24.10") == "unresolved"
        # Live path, latest.json unreachable -> the wizard bundle's release, and it says so.
        monkeypatch.setattr(fm, "_latest_versions_cache", [])
        assert src("25", "25.12.6") == "pinned-fallback"

    def test_the_fallback_warning_names_the_real_reason(self, monkeypatch, caplog):
        """A list that was read and has no such track is not an unreachable
        one; the log used to say "unreachable" for both."""
        import logging
        recorded = target.newest_release(target.bundle_releases(), "25")
        assert recorded, "the committed bundle records no 25.x release"
        with caplog.at_level(logging.WARNING, logger=fm.logger.name):
            monkeypatch.setattr(fm, "_latest_versions_cache", ["24.10.8"])
            assert fm.resolve_asu_version("25") == recorded
            monkeypatch.setattr(fm, "_latest_versions_cache", [])
            assert fm.resolve_asu_version("25") == recorded
        assert [record.getMessage() for record in caplog.records] == [
            f"{fm.LATEST_VERSIONS_URL} lists no 25.x stable release (1 listed) — using the wizard bundle's 25 -> {recorded}",
            f"{fm.LATEST_VERSIONS_URL} unreachable — using the wizard bundle's 25 -> {recorded}",
        ]

    def test_offline_without_dry_run_refuses_before_any_request(self, tmp_path, monkeypatch):
        posts, gets = _stub_network(monkeypatch, tmp_path / "images")
        ns = SimpleNamespace(profile=PROFILE, version=MINIMUM, target="ramips/mt7621",
                             packages=None, ssh_key=None, password=None, wan_ssh=False,
                             tofb=False, model_capabilities=[], dry_run=False,
                             netconsole=None, offline=True)
        assert fm.cmd_request(ns) == 2
        assert posts == [] and gets == []


# ---------------------------------------------------------------------------
# 2. The flash <-> firmware-manager seam
# ---------------------------------------------------------------------------

class TestFlashSeam:
    def test_flash_request_completes_and_posts_the_plan(self, tmp_path, monkeypatch):
        """The regression: cmd_request read args.tofb, the flash path never set it."""
        _defaults(tmp_path, monkeypatch)
        posts, _ = _stub_network(monkeypatch, tmp_path / "images")

        path, meta = firmware._request_custom_image(
            MODEL, _key(tmp_path), None, False, "sysupgrade", lambda m: None)

        assert path is not None and path.endswith(IMG_NAME), "every --request-image flash died here"
        assert len(posts) == 1
        body = posts[0]
        assert body["distro"] == "openwrt"
        assert body["version"] == _recorded("25")          # model openwrt.version "25"
        assert body["target"] == "ramips/mt7621"
        assert body["profile"] == PROFILE
        assert "packages" not in body                # nothing to add -> key omitted
        assert "uci set dhcp.lan.ignore='1'" in body["defaults"]
        assert "/etc/dropbear/authorized_keys" in body["defaults"]
        assert KEY_TEXT.split()[1] in body["defaults"]
        assert meta["cache_key"] == fm._compute_cache_key(
            "openwrt", _recorded("25"), "ramips/mt7621", PROFILE, None, body["defaults"])
        assert meta["images"][0]["verified"] is True

    def test_preview_request_equals_the_posted_body(self, tmp_path, monkeypatch):
        _defaults(tmp_path, monkeypatch)
        posts, _ = _stub_network(monkeypatch, tmp_path / "images")
        key = _key(tmp_path)

        live_path, _ = firmware._request_custom_image(
            MODEL, key, None, True, "sysupgrade", lambda m: None)
        p = ap.build_preview(MODEL, ssh_key_path=key, no_password=True, wan_ssh=True,
                             flash_method="sysupgrade")

        assert p["request"] == posts[0], "preview and flash must POST the same document"
        assert p["cache_key"] == live_path.split("/")[-2]
        assert p["cache_key_deterministic"] is True and p["cache_key_basis"] == "none"
        assert p["cached"] and str(live_path).startswith(str(p["cached"]))
        assert p["image_selection"]["sysupgrade"]["would_upload"] == live_path
        assert [s["kind"] for s in p["steps"]] == [
            "dhcp_disable", "ssh_key", "wan_ssh", "cellular", "lan_ip_mac_hash"]
        assert "--wan-ssh" in p["flash_command"]

    def test_config_tofb_reaches_the_request_from_the_flash_path(self, tmp_path, monkeypatch):
        # tofb is config-only on the flash path; the seam must not drop it.
        cfg = tmp_path / "config.toml"
        cfg.write_text('[network]\ntofb = true\n')
        monkeypatch.setenv("CONWRT_CONFIG", str(cfg))
        posts, _ = _stub_network(monkeypatch, tmp_path / "images")

        firmware._request_custom_image(MODEL, _key(tmp_path), None, False,
                                        "sysupgrade", lambda m: None)

        assert "/etc/init.d/tofb" in posts[0]["defaults"]

    def test_dry_run_and_live_send_the_same_packages_and_cache_key(self, tmp_path, monkeypatch):
        # The dry-run used to recompute packages on its own and dropped
        # kmod-netconsole, printing a cache key the live path never used.
        plan = SimpleNamespace(mode="asu_build", steps=[],
                               asu_defaults_script=lambda: "# d\n", all_packages=lambda: ["wget"],
                               all_packages_remove=lambda: ["pppoe-passthrough"],
                               ssh_key_cleaned=None, ssh_key_source="none")
        monkeypatch.setattr(fm, "build_plan", lambda *a, **k: plan)
        monkeypatch.setattr(fm, "_load_config", lambda: SimpleNamespace(
            ssh_public_key_path=None, ssh_all_keys=[], extra_packages=["htop"],
            wan_ssh=False, tofb=False, disable_lan_dhcp=True))
        posts, _ = _stub_network(monkeypatch, tmp_path / "images")
        base = dict(profile=PROFILE, version=MINIMUM, target="ramips/mt7621",
                    packages="tcpdump", ssh_key=None, password=None, wan_ssh=False,
                    tofb=False, model_capabilities=[], netconsole="192.168.77.9",
                    offline=False)

        dry = SimpleNamespace(**base, dry_run=True)
        assert fm.cmd_request(dry) == 0
        live = SimpleNamespace(**base, dry_run=False)
        assert fm.cmd_request(live) == 0

        assert posts[0]["packages"] == ["wget", "htop", "tcpdump", "kmod-netconsole"]
        assert dry.dry_run_summary["request"] == posts[0]
        assert dry.asu_cache_key == live.asu_cache_key
        assert dry.dry_run_summary["version_source"] == "explicit"   # a concrete version


class TestSelectionIsKeyedToTheRequest:
    def _two_builds(self, images: Path) -> tuple[str, str, Path, Path]:
        prof = images / PROFILE
        old_key, new_key = "a" * 64, "b" * 64
        for key, name, enq in ((old_key, IMG_NAME, "2026-01-01T00:00:00Z"),
                               (new_key, "other-sysupgrade.bin", "2026-06-01T00:00:00Z")):
            d = prof / key
            d.mkdir(parents=True)
            (d / name).write_bytes(b"x")
            (d / "build.metadata.json").write_text(json.dumps({
                "enqueued_at": enq,
                "images": [{"type": "sysupgrade", "name": name, "sha256": "00", "verified": True}],
            }))
        return old_key, new_key, prof / old_key / IMG_NAME, prof / new_key / "other-sysupgrade.bin"

    def test_keyed_choice_stays_in_the_requests_build_dir(self, tmp_path, monkeypatch):
        old_key, _new_key, old_img, new_img = self._two_builds(tmp_path / "images")
        _stub_network(monkeypatch, tmp_path / "images")     # IMAGES_DIR -> tmp
        choice = firmware.select_cached_image(PROFILE, "sysupgrade", cache_key=old_key)
        assert choice.path == str(old_img)
        # Without a key the older, profile-wide behaviour is kept (newest wins).
        legacy = firmware.select_cached_image(PROFILE, "sysupgrade")
        assert legacy.path == str(new_img)

    def test_keyed_choice_never_falls_back_to_a_sibling(self, tmp_path, monkeypatch):
        _old_key, new_key, _old_img, _new_img = self._two_builds(tmp_path / "images")
        _stub_network(monkeypatch, tmp_path / "images")
        # Key of a build that is NOT cached: nothing, rather than the sibling.
        assert firmware.select_cached_image(PROFILE, "sysupgrade", cache_key="c" * 64).path is None
        (tmp_path / "images" / PROFILE / new_key / "other-sysupgrade.bin").unlink()
        gone = firmware.select_cached_image(PROFILE, "sysupgrade", cache_key=new_key)
        assert gone.path is None and gone.is_fallback is False

    def test_flash_uploads_the_requested_build_not_the_newest(self, tmp_path, monkeypatch):
        old_key, new_key, old_img, _new_img = self._two_builds(tmp_path / "images")
        monkeypatch.setattr(firmware, "IMAGES_DIR", tmp_path / "images")
        monkeypatch.setattr(fm, "IMAGES_DIR", tmp_path / "images")
        seen = []

        def fake_request(ns):
            seen.append(ns)
            ns.asu_cache_key = old_key          # a cache hit for the OLD request
            return 0
        monkeypatch.setattr(firmware, "firmware_request", fake_request)

        path, meta = firmware._request_custom_image(MODEL, _key(tmp_path), None, False,
                                                    "sysupgrade", lambda m: None)
        assert path == str(old_img), "the newer sibling build bakes another config"
        assert meta["enqueued_at"] == "2026-01-01T00:00:00Z"
        assert new_key not in str(path)

        # ... and the last-resort scan is confined the same way.
        old_img.unlink()
        (tmp_path / "images" / PROFILE / old_key / "recovery.bin").write_bytes(b"r")
        path, _ = firmware._request_custom_image(MODEL, _key(tmp_path), None, False,
                                                 "sysupgrade", lambda m: None)
        assert path is not None and path.endswith("recovery.bin") and old_key in path

    def test_recovery_methods_prefer_factory_style_images(self):
        assert firmware.preferred_image_types("recovery-http") == ("recovery", "factory", "initramfs")
        assert firmware.preferred_image_types("zycast") == ("recovery", "factory", "initramfs")
        assert firmware.preferred_image_types("sysupgrade") == ("sysupgrade",)
        assert firmware.preferred_image_types("edgeos-kernel-swap") == ("sysupgrade",)

    def test_preview_reports_sibling_builds_but_never_selects_them(self, tmp_path, monkeypatch):
        _defaults(tmp_path, monkeypatch)
        self._two_builds(tmp_path / "images")
        posts, _ = _stub_network(monkeypatch, tmp_path / "images")
        key = _key(tmp_path)
        p = ap.build_preview(MODEL, ssh_key_path=key, no_password=True, flash_method="sysupgrade")
        assert p["other_cached_builds_for_profile"] == 2
        assert p["image_selection"]["sysupgrade"]["would_upload"] is None
        assert posts == []
        assert "other-sysupgrade.bin" not in json.dumps(p)


# ---------------------------------------------------------------------------
# 3. Redaction — the must-flag table
# ---------------------------------------------------------------------------

class TestRedaction:
    """Inputs that MUST be caught (plain text and base64), per AGENTS.md guard rule."""

    def _assert_absent(self, p, secret: str) -> None:
        blob = base64.b64encode(secret.encode()).decode()
        dumped = json.dumps(p) + ap.render(p)
        assert secret not in dumped, "plain password leaked"
        assert blob not in dumped, "base64 password leaked"

    def test_flag_password(self, tmp_path, monkeypatch):
        _defaults(tmp_path, monkeypatch)
        p = ap.build_preview(MODEL, ssh_key_path=_key(tmp_path), password="flag-S3cret",
                             flash_method="sysupgrade")
        self._assert_absent(p, "flag-S3cret")
        assert p["cache_key"] is None and p["cache_key_basis"] == "withheld"
        assert ap._REDACTED_MARKER in p["request"]["defaults"]
        assert "--password <redacted>" in p["flash_command"]
        assert p["cache_key_deterministic"] is True

    def test_config_literal_password(self, tmp_path, monkeypatch):
        cfg = tmp_path / "config.toml"
        cfg.write_text('[password]\nmode = "cfg-S3cret"\n')
        monkeypatch.setenv("CONWRT_CONFIG", str(cfg))
        p = ap.build_preview(MODEL, ssh_key_path=_key(tmp_path), flash_method="sysupgrade")
        self._assert_absent(p, "cfg-S3cret")
        assert p["password"] == "literal (redacted)"

    def test_a_reference_in_the_passwords_place_is_refused_in_one_line(self, tmp_path, monkeypatch, capsys):
        # Fleet identity v3 is where a root password may come from the key
        # service. Until then a reference in its place — of the key service
        # or of any other scheme — is refused where the profile is read:
        # the command's one error line, never a traceback, never the value.
        key = _key(tmp_path)
        ns = SimpleNamespace(all=False, model_id=MODEL, ssh_key=key, password=None,
                             no_password=False, wan_ssh=False, flash_method=None,
                             version=None, router_mac="", json_out=False, script=False)
        for mode in ("secret://kms/mac:020000000001/root_pw", "secret://env/ROOT_PW"):
            cfg = tmp_path / "config.toml"
            cfg.write_text(f'[password]\nmode = "{mode}"\n')
            monkeypatch.setenv("CONWRT_CONFIG", str(cfg))
            with pytest.raises(ap.PreviewError) as raised:
                ap.build_preview(MODEL, ssh_key_path=key, flash_method="sysupgrade")
            assert str(raised.value).startswith("[password] mode: the root password cannot be a key service")
            assert mode.removeprefix("secret://") not in str(raised.value)
            assert ap.cmd_asu_preview(ns) == 1
            out, err = capsys.readouterr()
            assert "ERROR: [password] mode: the root password cannot be a key service" in err
            assert "Traceback" not in out + err and "mac:020000000001" not in out + err

    def test_random_password_uses_a_stand_in(self, tmp_path, monkeypatch):
        _defaults(tmp_path, monkeypatch)          # password_mode = "random"
        p = ap.build_preview(MODEL, ssh_key_path=_key(tmp_path), flash_method="sysupgrade")
        assert ap._STAND_IN_MARKER in p["request"]["defaults"]
        assert p["password"] == "random (generated at flash time, printed once)"
        assert p["cache_key_basis"] == "stand-in" and p["cached"] is None
        assert p["cache_key_deterministic"] is False

    def test_key_only_prints_a_real_deterministic_key(self, tmp_path, monkeypatch):
        _defaults(tmp_path, monkeypatch)
        p = ap.build_preview(MODEL, ssh_key_path=_key(tmp_path), no_password=True,
                             flash_method="sysupgrade")
        assert p["cache_key"] == fm._compute_cache_key(
            "openwrt", _recorded("25"), "ramips/mt7621", PROFILE, None, p["request"]["defaults"])
        assert p["password"] == "none — key-only" and "passwd root" not in p["request"]["defaults"]

    def test_a_use_case_secret_is_not_shown_and_hides_the_cache_key(self, tmp_path, monkeypatch):
        """The defaults script carries a VPN key. The cache key is a hash over
        it — an offline guess oracle for a secret an operator chose."""
        cfg = tmp_path / "config.toml"
        cfg.write_text(
            '[use_cases]\nenabled = ["wireguard-client"]\n\n'
            '[use_cases."wireguard-client"]\nprivate_key = "DUMMY-WG-PRIV-789="\n'
            'peer_public_key = "peer="\npeer_psk = "DUMMY-WG-PSK-000="\n'
            'endpoint_host = "203.0.113.1"\naddress = "10.9.0.2/32"\n')
        monkeypatch.setenv("CONWRT_CONFIG", str(cfg))
        p = ap.build_preview(MODEL, ssh_key_path=_key(tmp_path), no_password=True,
                             flash_method="sysupgrade")
        self._assert_absent(p, "DUMMY-WG-PRIV-789=")
        self._assert_absent(p, "DUMMY-WG-PSK-000=")
        assert "private_key='<redacted>'" in p["request"]["defaults"]
        assert p["cache_key"] is None and p["cache_key_basis"] == "withheld"

    def test_public_key_comment_is_not_baked(self, tmp_path, monkeypatch):
        _defaults(tmp_path, monkeypatch)
        p = ap.build_preview(MODEL, ssh_key_path=_key(tmp_path), no_password=True,
                             flash_method="sysupgrade")
        # "<type> <blob>" only — the user@host comment never leaves the host.
        assert KEY_TEXT.split()[2] not in p["request"]["defaults"]


# ---------------------------------------------------------------------------
# 4. CLI surface + first-boot notes
# ---------------------------------------------------------------------------

class TestCli:
    def test_cli_builds_without_the_host_only_module(self, monkeypatch, capsys):
        # The router ipk strips conwrt/asu_preview.py (scripts/build_ipk.sh);
        # the parser must still build there and simply not know the command.
        import conwrt
        from conwrt.cli import _build_parser
        # None in sys.modules makes the import fail the way a missing file does.
        monkeypatch.setitem(sys.modules, "conwrt.asu_preview", None)
        monkeypatch.delattr(conwrt, "asu_preview", raising=False)

        parser = _build_parser()
        assert parser.parse_args(["list"]).command == "list"
        with pytest.raises(SystemExit) as exc:
            parser.parse_args(["asu-preview", "--all"])
        assert exc.value.code == 2
        assert "asu-preview" in capsys.readouterr().err

    def test_parser_and_dispatch(self, tmp_path, monkeypatch, capsys):
        _defaults(tmp_path, monkeypatch)
        _block_every_socket(monkeypatch)
        from conwrt import _build_parser, main
        args = _build_parser().parse_args(["asu-preview", "--all"])
        assert args.func is ap.cmd_asu_preview
        monkeypatch.setattr(sys, "argv", ["conwrt", "asu-preview", "--all", "--json"])
        assert main() == 0
        rows = json.loads(capsys.readouterr().out)
        assert any(r["model"] == MODEL for r in rows)

    def test_human_output_and_errors(self, tmp_path, monkeypatch, capsys):
        _defaults(tmp_path, monkeypatch)
        attempts = _block_every_socket(monkeypatch)
        monkeypatch.setattr(fm, "IMAGES_DIR", tmp_path / "images")
        monkeypatch.setattr(firmware, "IMAGES_DIR", tmp_path / "images")
        ns = SimpleNamespace(all=False, model_id=MODEL, ssh_key=_key(tmp_path), password=None,
                             no_password=True, wan_ssh=False, flash_method=None, version="26",
                             router_mac="00:11:22:33:44:55", json_out=False, script=True)
        assert ap.cmd_asu_preview(ns) == 0
        out = capsys.readouterr().out
        assert attempts == []
        # "26" is a track at or above the minimum that no record resolves: loud
        assert "OFFLINE" in out and "!! a branch track left as asked" in out
        assert "10.62.54.1" in out                                   # mac-hash for --router-mac
        assert "--- defaults script" in out and "uci set dhcp.lan.ignore='1'" in out

        ns.json_out, ns.script, ns.version = True, False, None
        assert ap.cmd_asu_preview(ns) == 0
        doc = json.loads(capsys.readouterr().out)
        assert doc["after_first_boot"] == {
            "lan_ip_mode": "mac-hash", "address": "10.<mac-hash>.<mac-hash>.1/24",
            "for_this_unit": "10.62.54.1", "lan_dhcp_disabled": True}

    @pytest.mark.usefixtures("allow_unsupported_openwrt")
    def test_a_species_off_the_offered_line_is_not_said_to_be_rejected_by_asu(self, tmp_path, monkeypatch, capsys):
        """#1433: the wizard bundle records the 25.x line only, so offline it
        resolves nothing for a species qualified on 24.10. ASU does build
        24.10.x; the note used to say it rejects the track.

        About the old line itself: a 24-qualified species is refused by the
        minimum unless the override is set, so this test takes it — and
        reads what the preview says about the track once past the floor."""
        _defaults(tmp_path, monkeypatch)
        _stub_network(monkeypatch, tmp_path / "images")
        attempts = _block_every_socket(monkeypatch)
        ns = SimpleNamespace(all=False, model_id="extreme-networks-ws-ap3915i", ssh_key=_key(tmp_path), password=None,
                             no_password=True, wan_ssh=False, flash_method=None, version=None,
                             router_mac="00:11:22:33:44:55", json_out=False, script=True)
        assert ap.cmd_asu_preview(ns) == 0
        out = capsys.readouterr().out
        assert attempts == []
        assert ('!! a branch track left as asked ("24"): the wizard bundle records no release of it, '
                "and ASU was not consulted (offline)") in out
        assert "Pass a full release: --version N.M.K" in out
        assert "ASU REJECTS" not in out and "neither would ASU" not in out

    def test_error_paths(self, tmp_path, monkeypatch, capsys):
        _defaults(tmp_path, monkeypatch)
        ns = SimpleNamespace(all=False, model_id=MODEL, ssh_key=None, password=None,
                             no_password=False, wan_ssh=False, flash_method=None,
                             version=None, router_mac="", json_out=False, script=False)
        assert ap.cmd_asu_preview(ns) == 1                           # no key anywhere
        assert "No SSH public key" in capsys.readouterr().err
        ns.ssh_key, ns.model_id = _key(tmp_path), "no-such-model"
        assert ap.cmd_asu_preview(ns) == 1
        assert "no-such-model" in capsys.readouterr().err
        ns.model_id = None
        assert ap.cmd_asu_preview(ns) == 2

    def test_static_and_keep_lan_modes(self, tmp_path, monkeypatch):
        cfg = tmp_path / "config.toml"
        cfg.write_text('[network]\nlan_ip_mode = "static"\nlan_ip = "192.168.9.1"\n')
        monkeypatch.setenv("CONWRT_CONFIG", str(cfg))
        p = ap.build_preview(MODEL, ssh_key_path=_key(tmp_path), no_password=True,
                             flash_method="sysupgrade")
        assert p["after_first_boot"]["address"] == "192.168.9.1/24"
        assert any(s["kind"] == "lan_ip" for s in p["steps"])
        assert "--request-image --no-password" in p["flash_command"]


# ---------------------------------------------------------------------------
# 5. --version X.Y.Z: the flash's override and the preview's what-if
# ---------------------------------------------------------------------------

VERSION = "25.12.8"      # a full release at or above the minimum; MODEL pins the track "25"


def _flat(text: str) -> str:
    """argparse wraps help at any whitespace; compare word runs, not lines."""
    return " ".join(text.split())


class TestFullRelease:
    """firmware.is_full_release — the flash flag's gate, stricter than ASU's."""

    @pytest.mark.parametrize("v", ["25.12.6", "24.10.0", "23.05.5", "21.02.7", "19.07.10"])
    def test_full_releases(self, v):
        # 23.05.5 / 21.02.7: the middle number is the zero-padded MONTH.
        assert firmware.is_full_release(v)

    @pytest.mark.parametrize("v", [
        "25", "24.10", "25.12", "SNAPSHOT", "snapshot",                 # ASU takes these
        "25.12.0-rc1", "25.12.6-r1", "v25.12.6", "25.12.6-",            # ASU is handed these verbatim
        "25.12.6.1", "25..6", "25.12.-6", "abc.def.ghi",                # malformed
        "", " 25.12.6", "25.12.6 ", "25.12.6\n",
    ])
    def test_everything_else(self, v):
        assert not firmware.is_full_release(v)

    def test_why_the_flash_needs_its_own_gate(self):
        # The resolver would pass each of these to the server as "explicit".
        for v in ("25.12.0-rc1", "v25.12.6", "25.12.6-", "25..6"):
            assert fm.resolve_asu_version(v, offline=True) == v
            assert fm.version_source(v, v, offline=True) == "explicit"


class TestVersionOverrideParity:
    """``conwrt flash --request-image --version X.Y.Z`` and
    ``conwrt asu-preview --model-id … --version X.Y.Z`` are one document."""

    def _images(self, tmp_path, monkeypatch) -> tuple[list, list]:
        monkeypatch.setattr(fm, "IMAGES_DIR", tmp_path / "images")
        monkeypatch.setattr(firmware, "IMAGES_DIR", tmp_path / "images")
        return _stub_network(monkeypatch, tmp_path / "images")

    @staticmethod
    def _same_bytes(a: dict, b: dict) -> None:
        assert json.dumps(a, sort_keys=True).encode() == json.dumps(b, sort_keys=True).encode()

    def test_flash_posts_what_the_preview_prints(self, tmp_path, monkeypatch):
        _defaults(tmp_path, monkeypatch)
        posts, _ = self._images(tmp_path, monkeypatch)
        key = _key(tmp_path)

        live_path, _meta = firmware._request_custom_image(
            MODEL, key, None, True, "sysupgrade", lambda m: None, version=VERSION)
        p = ap.build_preview(MODEL, ssh_key_path=key, no_password=True, wan_ssh=True,
                             flash_method="sysupgrade", version=VERSION)

        assert len(posts) == 1
        self._same_bytes(p["request"], posts[0])
        assert posts[0]["version"] == VERSION and p["version_source"] == "explicit"
        # ... which means the same build: the cache key is the request.
        assert p["cache_key"] == live_path.split("/")[-2]
        assert p["image_selection"]["sysupgrade"]["would_upload"] == live_path

    def test_literal_password_parity_up_to_the_redaction(self, tmp_path, monkeypatch):
        _defaults(tmp_path, monkeypatch)
        posts, _ = self._images(tmp_path, monkeypatch)
        key = _key(tmp_path)
        secret = "lit-S3cret"

        firmware._request_custom_image(
            MODEL, key, secret, False, "sysupgrade", lambda m: None, version=VERSION)
        p = ap.build_preview(MODEL, ssh_key_path=key, password=secret,
                             flash_method="sysupgrade", version=VERSION)

        # The preview redacts the password by design; put it back and the bytes agree.
        blob = base64.b64encode(secret.encode()).decode()
        unredacted = dict(p["request"],
                          defaults=p["request"]["defaults"].replace(ap._REDACTED_MARKER, blob))
        self._same_bytes(unredacted, posts[0])
        assert secret not in json.dumps(p) and blob not in json.dumps(p)

    def test_random_password_differs_only_by_the_drawn_secret(self, tmp_path, monkeypatch):
        _defaults(tmp_path, monkeypatch)                 # password_mode = "random"
        posts, _ = self._images(tmp_path, monkeypatch)
        key = _key(tmp_path)

        firmware._request_custom_image(
            MODEL, key, "flash-drew-this", False, "sysupgrade", lambda m: None,
            password_is_random=True, version=VERSION)
        p = ap.build_preview(MODEL, ssh_key_path=key, flash_method="sysupgrade", version=VERSION)

        stand_in = base64.b64encode(ap.PREVIEW_STAND_IN.encode()).decode()
        drawn = base64.b64encode(b"flash-drew-this").decode()
        assert ap._STAND_IN_MARKER in p["request"]["defaults"] and stand_in not in json.dumps(p)
        assert drawn in posts[0]["defaults"]
        assert p["cache_key_basis"] == "stand-in"        # and so the key is not claimed
        self._same_bytes(
            dict(p["request"], defaults=p["request"]["defaults"].replace(ap._STAND_IN_MARKER, drawn)),
            posts[0])

    def test_only_the_version_field_changes(self, tmp_path, monkeypatch):
        _defaults(tmp_path, monkeypatch)
        posts, _ = _stub_network(monkeypatch, tmp_path / "images", poll=[
            {"status": "pending"}, {"status": "done", "bin_dir": "bd",
             "images": [{"name": IMG_NAME, "sha256": IMG_SHA, "size": len(IMG_BYTES)}]},
            {"status": "pending"}, {"status": "done", "bin_dir": "bd",
             "images": [{"name": IMG_NAME, "sha256": IMG_SHA, "size": len(IMG_BYTES)}]}])
        key = _key(tmp_path)

        pinned, _ = firmware._request_custom_image(
            MODEL, key, None, False, "sysupgrade", lambda m: None)
        over, _ = firmware._request_custom_image(
            MODEL, key, None, False, "sysupgrade", lambda m: None, version=VERSION)

        assert len(posts) == 2
        assert posts[0]["version"] == _recorded("25") and posts[1]["version"] == VERSION

        def without_version(body: dict) -> dict:
            return {k: v for k, v in body.items() if k != "version"}

        assert without_version(posts[0]) == without_version(posts[1])
        assert "24.10" not in posts[1]["defaults"] and "25.12" not in posts[1]["defaults"]
        # The build dir is the request: the override never lands in the pinned build's cache.
        assert pinned.split("/")[-2] != over.split("/")[-2]

    def test_preview_flash_command_carries_a_full_release(self, tmp_path, monkeypatch):
        _defaults(tmp_path, monkeypatch)
        attempts = _block_every_socket(monkeypatch)
        monkeypatch.setattr(firmware, "IMAGES_DIR", tmp_path / "images")
        monkeypatch.setattr(fm, "IMAGES_DIR", tmp_path / "images")

        key = _key(tmp_path)
        own = ap.build_preview(MODEL, ssh_key_path=key, no_password=True)
        p = ap.build_preview(MODEL, ssh_key_path=key, no_password=True, version=VERSION)

        # The what-if's flash command is the model's own, plus --version.
        assert own["version_override"] is None and "--version" not in own["flash_command"]
        assert p["flash_command"] == own["flash_command"].replace(
            "--request-image", f"--request-image --version {VERSION}")
        assert p["version_override"] == VERSION and p["flash_command_requests_this"] is True
        assert attempts == []

    @pytest.mark.usefixtures("allow_unsupported_openwrt")
    def test_preview_only_version_says_the_flash_refuses_it(self, tmp_path, monkeypatch):
        """About versions the flash will not take: a pre-release and the
        SNAPSHOT alias are also below the floor's judgement (refused by the
        minimum unless the override is set), so this test takes it and reads
        what the preview says about them."""
        _defaults(tmp_path, monkeypatch)
        attempts = _block_every_socket(monkeypatch)
        monkeypatch.setattr(firmware, "IMAGES_DIR", tmp_path / "images")
        monkeypatch.setattr(fm, "IMAGES_DIR", tmp_path / "images")
        key = _key(tmp_path)

        for what_if in ("25.12.0-rc1", "25", "SNAPSHOT"):
            p = ap.build_preview(MODEL, ssh_key_path=key, no_password=True, version=what_if)

            assert p["version_override"] == what_if and p["flash_command_requests_this"] is False
            assert "--version" not in p["flash_command"]
            lines = ap.render(p).splitlines()
            assert lines[2] == f"flash command:  {p['flash_command']}"
            assert f"preview-only: the flash refuses --version {what_if}" in lines[3]
        assert attempts == []

    def test_without_a_version_there_is_no_note(self, tmp_path, monkeypatch):
        _defaults(tmp_path, monkeypatch)
        attempts = _block_every_socket(monkeypatch)
        monkeypatch.setattr(firmware, "IMAGES_DIR", tmp_path / "images")
        monkeypatch.setattr(fm, "IMAGES_DIR", tmp_path / "images")

        p = ap.build_preview(MODEL, ssh_key_path=_key(tmp_path), no_password=True)

        assert p["version_override"] is None and p["flash_command_requests_this"] is True
        assert "--version" not in p["flash_command"] and "preview-only" not in ap.render(p)
        assert attempts == []

    def test_help_tells_the_two_apart(self, capsys):
        from conwrt.cli import _build_parser
        parser = _build_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(["flash", "--help"])
        flash_help = _flat(capsys.readouterr().out)
        assert "--version X.Y.Z" in flash_help
        assert "With --request-image" in flash_help
        assert "without --request-image, or with --source-image (that path takes --release)" in flash_help

        with pytest.raises(SystemExit):
            parser.parse_args(["asu-preview", "--help"])
        preview_help = _flat(capsys.readouterr().out)
        assert "has no such flag" not in preview_help          # the stale claim
        assert "conwrt flash --request-image --version X.Y.Z" in preview_help
        assert "preview-only" in preview_help
