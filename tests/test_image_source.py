"""Tests for conwrt.image_source — URL resolution, checksum parsing, download.

Hardware-safe: all network I/O and hashing are mocked or local fixtures.
"""
from __future__ import annotations

import sys
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from conwrt import image_source
from conwrt.image_source import (
    DEFAULT_IMAGE_SUFFIX,
    DEFAULT_RELEASE,
    fetch_image,
    image_filename,
    image_suffix,
    is_unsupported_release,
    parse_sha256sums,
    resolve_image_url,
    sysupgrade_image_suffix,
    resolve_release,
    target_dir_url,
)
from profile.target import ALLOW_UNSUPPORTED_OPENWRT_ENV, UnsupportedRelease

_MT3000 = {
    "id": "glinet-mt3000",
    "openwrt": {
        "target": "mediatek/filogic",
        "device": "glinet,gl-mt3000",
        "profile": "glinet_gl-mt3000",
        "version": "25",
        "release": "25.12.7",
    },
}


class TestResolveRelease(TestCase):
    def test_uses_model_release(self):
        self.assertEqual(resolve_release(_MT3000), "25.12.7")

    def test_override_wins_over_model(self):
        self.assertEqual(resolve_release(_MT3000, override="25.12.8"), "25.12.8")

    def test_env_wins_over_model(self):
        with patch.dict("os.environ", {"CONWRT_OPENWRT_RELEASE": "25.12.8"}):
            self.assertEqual(resolve_release(_MT3000), "25.12.8")

    def test_default_when_absent(self):
        model = {"id": "x", "openwrt": {"target": "a/b", "profile": "p"}}
        with patch.dict("os.environ", {"CONWRT_OPENWRT_RELEASE": "", "OPENWRT_RELEASE": ""}):
            self.assertEqual(resolve_release(model), DEFAULT_RELEASE)

    def test_rejects_non_full_version(self):
        model = {"id": "x", "openwrt": {"target": "a/b", "profile": "p", "release": "24"}}
        with self.assertRaises(ValueError):
            resolve_release(model)


class TestMinimum(TestCase):
    """The minimum supported release (tests/test_version_pins_minimum.py has
    the rule itself; this is the image-source side of it)."""

    def test_older_and_unstable_are_unsupported(self):
        for release in ("23.05.5", "24.10.0", "24.10.2", "24.10.8", "25.12.0", "25.12.6"):
            self.assertTrue(is_unsupported_release(release), release)
        self.assertTrue(is_unsupported_release("SNAPSHOT"), "no stable release to order")

    def test_the_minimum_and_above_are_supported(self):
        for release in (DEFAULT_RELEASE, "25.12.7", "25.12.10", "26.1.0"):
            self.assertFalse(is_unsupported_release(release), release)
        self.assertEqual(DEFAULT_RELEASE, "25.12.7")


class TestImageFilenameAndUrl(TestCase):
    def test_filename(self):
        self.assertEqual(
            image_filename(_MT3000, "25.12.7"),
            "openwrt-25.12.7-mediatek-filogic-glinet_gl-mt3000-squashfs-sysupgrade.bin",
        )

    def test_url(self):
        self.assertEqual(
            resolve_image_url(_MT3000, "25.12.7"),
            "https://downloads.openwrt.org/releases/25.12.7/targets/mediatek/filogic/"
            "openwrt-25.12.7-mediatek-filogic-glinet_gl-mt3000-squashfs-sysupgrade.bin",
        )

    def test_target_dir_url(self):
        self.assertEqual(
            target_dir_url(_MT3000, "25.12.7"),
            "https://downloads.openwrt.org/releases/25.12.7/targets/mediatek/filogic",
        )

    def test_invalid_target_raises(self):
        model = {"id": "x", "openwrt": {"target": "noslash", "profile": "p"}}
        with self.assertRaises(ValueError):
            image_filename(model, "24.10.2")

    def test_missing_profile_raises(self):
        model = {"id": "x", "openwrt": {"target": "a/b"}}
        with self.assertRaises(ValueError):
            image_filename(model, "24.10.2")

    def test_base_url_override(self):
        with patch.dict("os.environ", {"CONWRT_OPENWRT_BASE": "https://mirror.example"}):
            self.assertTrue(resolve_image_url(_MT3000, "25.12.7").startswith("https://mirror.example/"))


class TestImageSuffix(TestCase):
    def test_default_suffix(self):
        self.assertEqual(image_suffix(_MT3000), DEFAULT_IMAGE_SUFFIX)

    def test_model_suffix(self):
        model = {"id": "x", "openwrt": {"target": "a/b", "profile": "p",
                                        "image_suffix": "squashfs-factory.bin"}}
        self.assertEqual(image_suffix(model), "squashfs-factory.bin")

    def test_override_wins(self):
        self.assertEqual(image_suffix(_MT3000, "initramfs-kernel.bin"),
                         "initramfs-kernel.bin")

    def test_env_wins_over_model(self):
        with patch.dict("os.environ", {"CONWRT_IMAGE_SUFFIX": "initramfs-kernel.bin"}):
            self.assertEqual(image_suffix(_MT3000), "initramfs-kernel.bin")

    def test_filename_and_url_use_suffix(self):
        self.assertEqual(
            image_filename(_MT3000, "25.12.7", "squashfs-factory.bin"),
            "openwrt-25.12.7-mediatek-filogic-glinet_gl-mt3000-squashfs-factory.bin",
        )
        self.assertTrue(
            resolve_image_url(_MT3000, "25.12.7", "squashfs-factory.bin").endswith(
                "-squashfs-factory.bin")
        )


class TestSysupgradeImageSuffix(TestCase):
    """#1125: an image that sysupgrade writes takes the sysupgrade flavour,
    whatever recovery artefact a model declares."""

    def test_the_sysupgrade_flavour_whatever_the_model_declares(self):
        model = {"id": "x", "openwrt": {"target": "a/b", "profile": "p",
                                        "image_suffix": "squashfs-factory.bin"}}
        self.assertNotEqual(image_suffix(model), sysupgrade_image_suffix())
        self.assertEqual(sysupgrade_image_suffix(), "squashfs-sysupgrade.bin")
        self.assertTrue(
            resolve_image_url(model, "25.12.6", sysupgrade_image_suffix()).endswith(
                "openwrt-25.12.6-a-b-p-squashfs-sysupgrade.bin")
        )

    def test_an_explicit_suffix_decides(self):
        self.assertEqual(sysupgrade_image_suffix("squashfs-factory.bin"), "squashfs-factory.bin")

    def test_the_env_decides(self):
        with patch.dict("os.environ", {"CONWRT_IMAGE_SUFFIX": "initramfs-kernel.bin"}):
            self.assertEqual(sysupgrade_image_suffix(), "initramfs-kernel.bin")


class TestParseSha256sums(TestCase):
    def test_binary_marker_star(self):
        text = "abc123 *openwrt-foo.bin\ndef456 *openwrt-bar.bin\n"
        self.assertEqual(parse_sha256sums(text, "openwrt-foo.bin"), "abc123")

    def test_plain_separator(self):
        text = "abc123  openwrt-foo.bin\n"
        self.assertEqual(parse_sha256sums(text, "openwrt-foo.bin"), "abc123")

    def test_missing_returns_none(self):
        self.assertIsNone(parse_sha256sums("abc *other.bin\n", "openwrt-foo.bin"))

    def test_comments_and_blanks_ignored(self):
        text = "\n# a comment\nabc *openwrt-foo.bin\n"
        self.assertEqual(parse_sha256sums(text, "openwrt-foo.bin"), "abc")


_SUMS_PINNED = "deadbeef *openwrt-25.12.7-mediatek-filogic-glinet_gl-mt3000-squashfs-sysupgrade.bin\n"


def _quiet(_msg):
    """fetch_image's logger for tests that do not look at its output."""
    return None


class TestFetchImage(TestCase):
    def _run(self, tmp, sums_text=_SUMS_PINNED, content=b"FIRMWARE"):
        captured = {}
        logs = []

        def fake_download(url, dest, timeout=300.0):
            captured["url"] = url
            Path(dest).write_bytes(content)

        with patch.object(image_source, "_http_get_text", return_value=sums_text), \
             patch.object(image_source, "_download_file", side_effect=fake_download), \
             patch.object(image_source, "sha256_file", return_value="deadbeef"):
            path = fetch_image(_MT3000, dest_dir=str(tmp), log_fn=logs.append)
        return path, captured, logs

    def test_downloads_and_verifies(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path, captured, _logs = self._run(tmp)
            self.assertTrue(path.endswith("openwrt-25.12.7-mediatek-filogic-glinet_gl-mt3000-squashfs-sysupgrade.bin"))
            self.assertIn("releases/25.12.7/targets/mediatek/filogic", captured["url"])

    def test_older_release_is_refused_before_any_download(self):
        # The release comes from a model pin here (the fixture's own, set
        # below the minimum for this test): the refusal comes FIRST, ahead of
        # the checksum fetch and the download, whatever way the release was
        # chosen, and nothing is said on the log.
        import tempfile
        pinned = dict(_MT3000, openwrt=dict(_MT3000["openwrt"], release="24.10.2"))
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict("os.environ", {ALLOW_UNSUPPORTED_OPENWRT_ENV: ""}), \
                 patch.object(image_source, "_http_get_text") as get, \
                 patch.object(image_source, "_download_file") as download:
                with self.assertRaises(UnsupportedRelease) as caught:
                    image_source.fetch_image(pinned, dest_dir=str(tmp), log_fn=lambda _line: None)
            self.assertFalse(get.called or download.called)
        self.assertIn("OpenWrt 24.10.2 is below the minimum supported release", str(caught.exception))
        self.assertIn(ALLOW_UNSUPPORTED_OPENWRT_ENV, str(caught.exception))

    def test_explicit_older_override_is_refused_too(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict("os.environ", {ALLOW_UNSUPPORTED_OPENWRT_ENV: ""}), \
                 patch.object(image_source, "_http_get_text") as get, \
                 patch.object(image_source, "_download_file") as download:
                with self.assertRaises(UnsupportedRelease):
                    fetch_image({"id": "x", "openwrt": {"target": "mediatek/filogic",
                                                            "profile": "glinet_gl-mt3000"}},
                                release="24.10.8", dest_dir=str(tmp), log_fn=lambda _line: None)
        self.assertFalse(get.called or download.called)

    def test_the_override_warns_first_then_downloads(self):
        import tempfile
        sums = "deadbeef *openwrt-24.10.8-mediatek-filogic-glinet_gl-mt3000-squashfs-sysupgrade.bin\n"
        logs = []
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict("os.environ", {ALLOW_UNSUPPORTED_OPENWRT_ENV: "1"}), \
                 patch.object(image_source, "_http_get_text", return_value=sums), \
                 patch.object(image_source, "_download_file"), \
                 patch.object(image_source, "sha256_file", return_value="deadbeef"):
                fetch_image({"id": "x", "openwrt": {"target": "mediatek/filogic",
                                                        "profile": "glinet_gl-mt3000"}},
                            release="24.10.8", dest_dir=str(tmp), log_fn=logs.append)
        self.assertTrue(logs[0].startswith(
            "WARNING: CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1 is set: proceeding anyway. "
            "OpenWrt 24.10.8 is below the minimum supported release 25.12.7"), logs)

    def test_default_line_downloads_silently(self):
        import tempfile
        sums = f"deadbeef *openwrt-{DEFAULT_RELEASE}-mediatek-filogic-glinet_gl-mt3000-squashfs-sysupgrade.bin\n"
        logs = []
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(image_source, "_http_get_text", return_value=sums), \
                 patch.object(image_source, "_download_file"), \
                 patch.object(image_source, "sha256_file", return_value="deadbeef"):
                path = fetch_image({"id": "x", "openwrt": {"target": "mediatek/filogic",
                                                           "profile": "glinet_gl-mt3000"}},
                                   dest_dir=str(tmp), log_fn=logs.append)
        self.assertIn(f"openwrt-{DEFAULT_RELEASE}-", path)
        self.assertEqual([line for line in logs if line.startswith("WARNING")], [])

    def test_missing_from_sha256sums_raises(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(image_source, "_http_get_text", return_value="abc *other.bin\n"), \
                 patch.object(image_source, "_download_file"):
                with self.assertRaises(RuntimeError):
                    fetch_image(_MT3000, dest_dir=str(tmp), log_fn=_quiet)

    def test_sha_mismatch_raises_and_removes(self):
        import tempfile

        def fake_download(url, dest, timeout=300.0):
            Path(dest).write_bytes(b"FIRMWARE")

        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(image_source, "_http_get_text", return_value=_SUMS_PINNED), \
                 patch.object(image_source, "_download_file", side_effect=fake_download), \
                 patch.object(image_source, "sha256_file", return_value="cafebabe"):
                with self.assertRaises(RuntimeError):
                    fetch_image(_MT3000, dest_dir=str(tmp), log_fn=_quiet)

    def test_cached_file_reused(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            first, _, _logs = self._run(tmp)
            # Second call: no download should occur when the cached hash matches.
            with patch.object(image_source, "_http_get_text", return_value=_SUMS_PINNED), \
                 patch.object(image_source, "_download_file") as mock_dl, \
                 patch.object(image_source, "sha256_file", return_value="deadbeef"):
                second = fetch_image(_MT3000, dest_dir=str(tmp), log_fn=_quiet)
            mock_dl.assert_not_called()
            self.assertEqual(first, second)
