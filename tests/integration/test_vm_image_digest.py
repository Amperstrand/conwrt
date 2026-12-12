"""#1009 item 7 — verify the downloaded OpenWrt VM image archive against sha256sums.

The conftest module is loaded via spec_from_file_location, as in
tests/test_integration_image_gate.py and tests/test_integration_prebake_retry.py.
A local directory stands in for the OpenWrt target download directory; curl is
monkeypatched to read from it, so nothing here needs a network or a VM.
"""

from __future__ import annotations

import hashlib
import importlib.util
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

pytestmark = pytest.mark.layer1

_spec = importlib.util.spec_from_file_location(
    "intg_conftest_digest", Path(__file__).with_name("conftest.py")
)
assert _spec is not None and _spec.loader is not None
intg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(intg)

BASE_URL = "https://downloads.invalid/releases/25.12.5/targets/x86/64"
ARCHIVE_NAME = "openwrt-25.12.5-x86-64-generic-ext4-combined.img.gz"
IMAGE_URL = f"{BASE_URL}/{ARCHIVE_NAME}"
SUMS_URL = f"{BASE_URL}/sha256sums"


class LocalMirrorCurl:
    """Serve files from a local directory as if curl fetched BASE_URL/<name>."""

    def __init__(self, remote_dir: Path) -> None:
        self.remote_dir = remote_dir
        self.calls: list[str] = []
        self.fail_urls: dict[str, int | Exception] = {}

    def run(self, cmd, capture_output=True, text=True, timeout=None, *_args, **_kw):
        assert cmd[0] == "curl", cmd
        url = cmd[-1]
        self.calls.append(url)
        failure = self.fail_urls.get(url)
        if isinstance(failure, Exception):
            raise failure
        if isinstance(failure, int):
            return SimpleNamespace(
                returncode=failure,
                stdout="",
                stderr=f"curl: ({failure}) The requested URL returned error",
            )
        assert url.startswith(BASE_URL + "/"), url
        src = self.remote_dir / url.removeprefix(BASE_URL + "/")
        if not src.is_file():
            return SimpleNamespace(
                returncode=22,
                stdout="",
                stderr="curl: (22) The requested URL returned error: 404",
            )
        if "-o" in cmd:
            out = Path(cmd[cmd.index("-o") + 1])
            out.write_bytes(src.read_bytes())
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return SimpleNamespace(returncode=0, stdout=src.read_text(), stderr="")


@pytest.fixture()
def mirror(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    remote_dir = tmp_path / "remote"
    remote_dir.mkdir()
    local_dir = tmp_path / "local"
    local_dir.mkdir()
    img = local_dir / ".openwrt.img"
    sidecar = local_dir / ".openwrt.img.sha256-archive-test"

    fake = LocalMirrorCurl(remote_dir)
    monkeypatch.setattr(intg.subprocess, "run", fake.run)
    monkeypatch.setattr(intg, "VM_IMAGE", img)
    monkeypatch.setattr(intg, "ARCHIVE_DIGEST_SIDECAR", sidecar)
    monkeypatch.setattr(intg, "IMAGE_URL", IMAGE_URL)
    return SimpleNamespace(
        curl=fake,
        remote=remote_dir,
        local=local_dir,
        img=img,
        gz=img.with_suffix(".img.gz"),
        sidecar=sidecar,
    )


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_matching_digest_passes_and_records_sidecar(mirror) -> None:
    payload = b"fake-openwrt-ext4-combined-archive"
    digest = _sha256(payload)
    (mirror.remote / ARCHIVE_NAME).write_bytes(payload)
    (mirror.remote / "sha256sums").write_text(
        f"# OpenWrt release checksums\n"
        f"{'0' * 64} *other-artifact.img.gz\n"
        f"{digest.upper()} *{ARCHIVE_NAME}\n"
    )

    gz = intg._download_and_verify_archive()

    assert gz == mirror.gz
    assert gz.read_bytes() == payload
    assert mirror.sidecar.read_text().strip() == f"{digest}  {ARCHIVE_NAME}"
    assert mirror.curl.calls == [IMAGE_URL, SUMS_URL]


def test_plain_two_space_sha256sums_format_is_accepted(mirror) -> None:
    payload = b"plain-format-archive"
    digest = _sha256(payload)
    mirror.gz.write_bytes(payload)
    (mirror.remote / "sha256sums").write_text(f"{digest}  {ARCHIVE_NAME}\n")

    assert intg._verify_image_archive(mirror.gz, IMAGE_URL, mirror.sidecar) == digest
    assert mirror.gz.is_file()
    assert mirror.sidecar.is_file()


def test_cached_archive_with_valid_sidecar_skips_fetching_sums(mirror) -> None:
    payload = b"verified-cached-archive"
    digest = _sha256(payload)
    (mirror.remote / ARCHIVE_NAME).write_bytes(payload)
    (mirror.remote / "sha256sums").write_text(f"{digest} *{ARCHIVE_NAME}\n")

    intg._download_and_verify_archive()
    assert mirror.curl.calls == [IMAGE_URL, SUMS_URL]

    mirror.curl.calls.clear()
    mirror.curl.fail_urls[SUMS_URL] = 22
    mirror.curl.fail_urls[IMAGE_URL] = 22

    assert intg._download_and_verify_archive() == mirror.gz
    assert intg._verify_image_archive(mirror.gz, IMAGE_URL, mirror.sidecar) == digest
    assert mirror.curl.calls == []


def test_digest_mismatch_fails_names_digests_and_removes_archive(mirror) -> None:
    payload = b"corrupted-or-tampered-archive"
    actual = _sha256(payload)
    expected = _sha256(b"authentic-openwrt-archive")
    (mirror.remote / ARCHIVE_NAME).write_bytes(payload)
    (mirror.remote / "sha256sums").write_text(f"{expected} *{ARCHIVE_NAME}\n")

    with pytest.raises(pytest.fail.Exception) as caught:
        intg._download_and_verify_archive()

    msg = str(caught.value)
    assert ARCHIVE_NAME in msg
    assert expected in msg
    assert actual in msg
    assert not mirror.gz.exists()
    assert not mirror.sidecar.exists()


def test_tampered_cached_archive_fails_and_is_removed(mirror) -> None:
    good = b"authentic-archive"
    bad = b"modified-after-cache"
    expected = _sha256(good)
    actual = _sha256(bad)
    (mirror.remote / "sha256sums").write_text(f"{expected} *{ARCHIVE_NAME}\n")
    mirror.gz.write_bytes(good)
    intg._verify_image_archive(mirror.gz, IMAGE_URL, mirror.sidecar)

    mirror.gz.write_bytes(bad)
    with pytest.raises(intg.ImageDigestError) as caught:
        intg._verify_image_archive(mirror.gz, IMAGE_URL, mirror.sidecar)

    msg = str(caught.value)
    assert ARCHIVE_NAME in msg
    assert expected in msg
    assert actual in msg
    assert not mirror.gz.exists()
    assert not mirror.sidecar.exists()


def test_missing_line_in_sha256sums_fails_and_removes_archive(mirror) -> None:
    payload = b"archive-not-in-sums"
    actual = _sha256(payload)
    (mirror.remote / ARCHIVE_NAME).write_bytes(payload)
    (mirror.remote / "sha256sums").write_text(
        f"{'a' * 64} *{ARCHIVE_NAME}.sig\n"
        f"{'b' * 64} *other-image.img.gz\n"
    )

    with pytest.raises(pytest.fail.Exception) as caught:
        intg._download_and_verify_archive()

    msg = str(caught.value)
    assert ARCHIVE_NAME in msg
    assert "missing" in msg
    assert actual in msg
    assert not mirror.gz.exists()
    assert not mirror.sidecar.exists()


def test_malformed_digest_in_sha256sums_is_rejected_and_removes_archive(mirror) -> None:
    payload = b"archive-with-bad-sums-line"
    actual = _sha256(payload)
    mirror.gz.write_bytes(payload)
    (mirror.remote / "sha256sums").write_text(f"not-a-sha256 *{ARCHIVE_NAME}\n")

    with pytest.raises(intg.ImageDigestError) as caught:
        intg._verify_image_archive(mirror.gz, IMAGE_URL, mirror.sidecar)

    msg = str(caught.value)
    assert ARCHIVE_NAME in msg
    assert actual in msg
    assert not mirror.gz.exists()


def test_unfetchable_sha256sums_fails_and_removes_archive(mirror) -> None:
    payload = b"archive-without-sums-file"
    actual = _sha256(payload)
    (mirror.remote / ARCHIVE_NAME).write_bytes(payload)
    # sha256sums intentionally absent from mirror.remote (404)

    with pytest.raises(pytest.fail.Exception) as caught:
        intg._download_and_verify_archive()

    msg = str(caught.value)
    assert ARCHIVE_NAME in msg
    assert SUMS_URL in msg
    assert actual in msg
    assert not mirror.gz.exists()
    assert not mirror.sidecar.exists()


def test_sums_fetch_timeout_fails_and_removes_archive(mirror) -> None:
    payload = b"archive-when-sums-times-out"
    actual = _sha256(payload)
    mirror.gz.write_bytes(payload)
    mirror.curl.fail_urls[SUMS_URL] = subprocess.TimeoutExpired(["curl", SUMS_URL], 60)

    with pytest.raises(intg.ImageDigestError) as caught:
        intg._verify_image_archive(mirror.gz, IMAGE_URL, mirror.sidecar)

    msg = str(caught.value)
    assert ARCHIVE_NAME in msg
    assert actual in msg
    assert not mirror.gz.exists()


def test_missing_archive_file_fails_and_clears_stale_sidecar(mirror) -> None:
    mirror.sidecar.write_text(f"{'c' * 64}  {ARCHIVE_NAME}\n")

    with pytest.raises(intg.ImageDigestError) as caught:
        intg._verify_image_archive(mirror.gz, IMAGE_URL, mirror.sidecar)

    msg = str(caught.value)
    assert ARCHIVE_NAME in msg
    assert "missing file" in msg
    assert not mirror.sidecar.exists()


def test_sidecar_for_different_archive_name_is_not_reused(mirror) -> None:
    payload = b"new-release-archive"
    digest = _sha256(payload)
    mirror.gz.write_bytes(payload)
    mirror.sidecar.write_text(f"{digest}  openwrt-24.10.2-x86-64-generic-ext4-combined.img.gz\n")
    (mirror.remote / "sha256sums").write_text(f"{digest} *{ARCHIVE_NAME}\n")

    assert intg._verify_image_archive(mirror.gz, IMAGE_URL, mirror.sidecar) == digest
    assert mirror.curl.calls == [SUMS_URL]
    assert mirror.sidecar.read_text().strip() == f"{digest}  {ARCHIVE_NAME}"
