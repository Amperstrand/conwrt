"""Resolve and download vanilla OpenWrt sysupgrade images for a model.

conwrt normally flashes either a locally supplied ``--image`` or a custom ASU
build (``--request-image``). Operators recovering a device from U-Boot (no SSH,
so no auto-detection) often just want *the stock OpenWrt image for this model*.
This module builds the standard OpenWrt download URL from the model's
``openwrt`` block, downloads it into ``images/``, and verifies its SHA-256
against the target's ``sha256sums`` index.

Design notes:

* Release precedence is ``override`` (CLI/env) > ``openwrt.release`` (model) >
  :data:`DEFAULT_RELEASE`. Only full versions (``25.12.6``) are downloadable;
  the model's ``openwrt.version`` (``"25"``) is the ASU major and is untouched.
* A model without ``openwrt.release`` inherits :data:`DEFAULT_RELEASE`, so a
  species qualified on another line pins ``openwrt.release`` explicitly — the
  pin is what keeps it from flipping when the default moves
  (``tests/test_default_release.py`` enforces the rule over ``models/``).
* OpenWrt 24.10 is deprecated (docs/DEPRECATION-24.10.md). Sourcing a
  ``24.10.x`` image still works and prints :func:`deprecation_warning`.
* OpenWrt publishes a per-directory ``sha256sums`` file (there is no per-image
  ``.sha256``). Verification parses that index.
"""

from __future__ import annotations

import hashlib
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Optional, Union

from flash.context import log
from model_loader import load_model

# Bump when the default vanilla image release changes. Per-model
# ``openwrt.release`` overrides this; ``--release`` / the env var override both.
# The default line is OpenWrt 25.12 — parity with `DEFAULT_RELEASE` in
# crates/conwrt-image/src/vanilla.rs (scripts/gen_status.py reads both).
DEFAULT_RELEASE = "25.12.6"

# The deprecated release family: 24.10 is past end-of-support (September
# 2026) and its 6.6 kernels carry unpatched CVEs. Sourcing a 24.10.x image
# is still allowed and warns (docs/DEPRECATION-24.10.md); species not yet
# requalified on 25.x stay on it through an explicit ``openwrt.release`` pin.
DEPRECATED_RELEASE_FAMILY = (24, 10)
DEPRECATION_DOC = "docs/DEPRECATION-24.10.md"

# Default OpenWrt image flavour. Models whose flash method needs a different
# artefact (e.g. ``squashfs-factory.bin`` for OEM web recovery, or
# ``initramfs-kernel.bin``) declare ``openwrt.image_suffix``.
DEFAULT_IMAGE_SUFFIX = "squashfs-sysupgrade.bin"

DEFAULT_BASE_URL = "https://downloads.openwrt.org"

_RELEASE_RE = re.compile(r"^\d+\.\d+\.\d+$")
_ENV_RELEASE_VARS = ("CONWRT_OPENWRT_RELEASE", "OPENWRT_RELEASE")
_ENV_BASE_VARS = ("CONWRT_OPENWRT_BASE",)
_ENV_SUFFIX_VARS = ("CONWRT_IMAGE_SUFFIX",)

ModelLike = Union[str, dict]


def downloads_base() -> str:
    """Return the OpenWrt downloads base URL (overridable for mirrors/tests)."""
    for name in _ENV_BASE_VARS:
        value = os.environ.get(name)
        if value:
            return value.rstrip("/")
    return DEFAULT_BASE_URL


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def images_dir() -> Path:
    """Directory where sourced images are cached (gitignored)."""
    return repo_root() / "images"


def _as_model(model: ModelLike) -> dict:
    if isinstance(model, str):
        return load_model(model)
    return model


def _env_release() -> Optional[str]:
    for name in _ENV_RELEASE_VARS:
        value = os.environ.get(name)
        if value:
            return value
    return None


def resolve_release(model: ModelLike, override: Optional[str] = None) -> str:
    """Resolve the full OpenWrt release for *model*.

    Precedence: explicit ``override`` > ``CONWRT_OPENWRT_RELEASE``/``OPENWRT_RELEASE``
    env > ``openwrt.release`` in the model > :data:`DEFAULT_RELEASE`.
    """
    model = _as_model(model)
    candidate = (
        override
        or _env_release()
        or model.get("openwrt", {}).get("release")
        or DEFAULT_RELEASE
    )
    candidate = str(candidate).strip()
    if not _RELEASE_RE.match(candidate):
        raise ValueError(
            f"Invalid OpenWrt release {candidate!r}: expected a full version "
            f"like {DEFAULT_RELEASE} (the model's openwrt.version is the ASU major, "
            f"not a download release)."
        )
    return candidate


def release_family(release: str) -> Optional[tuple[int, ...]]:
    """Numeric ``(major, minor, patch)`` of a full release, or ``None``.

    ``"24.10.2"`` → ``(24, 10, 2)``. Majors, snapshots and junk → ``None``.
    """
    if not _RELEASE_RE.match(release):
        return None
    return tuple(int(part) for part in release.split("."))


def is_deprecated_release(release: str) -> bool:
    """``True`` when *release* belongs to the deprecated 24.10 family."""
    family = release_family(release)
    return family is not None and family[:2] == DEPRECATED_RELEASE_FAMILY


def deprecation_warning(release: str) -> Optional[str]:
    """The 24.10 deprecation warning for *release*, or ``None``.

    Pure: callers that log (``fetch_image``) and the Rust CLI's stderr line
    share one wording, so parity is asserted on this string.
    """
    if not is_deprecated_release(release):
        return None
    return (
        f"OpenWrt {release} is DEPRECATED: the 24.10 line is past "
        f"end-of-support (September 2026) and its kernels carry unpatched "
        f"CVEs. The default line is OpenWrt {DEFAULT_RELEASE}: pass "
        f"--release {DEFAULT_RELEASE} to source it instead, or lift the "
        f"model's openwrt.release pin once the species is requalified on "
        f"25.x ({DEPRECATION_DOC})."
    )


def _env_suffix() -> Optional[str]:
    for name in _ENV_SUFFIX_VARS:
        value = os.environ.get(name)
        if value:
            return value
    return None


def image_suffix(model: ModelLike, override: Optional[str] = None) -> str:
    """Resolve the image flavour suffix for *model*.

    Precedence: explicit ``override`` > ``CONWRT_IMAGE_SUFFIX`` env >
    ``openwrt.image_suffix`` in the model > :data:`DEFAULT_IMAGE_SUFFIX`.
    """
    model = _as_model(model)
    return (
        override
        or _env_suffix()
        or model.get("openwrt", {}).get("image_suffix")
        or DEFAULT_IMAGE_SUFFIX
    )


def sysupgrade_image_suffix(override: Optional[str] = None) -> str:
    """The flavour for an image that ``sysupgrade`` will write (#1125).

    A unit that runs OpenWrt is flashed over ``sysupgrade`` and takes the
    sysupgrade image. ``openwrt.image_suffix`` is declared for the model's
    recovery path (a factory image for an OEM upload, an initramfs kernel)
    and is not what ``sysupgrade`` is given. An explicit ``override`` and
    ``CONWRT_IMAGE_SUFFIX`` decide either way, as for every other flavour.
    """
    return override or _env_suffix() or DEFAULT_IMAGE_SUFFIX


def image_filename(model: ModelLike, release: str, suffix: Optional[str] = None) -> str:
    """Return the vanilla image basename for *model*.

    *suffix* is the trailing flavour (e.g. ``squashfs-sysupgrade.bin``,
    ``squashfs-factory.bin``, ``initramfs-kernel.bin``). It defaults to the
    model's ``openwrt.image_suffix`` or :data:`DEFAULT_IMAGE_SUFFIX`.
    """
    model = _as_model(model)
    openwrt = model.get("openwrt", {})
    target = openwrt.get("target", "")
    profile = openwrt.get("profile", "")
    if "/" not in target:
        raise ValueError(
            f"Model '{model.get('id', '?')}' has invalid openwrt.target "
            f"{target!r}: expected '<target>/<subtarget>'"
        )
    if not profile:
        raise ValueError(f"Model '{model.get('id', '?')}' is missing openwrt.profile")
    resolved_suffix = image_suffix(model, suffix)
    return f"openwrt-{release}-{target.replace('/', '-')}-{profile}-{resolved_suffix}"


def target_dir_url(model: ModelLike, release: str) -> str:
    """Return the OpenWrt target directory URL containing the image."""
    model = _as_model(model)
    target = model.get("openwrt", {}).get("target", "")
    return f"{downloads_base()}/releases/{release}/targets/{target}"


def resolve_image_url(model: ModelLike, release: Optional[str] = None,
                      suffix: Optional[str] = None) -> str:
    """Return the full vanilla image download URL for *model*."""
    resolved = resolve_release(model, release)
    return f"{target_dir_url(model, resolved)}/{image_filename(model, resolved, suffix)}"


def parse_sha256sums(text: str, filename: str) -> Optional[str]:
    """Return the SHA-256 recorded for *filename* in a ``sha256sums`` file.

    OpenWrt's index uses ``<hash> *<filename>`` (binary-mode marker); plain
    ``<hash>  <filename>`` is also accepted.
    """
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        digest, listed = parts
        listed = listed.lstrip("*").strip()
        if listed == filename:
            return digest.lower()
    return None


def sha256_file(path: Union[str, os.PathLike]) -> str:
    h = hashlib.sha256()
    with open(str(path), "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _http_get_text(url: str, timeout: float = 30.0) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "conwrt/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data: bytes = resp.read()
    return data.decode("utf-8", errors="replace")


def _download_file(url: str, dest: Path, timeout: float = 300.0) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "conwrt/1.0"})
    tmp = dest.with_suffix(dest.suffix + ".part")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        with open(tmp, "wb") as f:
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                f.write(chunk)
    tmp.replace(dest)


def fetch_image(
    model: ModelLike,
    release: Optional[str] = None,
    dest_dir: Optional[Union[str, os.PathLike]] = None,
    *,
    suffix: Optional[str] = None,
    verify: bool = True,
    force: bool = False,
    log_fn=log,
) -> str:
    """Download + verify the vanilla image for *model*.

    Returns the local path. A cached file with a matching SHA-256 is reused
    unless *force* is set. *suffix* selects the image flavour (defaults to the
    model's ``openwrt.image_suffix``). A 24.10.x release logs
    :func:`deprecation_warning` first, whatever way it was chosen (explicit
    override, env or a model pin) and before anything is downloaded.
    """
    resolved = resolve_release(model, release)
    warning = deprecation_warning(resolved)
    if warning:
        log_fn(f"WARNING: {warning}")
    filename = image_filename(model, resolved, suffix)
    url = resolve_image_url(model, resolved, suffix)

    if dest_dir is None:
        target_dir = images_dir()
    else:
        target_dir = Path(dest_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    dest = target_dir / filename

    expected_sha: Optional[str] = None
    if verify:
        sums_url = f"{target_dir_url(model, resolved)}/sha256sums"
        log_fn(f"Fetching checksums: {sums_url}")
        try:
            sums_text = _http_get_text(sums_url)
        except (urllib.error.URLError, OSError) as exc:
            raise RuntimeError(f"Could not fetch {sums_url}: {exc}") from exc
        expected_sha = parse_sha256sums(sums_text, filename)
        if not expected_sha:
            raise RuntimeError(
                f"{filename} not found in {sums_url} — the model's openwrt "
                f"target/profile may not match release {resolved}."
            )

    if dest.is_file() and not force:
        if not verify or sha256_file(dest) == expected_sha:
            log_fn(f"Using cached image: {dest}")
            return str(dest)

    log_fn(f"Downloading: {url}")
    try:
        _download_file(url, dest)
    except (urllib.error.URLError, OSError) as exc:
        raise RuntimeError(f"Download failed for {url}: {exc}") from exc

    if verify and expected_sha:
        actual = sha256_file(dest)
        if actual != expected_sha:
            try:
                dest.unlink()
            except OSError:
                pass
            raise RuntimeError(
                f"SHA-256 mismatch for {filename}: expected {expected_sha}, got {actual}"
            )
        log_fn(f"SHA-256 verified: {actual}")

    log_fn(f"Image ready: {dest}")
    return str(dest)
