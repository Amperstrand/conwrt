# pyright: reportMissingImports=false, reportOptionalMemberAccess=false, reportArgumentType=false, reportCallIssue=false, reportAttributeAccessIssue=false
"""ASU image acquisition for ``conwrt flash --request-image``.

build_asu_request_args / resolve_request_auth are the ONE place the flash
path and the offline preview (``conwrt asu-preview``) get their request
from. This seam used to hand-build a Namespace without ``tofb``; every
``--request-image`` flash died with AttributeError after its first network
call (2026-10-17 -> 2026-12-11) while both sides' tests mocked each other.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
from contextlib import redirect_stdout
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from flash.context import log
from model_loader import load_model, openwrt_asu_profile

import importlib
_firmware_manager = importlib.import_module("firmware-manager")
firmware_request = _firmware_manager.cmd_request
firmware_find = _firmware_manager.cmd_find
IMAGES_DIR = _firmware_manager.IMAGES_DIR

# Flash methods that write through a bootloader / vendor recovery path and
# therefore need a factory-style artefact, not the sysupgrade one.
RECOVERY_FLASH_METHODS = frozenset({
    "recovery-http",
    "uboot-http",
    "uboot-tftp",
    "zycast",
    "dlink-hnap",
    "mtd-write",
})
RECOVERY_IMAGE_TYPES = ("recovery", "factory", "initramfs")
SYSUPGRADE_IMAGE_TYPES = ("sysupgrade",)
# Methods whose second stage boots an initramfs from the same build dir.
INITRAMFS_FLASH_METHODS = frozenset({
    "edgeos-kernel-swap", "extreme-rdwr-tftp-initramfs", "oem-http", "oem-ftp",
})

# Only for a model JSON without openwrt.version — unreachable (the schema
# requires it); the ASU major the firmware-manager CLI also defaults to.
_DEFAULT_ASU_VERSION = "25"

# A full OpenWrt release as ASU names it: three dot-separated numbers, no
# prefix, suffix, letters or whitespace ("25.12.6", "23.05.5"). The middle
# number is the zero-padded MONTH — never demand canonical numbers here
# (21.02.x, 19.07.x are real releases). Stricter than resolve_asu_version's
# "concrete", which passes a pre-release ("25.12.0-rc1") or "25..6" to ASU.
_FULL_RELEASE_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")


def is_full_release(version: str) -> bool:
    """True for a full release, ``X.Y.Z`` — the only version
    ``conwrt flash --request-image --version`` accepts. False for a branch
    track ("25"), SNAPSHOT, a pre-release, a "v" prefix, an empty string.
    The shape, not a list: whether the release exists is ASU's to say."""
    return _FULL_RELEASE_RE.fullmatch(version) is not None


@dataclass(frozen=True)
class RequestAuth:
    """The password decision for a ``--request-image`` flash."""

    password: Optional[str]
    password_set: bool
    auth_type: str          # "key-only" | "key-and-password" | ""
    generated_password: str = ""   # non-empty iff random mode drew one


def resolve_request_auth(
    *,
    password_flag: Optional[str],
    no_password: bool,
    cfg,
    random_password_fn: Callable[[], str],
) -> RequestAuth:
    """cmd_flash's password decision: --password > --no-password > config
    [password].mode (key-only / random / literal). ``random`` draws via
    *random_password_fn* once; the caller announces it."""
    password: Optional[str] = password_flag
    password_set = False
    auth_type = ""
    generated = ""

    if not no_password and not password_flag:
        if cfg.password_is_key_only:
            password = None
            auth_type = "key-only"
        elif cfg.password_is_random:
            generated = random_password_fn()
            password = generated
            password_set = True
            auth_type = "key-and-password"
        elif cfg.password_literal:
            password = cfg.password_literal
            password_set = True
            auth_type = "key-and-password"
    elif password_flag:
        password_set = True
        auth_type = "key-and-password"
    elif no_password:
        auth_type = "key-only"

    return RequestAuth(password=password, password_set=password_set,
                       auth_type=auth_type, generated_password=generated)


def build_asu_request_args(
    model_id: str,
    ssh_key_path: Optional[str],
    password: Optional[str],
    wan_ssh: bool,
    flash_method: str,
    *,
    version: Optional[str] = None,
    password_is_random: bool = False,
    dry_run: bool = False,
    offline: bool = False,
) -> argparse.Namespace:
    """The Namespace ``cmd_request`` consumes: every attribute it reads is
    set here, so flash and preview cannot diverge. No knobs beyond the
    flash's own (tofb/lan_ip stay config-only); *version* is the flash's
    ``--version`` or the preview's what-if, in place of the model's
    openwrt.version — it changes the request's ``version`` field only;
    *password_is_random* marks a password drawn for this flash, which makes
    the cache key unique."""
    model = load_model(model_id)
    openwrt = model.get("openwrt", {})
    return argparse.Namespace(
        profile=openwrt_asu_profile(model),
        version=version or openwrt.get("version", _DEFAULT_ASU_VERSION),
        target=openwrt.get("target", "") or None,
        packages=None,
        ssh_key=ssh_key_path,
        lan_ip=None,
        password=password,
        password_is_random=password_is_random,
        wan_ssh=wan_ssh,
        netconsole=None,
        tofb=False,
        model_capabilities=model.get("capabilities", []),
        dry_run=dry_run,
        offline=offline,
    )


def preferred_image_types(flash_method: str) -> tuple[str, ...]:
    """Image types the flash picks from a build, in preference order."""
    if flash_method in RECOVERY_FLASH_METHODS:
        return RECOVERY_IMAGE_TYPES
    return SYSUPGRADE_IMAGE_TYPES


@dataclass(frozen=True)
class ImageChoice:
    """The cached file the flash would upload for a flash method."""

    path: Optional[str]
    image_type: Optional[str]
    preference: str          # "recovery" | "sysupgrade"
    is_fallback: bool        # preferred type missing, a later one chosen
    cache_key: Optional[str] = None   # the request's build dir, when known

    @property
    def prefers(self) -> tuple[str, ...]:
        return RECOVERY_IMAGE_TYPES if self.preference == "recovery" else SYSUPGRADE_IMAGE_TYPES


def select_cached_image(asu_profile: str, flash_method: str,
                        cache_key: Optional[str] = None) -> ImageChoice:
    """Pick the cached image for *flash_method*.

    With *cache_key* the choice never leaves ``images/<profile>/<cache_key>/``
    — the build dir IS the request. It used to be "newest build of the
    profile", which on a host with several cached builds of one profile
    silently uploads a different config than the one requested. Without a
    key that older, profile-wide behaviour is kept (cmd_find, newest
    ``enqueued_at`` first)."""
    prefers = preferred_image_types(flash_method)
    preference = "recovery" if flash_method in RECOVERY_FLASH_METHODS else "sysupgrade"

    if cache_key:
        build_dir = IMAGES_DIR / asu_profile / cache_key
        meta = _firmware_manager._read_metadata(asu_profile, cache_key) or {}
        verified = [img for img in meta.get("images", []) if img.get("verified")]
        for image_type in prefers:
            for img in verified:
                if img.get("type") != image_type:
                    continue
                candidate = build_dir / str(img.get("name", ""))
                if candidate.is_file():
                    return ImageChoice(path=str(candidate), image_type=image_type,
                                       preference=preference,
                                       is_fallback=image_type != prefers[0],
                                       cache_key=cache_key)
        return ImageChoice(path=None, image_type=None, preference=preference,
                           is_fallback=False, cache_key=cache_key)

    for image_type in prefers:
        find_buf = io.StringIO()
        with redirect_stdout(find_buf):
            firmware_find(argparse.Namespace(profile=asu_profile, type=image_type))
        candidate = find_buf.getvalue().strip()
        if candidate and os.path.isfile(candidate):
            return ImageChoice(path=candidate, image_type=image_type,
                               preference=preference,
                               is_fallback=image_type != prefers[0])
    return ImageChoice(path=None, image_type=None, preference=preference, is_fallback=False)


def defaults_digest(metadata: dict) -> str:
    """sha256 of a cached build's first-boot script, from a cache entry in
    either form: ``defaults_sha256`` (written since 2026-12-25 — the script
    itself is no longer stored, it carries every secret baked into the
    image), or the script under ``defaults`` (entries written before: hashed
    here, shown nowhere). "" when none was baked.

    The digest is all the flash takes from that script: that one was baked
    (``RecoveryContext.defaults_baked``) and its short form for the
    inventory (``RecoveryContext.defaults_digest16``)."""
    digest = metadata.get("defaults_sha256")
    if digest:
        return str(digest)
    return _firmware_manager.defaults_sha256(metadata.get("defaults") or "")


def _resolve_asu_profile(model_id: str) -> str:
    return openwrt_asu_profile(load_model(model_id))


def _request_custom_image(
    model_id: str,
    ssh_key_path: Optional[str],
    password: Optional[str],
    wan_ssh: bool,
    flash_method: str,
    say_fn,
    *,
    password_is_random: bool = False,
    version: Optional[str] = None,
) -> tuple[Optional[str], dict]:
    asu_profile = _resolve_asu_profile(model_id)
    say_fn("Requesting custom firmware image from ASU...")
    log(f"ASU profile: {asu_profile}")

    request_args = build_asu_request_args(
        model_id, ssh_key_path, password, wan_ssh, flash_method,
        password_is_random=password_is_random, version=version,
    )

    request_buf = io.StringIO()
    with redirect_stdout(request_buf):
        rc = firmware_request(request_args)
    if rc != 0:
        log("ERROR: ASU firmware request failed.")
        return None, {}

    # A fresh build and a cache hit both land in the request's own dir.
    cache_key = getattr(request_args, "asu_cache_key", None) or None
    choice = select_cached_image(asu_profile, flash_method, cache_key=cache_key)
    image_path = choice.path
    if choice.is_fallback and image_path:
        log(f"WARNING: Preferred image type '{choice.prefers[0]}' not found. "
            f"Falling back to '{choice.image_type}'. "
            f"Some devices (e.g. D-Link COVR-X1860) require '{choice.prefers[0]}' "
            f"for recovery-http flash — factory.bin causes boot failure.")

    if not image_path:
        if cache_key:
            # Any artefact of THIS build — a sibling bakes another config.
            build_dir = IMAGES_DIR / asu_profile / cache_key
            if build_dir.is_dir():
                for f in sorted(build_dir.iterdir()):
                    if f.is_file() and f.suffix in (".bin", ".img", ".tar"):
                        image_path = str(f)
                        break
        else:
            find_args = argparse.Namespace(
                profile=asu_profile,
                type=None,
            )
            find_buf = io.StringIO()
            with redirect_stdout(find_buf):
                firmware_find(find_args)
            image_path = find_buf.getvalue().strip()

            if not image_path or not os.path.isfile(image_path):
                profile_dir = IMAGES_DIR / asu_profile
                if profile_dir.exists():
                    for hash_dir in sorted(profile_dir.iterdir(), reverse=True):
                        if not hash_dir.is_dir():
                            continue
                        for f in sorted(hash_dir.iterdir()):
                            if f.is_file() and f.suffix in (".bin", ".img", ".tar"):
                                image_path = str(f)
                                break
                        if image_path and os.path.isfile(image_path):
                            break

    if not image_path or not os.path.isfile(image_path):
        log("ERROR: No firmware image file found after ASU request.")
        return None, {}

    metadata = {}
    try:
        image_obj = Path(image_path)
        meta_path = image_obj.parent / "build.metadata.json"
        if meta_path.is_file():
            metadata = json.loads(meta_path.read_text())
    except (OSError, json.JSONDecodeError):
        metadata = {}

    log(f"Firmware image: {image_path}")

    if flash_method in INITRAMFS_FLASH_METHODS:
        initramfs_path = ""
        if image_path:
            image_dir = Path(image_path).parent
            for candidate in sorted(image_dir.iterdir()):
                if candidate.is_file() and "initramfs" in candidate.name:
                    initramfs_path = str(candidate)
                    log(f"Initramfs image: {initramfs_path}")
                    break
        if not initramfs_path:
            log("WARNING: No initramfs image found in build directory.")
        metadata["initramfs_path"] = initramfs_path

    return image_path, metadata
