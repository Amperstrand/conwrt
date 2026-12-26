#!/usr/bin/env python3
"""target — derive a per-router "target profile" from a model + OpenWrt version.

The single source of truth for the router dimension that every renderer
(shell, markdown, web) and every deploy path must consume:

  - CPU architecture           (→ which tollgate ipk/apk to install)
  - package manager            (opkg on OpenWrt ≤24.x, apk on ≥25.x)
  - stock firmware image URL   (→ what to flash; the file's name is read
                                from the release, never built — #1413)

Keeping this here means ``opkg`` vs ``apk``, ``mipsel_24kc`` vs
``aarch64_cortex-a53``, and the downloads.openwrt.org URL are derived in ONE
place instead of being scattered across use cases and renderers.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional

_VERSION_TTL = 3600
# A release's image listing: an hour — a read that succeeded — and this
# soon for one that failed. Not on every render: an offline bake would wait
# out a timeout per line. Not an hour: a network that came back would stay
# hidden for one.
_IMAGES_TTL = 3600
_IMAGES_RETRY = 30
RELEASES_URL = "https://downloads.openwrt.org/releases/"

# The wizard bundle is the project's record of what each track meant when it
# was last baked (docs/version-pins-ssot.md, "Latest stable release").
WIZARD_BUNDLE = Path(__file__).resolve().parent.parent.parent / "docs" / "wizard-bundle.json"

# Digits are ASCII: a model file is JSON written in ASCII, and "٢٥" is not
# a track by another spelling.
_TRACK = re.compile(r"^([0-9]+(?:\.[0-9]+)?)$")
_STABLE_RELEASE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
_RELEASE_IN_HEADER = re.compile(r"^# OpenWrt ([0-9]+\.[0-9]+\.[0-9]+) · ", re.MULTILINE)
_RELEASE_IN_LISTING = re.compile(r'href="([0-9]+\.[0-9]+\.[0-9]+)/"')
# What a release and a target directory are shaped like: what is put into a
# listing's URL is checked against them before it is asked for.
_TARGET_DIR = re.compile(r"^[a-z0-9_-]+/[a-z0-9_-]+$")
# Read whole, a carriage return included: what carries one is refused where
# it is read (a file name with a CR on it names no file) — not left unseen,
# as a CR-terminated "none" line was by the readers of it (#1448, review
# round 6).
_FIRMWARE_IN_HEADER = re.compile(r"^# firmware: ([^\n]+)$", re.MULTILINE)
# What a render says of its firmware when the release publishes no image for
# the model's profile (flows/render.py writes it, generate_site.py checks
# it, bundle_images reads it), and how it marks a URL that no source named.
FIRMWARE_NONE = (
    "none — downloads.openwrt.org publishes no {release} {kind} image for profile {profile} on {target}")
FIRMWARE_UNCHECKED = (
    "(unchecked — built from the model's target and profile; the release's own listing did not name it)")
# `\r?$`: the gate reads a render whatever its line ends (LF, or CRLF).
_NONE_FIRMWARE = r"none — downloads\.openwrt\.org publishes no (\S+) \S+ image for profile \S+ on \S+\r?$"
FIRMWARE_NONE_IN_SHELL = re.compile(rf"^# firmware: {_NONE_FIRMWARE}", re.MULTILINE)
FIRMWARE_NONE_IN_MARKDOWN = re.compile(rf"^> Firmware: {_NONE_FIRMWARE}", re.MULTILINE)
FIRMWARE_UNCHECKED_IN_SHELL = re.compile(r"^# firmware: (\S+) \(unchecked — ", re.MULTILINE)
FIRMWARE_UNCHECKED_IN_MARKDOWN = re.compile(r"^> Firmware: `(\S+)` \(unchecked — ", re.MULTILINE)

_version_cache: dict[str, tuple[float, str]] = {}
_release_list_cache: tuple[float, list[str]] | None = None
_bundle_cache: dict[Path, tuple[tuple[int, int], list[str]]] = {}
_images_cache: dict[tuple[str, str], tuple[float, dict[str, list[dict]] | None]] = {}
_bundle_images_cache: dict[Path, tuple[tuple[int, int], dict[tuple[str, str], str]]] = {}


class UnresolvedTrack(ValueError):
    """A track ("26") that names no stable release: neither the downloads
    listing nor the wizard bundle carries one. Raised by
    ``derive_target_profile`` — a render that cannot name a release is not
    published (``releases/26/`` is a 404)."""


# --- The minimum supported release ------------------------------------------
#
# Owner ruling, 2026-12-25: "we should focus on 25.12.7 or later since it has
# important security updates in effect making any previous version no longer
# interesting" and "set 25.12.7 as a minimum version across all amperstrand
# projects because of the security issue". Anything below it — 25.12.0 to
# 25.12.6, every 24.10.x, older — is not a target here.
#
# Stated in docs/version-pins-ssot.md ("Policy floors"). The same literal is
# in scripts/ucode-toolchain.json (min_supported_release, the ucode floor),
# in crates/conwrt-core/src/plan.rs and in crates/conwrt-image/src/vanilla.rs;
# tests/test_version_pins_minimum.py holds them all to one another, so the
# doc, the pin and the code cannot disagree. Moving it is one commit.

#: The minimum OpenWrt release conwrt supports.
MIN_SUPPORTED_RELEASE = "25.12.7"
#: The one way past the floor: set to exactly ``1``, a release that would be
#: refused is used with a warning on every path that would have refused.
ALLOW_UNSUPPORTED_OPENWRT_ENV = "CONWRT_ALLOW_UNSUPPORTED_OPENWRT"

#: How a version stands against the minimum.
ReleaseStanding = str  # "supported" | "older" | "no-release"

#: The leading numeric components of a version and nothing else: "25.12.7",
#: "24.10-SNAPSHOT" ("24.10", then "-SNAPSHOT"), "25" — ASCII digits only.
_LEADING_NUMBERS = re.compile(r"^(?:[0-9]+(?:\.(?=[0-9]))?)+")


class UnsupportedRelease(ValueError):
    """An OpenWrt version below the minimum supported release, or one that
    names no stable release. Raised by :func:`require_supported_release`
    unless ``CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1`` is set. The text is the
    one both implementations say (tests/fixtures/parity/)."""


def _minimum_numbers() -> tuple[int, ...]:
    return tuple(int(n) for n in MIN_SUPPORTED_RELEASE.split("."))


def leading_release_numbers(version: Any) -> Optional[tuple[tuple[int, ...], str]]:
    """The leading numeric components of *version* and what follows them.

    ``"25.12.7"`` → ``((25, 12, 7), "")``; ``"24.10-SNAPSHOT"`` →
    ``((24, 10), "-SNAPSHOT")``; ``"24.10.2-rc1"`` → ``((24, 10, 2), "-rc1")``.
    ``None`` when it starts with no number: ``snapshot``, ``SNAPSHOT``, a
    git-describe string (``r28739-d6b9…``), ``""``.
    """
    text = str(version or "").strip()
    match = _LEADING_NUMBERS.match(text)
    if match is None:
        return None
    # A component is a u32, as it is in the two Rust copies (they parse into
    # u32): anything larger names no release there, and so it does here. The
    # rule is written four times (this file, conwrt-core, conwrt-image and
    # scripts/lib/openwrt-minimum.sh) — change it in all of them.
    parts = tuple(int(n) for n in match.group(0).split("."))
    if any(n > 0xFFFFFFFF for n in parts):
        return None
    return parts, text[match.end():]


def release_standing(version: Any) -> ReleaseStanding:
    """How *version* stands against :data:`MIN_SUPPORTED_RELEASE`.

    ``"supported"`` when its numbers order at or above the minimum and
    nothing but a stable release is named. Fewer numbers than the minimum is
    a track, and a track is its newest stable release: ``25`` and ``25.12``
    are supported while the newest 25.x is at least 25.12.7; ``26`` is.

    ``"older"`` when its numbers order below it: 25.12.6, 25.12.0, every
    24.10.x, ``24``, ``24.10``, 23.05.5 — and ``24.10-SNAPSHOT``, whose
    numbers are below the minimum whatever follows them.

    ``"no-release"`` when nothing stable can be ordered against the minimum:
    ``snapshot``, ``SNAPSHOT``, ``25.12.7-rc1``, ``25.12-SNAPSHOT``, a
    git-describe string. A security floor cannot be verified against a
    version that names no release, so it is refused like an older one
    (docs/version-pins-ssot.md, "Policy floors").

    >>> release_standing("25.12.7"), release_standing("25.12.10"), release_standing("26.1.0")
    ('supported', 'supported', 'supported')
    >>> release_standing("25"), release_standing("25.12"), release_standing("26")
    ('supported', 'supported', 'supported')
    >>> release_standing("25.12.6"), release_standing("25.12.0"), release_standing("24.10.8")
    ('older', 'older', 'older')
    >>> release_standing("24"), release_standing("25.11.9"), release_standing("24.10-SNAPSHOT")
    ('older', 'older', 'older')
    >>> release_standing("snapshot"), release_standing("25.12.7-rc1"), release_standing("r28739-d6b9")
    ('no-release', 'no-release', 'no-release')
    """
    parsed = leading_release_numbers(version)
    if parsed is None:
        return "no-release"
    numbers, rest = parsed
    for have, need in zip(numbers, _minimum_numbers(), strict=False):
        if have < need:
            return "older"
        if have > need:
            break
    return "supported" if not rest else "no-release"


def unsupported_release_reason(version: Any) -> Optional[str]:
    """Why *version* is not supported, as the sentence both implementations
    say; ``None`` when it is supported."""
    standing = release_standing(version)
    if standing == "supported":
        return None
    if standing == "older":
        return (
            f"OpenWrt {version} is below the minimum supported release {MIN_SUPPORTED_RELEASE} "
            f"(owner ruling 2026-12-25: earlier releases lack its security updates and are "
            f"not supported here)."
        )
    return (
        f"OpenWrt version '{version}' names no stable release, so it cannot be shown to be at "
        f"least the minimum supported release {MIN_SUPPORTED_RELEASE}."
    )


def unsupported_release_refusal(version: Any) -> Optional[str]:
    """The refusal for *version*: the reason, and the way out. ``None`` when
    it is supported."""
    reason = unsupported_release_reason(version)
    if reason is None:
        return None
    return (
        f"{reason} Refusing. To proceed anyway, set {ALLOW_UNSUPPORTED_OPENWRT_ENV}=1: "
        f"it warns and continues."
    )


def unsupported_release_warning(version: Any) -> Optional[str]:
    """What is said instead when the override is set: the same reason,
    announced as a warning. ``None`` when *version* is supported."""
    reason = unsupported_release_reason(version)
    if reason is None:
        return None
    return f"{ALLOW_UNSUPPORTED_OPENWRT_ENV}=1 is set: proceeding anyway. {reason}"


def allow_unsupported_openwrt(environ: Optional[Mapping[str, str]] = None) -> bool:
    """``True`` when the override is set to exactly ``1``."""
    source = os.environ if environ is None else environ
    return source.get(ALLOW_UNSUPPORTED_OPENWRT_ENV) == "1"


def require_supported_release(
    version: Any,
    *,
    environ: Optional[Mapping[str, str]] = None,
    warn: Optional[Callable[[str], None]] = None,
) -> None:
    """Refuse *version* below the minimum, or naming no stable release.

    The one check every Python path that plans, renders or builds for an
    OpenWrt version goes through (:func:`derive_target_profile`,
    ``conwrt.image_source.fetch_image``, the ASU request). Raises
    :class:`UnsupportedRelease` with :func:`unsupported_release_refusal`
    unless ``CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1`` is set, in which case
    :func:`unsupported_release_warning` is said through *warn* — stderr by
    default — and the caller proceeds.
    """
    reason = unsupported_release_reason(version)
    if reason is None:
        return
    if not allow_unsupported_openwrt(environ):
        raise UnsupportedRelease(unsupported_release_refusal(version))
    (warn or _warn_stderr)(unsupported_release_warning(version))


def _warn_stderr(text: str) -> None:
    print(f"WARNING: {text}", file=sys.stderr)


# --- The model-label refusal ----------------------------------------------
#
# A species' ``openwrt.version`` is its qualification claim. When that line is
# below the minimum (or names no stable release), the generic refusal — "OpenWrt
# 24.10.8 is below …" for whatever the track resolved to, or "names no release"
# offline — says less than is known. This one names the line the species is
# qualified on, whether an image at or above the minimum is published for its
# profile, and the doors. A unit of the species that already runs the minimum
# is served through those doors until the species' record moves
# (docs/UPGRADE-TO-25.12.md). One wording in both languages, held to
# tests/fixtures/parity/unsupported_model_label*.txt.


@dataclass(frozen=True)
class ModelLabelRefusal:
    """The refusal for a species whose own qualified line is refused: the
    reason (the line, the image, the requalification record) and the doors
    (which depend on whether the caller has ``--version``)."""

    #: The species (``models/<species>.json``).
    species: str
    #: The line the species is qualified on, the image, the record.
    reason: str
    #: How to go on now.
    doors: str

    @property
    def refusal(self) -> str:
        """The refusal: the reason, then the doors."""
        return f"{self.reason}{self.doors}"

    @property
    def warning(self) -> str:
        """What is said under the override: the same reason, announced."""
        return f"{ALLOW_UNSUPPORTED_OPENWRT_ENV}=1 is set: proceeding anyway. {self.reason}"


class ModelLabelUnsupported(UnsupportedRelease):
    """A model-label refusal: the species' own qualified line is below the
    minimum or names no stable release. The text is
    :attr:`ModelLabelRefusal.refusal`."""


def unsupported_model_label(model: Any, *, has_version_flag: bool) -> Optional[ModelLabelRefusal]:
    """The model-label refusal for *model*, or ``None`` when the line its
    ``openwrt.version`` names stands (``25``, ``25.12``, ``25.12.7`` or later).

    *has_version_flag*: whether the caller takes ``--version`` — then
    ``--version <minimum>`` is the first door (it targets the species
    unqualified); otherwise the override is the only door and the text says so.
    """
    ow = model.get("openwrt", {}) or {}
    label = str(ow.get("version", ""))
    standing = release_standing(label)
    if standing == "supported":
        return None
    species = str(model.get("id", ""))
    if standing == "older":
        why = (
            f"below the minimum supported release {MIN_SUPPORTED_RELEASE} (owner ruling 2026-12-25: "
            f"earlier releases lack its security updates and are not supported here)"
        )
    else:
        why = (
            f"on a version that names no stable release (the minimum supported release is "
            f"{MIN_SUPPORTED_RELEASE}, and a security floor cannot be verified against a version "
            f"that names none)"
        )
    pin = ow.get("release")
    if pin and release_standing(pin) == "supported":
        image = f"A {pin} image is published for its profile (its openwrt.release pin)."
    elif pin:
        image = (
            f"No image at or above the minimum is published for its profile "
            f"(its openwrt.release pin stays at {pin})."
        )
    else:
        image = "It has no openwrt.release pin: its image follows the repo default."
    reason = (
        f"{species} is qualified on OpenWrt {label}, {why}: conwrt does not plan, render or "
        f"build for it on that line. {image} Requalification pending: see docs/UPGRADE-TO-25.12.md."
    )
    if has_version_flag:
        doors = (
            f" To go on now: `--version {MIN_SUPPORTED_RELEASE}` targets the species unqualified "
            f"(what it runs is then your call), or set {ALLOW_UNSUPPORTED_OPENWRT_ENV}=1 to proceed "
            f"on the qualified line, with a warning."
        )
    else:
        doors = (
            f" To go on now: this command has no --version, so {ALLOW_UNSUPPORTED_OPENWRT_ENV}=1 is "
            f"the door (it proceeds on the qualified line, with a warning)."
        )
    return ModelLabelRefusal(species=species, reason=reason, doors=doors)


def require_supported_model_label(
    model: Any,
    *,
    has_version_flag: bool,
    environ: Optional[Mapping[str, str]] = None,
    warn: Optional[Callable[[str], None]] = None,
) -> None:
    """Refuse a species on its own qualified line (:class:`ModelLabelUnsupported`)
    unless the override is set, in which case the warning is said through
    *warn* and the caller proceeds."""
    refusal = unsupported_model_label(model, has_version_flag=has_version_flag)
    if refusal is None:
        return
    if allow_unsupported_openwrt(environ):
        (warn or _warn_stderr)(refusal.warning)
        return
    raise ModelLabelUnsupported(refusal.refusal)


def track_parts(version) -> tuple[int, ...] | None:
    """The numbers of a track — "24", "24.10" — or None when *version* is not one.

    A track is one or two numbers. Anything else is not a track: a release
    ("24.10.8"), a suffix ("21.02-SNAPSHOT"), "snapshot", "".
    """
    match = _TRACK.fullmatch(str(version or "").strip())
    return tuple(int(n) for n in match.group(1).split(".")) if match else None


def is_stable_release(version) -> bool:
    """True for a full stable release — "24.10.8" — and nothing else: not a
    track, not "-rc", not "-SNAPSHOT"."""
    return _release_numbers(version) is not None


def _release_numbers(release) -> tuple[int, ...] | None:
    """The three numbers of a stable release ("24.10.8"), else None.

    Anything with a suffix ("24.10.9-rc1", "21.02-SNAPSHOT") is not a stable
    release, and a track is always the latest stable one.
    """
    if not _STABLE_RELEASE.fullmatch(str(release or "")):
        return None
    return tuple(int(p) for p in str(release).split("."))


def newest_release(releases: Iterable[str], track: str) -> str:
    """The newest stable release in *releases* that carries *track*'s numbers.

    "" when there is none, or when *track* is not a track.

    This is the one rule for what a track means (owner, 2026-12-24, #1390):
    a track is always the latest stable OpenWrt release that starts with its
    numbers. "24" and "24.10" are both 24.10.8 while 24.10 is the only 24.x
    line; "25" is 25.12.7 while that is the newest 25.x. The flow render
    (``derive_target_profile``), the wizard bundle and the Python ASU
    request all resolve through here. What differs between them is only the
    list they hand in: the downloads listing, ASU's latest.json, or the
    committed bundle.
    """
    want = track_parts(track)
    if want is None:
        return ""
    # The answer is the release as listed, never rebuilt from its numbers:
    # a number can carry a zero ("23.05.5").
    best: tuple[int, ...] = ()
    best_release = ""
    for release in releases:
        numbers = _release_numbers(release)
        if numbers is not None and numbers[: len(want)] == want and numbers > best:
            best, best_release = numbers, release
    return best_release


def openwrt_releases() -> list[str]:
    """Every stable release downloads.openwrt.org lists, oldest first.

    The network half of the track rule, cached for an hour — a read that
    succeeded. [] when the listing could not be read: curl failed, was cut
    short (a cut listing would answer an older release), or returned
    something that is not the listing. Nothing is cached then, so the next
    call asks again. The real listing is never empty: [] means "could not
    look", never "there are no releases".
    """
    global _release_list_cache
    now = time.time()
    if _release_list_cache is not None and now - _release_list_cache[0] < _VERSION_TTL:
        return _release_list_cache[1]

    import subprocess

    try:
        result = subprocess.run(
            ["curl", "-s", "--max-time", "10", RELEASES_URL],
            capture_output=True, text=True, timeout=15,
        )
        if result.returncode != 0:
            return []
        releases = sorted(set(_RELEASE_IN_LISTING.findall(result.stdout)),
                          key=lambda v: [int(x) for x in v.split(".")])
    except Exception:
        return []
    if releases:
        _release_list_cache = (now, releases)
    return releases


def candidate_images(images: list[dict], kind: str = "sysupgrade") -> list[str]:
    """The names, among one profile's images in a release, that a render may point at for *kind*.

    The rule, over the first of these the profile has: the images of the kind
    — "sysupgrade"; then, for a sysupgrade only, "combined-efi" and
    "combined", because x86 publishes no image of type sysupgrade: its
    combined image is both the first install and the sysupgrade. Of those,
    the squashfs ones.

    >>> candidate_images([{"name": "a-ext4-sysupgrade.img.gz", "type": "sysupgrade"},
    ...                   {"name": "a-squashfs-sysupgrade.img.gz", "type": "sysupgrade"}])
    ['a-squashfs-sysupgrade.img.gz']
    >>> candidate_images([{"name": "a-squashfs-combined.img.gz", "type": "combined"},
    ...                   {"name": "a-squashfs-combined-efi.img.gz", "type": "combined-efi"},
    ...                   {"name": "a-rootfs.img.gz", "type": "rootfs"}])
    ['a-squashfs-combined-efi.img.gz']
    >>> candidate_images([{"name": "a-squashfs-sysupgrade.bin", "type": "sysupgrade"}], "factory")
    []

    [] when the profile has no such image — or an entry with no name, a name
    that is not text, or no type; more than one when upstream publishes two
    the rule cannot tell apart — never seen; the caller then reads what the
    bundle recorded.
    """
    types = [kind] + (["combined-efi", "combined"] if kind == "sysupgrade" else [])
    for image_type in types:
        names = [image["name"] for image in (images or [])
                 if isinstance(image, dict) and image.get("type") == image_type
                 and isinstance(image.get("name"), str) and image["name"]]
        squashfs = [name for name in names if "squashfs" in name]
        if squashfs or names:
            return squashfs or names
    return []


def release_images(release: str, target_dir: str) -> dict[str, list[dict]] | None:
    """The images each profile of *target_dir* has in *release*: profile → its images, each with a name.

    Read from the release's own ``targets/<target>/profiles.json``. The name
    of an image file is upstream's to decide — ``.img.gz`` on bcm27xx,
    ``.tar`` on octeon, a combined image on x86, a profile renamed between
    releases — so it is read here and never built (#1413: 16 of the URLs the
    bundle published named no file). Cached for an hour — a read that
    succeeded. None when the file could not be read: curl failed, was cut
    short, or answered something that is not the listing — an entry whose
    images are not a list of images with a name; asked again after
    ``_IMAGES_RETRY``, so neither an offline render waits out a timeout per
    line nor a network that came back stays hidden for the hour. None, and
    nothing asked, when *release* or *target_dir* is not shaped like one (a
    track, a path, a query string).
    """
    release, target_dir = str(release), str(target_dir)
    key = (release, target_dir)
    hit = _images_cache.get(key)
    if hit and time.time() - hit[0] < (_IMAGES_TTL if hit[1] is not None else _IMAGES_RETRY):
        return hit[1]

    if _STABLE_RELEASE.fullmatch(release) and _TARGET_DIR.fullmatch(target_dir):
        images = _ask_listing(release, target_dir)
    else:
        images = None
    _images_cache[key] = (time.time(), images)
    return images


def _ask_listing(release: str, target_dir: str) -> dict[str, list[dict]] | None:
    import subprocess

    try:
        result = subprocess.run(
            ["curl", "-s", "--max-time", "10", f"{RELEASES_URL}{release}/targets/{target_dir}/profiles.json"],
            capture_output=True, text=True, timeout=15,
        )
        document = json.loads(result.stdout) if result.returncode == 0 else None
    except Exception:
        return None
    return _listing_images(document.get("profiles") if isinstance(document, dict) else None)


def _listing_images(profiles: object) -> dict[str, list[dict]] | None:
    """What the listing says each profile's images are — or None when the
    answer is not a listing.

    An empty answer is not one: read as an answer, it would say of every
    profile that the release publishes no image for it. Neither is a profile
    whose images are not a list of images with a name — a page behind the
    URL, a file cut short inside its JSON. Read as one, such an answer
    crashed the render that asked, and stayed cached for the hour as a good
    read (#1448, review round 5).
    """
    if not isinstance(profiles, dict) or not profiles:
        return None
    images: dict[str, list[dict]] = {}
    for profile, entry in profiles.items():
        listed = entry.get("images") if isinstance(entry, dict) else None
        if not isinstance(listed, list) or not all(
                isinstance(image, dict) and isinstance(image.get("name"), str) and image["name"]
                for image in listed):
            return None
        images[str(profile)] = listed
    return images


def latest_openwrt_version(track: str | int) -> str:
    """The latest stable OpenWrt release of a track ("24", "24.10", "25").

    The newest release the downloads listing carries. When the listing
    could not be read, the newest the committed wizard bundle records —
    what the listing said when the bundle was baked — with a note on
    stderr, so a render is never silently an older release. "" when neither
    has one. Cached for an hour, per track.
    """
    key = str(track).strip()
    now = time.time()
    hit = _version_cache.get(key)
    if hit and now - hit[0] < _VERSION_TTL:
        return hit[1]
    releases = openwrt_releases()
    latest = newest_release(releases, key)
    if not releases:
        latest = newest_release(bundle_releases(), key)
        if latest:
            print(
                f"conwrt: {RELEASES_URL} could not be read — track {key} is {latest}, "
                f"the release {WIZARD_BUNDLE.name} recorded when it was last baked",
                file=sys.stderr,
            )
    if latest:
        _version_cache[key] = (now, latest)
    return latest


def _resolve_track(track: str) -> str:
    """The release a render uses for *track*; UnresolvedTrack when there is none."""
    resolved = latest_openwrt_version(track)
    if resolved:
        return resolved
    listed = openwrt_releases()
    if listed:
        where = f"{RELEASES_URL} lists no {track}.x stable release ({len(listed)} listed)"
    else:
        where = f"{RELEASES_URL} could not be read, and {WIZARD_BUNDLE.name} records no {track}.x release"
    raise UnresolvedTrack(
        f'track "{track}" names no release — {where}. Pass a full release (--version N.M.K).')


def bundle_releases(path: Path = WIZARD_BUNDLE) -> list[str]:
    """The releases the wizard bundle at *path* was baked with, oldest first.

    Read from the ``# OpenWrt <release> ·`` header of every shell render the
    bundle holds, so it is what the bundle publishes and not a note about
    it. [] when the file is missing, unreadable, or not a bundle.
    """
    try:
        stat = path.stat()
    except OSError:
        return []
    stamp = (stat.st_mtime_ns, stat.st_size)
    hit = _bundle_cache.get(path)
    if hit and hit[0] == stamp:
        return hit[1]
    try:
        bundle = json.loads(path.read_text())
        shells = [str(render["shell"])[:200]
                  for flows in bundle["rendered"].values()
                  for tracks in flows.values()
                  for render in tracks.values()]
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError):
        return []
    found: set[str] = set()
    for shell in shells:
        found.update(_RELEASE_IN_HEADER.findall(shell))
    releases = sorted(found, key=lambda v: [int(x) for x in v.split(".")])
    _bundle_cache[path] = (stamp, releases)
    return releases


def _header(shell: object) -> str:
    """What a shell render opens with: the comment block its first line
    starts — the shebang, and the comment lines after it — up to the first
    line that is not one (flows/render.py writes four: the shebang, the
    flow, ``# OpenWrt <release> ·``, ``# firmware:``). Fifty lines at most,
    so a render of nothing but comments is not read whole. "" when the first
    line is not a comment."""
    head: list[str] = []
    for line in str(shell).split("\n")[:50]:
        if not line.startswith("#"):
            break
        head.append(line)
    return "\n".join(head)


def _what_the_header_says(head: str) -> str | None:
    """What a header says of its firmware: "" — that the release publishes
    none for the model's profile — or the file its URL names. None when it
    says neither: a line marked unchecked (a URL no source named), two
    things (a file and none, two files — the renderer writes one line), or
    a line with a carriage return on it, which names no file a router
    reads (#1448, review rounds 5 and 6)."""
    said = _FIRMWARE_IN_HEADER.findall(head)
    if len(set(said)) != 1 or "\r" in said[0]:
        return None
    if FIRMWARE_NONE_IN_SHELL.search(head):
        return ""
    return None if " " in said[0] else said[0].rsplit("/", 1)[-1]


def bundle_images(path: Path = WIZARD_BUNDLE) -> dict[tuple[str, str], str]:
    """The firmware file the wizard bundle at *path* names for each (model, release).

    Read from the ``# firmware:`` line of the header — the comment block a
    render opens with (``_header``) — under its ``# OpenWrt <release> ·``
    line, of every shell render the bundle holds, as
    ``profile.target.firmware_image`` wrote it — so it is what the bundle
    publishes and not a note about it. "" for a (model, release) where the
    line says the release publishes none; a line that is neither — a URL no
    source named, marked unchecked — records nothing, and so does a (model,
    release) whose flows do not all say one thing: the record is one thing
    said, not the last flow read. {} when the file is missing, unreadable,
    or not a bundle.
    """
    try:
        stat = path.stat()
    except OSError:
        return {}
    stamp = (stat.st_mtime_ns, stat.st_size)
    hit = _bundle_images_cache.get(path)
    if hit and hit[0] == stamp:
        return hit[1]
    recorded: dict[tuple[str, str], str] = {}
    at_odds: set[tuple[str, str]] = set()
    try:
        bundle = json.loads(path.read_text())
        for model_id, flows in bundle["rendered"].items():
            for tracks in flows.values():
                for render in tracks.values():
                    head = _header(render["shell"])
                    release = _RELEASE_IN_HEADER.search(head)
                    if not release:
                        continue
                    said = _what_the_header_says(head)
                    key = (str(model_id), release.group(1))
                    # one thing said for a (model, release), by every flow of it
                    if said is None or (key in recorded and recorded[key] != said):
                        at_odds.add(key)
                        continue
                    recorded[key] = said
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError):
        return {}
    for key in at_odds:
        recorded.pop(key, None)
    _bundle_images_cache[path] = (stamp, recorded)
    return recorded


# OpenWrt target → package architecture.
# Canonical home; ``use_cases/tollgate`` re-exports ``arch_from_target`` for
# backward compatibility, but new code should import it from here.
ARCH_BY_TARGET: dict[str, str] = {
    "mediatek/filogic": "aarch64_cortex-a53",
    "ipq40xx/generic": "arm_cortex-a7",
    "bcm27xx/bcm2711": "aarch64_cortex-a72",
    "bcm27xx/bcm2709": "arm_cortex-a7",
    "ramips/mt7621": "mipsel_24kc",
    "ath79/generic": "mips_24kc",
    "ath79/nand": "mips_24kc",
    "x86/64": "x86_64",
}


def arch_from_target(target: str) -> str:
    """Map an OpenWrt target (e.g. ``mediatek/filogic``) to its package architecture.

    Returns "" for unknown targets so callers can decide whether to auto-detect.
    """
    return ARCH_BY_TARGET.get(target, "")


def package_manager(version: str) -> str:
    """Return the package manager for an OpenWrt version string.

    OpenWrt switched from opkg to apk in 25.x. Anything with major ≥ 25 is apk;
    anything else (24.10.x, 23.05.x, SNAPSHOT pre-25) is treated as opkg.

    >>> package_manager("24.10.7")
    'opkg'
    >>> package_manager("25.12.0")
    'apk'
    >>> package_manager("SNAPSHOT")
    'opkg'
    """
    head = (version or "").split("-")[0].split(".")[0]
    try:
        return "apk" if int(head) >= 25 else "opkg"
    except ValueError:
        return "opkg"


def firmware_image(
    model: dict[str, Any],
    version: str | None = None,
    kind: str = "sysupgrade",
) -> tuple[str, bool]:
    """The URL of the release's *kind* image for the model, and whether a source named the file.

    The name of an image file is upstream's to decide, so it is read from
    the release's own ``profiles.json`` (``release_images``) and never
    built. Three answers:

    - ``(url, True)``: the release lists one such image for the model's
      profile — or, the listing unreadable or naming two for the profile,
      the committed wizard bundle recorded one for the model in that release
      (``bundle_images``): one of the two, where it named two. The record is
      read for a sysupgrade; another kind has none, and an unreadable
      listing is the third answer.
    - ``("", True)``: the release publishes none — a profile it does not
      list (renamed, snapshot-only, a custom build), or a kind it has no
      image of.
    - ``(url, False)``: nothing could say — the listing was unreadable for
      a release the bundle does not record — and the URL is the old rule's,
      which names no file for 10 of the 29 models (#1413). A render marks it
      unchecked (``FIRMWARE_UNCHECKED``) and a bake refuses it.

    *version* is a full release, or the model's ``openwrt.version``; a track
    is resolved before this (``derive_target_profile``).
    """
    ow = model["openwrt"]
    release = version or ow["version"]
    target_dir, profile = ow["target"], ow["profile"]
    directory = f"{RELEASES_URL}{release}/targets/{target_dir}/"
    images = release_images(release, target_dir)
    names = candidate_images(images.get(profile, []), kind) if images is not None else None
    if names is not None and len(names) <= 1:
        return (directory + names[0], True) if names else ("", True)
    # the listing could not be read, or named two: what the bundle recorded
    # for the model in that release, if it is an image of this target — and,
    # where the listing named two, one of the two. For a sysupgrade only:
    # the record is a sysupgrade render's, not the release's answer about a
    # factory image
    if kind == "sysupgrade":
        recorded = bundle_images().get((model.get("id", ""), release))
        if recorded is not None and (recorded == "" or f"-{target_dir.replace('/', '-')}-" in recorded):
            if names is None or recorded in names:
                return (directory + recorded, True) if recorded else ("", True)
    return directory + _image_name_by_rule(release, target_dir, profile, kind), False


def _image_name_by_rule(release: str, target_dir: str, profile: str, kind: str) -> str:
    """The file name the old rule built for every model. It is what a render
    says when nothing could say, marked unchecked — and what #1413 found
    naming no file for 10 of the 29."""
    return f"openwrt-{release}-{target_dir.replace('/', '-')}-{profile}-squashfs-{kind}.bin"


def derive_target_profile(
    model: dict[str, Any],
    version: str | None = None,
    image_kind: str = "sysupgrade",
    firmware: bool = True,
) -> dict[str, Any]:
    """Bundle every per-router derivative a renderer/deployer needs.

    Keys: ``model_id``, ``target``, ``arch``, ``pkg_manager``, ``version``,
    ``image_kind``, ``firmware_url``, ``firmware_checked``, ``default_ip``,
    ``lan_subnet``, ``lan_gateway``.

    ``version`` (or the model's ``openwrt.version``) that is a track —
    "24", "24.10", "25" — is the latest stable release carrying its
    numbers; anything else is rendered as written. Raises
    ``UnresolvedTrack`` for a track that names no release, and
    ``UnsupportedRelease`` for a version below the minimum supported
    release or one that names no stable release (:func:`require_supported_release`)
    unless ``CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1`` is set.

    ``lan_gateway`` is the router's own address on ``lan_subnet`` (network +1),
    used to move the LAN off the OpenWrt default 192.168.1.1 so a freshly
    flashed router doesn't collide with neighbour devices (e.g. a peer router
    sitting in U-Boot recovery at 192.168.1.1).

    ``firmware=False`` is for a caller that renders no firmware — the image
    is a read of the network, and offline it is a wait: ``firmware_url`` is
    then "" and ``firmware_checked`` False, and no image listing is read.
    The rest is as for any caller: a track is resolved — the release index,
    or the bundle's record where that cannot be read — and the minimum
    release is judged.
    """
    import ipaddress

    ow = model["openwrt"]
    # The species' own qualified line, when no --version was given and that
    # line is below the minimum: refused as what it is — the species' record,
    # with the image, the doors and the requalification named — rather than as
    # whatever its track resolves to (or fails to, offline).
    label_warned = False
    if not version and release_standing(ow.get("version", "")) != "supported":
        label_warned = allow_unsupported_openwrt()
        require_supported_model_label(model, has_version_flag=True)
    ver = version or ow["version"]
    # A track ("24", "24.10") is always the latest stable release that
    # carries its numbers (newest_release) — it is never rendered as itself:
    # `releases/24.10/` is a 404 (#1390). The digits-only test this replaced
    # let the one model on "24.10" through, and a failed lookup used to
    # render the track as given; a track no source can name is refused now.
    if track_parts(ver):
        ver = _resolve_track(ver)
    # the plan-time floor: a render names a release conwrt supports. (Under
    # the override the species' own line has just been announced: the
    # release its track resolved to is not announced a second time.)
    require_supported_release(ver, warn=(lambda _text: None) if label_warned else None)
    lan_subnet = model.get("lan_subnet", "")
    lan_gateway = ""
    if lan_subnet:
        try:
            net = ipaddress.ip_network(lan_subnet, strict=False)
            lan_gateway = str(net.network_address + 1)
        except ValueError:
            lan_gateway = ""
    url, checked = firmware_image(model, ver, image_kind) if firmware else ("", False)
    return {
        "model_id": model.get("id", ""),
        "target": ow["target"],
        "arch": arch_from_target(ow["target"]),
        "pkg_manager": package_manager(ver),
        "version": ver,
        "image_kind": image_kind,
        "firmware_url": url,
        "firmware_checked": checked,
        "default_ip": ow.get("default_ip", "192.168.1.1"),
        "lan_subnet": lan_subnet,
        "lan_gateway": lan_gateway,
    }
